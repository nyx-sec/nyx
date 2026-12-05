use crate::taint::ssa_transfer::calls::confinement::{
    apply_call_post_confinement, apply_call_return_confinement, apply_path_validator_confinement,
    open_redirect_confined_arg_names, sink_arg_wrapped_by_open_redirect_confiner,
};
use crate::taint::ssa_transfer::calls::resolve::{python_call_ldap_type, resolve_callee};
use crate::taint::ssa_transfer::sinks::labels::{
    TqSinkFilter, defining_inst, is_type_safe_for_sink,
    literal_arg_call_has_tainted_subject_receiver, resolve_sink_info,
    resolve_type_qualified_labels_with_args, strip_receiver_incompatible_sink_caps,
    suppress_known_safe_callees,
};
use crate::taint::ssa_transfer::sinks::operands::{
    collect_tainted_sink_values, refine_exec_argv_array_shell_taint,
};
use crate::taint::ssa_transfer::sinks::operator_input::note_operator_only_sink;
use crate::taint::ssa_transfer::sinks::safety::{
    all_args_const, is_abstract_safe_for_sink, is_call_abstract_safe,
    is_call_data_exfil_destination_trusted, is_go_request_self_redirect,
    is_path_type_safe_for_sink, name_has_single_definition, sink_fully_type_suppressible,
    strip_remote_content_origins,
};
use crate::taint::ssa_transfer::worklist::PredStates;
use crate::taint::ssa_transfer::*;

/// Recover exact factory types even when the optional constraint engine is off.
fn python_ldap_factory_value_type(
    value: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    budget: &mut u8,
) -> Option<crate::ssa::type_facts::TypeKind> {
    *budget = budget.checked_sub(1)?;
    let instruction = defining_inst(ssa, value)?;
    let info = &cfg[instruction.cfg_node];
    match &instruction.op {
        SsaOp::Call { args, .. } => {
            let arity = (!info.call.arg_uses.is_empty() || args.is_empty())
                .then_some(info.call.arg_uses.len());
            python_call_ldap_type(transfer, info.python_value.as_ref(), arity)
        }
        SsaOp::Assign(uses)
            if uses.len() == 1 && info.python_value == Some(crate::cfg::PythonValue::Name) =>
        {
            python_ldap_factory_value_type(uses[0], ssa, cfg, transfer, budget)
        }
        SsaOp::Phi(inputs) => {
            let (first, rest) = inputs.split_first()?;
            let kind = python_ldap_factory_value_type(first.1, ssa, cfg, transfer, budget)?;
            rest.iter()
                .all(|(_, input)| {
                    python_ldap_factory_value_type(*input, ssa, cfg, transfer, budget).as_ref()
                        == Some(&kind)
                })
                .then_some(kind)
        }
        _ => None,
    }
}

/// Collect events from a block.
pub(in crate::taint::ssa_transfer) fn collect_block_events(
    block: &SsaBlock,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    mut state: SsaTaintState,
    events: &mut Vec<SsaTaintEvent>,
    bson_inputs: &std::cell::OnceCell<HashMap<SsaValue, Vec<SsaValue>>>,
    induction_vars: &HashSet<SsaValue>,
    pred_states: Option<&PredStates>,
    // See [`transfer_block`]; skips the per-call confinement string work when no
    // confiner summary exists for this body.
    confinement: ConfinementGates,
) {
    // Replay phis to get accurate state (mirrors transfer_block phi handling)
    let block_idx = block.id.0 as usize;
    for phi in &block.phis {
        if let SsaOp::Phi(ref operands) = phi.op {
            let is_induction = induction_vars.contains(&phi.value);

            let mut combined_caps = Cap::empty();
            let mut combined_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
            let mut all_tainted_validated = true;
            let mut any_tainted = false;

            for &(pred_blk, operand_val) in operands {
                // Skip back-edge operands for induction vars
                if is_induction && pred_blk.0 >= block.id.0 {
                    continue;
                }

                // Use predecessor-specific state when available
                let operand_taint = if let Some(ps) = pred_states {
                    ps.get(&(block_idx, pred_blk.0 as usize))
                        .and_then(|pred_st| pred_st.get(operand_val))
                } else {
                    None
                };
                let operand_taint = operand_taint.or_else(|| state.get(operand_val));

                if let Some(taint) = operand_taint {
                    any_tainted = true;
                    combined_caps |= taint.caps;
                    for orig in &taint.origins {
                        push_origin_bounded(&mut combined_origins, *orig);
                    }

                    // Path sensitivity: check if this operand is validated in predecessor
                    if let Some(ps) = pred_states {
                        if let Some(pred_st) = ps.get(&(block_idx, pred_blk.0 as usize)) {
                            let var_name = ssa
                                .value_defs
                                .get(operand_val.0 as usize)
                                .and_then(|vd| vd.var_name.as_deref());
                            if let Some(name) = var_name {
                                if let Some(sym) = transfer.interner.get(name) {
                                    if !pred_st.validated_must.contains(sym) {
                                        all_tainted_validated = false;
                                    }
                                } else {
                                    all_tainted_validated = false;
                                }
                            } else {
                                all_tainted_validated = false;
                            }
                        } else {
                            all_tainted_validated = false;
                        }
                    } else {
                        all_tainted_validated = false;
                    }
                }
            }

            if combined_caps.is_empty() {
                state.remove(phi.value);
            } else {
                state.set(
                    phi.value,
                    VarTaint {
                        caps: combined_caps,
                        origins: combined_origins,
                        uses_summary: false,
                    },
                );

                // Path sensitivity: if all tainted predecessors validated, propagate
                if any_tainted && all_tainted_validated {
                    if let Some(name) = ssa
                        .value_defs
                        .get(phi.value.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())
                    {
                        if let Some(sym) = transfer.interner.get(name) {
                            state.validated_may.insert(sym);
                            state.validated_must.insert(sym);
                        }
                    }
                }
            }
        }
    }

    // Replay abstract value phi join (from predecessor exit states).
    // Mirrors the same logic in transfer_block(), without this, abstract
    // values for phi-defined SSA values would be stale during sink suppression.
    if state.abstract_state.is_some() {
        for phi in &block.phis {
            if let SsaOp::Phi(ref operands) = phi.op {
                use crate::abstract_interp::AbstractValue;
                let is_induction = induction_vars.contains(&phi.value);
                let mut joined = AbstractValue::bottom();
                let mut any_operand = false;

                for &(pred_blk, operand_val) in operands {
                    if is_induction && pred_blk.0 >= block.id.0 {
                        continue;
                    }
                    // Skip infeasible predecessors
                    if let Some(ps) = pred_states {
                        if let Some(pred_st) = ps.get(&(block_idx, pred_blk.0 as usize)) {
                            if pred_st.path_env.as_ref().is_some_and(|e| e.is_unsat()) {
                                continue;
                            }
                        }
                    }
                    // Look up operand abstract value from predecessor exit state
                    let pred_abs = pred_states
                        .and_then(|ps| ps.get(&(block_idx, pred_blk.0 as usize)))
                        .and_then(|s| s.abstract_state.as_ref())
                        .map(|a| a.get(operand_val))
                        .unwrap_or_else(AbstractValue::top);
                    joined = joined.join(&pred_abs);
                    any_operand = true;
                }

                if any_operand {
                    if let Some(ref mut abs) = state.abstract_state {
                        Arc::make_mut(abs).set(phi.value, joined);
                    }
                }
            }
        }
    }

    // Lazily-computed set of argument names wrapped by an open-redirect
    // confiner across the whole body (CVE-2022-24776); only built when the
    // block actually reaches an OPEN_REDIRECT sink whose own `arg_uses` did not
    // already reveal the wrapper.
    let mut or_confined_names: Option<HashSet<String>> = None;

    // Process body with sink detection
    for inst in &block.body {
        transfer_inst(inst, cfg, ssa, transfer, &mut state);
        // Assert-guard path confinement (CVE-2021-21234).  Mirror the clearing
        // done in `transfer_block`: this event-collection replay is a distinct
        // pass over the block body, so the FILE_IO strip on an
        // `Assert.isTrue(p.startsWith(base))`-style guard's confined args must
        // be applied here too — otherwise the later sink call in the same block
        // (`streamContent(path, …)`) is scanned against un-narrowed taint and
        // re-fires the finding the confinement was meant to suppress.
        if confinement.assert {
            apply_call_post_confinement(inst, ssa, transfer, &mut state);
        }
        // Path-safety-validator rejection confinement (CVE-2026-53956): mirror
        // the `apply_path_validator_confinement` FILE_IO strip so the emitted
        // `fs::write(path.join(segment), …)` finding is suppressed in the
        // event-collection replay, not just in the dataflow replay.
        if confinement.path_validator {
            apply_path_validator_confinement(inst, ssa, transfer, &mut state);
        }
        // Return-value path confinement (CVE-2020-5221): mirror the call-result
        // FILE_IO strip so the emitted `fopen(compose_abspath(...))` finding is
        // suppressed here, not just in the dataflow replay.
        if confinement.return_confiner {
            apply_call_return_confinement(inst, transfer, &mut state);
        }

        // Check for sink
        let info = &cfg[inst.cfg_node];
        // The callbacks a promise chain hands its head's resolved value when
        // the synthetic promise entry below cannot see them: a node rebound
        // from the chain to the call at its head (`axios.get(u).then(cb)` is
        // no `.then` call itself), and a `.then` node that carries a Sink
        // lifted from its callback, which skips the callback block below.
        // The node's own Source caps are that resolved value.  Runs before
        // the literal-argument skip: a fixed URL still fetches content
        // written outside the program.
        if let SsaOp::Call { callee, .. } = &inst.op {
            let src_caps = info
                .taint
                .labels
                .iter()
                .fold(Cap::empty(), |acc, l| match l {
                    DataLabel::Source(bits) => acc | *bits,
                    _ => acc,
                });
            let leaf = crate::callgraph::callee_leaf_name(callee);
            let then_with_sink = leaf == "then"
                && crate::labels::is_promise_callback_method(transfer.lang.as_str(), leaf)
                && info
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sink(_)));
            let then_callback = info
                .arg_callees
                .first()
                .and_then(|c| c.as_deref())
                .filter(|_| then_with_sink);
            if !src_caps.is_empty() {
                let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");
                for cb in info
                    .call
                    .resolved_value_callbacks
                    .iter()
                    .map(String::as_str)
                    .chain(then_callback)
                {
                    emit_callback_param_sinks(
                        transfer,
                        inst,
                        callee,
                        caller_func,
                        cb,
                        src_caps,
                        events,
                    );
                }
            }
        }
        if info.all_args_literal
            && !literal_arg_call_has_tainted_subject_receiver(inst, &state, transfer, ssa)
        {
            continue;
        }

        // Parameterized SQL queries are safe, skip sink detection.
        if info.parameterized_query {
            continue;
        }

        #[cfg(not(feature = "dynamic"))]
        // Sinks the callee reaches through fields of an argument object
        // whose accessor cells hold stored taint.
        if field_flow::has_accessor_cells(&state) {
            field_flow::emit_param_field_sinks(inst, info, ssa, cfg, transfer, &state, events);
        }

        let sink_info = resolve_sink_info(info, transfer);
        let mut sink_caps = sink_info.caps;

        // Nested-expression open-redirect confiner (CVE-2022-24776).  When the
        // redirect target is wrapped by a same-origin confiner in one nested
        // expression (`redirect(get_safe_redirect(next_url))`), the SSA dropped
        // the unlabeled wrapper and the tainted URL reaches the sink directly.
        // Recover the confinement from the sink node's `arg_uses`, falling back
        // to the whole-body confined-argument-name set for the `return`-node
        // duplicate whose `arg_uses` is empty.  The same-origin host check
        // neutralises both OPEN_REDIRECT and the SSRF bit the redirect sink also
        // carries, so a validated redirect no longer fires either finding.
        if sink_caps.intersects(Cap::OPEN_REDIRECT) {
            let mut wrapped = sink_arg_wrapped_by_open_redirect_confiner(info, transfer);
            if !wrapped {
                let set = or_confined_names
                    .get_or_insert_with(|| open_redirect_confined_arg_names(ssa, cfg, transfer));
                if !set.is_empty() {
                    if let SsaOp::Call { args, .. } = &inst.op {
                        wrapped = args.iter().flatten().any(|v| {
                            ssa.def_of(*v)
                                .var_name
                                .as_deref()
                                .is_some_and(|n| set.contains(n))
                        });
                    }
                }
            }
            if wrapped {
                sink_caps &= !(Cap::OPEN_REDIRECT | Cap::SSRF);
            }
        }

        // [detectors.data_exfil] enabled toggle.  When the detector class is
        // disabled per-project, strip Cap::DATA_EXFIL from sink_caps so no
        // taint-data-exfiltration event is emitted regardless of which gate
        // would have fired.  Strict-additive: defaults to enabled, no effect
        // for projects that don't opt in.
        if !crate::utils::detector_options::current().data_exfil.enabled {
            sink_caps &= !Cap::DATA_EXFIL;
        }

        // Receiver-type-incompatibility stripping.  When the receiver's type
        // proves a structurally-attached cap cannot apply (e.g. an
        // `LdapClient` receiver carrying an `HTML_ESCAPE` Sink label that was
        // attached to the CFG node by a `*.send`/`*.json`-style suffix
        // matcher), drop the offending bits *before* the type-qualified-
        // resolution branch below, so that branch is reachable on the
        // remaining empty `sink_caps` and can re-anchor a precise sink class
        // (`LdapClient.search` → `Cap::LDAP_INJECTION`).  Both the
        // flow-sensitive type from `path_env` and the static type from
        // `type_facts` are consulted; the static path is what enables
        // closure-captured receivers (parent body → child body via
        // [`crate::taint::inject_external_type_facts`]) to participate.
        strip_receiver_incompatible_sink_caps(&mut sink_caps, inst, info, transfer, &state);

        // The immediate factory and the named SSA receiver use the same
        // API proof. ldap3 and python-ldap place the filter at different slots.
        let ldap_search = match (&inst.op, info.python_value.as_ref()) {
            (SsaOp::Call { receiver, .. }, Some(crate::cfg::PythonValue::LdapSearch(search))) => {
                let kind = if let Some(factory) = search.factory.as_ref() {
                    python_call_ldap_type(transfer, Some(factory), search.arity)
                } else if let Some(value) = receiver {
                    state
                        .path_env
                        .as_deref()
                        .and_then(|env| env.get(*value).types.as_singleton())
                        .or_else(|| transfer.type_facts?.get_type(*value).cloned())
                        .or_else(|| {
                            if state.path_env.is_some() {
                                return None;
                            }
                            python_ldap_factory_value_type(*value, ssa, cfg, transfer, &mut 24)
                        })
                } else {
                    None
                };
                match kind {
                    Some(crate::ssa::type_facts::TypeKind::Ldap3Connection) => {
                        Some((search.ldap3_filter_arg, search.arguments_unknown))
                    }
                    Some(crate::ssa::type_facts::TypeKind::LdapClient) => {
                        Some((search.python_ldap_filter_arg, search.arguments_unknown))
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        if let Some((filter, unknown)) = ldap_search {
            if filter.is_some() || unknown {
                sink_caps |= Cap::LDAP_INJECTION;
            } else {
                sink_caps &= !Cap::LDAP_INJECTION;
            }
        }

        let pathlib_filter = match info.python_value {
            Some(crate::cfg::PythonValue::PathlibSink(position)) => Some([position]),
            _ => None,
        };
        if pathlib_filter.is_some() {
            sink_caps |= Cap::FILE_IO;
        }

        // Type-qualified sink resolution: when normal sink resolution found nothing,
        // try using the receiver's inferred type to construct a qualified callee name.
        // For known type-qualified ORM raw-SQL methods (`TypeOrmRepo.query` et al.),
        // also capture the restricted payload-arg list so bind-array taint at arg 1+
        // does not fire.
        let mut tq_filters: SmallVec<[TqSinkFilter; 2]> = SmallVec::new();
        if sink_caps.is_empty() {
            if let SsaOp::Call {
                callee, receiver, ..
            } = &inst.op
            {
                // A declared receiver type needs no SSA receiver: a Java
                // field read in a body lowered without its class scope has
                // no value, but its declaration still names the type.
                let declared = info.call.receiver_decl_type.as_ref();
                if (receiver.is_some()
                    && (transfer.type_facts.is_some() || state.path_env.is_some()))
                    || declared.is_some()
                {
                    let (tq_labels, tq_args) = resolve_type_qualified_labels_with_args(
                        callee,
                        info.call.outer_callee.as_deref(),
                        *receiver,
                        transfer.type_facts,
                        state.path_env.as_deref(),
                        declared,
                        transfer.lang,
                        transfer.extra_labels,
                        Some(ssa),
                    );
                    for lbl in &tq_labels {
                        if let DataLabel::Sink(bits) = lbl {
                            sink_caps |= *bits;
                        }
                    }
                    tq_filters = tq_args;
                    // The qualified name (`FileHandle.println`) also matches
                    // the bare suffix rules the receiver type just ruled out.
                    strip_receiver_incompatible_sink_caps(
                        &mut sink_caps,
                        inst,
                        info,
                        transfer,
                        &state,
                    );
                }
            }
        }

        // Module alias resolution: when the receiver was assigned from require()
        // of a known module (e.g., `const lib = require("http")`), substitute
        // the module name into the callee for label matching.
        // Example: `lib.request(url)` with lib→"http" tries "http.request".
        if sink_caps.is_empty() {
            if let SsaOp::Call {
                callee,
                receiver: Some(rv),
                ..
            } = &inst.op
            {
                if let Some(aliases) = transfer.module_aliases {
                    if let Some(module_names) = aliases.get(rv) {
                        if let Some(dot_pos) = callee.find('.') {
                            let method = &callee[dot_pos + 1..];
                            let lang_str = transfer.lang.as_str();
                            for module_name in module_names {
                                let qualified = format!("{}.{}", module_name, method);
                                let labels = crate::labels::classify_all(
                                    lang_str,
                                    &qualified,
                                    transfer.extra_labels,
                                );
                                for lbl in &labels {
                                    if let DataLabel::Sink(bits) = lbl {
                                        sink_caps |= *bits;
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        // ADD XXE on opt-in. When the receiver was constructed
        // with an explicit external-entity opt-in
        // (`new XMLParser({ processEntities: true })`,
        // `lxml.etree.XMLParser(resolve_entities=True)`), the subsequent
        // `parser.parse(xml)` is an XXE flow even though the callee
        // carries no flat XXE rule (fast-xml-parser and lxml are
        // XXE-safe by default).  Runs BEFORE the empty check below so a
        // previously-empty sink_caps becomes non-empty and downstream
        // emission proceeds.  The complementary `xxe_safe` suppress path
        // still runs after this; a call where the receiver was both
        // opt-in AND later hardened by a setter results in net-zero
        // (suppress strips what we added).
        if let SsaOp::Call {
            receiver: Some(rv),
            callee: callee_str,
            ..
        } = &inst.op
        {
            if let Some(xc) = transfer.xml_parser_config {
                if xc.is_unsafe_explicit(*rv) {
                    let suffix = callee_str
                        .rsplit(['.', ':'])
                        .next()
                        .unwrap_or(callee_str.as_str());
                    // `feed` covers Python lxml incremental parsing
                    // (`parser.feed(body); parser.close()`).
                    if matches!(suffix, "parse" | "parseString" | "parseFromString" | "feed") {
                        sink_caps |= Cap::XXE;
                    }
                }
            }
        }

        // Phase 03: Promise-callback synthetic source_to_callback.  When
        // the call is `p.then(cb)` / `p.catch(cb)` with a tainted
        // receiver, the callback's first parameter receives the
        // resolved-value taint.  Synthesise a single-entry
        // `source_to_callback = [(0, receiver_caps)]` so the
        // existing callback-pattern detector below pairs `cb`'s
        // `param_to_sink` with the receiver's caps and emits the
        // sink finding.
        let synthetic_promise_callback: Option<(usize, Cap)> = match &inst.op {
            SsaOp::Call {
                callee,
                receiver,
                args,
                ..
            } => {
                let leaf = crate::callgraph::callee_leaf_name(callee);
                if crate::labels::is_promise_callback_method(transfer.lang.as_str(), leaf)
                    && !matches!(leaf, "finally")
                {
                    let mut recv_caps = Cap::empty();
                    if let Some(rv) = receiver {
                        if let Some(t) = state.get(*rv) {
                            recv_caps |= t.caps;
                        }
                    }
                    // Chained-receiver shape (`Promise.resolve(req.body).then(cb)`):
                    // the inner Promise.resolve call collapses into the outer
                    // .then node so there is no separate Call op for it.  The
                    // resolved-value taint instead surfaces in the implicit-uses
                    // arg group emitted by `build_call_args`.  Union those caps
                    // (skipping arg[0], which is the callback function itself,
                    // not the resolved value) so the named-promise and chained
                    // shapes share one source_to_callback synthesis path.
                    for (idx, arg_group) in args.iter().enumerate() {
                        if idx == 0 {
                            continue;
                        }
                        for &v in arg_group {
                            if let Some(t) = state.get(v) {
                                recv_caps |= t.caps;
                            }
                        }
                    }
                    // Same chained shape: when the inner `Promise.resolve`
                    // collapses into the `.then` node, its Source label is
                    // attached directly to the `.then` node's labels rather
                    // than to a separate SSA op whose value the receiver/args
                    // would expose.  Union those Source caps so the callback
                    // pattern fires uniformly across named and chained shapes.
                    for lbl in &info.taint.labels {
                        if let DataLabel::Source(bits) = lbl {
                            recv_caps |= *bits;
                        }
                    }
                    if recv_caps.is_empty() {
                        None
                    } else {
                        Some((0usize, recv_caps))
                    }
                } else {
                    None
                }
            }
            _ => None,
        };
        if sink_caps.is_empty() {
            // Callback pattern: check if callee has source_to_callback and the
            // actual callback argument has a matching param_to_sink.
            if let SsaOp::Call { callee, .. } = &inst.op {
                let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");
                // Use arg_uses.len() for arity (see transfer_inst's Call arm).
                let resolved = resolve_callee_hinted(
                    transfer,
                    callee,
                    caller_func,
                    info.call.call_ordinal,
                    Some(info.call.arg_uses.len()),
                );
                // Collect source_to_callback entries: real summary (if any)
                // plus the Phase 03 synthetic entry for promise callbacks.
                let mut s2c: SmallVec<[(usize, Cap); 2]> = SmallVec::new();
                if let Some(ref r) = resolved {
                    for &e in &r.source_to_callback {
                        s2c.push(e);
                    }
                }
                if let Some(entry) = synthetic_promise_callback {
                    if !s2c.iter().any(|&(i, _)| i == entry.0) {
                        s2c.push(entry);
                    }
                }
                if !s2c.is_empty() {
                    for &(cb_idx, src_caps) in &s2c {
                        // Two channels for resolving the callback's name:
                        //   1. `info.arg_callees` — populated when the
                        //      argument is a tree-sitter call/function node;
                        //      the typical path for inline arrow callbacks
                        //      and for native CallFn/CallMethod arguments.
                        //   2. SSA `value_defs.var_name` of the argument
                        //      itself — a plain identifier reference such as
                        //      `p.then(cb)` doesn't classify as a Call AST
                        //      node so `arg_callees[0]` is `None`, but the
                        //      lowered SSA value carries the identifier text
                        //      via `var_name`.  Falling back to it lets
                        //      Phase 03 promise-callback synthesis resolve
                        //      the named-callback shape.
                        let arg_callees_name: Option<String> =
                            info.arg_callees.get(cb_idx).and_then(|ac| ac.clone());
                        let ssa_var_name: Option<String> =
                            if let SsaOp::Call { args, .. } = &inst.op {
                                args.get(cb_idx).and_then(|grp| {
                                    grp.iter().find_map(|v| {
                                        ssa.value_defs
                                            .get(v.0 as usize)
                                            .and_then(|vd| vd.var_name.clone())
                                            .filter(|n| !n.contains('.') && !n.is_empty())
                                    })
                                })
                            } else {
                                None
                            };
                        let cb_callee_owned = arg_callees_name.or(ssa_var_name);
                        if let Some(cb_callee) = cb_callee_owned.as_deref() {
                            emit_callback_param_sinks(
                                transfer,
                                inst,
                                callee,
                                caller_func,
                                cb_callee,
                                src_caps,
                                events,
                            );
                        }
                    }
                }
            }
            continue;
        }

        // Only the cookie value can carry input at this specific Set-Cookie
        // write. Go's Cookie.String confines that field during serialization.
        if sink_caps.intersects(Cap::HEADER_INJECTION)
            && info.call.nested_calls.as_ref().is_some_and(|tree| {
                tree.confined_go_cookie_value == Some(crate::cfg::GoCookieValue::EntirePayload)
            })
        {
            sink_caps &= !Cap::HEADER_INJECTION;
        }
        if sink_caps.is_empty() {
            continue;
        }

        // XXE config-fact suppression.  A parse-class sink whose receiver
        // was provably hardened (`setFeature(FEATURE_SECURE_PROCESSING,
        // true)`, `setExpandEntityReferences(false)`, etc.) is not an XXE
        // flow. Drop the bit before downstream sink emission.  Runs after
        // type-qualified resolution / module alias resolution so the XXE
        // bit added by `XmlParser.parse` resolution is visible here.
        if sink_caps.intersects(Cap::XXE) {
            if let SsaOp::Call {
                receiver: Some(rv), ..
            } = &inst.op
            {
                if let Some(xc) = transfer.xml_parser_config {
                    if crate::ssa::xml_config::xxe_safe(Some(*rv), xc) {
                        sink_caps &= !Cap::XXE;
                    }
                }
            }
        }
        if sink_caps.is_empty() {
            continue;
        }

        // Prototype-pollution suppression (flow-sensitive).
        // `Object.create(null)` produces a `NullPrototypeObject`-typed
        // value; subscript writes to such an object cannot pollute
        // `Object.prototype` because there is no prototype chain.
        // Receiver SsaValue is read off the synthetic `__index_set__`
        // Call op; phi joins downgrade to `Unknown` via `TypeFact::meet`
        // so an if/else where only one branch initialises with
        // `Object.create(null)` keeps the PROTOTYPE_POLLUTION bit on
        // the unsafe path.
        if sink_caps.intersects(Cap::PROTOTYPE_POLLUTION) {
            if let SsaOp::Call {
                callee,
                receiver: Some(rv),
                ..
            } = &inst.op
            {
                if callee == "__index_set__" {
                    let receiver_is_null_proto = transfer
                        .type_facts
                        .and_then(|tf| tf.get_type(*rv))
                        .map(|kind| {
                            matches!(kind, crate::ssa::type_facts::TypeKind::NullPrototypeObject)
                        })
                        .unwrap_or(false);
                    if receiver_is_null_proto {
                        sink_caps &= !Cap::PROTOTYPE_POLLUTION;
                    }
                }
            }
        }
        if sink_caps.is_empty() {
            continue;
        }

        // Go interface satisfaction check.
        // For Go sinks that require http.ResponseWriter (e.g., fmt.Fprintf),
        // skip if the first argument's type is known to NOT satisfy the interface.
        // Go `fmt.Fprint*` reflected-XSS gate: the HTML_ESCAPE label only
        // applies when the writer (positional arg 0) can be an
        // `http.ResponseWriter`.  When the writer is provably a non-response
        // byte sink (`*bytes.Buffer`, `*os.File`, `bufio.Writer`, `io.Writer`
        // param, …) the call is a stream/buffer write, not response
        // rendering.  Prefer the flow-insensitive static [`TypeFactResult`]:
        // the flow-sensitive abstract env widens the writer's type to
        // `Unknown` inside loops (gitea `mock_http.go` writes to an
        // `os.Create` handle inside a nested `for`), so consulting only
        // `path_env` misses the suppression and re-opens the FP.  The env is
        // a fallback for values the static pass could not type.
        if transfer.lang == Lang::Go && sink_caps.intersects(Cap::HTML_ESCAPE) {
            if let SsaOp::Call { args, callee, .. } = &inst.op {
                // Restricted to the `fmt.Fprint*` family: only there is arg 0
                // the WRITER whose type decides response-vs-buffer.  For a
                // `template.HTML(x)` sink arg 0 is the payload, so a
                // non-response arg type (e.g. a tainted `String`) must NOT
                // strip the XSS label.
                if crate::ssa::type_facts::is_go_writer_sink_callee(callee) {
                    if let Some(&first_val) = args.first().and_then(|g| g.first()) {
                        let writer_kind = transfer
                            .type_facts
                            .and_then(|tf| tf.get_type(first_val).cloned())
                            .or_else(|| {
                                state
                                    .path_env
                                    .as_ref()
                                    .and_then(|env| env.get(first_val).types.as_singleton())
                            });
                        if writer_kind
                            .as_ref()
                            .is_some_and(crate::ssa::type_facts::go_writer_is_non_response)
                        {
                            sink_caps &= !Cap::HTML_ESCAPE;
                        }
                    }
                }
            }
        }
        if sink_caps.is_empty() {
            continue;
        }

        // Go same-request self-redirect suppression.
        //
        // `http.Redirect(w, r, url, code)` whose URL string arg is derived
        // from the same request's `*url.URL` is a same-origin redirect by
        // construction: scheme/host echo the inbound request, only the path
        // can be edited.  gin's `redirectTrailingSlash` /
        // `redirectFixedPath` / `redirectRequest` helpers all bottom out in
        // this shape (`req := c.Request; rURL := req.URL.String();
        // http.Redirect(w, req, rURL, code)`).  Without this suppression,
        // the inner `http.Redirect` records `param_to_sink` for OPEN_REDIRECT
        // and the IPA path then surfaces `taint-open-redirect` at every
        // call site that reaches `redirectTrailingSlash(c)` with a
        // tainted `c.Request.URL`.
        if transfer.lang == Lang::Go
            && sink_caps.intersects(Cap::OPEN_REDIRECT)
            && is_go_request_self_redirect(inst, info, ssa)
        {
            sink_caps &= !Cap::OPEN_REDIRECT;
        }
        if sink_caps.is_empty() {
            continue;
        }

        // Same-node Sanitizer subtraction.  When the CFG node carries both
        // Sink and Sanitizer labels for overlapping caps, the shape-based
        // synthesis pattern used by Ruby AR safe-arg-0 detection
        // (`src/cfg/mod.rs`) and the Java JPA parameterised-execute chain ,
        // the sanitizer reflexively dominates the sink and the cap should
        // not surface as a taint-flow finding.  The SSA Call arm already
        // applies same-node sanitizer to the *return* value
        // (`return_bits &= !sanitizer_bits`); without this mirror at the
        // sink-detection site, the sink still fires on the call's own
        // arguments / receiver despite the sanitizer label.
        let same_node_sanitizer_caps = info.taint.labels.iter().fold(Cap::empty(), |acc, lbl| {
            if let DataLabel::Sanitizer(caps) = lbl {
                acc | *caps
            } else {
                acc
            }
        });
        if !same_node_sanitizer_caps.is_empty() {
            sink_caps &= !same_node_sanitizer_caps;
            if sink_caps.is_empty() {
                continue;
            }
        }

        // Suppress known non-sink callees (e.g., System.out.println in Java)
        if let SsaOp::Call { callee, .. } = &inst.op {
            sink_caps = suppress_known_safe_callees(sink_caps, callee, transfer.lang, info);
            if sink_caps.is_empty() {
                continue;
            }
        }

        // Interprocedural sanitizer: subtract sanitizer caps from inner arg callees.
        // If an argument is wrapped in a call to a known sanitizer (e.g.
        // `os.system(sanitize(cmd))`), the sanitizer's caps reduce the effective
        // sink sensitivity so tainted data stripped by the inner call isn't flagged.
        let mut arg_callee_strip = Cap::empty();
        for maybe_callee in &info.arg_callees {
            if let Some(inner_callee) = maybe_callee {
                let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");
                if let Some(resolved) = resolve_callee(transfer, inner_callee, caller_func, 0) {
                    arg_callee_strip |= resolved.sanitizer_caps;
                } else {
                    // Fallback: check label classification (built-in + custom rules).
                    // This handles sanitizers that have no function summary (e.g.
                    // external libraries like `escapeHtml`, `DOMPurify.sanitize`).
                    let lang_str = transfer.lang.as_str();
                    let labels =
                        crate::labels::classify_all(lang_str, inner_callee, transfer.extra_labels);
                    for lbl in &labels {
                        if let DataLabel::Sanitizer(bits) = lbl {
                            arg_callee_strip |= *bits;
                        }
                    }
                }
            }
        }
        #[cfg(feature = "dynamic")]
        // That strip is node-wide: one sanitizing wrapper anywhere in the
        // arguments clears its caps for every argument, including operands it
        // does not wrap (`res.send(escapeHtml(t) + bio)`,
        // `Fprintf(w, f, html.EscapeString(a), b)`).  When the node records
        // its call nesting, defer to a per-value pass after the tainted values
        // are collected: each value then keeps the caps that survive the calls
        // actually wrapping it, sanitizers and callee summaries alike.
        let nested_operands = if ldap_search.is_some() && sink_caps == Cap::LDAP_INJECTION {
            operands::NestedOperands::for_call_chain(info, transfer)
        } else {
            operands::NestedOperands::for_sink(info, transfer)
        };

        #[cfg(not(feature = "dynamic"))]
        // That strip is node-wide: one sanitizing wrapper anywhere in the
        // arguments clears its caps for every argument, including operands it
        // does not wrap (`res.send(escapeHtml(t) + bio)`,
        // `Fprintf(w, f, html.EscapeString(a), b)`).  When the node records
        // its call nesting, defer to a per-value pass after the tainted values
        // are collected: each value then keeps the caps that survive the calls
        // actually wrapping it, sanitizers and callee summaries alike.
        let nested_operands = if ldap_search.is_some() && sink_caps == Cap::LDAP_INJECTION {
            operands::NestedOperands::for_call_chain(info, transfer)
        } else {
            operands::NestedOperands::for_sink(info, transfer)
        }
        .map(|ops| ops.with_values(inst, ssa, cfg));

        if nested_operands.is_none() {
            let mut strip = arg_callee_strip;
            if transfer.lang == Lang::Go {
                strip |= template_file_ssti_strip(sink_caps, strip);
            }
            sink_caps &= !strip;
        }
        if sink_caps.is_empty() {
            continue;
        }

        // SSA-level literal suppression: if all argument SSA values are known
        // constants (from const propagation), skip sink detection.
        // Only applies to non-Call instructions (Assign to a sink), for Call
        // instructions, the CFG-level `all_args_literal` check already handles
        // chained calls more accurately.
        if !matches!(inst.op, SsaOp::Call { .. }) {
            if let Some(const_values) = transfer.const_values {
                if all_args_const(inst, const_values) {
                    continue;
                }
            }
        }

        // Type-aware sink filtering: suppress SQL injection for int-typed values.
        // Only applies to non-Call instructions to avoid interfering with
        // call-chain taint detection.
        if !matches!(inst.op, SsaOp::Call { .. }) {
            if let Some(type_facts) = transfer.type_facts {
                if is_type_safe_for_sink(inst, sink_caps, type_facts) {
                    continue;
                }
            }
        }

        // Path-sensitive type-safe sink filtering.
        // Uses flow-sensitive type constraints from PathEnv (branch narrowing,
        // casts) to suppress sinks when all argument values are proven to have
        // non-injectable types (Int, Bool).
        if !matches!(inst.op, SsaOp::Call { .. }) {
            if let Some(ref env) = state.path_env {
                if is_path_type_safe_for_sink(inst, sink_caps, env) {
                    continue;
                }
            }
        }

        // A fixed Location origin clears only the redirect capability. Read
        // the value argument itself: the key passed to FormValue, for example,
        // says nothing about the URL that FormValue returns.
        if let Some(ref abs) = state.abstract_state {
            let mut aggregate_caps = sink_caps;
            if transfer.lang == Lang::Go
                && sink_caps.contains(Cap::OPEN_REDIRECT | Cap::HEADER_INJECTION)
                && let Some(position) =
                    info.call
                        .gate_filters
                        .iter()
                        .find_map(|g| match g.payload_args.as_slice() {
                            [p] if g.label_caps == Cap::OPEN_REDIRECT => Some(*p),
                            _ => None,
                        })
                && let SsaOp::Call { callee, args, .. } = &inst.op
            {
                let fact = crate::taint::ssa_transfer::flow::abstract_values::url_argument_fact(
                    info, callee, args, abs, position,
                );
                if super::safety::is_string_safe_for_ssrf(&fact, Some(callee)) {
                    sink_caps.remove(Cap::OPEN_REDIRECT);
                }
                aggregate_caps.remove(Cap::OPEN_REDIRECT);
            }
            if is_abstract_safe_for_sink(
                inst,
                aggregate_caps,
                abs,
                transfer.type_facts,
                transfer.static_map,
                &state,
                ssa,
                cfg,
                transfer.lang,
            ) {
                continue;
            }
            if let SsaOp::Call { ref args, .. } = inst.op
                && is_call_abstract_safe(
                    inst,
                    args,
                    aggregate_caps,
                    abs,
                    transfer.type_facts,
                    transfer.static_map,
                    &state,
                    ssa,
                    cfg,
                    transfer.lang,
                )
            {
                continue;
            }
        }

        // Per-gate-filter dispatch.  When the call site carries multiple
        // gated-sink classes (e.g. `fetch` is both an SSRF gate on the URL
        // arg and a `DATA_EXFIL` gate on the body / headers / json arg),
        // each filter contributes its own sink-cap mask, payload positions,
        // and destination-uses.  Iterating per-filter keeps cap attribution
        // exact: a body-only taint surfaces as a `DATA_EXFIL` event with no
        // SSRF bit, and vice versa.
        //
        // The single-filter / no-filter case takes one trip through the
        // loop with the legacy `(sink_caps, info.call.sink_payload_args,
        // info.call.destination_uses)` triple, preserving prior behavior
        // for every non-multi-gate site.
        //
        // Cross-file wrapper case: when the resolved callee summary carries
        // [`SinkInfo::param_to_gate_filters`] (the wrapper's body contains
        // an inner multi-gate sink whose per-position cap split was lifted
        // at extraction time), expand one filter pass per `(param_idx,
        // label_caps)` entry restricted to that single arg position.  This
        // preserves SSRF-vs-DATA_EXFIL attribution across a
        // `fn forward(url, body) { fetch(url, {body}) }` wrapper that is
        // NOT itself a known gated sink.
        //
        // Params NOT covered by `param_to_gate_filters` retain coverage
        // via their `param_to_sink` entry, expanded per-position so the
        // emitted event's `sink_caps` reflects the param-specific cap
        // mask rather than the aggregate union.  This matters for
        // wrappers that mix gated sinks with label-based sinks
        // (e.g. `fn dispatch(cmd, url) { execSync(cmd); fetch(url) }`),
        // where param 0 reaches a non-gated SHELL_ESCAPE sink and the
        // gate-filter list only carries the SSRF gate for param 1.
        let multi_gate = info.call.gate_filters.len() > 1;
        let summary_per_position = !multi_gate && !sink_info.param_to_gate_filters.is_empty();
        type FilterEntry<'a> = (Cap, Option<&'a [usize]>, Option<&'a [String]>);
        // Per-position dispatch source for the summary-per-position branch.
        // First, every entry from `param_to_gate_filters` (cap-narrowed by
        // the inner gate); then, for any param_to_sink index NOT mentioned
        // in `param_to_gate_filters`, an entry using that param's
        // `param_to_sink` cap mask.
        struct PerPosEntry {
            idx: [usize; 1],
            caps: Cap,
        }
        let per_position_entries: Vec<PerPosEntry> = if summary_per_position {
            let mut out: Vec<PerPosEntry> =
                Vec::with_capacity(sink_info.param_to_gate_filters.len());
            for (idx, caps) in &sink_info.param_to_gate_filters {
                out.push(PerPosEntry {
                    idx: [*idx],
                    caps: *caps,
                });
            }
            for (idx, caps) in &sink_info.param_to_sink {
                if sink_info
                    .param_to_gate_filters
                    .iter()
                    .any(|(i, _)| *i == *idx)
                {
                    continue;
                }
                out.push(PerPosEntry {
                    idx: [*idx],
                    caps: *caps,
                });
            }
            out
        } else {
            Vec::new()
        };
        // Multi-sink-per-param de-masking.  When a *summary-resolved* sink's
        // `param_to_sink_sites` records consumptions in DISTINCT capability
        // classes (e.g. a helper param flows to SSRF at `new HttpGet(url)`
        // co-located with HEADER_INJECTION at `req.addHeader("X", url)`), the
        // legacy single-union pass collapses every site's cap into one
        // `sink_caps` mask and emits a single event.  The cap→rule routing in
        // `ast.rs` then resolves the union to the single most-specific rule id
        // (`taint-header-injection`), MASKING the generic-routed flow
        // (`SSRF` → `taint-unsanitised-flow`).  Split into one filter pass per
        // distinct site cap so each event carries exactly the cap consumed at
        // its attributed location.  `collect_tainted_sink_values` (Priority 2,
        // keyed on `param_to_sink` ∩ `sink_caps`) and `pick_primary_sink_sites`
        // both re-filter per pass, so a cap with no actual tainted flow yields
        // an empty `tainted` set and is skipped — no spurious zero-cap events.
        //
        // Naturally scoped to summary-resolved sinks: `resolve_sink_info`
        // returns an empty `param_to_sink_sites` for direct label / gated
        // sinks (the early `label_sink_caps` return) and for the type-qualified
        // ORM raw-SQL path, so those single-pass behaviors are byte-identical.
        // The explicit `tq_filters.is_empty()` guard keeps the type-qualified
        // payload-restriction path on its own filters even if it ever
        // co-occurs.
        let multi_sink_caps: smallvec::SmallVec<[Cap; 4]> =
            if !multi_gate && !summary_per_position && tq_filters.is_empty() {
                distinct_summary_sink_caps(&sink_info.param_to_sink_sites, sink_caps)
            } else {
                smallvec::SmallVec::new()
            };
        let mut filter_iter: smallvec::SmallVec<[FilterEntry<'_>; 2]> = if multi_gate {
            info.call
                .gate_filters
                .iter()
                .map(|f| {
                    (
                        sink_caps & f.label_caps,
                        Some(f.payload_args.as_slice()),
                        f.destination_uses.as_deref(),
                    )
                })
                .collect()
        } else if summary_per_position {
            per_position_entries
                .iter()
                .map(|e| (sink_caps & e.caps, Some(e.idx.as_slice()), None))
                .collect()
        } else if multi_sink_caps.len() > 1 {
            multi_sink_caps.iter().map(|&c| (c, None, None)).collect()
        } else if tq_filters.len() > 1 {
            // A typed receiver whose qualified callee carries one gate per
            // cap (`HttpClient.Post`: SSRF on the URL, DATA_EXFIL on the
            // body).  One pass per gate, as for `info.call.gate_filters`.
            tq_filters
                .iter()
                .map(|&(caps, payload)| (sink_caps & caps, payload, None))
                .collect()
        } else {
            let payload = tq_filters.first().and_then(|&(_, p)| p);
            smallvec::smallvec![(sink_caps, payload, None)]
        };
        if ldap_search == Some((None, false)) {
            for (caps, _, _) in &mut filter_iter {
                *caps &= !Cap::LDAP_INJECTION;
            }
        }
        let ldap_filter = ldap_search
            .and_then(|(position, _)| position)
            .map(|position| [position]);
        if let Some(positions) = ldap_filter.as_ref()
            && sink_caps.contains(Cap::LDAP_INJECTION)
        {
            for (caps, _, _) in &mut filter_iter {
                *caps &= !Cap::LDAP_INJECTION;
            }
            filter_iter.push((Cap::LDAP_INJECTION, Some(positions), None));
        }
        let flask_body = info.call.flask_html_body_uses.is_some();
        let flask_position = match &inst.op {
            SsaOp::Call { args, .. } if flask_body => args.len().checked_sub(1).map(|idx| [idx]),
            _ => None,
        };
        if let Some(position) = flask_position.as_ref()
            && sink_caps.contains(Cap::HTML_ESCAPE)
        {
            for (caps, _, _) in &mut filter_iter {
                caps.remove(Cap::HTML_ESCAPE);
            }
            filter_iter.push((Cap::HTML_ESCAPE, Some(position), None));
        }

        if let Some(positions) = pathlib_filter.as_ref()
            && sink_caps.contains(Cap::FILE_IO)
        {
            for (caps, _, _) in &mut filter_iter {
                *caps &= !Cap::FILE_IO;
            }
            filter_iter.push((Cap::FILE_IO, Some(positions), None));
        }

        for (filter_caps, positions_override, destination_override) in filter_iter {
            let mut filter_caps = filter_caps;

            // Per-filter destination allowlist for DATA_EXFIL.  When this
            // filter would emit Cap::DATA_EXFIL and the call's destination
            // arg has a trusted static prefix (configured via
            // detectors.data_exfil.trusted_destinations), drop the bit
            // for this filter only.  Other gates on the same call site
            // (notably SSRF) are unaffected.  Mirrors the semantics of
            // is_call_data_exfil_destination_trusted but operates per-gate
            // so a multi-gate fetch site keeps SSRF attribution while
            // dropping DATA_EXFIL when the destination is trusted.
            if filter_caps.intersects(Cap::DATA_EXFIL) {
                if let SsaOp::Call { ref args, .. } = inst.op {
                    if let Some(ref abs) = state.abstract_state {
                        if is_call_data_exfil_destination_trusted(inst, args, abs, cfg) {
                            filter_caps &= !Cap::DATA_EXFIL;
                        }
                    }
                }
            }

            if filter_caps.is_empty() {
                continue;
            }

            if filter_caps == Cap::SSRF
                && crate::taint::ssa_transfer::js_response::only_query_tainted(
                    info, inst, ssa, &state, transfer,
                )
            {
                continue;
            }

            // Collect tainted SSA values that flow into this sink
            let mut tainted = collect_tainted_sink_values(
                inst,
                info,
                &state,
                filter_caps,
                ssa,
                cfg,
                transfer,
                &sink_info.param_to_sink,
                positions_override,
                destination_override,
            );
            if filter_caps == Cap::NOSQL_QUERY {
                let projections = bson_inputs.get_or_init(|| {
                    // Preserve the structural input at the point it was read. A
                    // later reassignment of the same name is a different SSA value.
                    ssa.blocks
                        .iter()
                        .flat_map(|b| &b.body)
                        .filter_map(|definition| {
                            let info = &cfg[definition.cfg_node];
                            info.taint.defines.as_ref()?;
                            let roles = info.bson_structure.as_ref()?;
                            let mut inputs: Vec<_> = inst_use_values(definition)
                                .into_iter()
                                .filter(|v| {
                                    ssa.def_of(*v).var_name.as_deref().is_some_and(|n| {
                                        roles.binary_search_by(|s| s.as_str().cmp(n)).is_ok()
                                    })
                                })
                                .collect();
                            if info.bson_inline_structure_source(roles) {
                                inputs.push(definition.value);
                            }
                            Some((definition.value, inputs))
                        })
                        .collect()
                });
                let writes = |v| {
                    use crate::taint::ssa_transfer::flow::containers::lookup_pts;
                    state
                        .heap
                        .load(HeapObjectId(v), HeapSlot::BsonStructure)
                        .or_else(|| {
                            let pts = lookup_pts(transfer, v)?;
                            state.heap.load_set(&pts, HeapSlot::BsonStructure)
                        })
                };
                tainted.retain_mut(|(v, _, origins)| {
                    let Some(inputs) = projections.get(v) else {
                        return true;
                    };
                    let stored = writes(*v);
                    origins.retain(|origin| {
                        stored.as_ref().is_some_and(|t| t.origins.contains(origin))
                            || inputs.iter().any(|input| {
                                state.get(*input).is_some_and(|t| {
                                    t.caps.contains(Cap::NOSQL_QUERY) && t.origins.contains(origin)
                                })
                            })
                    });
                    !origins.is_empty()
                });
                // An alias may carry the map through its heap identity without
                // carrying a new SSA definition at the point of the write.
                if let SsaOp::Call { args, .. } = &inst.op
                    && let Some(filter) = args.get(1)
                {
                    for &v in filter {
                        if let Some(t) = writes(v) {
                            if let Some((_, _, origins)) =
                                tainted.iter_mut().find(|(value, _, _)| *value == v)
                            {
                                for o in t.origins {
                                    push_origin_bounded(origins, o);
                                }
                            } else {
                                tainted.push((v, Cap::NOSQL_QUERY, t.origins));
                            }
                        }
                    }
                }
            }
            refine_exec_argv_array_shell_taint(inst, transfer.lang, &state, ssa, &mut tainted);
            let page_markup_sink = info.call.page_markup;
            let reaches_markup = |value: SsaValue| {
                let SsaOp::Call { args, receiver, .. } = &inst.op else {
                    return false;
                };
                sink_info.param_to_sink_sites.iter().any(|(param, sites)| {
                    sites.iter().any(|site| site.page_markup)
                        && (args
                            .get(*param)
                            .is_some_and(|values| values.contains(&value))
                            || (*param == u32::MAX as usize && *receiver == Some(value)))
                })
            };
            if !page_markup_sink {
                strip_remote_content_origins(&mut tainted, reaches_markup);
            }
            // A call's source can live in an imported helper. Its result in
            // the caller retains the exact caps even when its CFG node has no
            // source label. Joining it with a fetched response must not widen
            // an operator-only origin to an HTML source.
            if matches!(transfer.lang, Lang::JavaScript | Lang::TypeScript)
                && filter_caps == Cap::HTML_ESCAPE
                && crate::utils::analysis_options::env_reads_are_operator_input()
            {
                tainted.retain_mut(|(_, _, origins)| {
                    if origins.is_empty() {
                        return true;
                    }
                    origins.retain(|origin| {
                        !ssa.cfg_node_map
                            .get(&origin.node)
                            .and_then(|v| state.get(*v))
                            .is_some_and(|source| {
                                source.caps == Cap::OPERATOR_CONFIG
                                    && source.origins.contains(origin)
                            })
                    });
                    !origins.is_empty()
                });
            }
            if let Some(ops) = &nested_operands
                && !(flask_body && filter_caps == Cap::HTML_ESCAPE)
            {
                operands::refine_sink_values(
                    ops,
                    info,
                    transfer,
                    &mut tainted,
                    ssa,
                    &state,
                    arg_callee_strip,
                    filter_caps,
                );
                // Source calls nested in the payload (`exec(getCmd(r))`) are
                // reported as their own event: they carry no SSA value, so
                // they must not join (or break) the validation verdict of
                // the values above.
                if destination_override
                    .or(info.call.destination_uses.as_deref())
                    .is_none()
                {
                    let lang = transfer.lang;
                    // A nested source reports its slot in the sink call.  For
                    // a Go sink nested in an argument that is the inner call,
                    // whose payload positions `hoisted_sink` keeps; the
                    // node's own positions index the outer call.
                    let source_positions = match &info.call.hoisted_sink {
                        Some(h) if lang == Lang::Go => h.payload_args.as_deref(),
                        _ => positions_override.or(info.call.sink_payload_args.as_deref()),
                    };
                    let mut inline_tainted = Vec::new();
                    let via_summary = operands::add_nested_source_values(
                        ops,
                        inst.value,
                        inst.cfg_node,
                        info,
                        ssa,
                        &state,
                        filter_caps,
                        source_positions,
                        &sink_info.param_to_sink,
                        sink_fully_type_suppressible(filter_caps),
                        |c: &str| {
                            crate::ssa::type_facts::is_safe_string_producing_callee(c)
                                || crate::ssa::type_facts::is_int_producing_callee(Some(lang), c)
                        },
                        &tainted,
                        &mut inline_tainted,
                    );
                    if !page_markup_sink {
                        strip_remote_content_origins(&mut inline_tainted, reaches_markup);
                    }
                    if transfer.lang == Lang::Go {
                        confine_template_file_taint(filter_caps, &mut inline_tainted);
                    }
                    if !inline_tainted.is_empty() {
                        emit_ssa_taint_events(
                            events,
                            inst.cfg_node,
                            inline_tainted,
                            filter_caps,
                            false,
                            None,
                            via_summary,
                            Vec::new(),
                            true,
                        );
                    }
                }
            }
            if transfer.lang == Lang::Go {
                confine_template_file_taint(filter_caps, &mut tainted);
            }
            // A go-ldap DN escaped for a filter, or a filter escaped for a
            // DN, is still injectable.
            if transfer.lang == Lang::Go && filter_caps.contains(Cap::LDAP_INJECTION) {
                let wrong = super::go_ldap::wrong_escaper_values(
                    inst, info, &state, ssa, cfg, transfer, &tainted,
                );
                tainted.extend(wrong);
            }
            if tainted.is_empty() {
                if crate::utils::analysis_options::env_reads_are_operator_input() {
                    note_operator_only_sink(
                        inst,
                        info,
                        &state,
                        filter_caps,
                        ssa,
                        cfg,
                        transfer,
                        &sink_info.param_to_sink,
                        positions_override,
                        destination_override,
                    );
                }

                continue;
            }
            // A summary-resolved call reports the caps of the parameters the
            // tainted arguments reach, not the union over every parameter of
            // the callee.  Without this a helper such as
            // `writeResponse(w, code, body, mime)` (body → HTML_ESCAPE,
            // mime → HEADER_INJECTION) turns a tainted `body` into a
            // header-injection finding, and that wrong cap is recorded in the
            // caller's own summary and repeated at each of its call sites.
            if positions_override.is_none()
                && let Some(reached) =
                    summary_caps_reached(inst, &tainted, &sink_info.param_to_sink)
            {
                filter_caps &= reached;
                if filter_caps.is_empty() {
                    continue;
                }
            }
            // Compute all_validated: check if all tainted vars are validated
            let all_validated = tainted.iter().all(|(val, _, _)| {
                let var_name = ssa
                    .value_defs
                    .get(val.0 as usize)
                    .and_then(|vd| vd.var_name.as_deref());
                if let Some(name) = var_name {
                    // Require validation on EVERY reaching path
                    // (intersection-on-join) before suppressing the
                    // sink.  `validated_may` is the union over
                    // predecessors (validated on SOME path), so a value
                    // validated on one branch but bypassable on another
                    // would be wrongly silenced (`if (valid(x)) {...}
                    // else {} sink(x)`).  `validated_must` is the sound
                    // "all paths validated" gate.
                    if let Some(sym) = transfer.interner.get(name) {
                        if state.validated_must.contains(sym) {
                            return true;
                        }
                    }
                    // Copy-alias-aware validation: the branch guard records
                    // `validated_must` keyed by the condition's variable name
                    // (e.g. `uri` in `if !in_array(uri, allow)`), but the
                    // value reaching the sink can be reported under the name
                    // it was copied from after copy propagation / an elided
                    // container index (`uri := parts[1]` lowers to
                    // `uri = assign(parts)`, so the sink taint may surface as
                    // `parts`).  Treat the value as validated when one of its
                    // own copies is validated under the copy's name.  The bit
                    // is keyed by name, so it only speaks for the copy when
                    // that name has no other definition: after
                    // `host = extra` a stale bit from an earlier `host` must
                    // not vouch for `extra`.  Motivated by CVE-2026-21859
                    // (Mailpit `InArray(uri, links)` SSRF allowlist reached
                    // through a base64/split-derived uri).
                    if let Some(aliases) = transfer.base_aliases {
                        if aliases.copies_of(*val).any(|copy| {
                            ssa.value_defs
                                .get(copy.0 as usize)
                                .and_then(|vd| vd.var_name.as_deref())
                                .is_some_and(|copy_name| {
                                    copy_name != name
                                        && name_has_single_definition(ssa, copy_name)
                                        && transfer
                                            .interner
                                            .get(copy_name)
                                            .is_some_and(|sym| state.validated_must.contains(sym))
                                })
                        }) {
                            return true;
                        }
                    }
                    if value_arm_copy_validated(*val, cfg, ssa, transfer, &state) {
                        return true;
                    }
                }
                false
            });
            let guard_kind = if all_validated {
                Some(PredicateKind::ValidationCall)
            } else {
                None
            };
            // Check if any tainted value's taint chain used summary resolution
            let any_uses_summary = tainted
                .iter()
                .any(|(val, _, _)| state.get(*val).is_some_and(|t| t.uses_summary));

            // Pick primary sink sites (if any) from the resolved callee
            // summary.  Multi-site cases emit one event per matching
            // [`SinkSite`] so each downstream Finding carries one attribution.
            let primary_sites = pick_primary_sink_sites(
                inst,
                &tainted,
                filter_caps,
                &sink_info.param_to_sink_sites,
                transfer.namespace,
                transfer.recording_summary,
            );
            emit_ssa_taint_events(
                events,
                inst.cfg_node,
                tainted,
                filter_caps,
                all_validated,
                guard_kind,
                any_uses_summary,
                primary_sites,
                false,
            );
        }
    }
}

/// Report the sinks a callback reaches through its parameters when the call
/// at `inst` hands it a value carrying `src_caps` (a callee whose summary
/// records `source_to_callback`, or a promise link whose callback receives
/// the resolved value).
fn emit_callback_param_sinks(
    transfer: &SsaTaintTransfer,
    inst: &SsaInst,
    callee: &str,
    caller_func: &str,
    cb_callee: &str,
    src_caps: Cap,
    events: &mut Vec<SsaTaintEvent>,
) {
    // First try the standard summary-based resolution
    // path (covers user-defined functions and built-ins
    // that landed in label-derived summaries upstream).
    // If that yields no matching sink caps, fall back
    // to gated-sink classification on the callback
    // callee's name — gated sinks (e.g.
    // `child_process.exec` post-fix) carry their
    // payload positions in the gate, not in any
    // summary, and the callback pipeline still needs
    // those positions to pair source caps against
    // param_to_sink.
    let cb_resolved = resolve_callee(transfer, cb_callee, caller_func, 0);
    let mut matching_sink_caps = Cap::empty();
    // Mark every callback-resolved sink site as
    // `from_chain=true`: the callback callee is a
    // logically-deeper frame than the outer
    // `.then(cb)` / `setImmediate(cb)` / etc. call
    // site. Without this, `should_promote_sink_site`
    // filters same-file callback sinks out (the file
    // matches `caller_namespace`), and the trace
    // finding falls back to the outer dispatch line
    // instead of attributing to the actual sink.
    let cb_param_to_sink_sites: Vec<(usize, SmallVec<[SinkSite; 1]>)> =
        if let Some(ref r) = cb_resolved {
            matching_sink_caps = r
                .param_to_sink
                .iter()
                .filter(|(_, caps)| !(src_caps & *caps).is_empty())
                .fold(Cap::empty(), |acc, (_, c)| acc | *c);
            r.param_to_sink_sites
                .iter()
                .map(|(idx, sites)| {
                    let chain_sites: SmallVec<[SinkSite; 1]> = sites
                        .iter()
                        .map(|s| {
                            let mut sc = s.clone();
                            sc.from_chain = true;
                            sc
                        })
                        .collect();
                    (*idx, chain_sites)
                })
                .collect()
        } else {
            vec![]
        };
    if matching_sink_caps.is_empty() {
        // Gate-fallback: classify_gated_sink yields the
        // callback callee's payload positions + sink
        // caps directly when the name matches a gated
        // sink rule.
        let lang_str = transfer.lang.as_str();
        let gates =
            crate::labels::classify_gated_sink(lang_str, cb_callee, |_| None, |_| None, |_| false);
        for gm in gates.iter() {
            if let DataLabel::Sink(bits) = gm.label {
                if !(src_caps & bits).is_empty() {
                    matching_sink_caps |= bits;
                }
            }
        }
    }
    if !matching_sink_caps.is_empty() {
        let source_kind = crate::labels::infer_source_kind(src_caps, callee);
        // A fetched response body counts only at a sink that renders it as
        // page markup, as determined when lowering the callback.
        let mut cb_param_to_sink_sites = cb_param_to_sink_sites;
        if source_kind == crate::labels::SourceKind::RemoteContent {
            for (_, sites) in cb_param_to_sink_sites.iter_mut() {
                sites.retain(|site| site.page_markup);
            }
            if cb_param_to_sink_sites
                .iter()
                .all(|(_, sites)| sites.is_empty())
            {
                return;
            }
        }
        let origin = TaintOrigin {
            node: inst.cfg_node,
            source_kind,
            source_span: None,
        };
        // Pick callback-path sink sites.
        // The callback callee's `param_to_sink_sites`
        // drives attribution when available; cap-only
        // fallback yields `primary_sink_site = None`.
        let cb_tainted: Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)> = vec![(
            inst.value,
            src_caps & matching_sink_caps,
            SmallVec::from_elem(origin, 1),
        )];
        let cb_sites = pick_primary_sink_sites_from_resolved(
            matching_sink_caps,
            &cb_param_to_sink_sites,
            transfer.namespace,
            transfer.recording_summary,
        );
        emit_ssa_taint_events(
            events,
            inst.cfg_node,
            cb_tainted,
            matching_sink_caps,
            false,
            None,
            true,
            cb_sites,
            false,
        );
    }
}

/// A template file loader (`Sink(FILE_IO | SSTI)`, Go `template.ParseFiles`)
/// runs the file it reads as a template, so its `SSTI` comes from the path.
/// Once a path check cleared `FILE_IO` (`filepath.Base`, a confined helper)
/// the loader reads a file the server chose, and the `SSTI` goes with it.
/// Returns the `SSTI` bit to clear when `cleared` holds `FILE_IO`.
fn template_file_ssti_strip(sink_caps: Cap, cleared: Cap) -> Cap {
    if sink_caps.contains(Cap::FILE_IO | Cap::SSTI) && cleared.contains(Cap::FILE_IO) {
        Cap::SSTI
    } else {
        Cap::empty()
    }
}

/// [`template_file_ssti_strip`] for each tainted value at the sink.
fn confine_template_file_taint(
    sink_caps: Cap,
    tainted: &mut Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
) {
    for (_, caps, _) in tainted.iter_mut() {
        *caps &= !template_file_ssti_strip(sink_caps, !*caps);
    }
    tainted.retain(|(_, caps, _)| caps.intersects(sink_caps));
}

/// Longest chain of Rust `if` or `match` arm copies followed when checking
/// whether the copied value was validated.
const MAX_VALUE_ARM_COPY_HOPS: usize = 4;

/// Whether `value` is a Rust `if` or `match` arm copy (`p` in
/// `let p = if c { s } else { return }`) of a value validated on every path.
/// Copy propagation keeps these copies, so the alias groups never join the
/// two names, and a guard on `s` records its bit under `s` while the sink
/// reads `p`.  The copy holds exactly the copied value, so the bit speaks for
/// it when the copied name has a single definition.
fn value_arm_copy_validated(
    value: SsaValue,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> bool {
    let mut current = value;
    for _ in 0..MAX_VALUE_ARM_COPY_HOPS {
        let Some(inst) = defining_inst(ssa, current) else {
            return false;
        };
        let SsaOp::Assign(uses) = &inst.op else {
            return false;
        };
        if uses.len() != 1 || !cfg[inst.cfg_node].value_arm {
            return false;
        }
        let source = uses[0];
        let Some(source_name) = ssa
            .value_defs
            .get(source.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
        else {
            return false;
        };
        if name_has_single_definition(ssa, source_name)
            && transfer
                .interner
                .get(source_name)
                .is_some_and(|sym| state.validated_must.contains(sym))
        {
            return true;
        }
        current = source;
    }
    false
}

/// Union of the summary sink caps of the parameters whose argument carries
/// one of the `tainted` values, or `None` when the call has no per-parameter
/// summary detail or a tainted value is not a positional argument of a
/// summarised parameter (the event's caps are then left alone).
fn summary_caps_reached(
    inst: &SsaInst,
    tainted: &[(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)],
    param_to_sink: &[(usize, Cap)],
) -> Option<Cap> {
    if param_to_sink.is_empty() {
        return None;
    }
    let SsaOp::Call { args, .. } = &inst.op else {
        return None;
    };
    let mut reached = Cap::empty();
    for (value, _, _) in tainted {
        let mut found = false;
        for &(idx, caps) in param_to_sink {
            if args.get(idx).is_some_and(|group| group.contains(value)) {
                reached |= caps;
                found = true;
            }
        }
        if !found {
            return None;
        }
    }
    Some(reached)
}

// ── Primary sink-site attribution ───────────────────────────────────────

/// Decide whether a [`SinkSite`] should be promoted into a caller-side
/// `Finding.primary_location`.
///
/// Same-file single-hop helpers keep call-site emission, the existing
/// intra-procedural finding already lights up the deep sink line and the
/// flow finding then fires at the call site to give reviewers two
/// coordinates (deep + call-site).  Promoting the deep coordinate onto
/// the flow finding would collapse the pair via `deduplicate_taint_flows`
/// and matches benchmark fixtures that expect the call-site shape.
///
/// Multi-hop chains and cross-file callees promote: a chain hop has no
/// per-frame intermediate finding to dedup with, and a cross-file callee's
/// body is not visible to the caller's intra-file taint pass.
///
/// Returns `true` when the site is `from_chain` (chain-hop marker) or its
/// `file_rel` differs from the caller's namespace (cross-file).
fn should_promote_sink_site(site: &SinkSite, caller_namespace: &str) -> bool {
    site.from_chain || (!site.file_rel.is_empty() && site.file_rel != caller_namespace)
}

/// Pick primary [`SinkSite`]s for a summary-based sink event in the main
/// sink-detection path.
///
/// Filters `param_to_sink_sites` to entries whose:
/// 1. `param_idx` appears in the call's positional `args` and contains one
///    of the `tainted` SSA values (proves this site's parameter actually
///    carried the tainted flow), AND
/// 2. [`SinkSite`] carries resolved coordinates (`line != 0`, cap-only
///    sites are ignored), AND
/// 3. [`SinkSite::cap`] intersects `sink_caps` (the propagated cap mask),
///    AND
/// 4. [`should_promote_sink_site`] returns `true` (chain-hop marker or
///    cross-file callee), so same-file single-hop helpers keep their
///    call-site emission.
///
/// Returns the deduped list of matching sites (`dedup_key` identity).
/// Empty ⇒ no primary attribution, caller emits a single event with
/// `primary_sink_site = None`.
pub(in crate::taint::ssa_transfer) fn pick_primary_sink_sites(
    inst: &SsaInst,
    tainted: &[(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)],
    sink_caps: Cap,
    param_to_sink_sites: &[(usize, SmallVec<[SinkSite; 1]>)],
    caller_namespace: &str,
    recording_summary: bool,
) -> Vec<SinkSite> {
    if param_to_sink_sites.is_empty() || tainted.is_empty() {
        return Vec::new();
    }
    let SsaOp::Call { ref args, .. } = inst.op else {
        return Vec::new();
    };
    let mut out: Vec<SinkSite> = Vec::new();
    let mut seen: HashSet<(String, u32, u32, u32)> = HashSet::new();
    for (param_idx, sites) in param_to_sink_sites {
        let Some(arg_vals) = args.get(*param_idx) else {
            continue;
        };
        let carries_tainted = arg_vals
            .iter()
            .any(|v| tainted.iter().any(|(tv, _, _)| tv == v));
        if !carries_tainted {
            continue;
        }
        for site in sites {
            if site.line == 0 {
                continue;
            }
            if (site.cap & sink_caps).is_empty() {
                continue;
            }
            if !recording_summary && !should_promote_sink_site(site, caller_namespace) {
                continue;
            }
            let key = (site.file_rel.clone(), site.line, site.col, site.cap.bits());
            if seen.insert(key) {
                out.push(site.clone());
            }
        }
    }
    out
}

/// Distinct per-site capability masks for the multi-sink-per-param
/// de-masking split in [`collect_block_events`].
///
/// A summary-resolved sink records one [`SinkSite`] per distinct
/// consumption capability of a helper parameter (e.g. SSRF at
/// `new HttpGet(url)` co-located with HEADER_INJECTION at
/// `req.addHeader(name, url)`).  Without splitting, the caller-side
/// emission unions every site's cap into a single mask and the cap->rule
/// routing in `ast.rs` collapses the union to the single most-specific
/// rule id, masking the generically-routed flow (e.g. SSRF, which surfaces
/// as `taint-unsanitised-flow`).
///
/// Returns the deduped list of `site.cap & sink_caps` masks across all
/// resolved sites (cap-only sites with `line == 0` are skipped, since they
/// carry no attribution and would split off a phantom event).  A result of
/// length > 1 drives one per-cap filter pass; length 0 or 1 keeps the
/// single-pass union behavior byte-identical.  Order follows
/// `param_to_sink_sites` iteration (deterministic for a fixed summary).
pub(in crate::taint::ssa_transfer) fn distinct_summary_sink_caps(
    param_to_sink_sites: &[(usize, SmallVec<[SinkSite; 1]>)],
    sink_caps: Cap,
) -> smallvec::SmallVec<[Cap; 4]> {
    let mut distinct: smallvec::SmallVec<[Cap; 4]> = smallvec::SmallVec::new();
    for (_, sites) in param_to_sink_sites {
        for site in sites {
            if site.line == 0 {
                continue;
            }
            let c = site.cap & sink_caps;
            if c.is_empty() {
                continue;
            }
            if !distinct.contains(&c) {
                distinct.push(c);
            }
        }
    }
    distinct
}

/// Pick primary [`SinkSite`]s for the callback-pattern path, where the
/// tainted-arg positional mapping is not directly available (the callback
/// callee is resolved separately from the outer call's `args`).  Matches
/// on cap intersection, coordinate resolution, and the same chain-hop /
/// cross-file gate used by [`pick_primary_sink_sites`].
fn pick_primary_sink_sites_from_resolved(
    sink_caps: Cap,
    param_to_sink_sites: &[(usize, SmallVec<[SinkSite; 1]>)],
    caller_namespace: &str,
    recording_summary: bool,
) -> Vec<SinkSite> {
    if param_to_sink_sites.is_empty() {
        return Vec::new();
    }
    let mut out: Vec<SinkSite> = Vec::new();
    let mut seen: HashSet<(String, u32, u32, u32)> = HashSet::new();
    for (_, sites) in param_to_sink_sites {
        for site in sites {
            if site.line == 0 {
                continue;
            }
            if (site.cap & sink_caps).is_empty() {
                continue;
            }
            if !recording_summary && !should_promote_sink_site(site, caller_namespace) {
                continue;
            }
            let key = (site.file_rel.clone(), site.line, site.col, site.cap.bits());
            if seen.insert(key) {
                out.push(site.clone());
            }
        }
    }
    out
}

/// Emit one or more [`SsaTaintEvent`]s for a sink hit.
///
/// Multi-primary collapse: when `primary_sites` contains more than one
/// entry, one event is emitted per site so downstream findings each carry
/// a single attribution.  When `primary_sites` is empty, a single event
/// is emitted with `primary_sink_site = None` (intra-procedural sinks,
/// cap-only callee summaries, or label-based sinks).
///
/// # Invariants enforced by debug_assert!
///
/// Every [`SinkSite`] in `primary_sites` must have been filtered at the
/// pick-site to satisfy:
/// * `site.line != 0`, cap-only sites carry no primary attribution and
///   must not reach the event stream.
/// * `(site.cap & sink_caps).is_empty() == false`, the site's cap
///   intersects the propagated cap mask (it's the dangerous-bit
///   justification for the finding).
///
/// Note: `uses_summary` intentionally does not gate `primary_sites` here.
/// The taint-chain `uses_summary` flag tracks whether a callee summary
/// propagated taint along the source→sink chain, whereas a primary
/// [`SinkSite`] only requires that the *sink* itself was resolved via a
/// callee summary, an intra-file source can still reach a cross-file
/// sink, producing `uses_summary == false` alongside a populated primary.
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn emit_ssa_taint_events(
    events: &mut Vec<SsaTaintEvent>,
    sink_node: NodeIndex,
    tainted_values: Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
    sink_caps: Cap,
    all_validated: bool,
    guard_kind: Option<PredicateKind>,
    uses_summary: bool,
    primary_sites: Vec<SinkSite>,
    inline_source: bool,
) {
    // Data-integrity invariant: every surviving primary site carries
    // resolved coordinates and a cap that intersects `sink_caps`.  This is
    // the contract the pick functions enforce; the assertion defends
    // against a future caller that builds `primary_sites` by hand.
    debug_assert!(
        primary_sites
            .iter()
            .all(|s| s.line != 0 && !(s.cap & sink_caps).is_empty()),
        "primary_sites must all carry resolved coordinates and cap ∩ sink_caps ≠ ∅",
    );

    if primary_sites.is_empty() {
        events.push(SsaTaintEvent {
            sink_node,
            tainted_values,
            sink_caps,
            all_validated,
            guard_kind,
            uses_summary,
            primary_sink_site: None,
            inline_source,
        });
        return;
    }

    for site in primary_sites {
        events.push(SsaTaintEvent {
            sink_node,
            tainted_values: tainted_values.clone(),
            sink_caps,
            all_validated,
            guard_kind,
            uses_summary,
            primary_sink_site: Some(site),
            inline_source,
        });
    }
}
