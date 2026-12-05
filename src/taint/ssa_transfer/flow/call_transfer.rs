use crate::taint::ssa_transfer::calls::confinement::{
    summary_confines_open_redirect, try_array_method_validator_callback_narrowing,
};
use crate::taint::ssa_transfer::calls::inline_analysis::inline_analyse_callee;
use crate::taint::ssa_transfer::calls::promise::{
    try_apply_promise_callback, try_apply_promise_combinator,
};
use crate::taint::ssa_transfer::calls::resolve::{
    python_call_ldap_type, python_imported_method_source,
};
use crate::taint::ssa_transfer::flow::abstract_values::{
    bare_name_arg, forget_abstract_value, has_source_label_on_node, node_describes_call,
};
use crate::taint::ssa_transfer::flow::aliases::{
    find_inst_for_value, propagate_sanitization_to_aliases, propagate_taint_to_aliases,
};
use crate::taint::ssa_transfer::flow::containers::{
    apply_container_elem_read_w4, apply_container_read_receiver_validation, java_builder_store_op,
    lookup_pts, merge_taint_into, taint_writeback_dest, try_container_propagation,
};
#[cfg(feature = "dynamic")]
use crate::taint::ssa_transfer::flow::containers::{find_container_receiver, rust_proven_slot};
use crate::taint::ssa_transfer::sinks::labels::{
    method_candidates_from_chain, resolve_type_qualified_labels,
};
use crate::taint::ssa_transfer::sinks::operands::{
    sql_query_payload_positions, sql_query_text_field_names,
};
use crate::taint::ssa_transfer::sinks::safety::is_network_fetch_source;
use crate::taint::ssa_transfer::*;

use std::ops::ControlFlow;

/// Apply a call's taint effects. A break indicates the call has been fully
/// handled and the generic post-transfer effects should be skipped.
pub(super) fn transfer_call(
    inst: &SsaInst,
    info: &NodeInfo,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
) -> ControlFlow<(), Option<crate::abstract_interp::AbstractValue>> {
    let mut callee_return_abstract = None;

    let text_facts = call_text_facts(
        Some(transfer.lang),
        callee,
        info.call.outer_callee.as_deref(),
        info.call.is_constructor,
    );
    if text_facts.noreturn {
        *state = SsaTaintState::bot();
        return ControlFlow::Break(());
    }

    // Excluded callees (e.g. router.get, app.post) should not propagate
    // taint through their return value, they are framework scaffolding,
    // not data-flow operations.
    if text_facts.excluded {
        return ControlFlow::Break(());
    }

    // The package and receiver are resolved from Go declarations. An unrelated
    // same-named method in the scan must not override this writeback.
    if let Some(pos) = info.bson_decode_destination
        && let Some(dest) = args.get(pos)
    {
        // Unmarshal reads the bytes in its first argument. Decode reads its
        // receiver, including the SSA sources on a chained NewDecoder call.
        let inputs = args
            .iter()
            .enumerate()
            .filter(|(i, _)| if pos == 1 { *i == 0 } else { *i != pos })
            .flat_map(|(_, values)| values.iter())
            .chain(receiver.iter().filter(|_| pos == 0));
        for v in inputs {
            if let Some(mut t) = state.get(*v).cloned()
                && t.caps.contains(Cap::NOSQL_QUERY)
            {
                t.caps = Cap::NOSQL_QUERY;
                taint_writeback_dest(state, transfer, dest, &t);
                for &target in dest {
                    state.heap.store(
                        HeapObjectId(target),
                        HeapSlot::BsonStructure,
                        t.caps,
                        &t.origins,
                    );
                }
            }
        }
    }

    if let Some(closure) = info.call.python_returned_closure.as_deref() {
        let returned = returned_closure_taint(closure, *receiver, state, transfer, ssa);
        state.remove(inst.value);
        if let Some(taint) = returned {
            state.set(inst.value, taint);
        }
        return ControlFlow::Continue(None);
    }

    if let Some(access) = info.call.python_config_access.as_deref()
        && let Some(parser) = *receiver
        && info.taint.labels.is_empty()
    {
        // Exact parser writes bypass the generic container transfer. Reads
        // still include generic taint from operations such as mapping updates.
        state.remove(inst.value);
        if matches!(access, crate::cfg::PythonConfigAccess::Get { .. }) {
            try_container_propagation(
                inst,
                info,
                args,
                receiver,
                state,
                transfer,
                callee,
                ssa,
                #[cfg(not(feature = "dynamic"))]
                None,
            );
        }
        if let Some(mut taint) = python_config::apply(access, parser, args, state, ssa) {
            if let Some(generic) = state.get(inst.value) {
                python_config::merge_taint(&mut taint, generic);
            }
            state.set(inst.value, taint);
        }
        return ControlFlow::Continue(None);
    }
    // Unmodeled calls can add a section through the receiver or a parser argument.
    python_config::forget_section_absence(*receiver, args, state, ssa);

    // Phase 03 Promise plumbing: handle `.then(cb)`/`.catch(cb)`/
    // `.finally(cb)` and `Promise.resolve|all|allSettled|race(...)`
    // before the rest of the Call arm.  Returning early avoids
    // re-classifying these as ordinary calls (no summary, no sink),
    // which would otherwise drop the receiver/element taint flow.
    if try_apply_promise_callback(
        inst, info, callee, args, receiver, state, transfer, cfg, ssa,
    ) {
        return ControlFlow::Break(());
    }
    if try_apply_promise_combinator(inst, info, callee, args, state, transfer) {
        return ControlFlow::Break(());
    }

    // Phase 08 — `URL.searchParams.set/append`: writing a key/value
    // pair on the searchParams view mutates the underlying URL.
    // The receiver of the Call is the searchParams projection
    // (TypeKind::Url alias via `is_url_identity_field`); walking
    // back through the FieldProj chain reaches the original URL
    // SSA value and any intermediate projections.  Union the
    // arg-side taint into each of those values so a downstream
    // `fetch(u)` / `axios.get(u)` sees the URL as tainted.
    if let Some(rv) = *receiver {
        let leaf = crate::callgraph::callee_leaf_name(callee);
        if matches!(leaf, "set" | "append") {
            let receiver_kind = transfer
                .type_facts
                .and_then(|tf| tf.get_type(rv))
                .cloned()
                .or_else(|| {
                    state
                        .path_env
                        .as_ref()
                        .and_then(|env| env.get(rv).types.as_singleton())
                });
            if matches!(receiver_kind, Some(crate::ssa::type_facts::TypeKind::Url)) {
                let mut arg_caps = Cap::empty();
                let mut arg_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
                let mut arg_uses_summary = false;
                for arg_group in args.iter() {
                    for &v in arg_group {
                        if let Some(t) = state.get(v) {
                            arg_caps |= t.caps;
                            arg_uses_summary |= t.uses_summary;
                            for o in &t.origins {
                                push_origin_bounded(&mut arg_origins, *o);
                            }
                        }
                    }
                }
                // A query parameter cannot change the scheme, host or
                // path of the URL, so it cannot steer a redirect.
                arg_caps &= !Cap::OPEN_REDIRECT;
                if !arg_caps.is_empty() {
                    // Walk the FieldProj receiver chain (and any
                    // Rust-style nested call receivers) so every
                    // SSA value that aliases the URL — `u`,
                    // `u.searchParams`, etc. — picks up the new
                    // taint, not just the immediate set receiver.
                    let chain = receiver_candidates_for_type_lookup(rv, Some(ssa), transfer.lang);
                    for v in chain {
                        let combined = match state.get(v) {
                            Some(prev) => {
                                let mut origins = prev.origins.clone();
                                for o in &arg_origins {
                                    push_origin_bounded(&mut origins, *o);
                                }
                                VarTaint {
                                    caps: prev.caps | arg_caps,
                                    origins,
                                    uses_summary: prev.uses_summary | arg_uses_summary,
                                }
                            }
                            None => VarTaint {
                                caps: arg_caps,
                                origins: arg_origins.clone(),
                                uses_summary: arg_uses_summary,
                            },
                        };
                        state.set(v, combined);
                    }
                }
            }
        }
    }

    // Sibling operands.  When this op stands for a larger expression
    // (`"<p>" + escapeHtml(name) + bio`, `siteHeader() + bio`), the
    // operands outside the anchor call are not the callee's
    // arguments: the callee semantics below (label sanitizer,
    // summary, inline analysis) see only the operands inside it, and
    // the siblings are added to the result afterwards through the
    // calls that wrap them.  Their taint and validation are read
    // here, before the callee path touches any argument value.
    // Source calls nested in the expression (`siteHeader() +
    // getCmd()`, `foo(getenv("X"))`) have no SSA value of their own,
    // so they join the siblings here.
    let mut operand_split = operands::split_call_operands(info, ssa, args, *receiver);
    #[cfg(feature = "dynamic")]
    let nested_ops = (operand_split.is_some() || operands::may_hold_nested_sources(info))
        .then(|| operands::NestedOperands::new(info, transfer))
        .flatten();

    #[cfg(not(feature = "dynamic"))]
    let nested_ops = (operand_split.is_some()
        || operands::may_hold_nested_sources(info)
        || (field_flow::has_accessor_cells(state) && info.call.nested_calls.is_some()))
    .then(|| operands::NestedOperands::new(info, transfer))
    .flatten()
    .map(|ops| ops.with_values(inst, ssa, cfg));

    if !nested_ops
        .as_ref()
        .is_some_and(|ops| ops.anchor_separable(info, transfer.lang))
    {
        operand_split = None;
    }
    let sibling = nested_ops.and_then(|ops| {
        let mut sib = match &operand_split {
            Some(split) => operands::sibling_taint(&ops, &split.siblings, ssa, transfer, state),
            None => operands::SiblingTaint::default(),
        };
        let (src_caps, src_origins) =
            ops.expression_sources(info, inst.cfg_node, state, transfer.lang);
        if !src_caps.is_empty() {
            sib.caps |= src_caps;
            for o in src_origins {
                push_origin_bounded(&mut sib.origins, o);
            }
            sib.all_validated = false;
        }
        (!sib.caps.is_empty()).then_some(sib)
    });
    let result_sym = sibling.as_ref().and_then(|_| {
        ssa.value_defs
            .get(inst.value.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
            .and_then(|n| transfer.interner.get(n))
    });
    let result_was_validated = result_sym.is_some_and(|sym| state.validated_must.contains(sym));
    let split_receiver: Option<SsaValue>;
    let (args, receiver) = match &operand_split {
        Some(split) => {
            split_receiver = split.callee_receiver;
            (split.callee_args.as_slice(), &split_receiver)
        }
        None => (args, receiver),
    };
    // Chain-wrapper sanitiser detection.  Computed up-front so
    // both the container-element-write hook and the outer-
    // callee taint suppression block below can consult it.
    // Walks `info.arg_callees` for the chain shape
    // `outer(... wrapper(<source>) ...)`, collecting any
    // sanitiser caps the wrapper's summary or label exposes.
    // The set is empty when there is no chain wrapper or when
    // none of the wrappers expose sanitisation.
    //
    // Argument attribution: when `find_classifiable_inner_call`
    // overrode the callee to an inner Source, the source can be
    // either (a) a direct argument call (`outer(escape(x),
    // source())`) or (b) nested inside one wrapper
    // (`outer(escape(source(x)))`).  Crediting any wrapper's
    // sanitizer caps when the source sits in a different argument
    // position would suppress real taint flow.
    //
    //   * `source_arg_pos = Some(N)` — the source call is the
    //     immediate callee of arg N (`arg_callees[N] == callee`).
    //     No other-arg wrapper can sanitize it.  Credit nothing.
    //   * `source_arg_pos = None` — the source is nested inside
    //     some arg's wrapper.  Credit only when exactly one arg
    //     has a sanitizing wrapper, since that one must be the
    //     parent of the nested source.  Multiple sanitizing
    //     wrappers across different positions is ambiguous; stay
    //     conservative and credit nothing.
    //
    // Only two readers use the set: the Source-label outer-callee
    // suppression further down, and the Go `append` element-write
    // hook below.  Resolving every wrapper's summary is the costly
    // part, and a callback-heavy call resolves one per closure
    // argument, so the walk runs only when a reader can consume it.
    let has_source_label = has_source_label_on_node(info);
    let go_append_chain = transfer.lang == Lang::Go
        && receiver.is_none()
        && (callee == "append" || info.call.outer_callee.as_deref() == Some("append"));
    let caller_func_for_chain = info.ast.enclosing_func.as_deref().unwrap_or("");
    let mut chain_wrapper_sanitizer_caps = Cap::empty();
    // A fetched response body is the call's own result, not a value inside
    // one of its arguments: a sanitizer in the URL
    // (`fetch(base + encodeURIComponent(id))`) does not touch it.
    let own_response_source = info.call.outer_callee.is_none() && only_remote_content_source(info);
    if !info.arg_callees.is_empty()
        && ((has_source_label && !own_response_source) || go_append_chain)
    {
        let source_arg_pos = info
            .arg_callees
            .iter()
            .position(|c| c.as_deref() == Some(callee));
        let mut per_arg_sanitizer_caps: SmallVec<[Cap; 4]> = SmallVec::new();
        // With the source as an argument callee nothing is credited,
        // so there is no wrapper to look at.
        let wrappers: &[Option<String>] = if source_arg_pos.is_none() {
            &info.arg_callees
        } else {
            &[]
        };
        for maybe_callee in wrappers {
            if per_arg_sanitizer_caps.len() >= 2 {
                // A second sanitising wrapper makes the credit
                // ambiguous, so the result is already empty.
                break;
            }
            let Some(wrap_callee) = maybe_callee else {
                continue;
            };
            if Some(wrap_callee.as_str()) == info.call.outer_callee.as_deref() {
                continue;
            }
            let mut caps_here = Cap::empty();
            if let Some(resolved) = resolve_callee_hinted(
                transfer,
                wrap_callee,
                caller_func_for_chain,
                info.call.call_ordinal,
                None,
            ) {
                caps_here |= resolved.sanitizer_caps;
            } else {
                let labels = crate::labels::classify_all(
                    transfer.lang.as_str(),
                    wrap_callee,
                    transfer.extra_labels,
                );
                for lbl in &labels {
                    if let DataLabel::Sanitizer(bits) = lbl {
                        caps_here |= *bits;
                    }
                }
            }
            if !caps_here.is_empty() {
                per_arg_sanitizer_caps.push(caps_here);
            }
        }
        if source_arg_pos.is_none() && per_arg_sanitizer_caps.len() == 1 {
            chain_wrapper_sanitizer_caps = per_arg_sanitizer_caps[0];
        }
    }

    // Container element-write hook. Runs before other Call-arm
    // processing so `try_container_propagation`'s early-return
    // can't bypass us. Writes only into `(loc, ELEM)` cells on
    // `field_taint`, strictly additive.
    //
    // Each pushed value's `validated_must`/`validated_may` flow
    // through: cell `must = AND` over args (every writer must be
    // must-validated), `may = OR` over args. Anonymous SSA temps
    // contribute `false/false` and break the `must` invariant.
    //
    // Two callee shapes:
    //   * Method-style write (`receiver.push(val)`) — `receiver`
    //     channel resolves the container, value args start at
    //     position 0.
    //   * Go `append` builtin (or chain shape with
    //     `outer_callee == "append"`) — no receiver channel,
    //     `args[0]` is the slice itself, value args start at
    //     position 1.
    if let Some(pf) = transfer.pointer_facts {
        // For Go append, args[0] is the input slice whose
        // points-to set may be empty when the slice was just
        // initialised with a composite literal (`cmds :=
        // []string{}`).  The call result (inst.value) carries
        // the fresh allocation site that pointer analysis
        // attaches to every Call op, and downstream uses of
        // the slice flow through that result, so it is the
        // authoritative container identity.  Fall back to
        // args[0] when the result has no pt set yet.
        let resolved_recv: Option<SsaValue> = if let Some(rcv) = *receiver {
            Some(rcv)
        } else if go_append_chain {
            let result_v = inst.value;
            let result_pt = pf.pt(result_v);
            if !result_pt.is_empty() && !result_pt.is_top() {
                Some(result_v)
            } else {
                args.first().and_then(|a| a.first().copied())
            }
        } else {
            None
        };
        let value_arg_start = if go_append_chain { 1 } else { 0 };
        let write_callee_match = if go_append_chain {
            true
        } else {
            crate::pointer::is_container_write_callee(callee)
        };
        if let (Some(rcv), true) = (resolved_recv, write_callee_match) {
            let pt = pf.pt(rcv);
            if !pt.is_empty() && !pt.is_top() {
                let mut elem_caps = Cap::empty();
                let mut elem_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
                let mut elem_summary = false;
                let mut elem_must_all = true; // AND over args (vacuously true for empty args)
                let mut elem_may_any = false; // OR over args
                let mut saw_any_arg = false;
                for arg_group in args.iter().skip(value_arg_start) {
                    for &arg_v in arg_group {
                        saw_any_arg = true;
                        if let Some(t) = state.get(arg_v) {
                            elem_caps |= t.caps;
                            elem_summary |= t.uses_summary;
                            for o in &t.origins {
                                push_origin_bounded(&mut elem_origins, *o);
                            }
                        }
                        let (am, av) =
                            ssa_value_validated_bits(arg_v, ssa, transfer.interner, state);
                        elem_must_all &= am;
                        elem_may_any |= av;
                    }
                }
                // Chain-shape Go append: the inner Source label
                // fires on this same call instruction, so its
                // caps are not yet on any positional arg's SSA
                // value at this point.  Pull them in directly
                // from the source labels so the W4 cell sees
                // the real source caps; without this the cell
                // is empty for the chain shape and the index-
                // read taint flow appears clean for the wrong
                // reason.
                if go_append_chain {
                    for lbl in &info.taint.labels {
                        if let DataLabel::Source(bits) = lbl {
                            elem_caps |= *bits;
                            saw_any_arg = true;
                        }
                    }
                    // A chain-shape sanitising wrapper around the
                    // source counts as the validation that the
                    // ELEM cell needs.  Each entry in
                    // `info.arg_callees` whose summary or label
                    // exposes non-empty `sanitizer_caps`
                    // contributes to validation, the cell's
                    // must/may bits flip on so the index-read
                    // counterpart sees the value as validated.
                    if !chain_wrapper_sanitizer_caps.is_empty() {
                        elem_must_all = true;
                        elem_may_any = true;
                    }
                }
                // Vacuous AND: a zero-arg container write supplies
                // no validation source, so coerce must to false.
                if !saw_any_arg {
                    elem_must_all = false;
                }
                if !elem_caps.is_empty() {
                    let cell = VarTaint {
                        caps: elem_caps,
                        origins: elem_origins,
                        uses_summary: elem_summary,
                    };
                    for loc in pt.iter() {
                        let key = crate::taint::ssa_transfer::state::FieldTaintKey {
                            loc,
                            field: crate::ssa::ir::FieldId::ELEM,
                        };
                        state.add_field(key, cell.clone(), elem_must_all, elem_may_any);
                    }
                }
            }
        }
    }

    // Check for source labels first
    let mut return_bits = Cap::empty();
    let mut return_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let imported_source = info
        .call
        .python_imported_method
        .as_ref()
        .map_or(Cap::empty(), |target| {
            python_imported_method_source(transfer, target)
        });
    if !has_source_label && !imported_source.is_empty() {
        return_bits |= imported_source;
        return_origins.push(TaintOrigin {
            node: inst.cfg_node,
            source_kind: crate::labels::infer_source_kind(imported_source, callee),
            source_span: None,
        });
    }

    // Phase 08 / Phase 14 — URL-builder path-arg taint propagation.
    // Per-language `(base, path)` URL builders that don't carry a
    // label rule and have no summary: without an explicit
    // propagation pass the constructed URL value would arrive
    // untainted at the downstream HTTP sink and the SSRF would be
    // missed.  The arg-position table lives in
    // [`crate::ssa::type_facts::url_builder_arg_indices`] —
    // generalised in Phase 14 from the JS/TS-only Phase-08
    // constructor recognition to cover Python `urljoin`, Go
    // `url.JoinPath`, Java `new URL(URL, spec)`, Ruby `URI.join`.
    //
    // Origin-locked suppression (when the base arg is a literal)
    // lives in the abstract domain
    // (`StringFact::from_url_with_base`) and runs in
    // `is_string_safe_for_ssrf`, so propagating the taint here is
    // safe: the prefix-lock fact still suppresses the sink for
    // the two-arg form.
    if let Some((path_idx, _base_idx)) = crate::ssa::type_facts::url_builder_arg_indices(
        transfer.lang,
        callee,
        info.call.outer_callee.as_deref(),
        info.call.is_constructor,
    ) {
        if let Some(path_group) = args.get(path_idx) {
            for &v in path_group {
                if let Some(t) = state.get(v) {
                    return_bits |= t.caps;
                    for o in &t.origins {
                        push_origin_bounded(&mut return_origins, *o);
                    }
                }
            }
        }
    }

    // Network-fetch source suppression: a Call that carries BOTH
    // a Source label and a Sink(SSRF) label is a network-fetch
    // primitive (e.g. PHP `file_get_contents`, `curl_exec`,
    // Python `requests.get`, JS `axios.get`).  When invoked with
    // a hardcoded URL whose prefix passes `is_string_safe_for_ssrf`
    // (a fully-formed `scheme://host/path`), the developer has
    // explicitly bound the endpoint at compile time, the SSRF
    // sink suppression already trusts this prefix-lock to
    // silence the SSRF concern, and the same trust applies on
    // the source side: the response body is developer-chosen,
    // not attacker-chosen.  Suppressing the Source label here
    // mirrors the existing sink suppression so a single
    // hardcoded-URL fetch does not create a phantom
    // `taint-unsanitised-flow` finding when its result is
    // echoed/printed later in the same scope.
    // Detect a hardcoded URL via three channels:
    //   1. `info.string_prefix`, populated by the JS/TS template-
    //      literal extractor and inline call shapes.
    //   2. AbstractState `StringFact` on the first positional arg,
    //      populated by const propagation for plain string literals.
    //   3. As a last resort when `info.call.first_arg_text` is
    //      populated with a hardcoded literal, extracted at CFG
    //      construction time for network-fetch primitive callees.
    // Channels 1 and 3 read only the CFG node, so they live in
    // `node_is_hardcoded_network_fetch_source` where the structural
    // `cfg-unguarded-sink` pass (which has no abstract state) shares
    // them.  Channel 2 needs this block's `AbstractState` and stays
    // here.
    let url_prefix_safe_via_abs = is_network_fetch_source(info)
        && state.abstract_state.as_ref().is_some_and(|abs| {
            args.first().is_some_and(|first_arg| {
                !first_arg.is_empty()
                    && first_arg.iter().all(|v| {
                        is_string_safe_for_ssrf(&abs.get(*v).string, info.call.callee.as_deref())
                    })
            })
        });
    let url_is_hardcoded_safe =
        node_is_hardcoded_network_fetch_source(info) || url_prefix_safe_via_abs;

    // Set when this node's own Source label put fresh taint on the
    // result.  Such a result does not inherit its operands'
    // validation below: `'... ' + sort + ' LIMIT ' + req.query.limit`
    // is not validated just because `sort` passed an allowlist.
    let mut fresh_source_applied = false;
    // Union of the caps this node's own Source labels put on the
    // result.
    let mut node_source_bits = Cap::empty();

    for lbl in &info.taint.labels {
        if let DataLabel::Source(bits) = lbl {
            if url_is_hardcoded_safe {
                // Skip Source propagation, see network-fetch
                // source suppression rationale above.
                continue;
            }
            fresh_source_applied |= !bits.is_empty();
            node_source_bits |= *bits;
            return_bits |= *bits;
            let callee_str = info.call.callee.as_deref().unwrap_or("");
            let source_kind = crate::labels::infer_source_kind(*bits, callee_str);
            let origin = TaintOrigin {
                node: inst.cfg_node,
                source_kind,
                source_span: None,
            };
            if !return_origins.iter().any(|o| o.node == inst.cfg_node) {
                return_origins.push(origin);
            }
        }
    }

    // Output-parameter source tainting: for known APIs that write
    // input into an argument (C `fgets` / `recv` buffers, Go request
    // binders such as `c.ShouldBindJSON(&in)`), taint the argument
    // SSA values at the registered output positions.
    //
    // A Go binder's only return value is the `error`, which carries
    // no request data; `binder_error_return` keeps it clean even
    // though the default arg-to-return propagation below would copy
    // the now-tainted destination pointer into it.
    let mut binder_error_return = false;
    // A Rust read that fills its argument is a method on an open
    // reader (`file.read_to_end(&mut buf)`); the path call
    // `fs::read(path)` is a source that returns its bytes and writes
    // nothing into `path`.
    let out_param_call = transfer.lang != Lang::Rust || receiver.is_some();
    if !return_bits.is_empty() && out_param_call {
        if let Some(positions) =
            crate::labels::output_param_source_positions(transfer.lang.as_str(), callee)
        {
            if transfer.lang == Lang::Go {
                // A Go binder decodes into a struct pointer, so the
                // taint has to reach `in.Field` reads through the
                // heap and field-cell channels as well.
                let bound = VarTaint {
                    caps: return_bits,
                    origins: return_origins.clone(),
                    uses_summary: false,
                };
                for &pos in positions {
                    if let Some(arg_group) = args.get(pos) {
                        taint_writeback_dest(state, transfer, arg_group, &bound);
                    }
                }
                return_bits = Cap::empty();
                return_origins.clear();
                binder_error_return = true;
            } else {
                // The by-value size after each `%s` buffer of
                // `scanf_s("%s", buf, n)` receives no input.  The
                // literals are the node's own call's.
                let size_args = if node_describes_call(info, callee) {
                    crate::labels::output_param_size_args(
                        transfer.lang.as_str(),
                        callee,
                        &info.call.arg_string_literals,
                    )
                } else {
                    SmallVec::new()
                };
                for &pos in positions {
                    if size_args.contains(&pos) {
                        continue;
                    }
                    if let Some(arg_group) = args.get(pos) {
                        for &arg_v in arg_group {
                            state.set(
                                arg_v,
                                VarTaint {
                                    caps: return_bits,
                                    origins: return_origins.clone(),
                                    uses_summary: false,
                                },
                            );
                            forget_abstract_value(state, arg_v);
                        }
                    }
                }
                #[cfg(not(feature = "dynamic"))]
                if crate::labels::output_param_source_returns_status(transfer.lang.as_str(), callee)
                {
                    return_bits = Cap::empty();
                    return_origins.clear();
                    binder_error_return = true;
                }
            }
        }
    }

    // Check for sanitizer labels
    let mut sanitizer_bits = Cap::empty();
    for lbl in &info.taint.labels {
        if let DataLabel::Sanitizer(bits) = lbl {
            sanitizer_bits |= *bits;
        }
    }

    // Call-site replace sanitizer detection.  Recognises
    // `s.replace*(pat, rep)` / `strings.ReplaceAll(s, pat, rep)` /
    // `str_replace($pat, $rep, $s)` shapes whose pattern is a
    // concrete shell/HTML/SQL escape literal and treats the call
    // as a sanitizer for the corresponding caps.  Mirrors the
    // semantics that label-rule sanitizers already provide.
    if let Some(extra) = crate::symex::strings::detect_call_site_replace_sanitizer(
        callee,
        transfer.lang,
        &info.call.arg_string_literals,
    ) {
        sanitizer_bits |= extra;
    }

    // Resolve callee summary, always attempt, even when explicit
    // labels are present. Labels take precedence for source caps, but
    // summary propagation and sanitizer behaviour must still apply
    // (matches legacy `apply_call()` semantics).
    let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");

    let mut resolved_callee = false;
    // A proven JDK map operation uses the heap model. Project methods
    // with the same leaf name (e.g. SomeOtherClass.get) cannot be its
    // target and would mask the container transfer.
    let local_java_map_call = transfer.lang == Lang::Java
        && receiver.is_some_and(|r| {
            transfer
                .points_to
                .is_some_and(|pts| pts.is_local_java_map(r, ssa, cfg))
        })
        && [Some(callee), info.call.outer_callee.as_deref()]
            .into_iter()
            .flatten()
            .any(|name| crate::ssa::pointsto::classify_container_op(name, Lang::Java).is_some());

    // Context-sensitive inline analysis: attempt before summary fallback.
    // Only for intra-file calls when context sensitivity is enabled.
    // Only claims resolution when the inline result produces non-empty
    // return taint, otherwise falls through to summary for cases like
    // receiver-only method calls where summary propagation is needed.
    // A verified browser primitive cannot dispatch to a same-named project function.
    let global_fetch = info.call.raw_fetch_response && only_remote_content_source(info);
    let fetch_body = receiver.filter(|value| {
        let producer = &cfg[ssa.def_of(*value).cfg_node];
        producer.call.raw_fetch_response
            && only_remote_content_source(producer)
            && matches!(crate::callgraph::callee_leaf_name(callee), "text" | "json")
    });
    let browser_call = global_fetch || fetch_body.is_some();
    if !browser_call
        && info.call.callee_nesting != CalleeNesting::Hoisted
        && !local_java_map_call
        && transfer.inline_cache.is_some()
        && transfer.context_depth < 1
    {
        if let Some(result) =
            inline_analyse_callee(callee, args, receiver, state, transfer, cfg, ssa, inst)
        {
            if let Some(ref ret) = result.return_taint {
                resolved_callee = true;
                return_bits |= ret.caps;
                for orig in &ret.origins {
                    push_origin_bounded(&mut return_origins, *orig);
                }
            }
            // PathFact propagation from inline analysis: when the
            // callee's body narrowed its return value's [`PathFact`]
            // (e.g. a `sanitize(s) -> Option<String>` helper whose
            // `Some` arm is gated by `s.contains("..")` rejection),
            // meet that fact into the call-result's abstract state
            // so downstream FILE_IO sinks see the sanitised axis.
            //
            // Uses meet rather than set so any caller-side narrowing
            // from constant propagation or local transfer wins over
            // callee-derived Top axes.
            if !result.return_path_fact.is_top() {
                if let Some(ref mut abs) = state.abstract_state {
                    let mut av = abs.get(inst.value);
                    av.path = <crate::abstract_interp::PathFact as crate::state::lattice::AbstractDomain>::meet(
                        &av.path,
                        &result.return_path_fact,
                    );
                    if !av.is_top() {
                        Arc::make_mut(abs).set(inst.value, av);
                    }
                }
            }
        }
    }

    // Inter-procedural container fields: populated from resolve_callee
    // even when inline analysis already handled return taint, since inline
    // analysis doesn't model cross-parameter container stores.
    let mut resolved_container_to_return: Vec<usize> = Vec::new();
    let mut resolved_container_store: Vec<(usize, usize)> = Vec::new();
    // Captured alongside container fields because the
    // callee_summary gets moved when the main taint branch takes it
    // below.  We only need the points_to summary itself, clone it
    // out before the move so application can still read it.
    let mut resolved_points_to: crate::summary::points_to::PointsToSummary =
        crate::summary::points_to::PointsToSummary::empty();

    // Resolve callee summary (used for both taint propagation and container fields)
    // Pass arity (positional-arg count) so same-name/different-arity
    // overloads are not conflated during cross-file resolution.
    //
    // Use `info.call.arg_uses.len()` rather than `args.len()`: `args`
    // may include an extra "implicit" trailing group built by SSA
    // lowering to surface chained-call taint (see `build_call_args` in
    // `ssa/lower.rs`), which inflates `args.len()` beyond the real
    // positional arity.  The CFG's `arg_uses` is the authoritative
    // positional-arg list.
    //
    // Fallback: certain TypeScript call shapes — notably calls
    // inside template-string substitutions (`${fn(arg)}`) — get
    // their `arg_uses` dropped by CFG lowering even though the
    // call's positional `args` are intact.  When that happens
    // the strict `Some(0)` arity hint silently fails to match
    // any callee that takes ≥1 arg, swallowing summary
    // resolution.  Detect the asymmetry and pass `None` so
    // `resolve_local_func_key_query`'s unique-name fallback
    // can still pick up the lone candidate.
    let arity_hint = if info.call.arg_uses.is_empty() && !args.is_empty() {
        None
    } else {
        Some(info.call.arg_uses.len())
    };
    // Type-aware resolution: when the SSA receiver value has a
    // known abstract type (HttpClient, URL, …), feed that into
    // the resolver as an authoritative `receiver_type`.  This
    // causes qualified-first resolution to prefer
    // `{Type}::{name}` over any same-leaf collision in the
    // global summary table.
    // A hoisted member read (`useEffect(cb, [location.search])`) names
    // no call of this node, so its text must not bind to a same-leaf
    // project function (`MailPit.search`); the wrapping call is
    // resolved through `outer_callee` below.
    let callee_summary = if browser_call
        || local_java_map_call
        || info.call.callee_nesting == CalleeNesting::Hoisted
    {
        None
    } else {
        #[cfg(feature = "dynamic")]
        {
            resolve_callee_typed(
                transfer,
                callee,
                caller_func,
                info.call.call_ordinal,
                arity_hint,
                *receiver,
            )
        }

        #[cfg(not(feature = "dynamic"))]
        {
            resolve_callee_typed(
                transfer,
                callee,
                caller_func,
                info.call.call_ordinal,
                arity_hint,
                *receiver,
                info.call.receiver_decl_class.as_deref(),
            )
        }
    };

    if transfer.lang == Lang::Python
        && inst.var_name.is_some()
        && let Some(env) = state.path_env.as_mut()
        && let Some(ty) = python_call_ldap_type(transfer, info.python_value.as_ref(), arity_hint)
    {
        let mut fact = constraint::ValueFact::top();
        fact.types = constraint::TypeSet::singleton(&ty);
        Arc::make_mut(env).refine(inst.value, &fact);
    }

    // Capture container fields and return type regardless of whether
    // inline analysis handled the call
    if let Some(ref resolved) = callee_summary {
        resolved_container_to_return = resolved.param_container_to_return.clone();
        resolved_container_store = resolved.param_to_container_store.clone();
        resolved_points_to = resolved.points_to.clone();

        // Cross-call field-points-to application: walk the
        // callee's `field_points_to.param_field_writes`; for
        // each `(param_idx, field_names)` substitute the
        // callee's param with the caller's `pt(arg_i)` and
        // union the caller's argument taint into each
        // `(loc, field_id)` cell on `field_taint`.
        //
        // Receiver flow uses sentinel `param_idx == u32::MAX`.
        // Field names are looked up in the *caller's*
        // `field_interner`, names the caller never referenced
        // are skipped. The `"<elem>"` sentinel translates to
        // [`FieldId::ELEM`].
        if let Some(pf) = transfer.pointer_facts {
            apply_field_points_to_writes(
                &resolved.field_points_to,
                args,
                receiver,
                state,
                ssa,
                pf,
                transfer.interner,
            );
        }

        #[cfg(not(feature = "dynamic"))]
        // Accessor fields: a setter stores its argument into the
        // receiver's field cell, a getter reads the cell back, and a
        // filter-forwarding wrapper returns what the caller's filter
        // leaves of its input.
        apply_call_field_flow(
            inst,
            info,
            ssa,
            cfg,
            transfer,
            &resolved.field_flow,
            resolved.forwarded_filter,
            args,
            state,
            &mut return_bits,
            &mut return_origins,
        );

        // Capture abstract return for post-transfer injection
        callee_return_abstract = resolved.return_abstract.clone();

        // Apply per-parameter abstract transfers.
        //
        // For each (param_idx, transfer) in the callee's summary,
        // apply the transfer to the caller's current abstract value
        // of the argument at that position.  Join the per-parameter
        // contributions (disjunctive: any transfer's output is a
        // valid over-approximation of the return), then `meet` with
        // the baseline `return_abstract` (both facts must hold).
        //
        // Runs regardless of whether inline analysis already
        // resolved the call: inline re-analyses taint only; abstract
        // values are not threaded into or out of the callee body on
        // that path, so abstract transfer remains the summary-level
        // channel for propagating intervals / string prefixes across
        // a cross-file call.
        if !resolved.abstract_transfer.is_empty() {
            let mut synthesised: Option<crate::abstract_interp::AbstractValue> = None;
            for (idx, transfer) in &resolved.abstract_transfer {
                if transfer.is_top() {
                    continue;
                }
                let arg_abs = if let Some(group) = args.get(*idx) {
                    let mut joined: Option<crate::abstract_interp::AbstractValue> = None;
                    for &v in group {
                        let av = state
                            .abstract_state
                            .as_ref()
                            .map(|a| a.get(v))
                            .unwrap_or_else(crate::abstract_interp::AbstractValue::top);
                        joined = Some(match joined {
                            None => av,
                            Some(prev) => prev.join(&av),
                        });
                    }
                    joined.unwrap_or_else(crate::abstract_interp::AbstractValue::top)
                } else {
                    crate::abstract_interp::AbstractValue::top()
                };
                let applied = transfer.apply(&arg_abs);
                if applied.is_top() {
                    continue;
                }
                synthesised = Some(match synthesised {
                    None => applied,
                    Some(prev) => prev.join(&applied),
                });
            }
            if let Some(synth) = synthesised {
                callee_return_abstract = match callee_return_abstract.take() {
                    Some(base) => {
                        let m = base.meet(&synth);
                        // Fall back to whichever side is non-bottom
                        // (meet can contradict when the callee's
                        // baseline and the caller-side transfer
                        // describe disjoint facts, rare, but sound
                        // to widen back to the less restrictive).
                        if m.is_bottom() {
                            Some(synth.join(&base))
                        } else {
                            Some(m)
                        }
                    }
                    None => Some(synth),
                };
            }
        }

        // Cross-file type propagation: if the callee has a known return
        // type (from SSA summary), inject it into the caller's path env
        // so downstream type-qualified resolution can use it.
        if let Some(ref rtype) = resolved.return_type
            && (transfer.lang != Lang::Python || !rtype.is_ldap_connection())
        {
            if let Some(env) = state.path_env.as_mut() {
                use crate::constraint::domain::{TypeSet, ValueFact};
                let mut fact = ValueFact::top();
                fact.types = TypeSet::singleton(rtype);
                Arc::make_mut(env).refine(inst.value, &fact);
            }
        }

        // Validated-flow propagation through callee summaries.
        //
        // Runs regardless of whether inline analysis already
        // resolved the call: inline analysis re-runs the
        // callee's taint with caller-side seeds but does not
        // surface the callee's symbol-keyed
        // `validated_must` / `validated_may` state into the
        // caller, so the summary-level signal is the only
        // channel for propagating helper-validation across
        // a function boundary.
        //
        // When the callee's body validates a parameter on
        // every return path that carries the param's caps
        // (regex allowlist, type check, validation call, …),
        // a normal-returning call site is the validating arm
        // by construction: control could not reach the
        // post-call instruction unless the helper's
        // predicate(s) accepted the argument.  Mark each
        // tainted argument's `var_name` and the call's
        // result `var_name` in the caller's
        // `validated_must` / `validated_may` sets so
        // subsequent sinks observe `all_validated = true`,
        // the same way an inline `if (!regex.test(x)) throw`
        // validates the surviving branch.  Closes the
        // helper-validator propagation gap surfaced by
        // CVE-2026-25544 (Payload `sanitizeValue` SQLi).
        if !resolved.validated_params_to_return.is_empty() {
            propagate_validated_params_to_return(
                inst,
                args,
                ssa,
                transfer.interner,
                state,
                &resolved.validated_params_to_return,
            );
        }
    }

    // When find_classifiable_inner_call overrides the callee (e.g.
    // `storeInto(req.query.input, items)` → callee="req.query.input"),
    // the outer_callee preserves the original. Resolve it too for
    // container fields that depend on the wrapping function's summary.
    if !local_java_map_call && resolved_container_store.is_empty() {
        if let Some(ref oc) = info.call.outer_callee {
            if let Some(ref resolved) = resolve_callee_hinted(
                transfer,
                oc,
                caller_func,
                info.call.call_ordinal,
                arity_hint,
            ) {
                if resolved_container_to_return.is_empty() {
                    resolved_container_to_return = resolved.param_container_to_return.clone();
                }
                resolved_container_store = resolved.param_to_container_store.clone();
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    // Accessor facts of a method call whose name several functions
    // share: what every candidate agrees on.
    if callee_summary.is_none()
        && transfer.lang == Lang::Php
        && info.call.receiver.is_some()
        && let Some(ff) = field_flow::method_field_flow(transfer, inst, info, ssa, cfg, callee)
    {
        apply_call_field_flow(
            inst,
            info,
            ssa,
            cfg,
            transfer,
            &ff,
            None,
            args,
            state,
            &mut return_bits,
            &mut return_origins,
        );
    }

    #[cfg(not(feature = "dynamic"))]
    // A setter whose argument holds a classified source
    // (`$o->setEmail($_POST['email'])`) has the source as its callee
    // and itself as the outer callee.
    if !local_java_map_call
        && callee_summary
            .as_ref()
            .is_none_or(|r| r.field_flow.param_to_self_field.is_empty())
        && let Some(oc) = info.call.outer_callee.as_ref()
    {
        let outer = match resolve_callee_hinted(
            transfer,
            oc,
            caller_func,
            info.call.call_ordinal,
            arity_hint,
        ) {
            Some(r) => Some(r.field_flow.clone()),
            None if transfer.lang == Lang::Php => {
                field_flow::method_field_flow(transfer, inst, info, ssa, cfg, oc)
            }
            None => None,
        };
        if let Some(outer) = outer.filter(|f| !f.param_to_self_field.is_empty()) {
            let mut no_bits = Cap::empty();
            let mut no_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
            apply_call_field_flow(
                inst,
                info,
                ssa,
                cfg,
                transfer,
                &outer,
                None,
                args,
                state,
                &mut no_bits,
                &mut no_origins,
            );
        }
    }

    if !resolved_callee && let Some(resolved) = callee_summary {
        resolved_callee = true;

        // Source caps from summary: only when no explicit Source label
        if !has_source_label && !resolved.source_caps.is_empty() {
            return_bits |= resolved.source_caps;
            let source_kind = crate::labels::infer_source_kind(resolved.source_caps, callee);
            let origin = TaintOrigin {
                node: inst.cfg_node,
                source_kind,
                source_span: None,
            };
            if !return_origins.iter().any(|o| o.node == inst.cfg_node) {
                return_origins.push(origin);
            }
        }

        // Per-parameter predicate-consistent transforms.
        //
        // When the summary carries `param_return_paths`, apply a
        // per-parameter effective sanitizer narrowed by the caller's
        // current predicate state.  This recovers callee-internal
        // path splits that the coarse `resolved.sanitizer_caps`
        // union would erase (`if validated { return sanitised }
        // else { return raw }` can be resolved to "strip all
        // sanitised bits" when the caller validated the input).
        //
        // Falls back to the aggregate path when:
        //   * `param_return_paths` is empty (single-path callee or
        //     non-SSA resolution);
        //   * the parameter has no entry (no per-path decomposition
        //     was recorded for this param);
        //   * no paths are predicate-compatible (conservative: keep
        //     the aggregate sanitizer bits).
        let mut aggregate_sanitizer_applied = false;

        // Propagation: ALWAYS apply
        if resolved.propagates_taint {
            // Only use positional filtering when original arg_uses is populated
            let effective_params = if info.call.arg_uses.is_empty() {
                &[] as &[usize]
            } else {
                &resolved.propagating_params
            };

            if !effective_params.is_empty() {
                // Per-parameter application: each propagating param
                // contributes taint narrowed by ITS OWN sanitizer
                // (`effective_param_sanitizer`, which prefers the
                // param's per-return-path strip bits and otherwise
                // falls back to its own `param_to_return_strip` —
                // never the cross-param aggregate).  This avoids the
                // cross-parameter sanitizer bleed of unioning all
                // args then stripping the aggregate: for
                // `f(a,b){ return a + escape(b) }`, param 1's
                // HTML_ESCAPE strip must not clear param 0's taint.
                // Origins are still aggregated across params, they
                // name source anchors, not transforms.
                let mut any_origin_added = false;
                for &param_idx in effective_params {
                    let arg_caps_origins = collect_args_taint(args, receiver, state, &[param_idx]);
                    let arg_caps = arg_caps_origins.0;
                    let arg_origins = arg_caps_origins.1;
                    let param_sanitizer = effective_param_sanitizer(&resolved, param_idx, state);
                    return_bits |= arg_caps & !param_sanitizer;
                    for orig in &arg_origins {
                        if push_origin_bounded(&mut return_origins, *orig) {
                            any_origin_added = true;
                        }
                    }
                }
                aggregate_sanitizer_applied = true;
                // Sentinel reference to silence unused on cold paths.
                let _ = any_origin_added;
            } else {
                // No positional argument info (`arg_uses` empty), so
                // per-param attribution is impossible.  Union all
                // propagating-arg taint; the aggregate sanitizer is
                // applied below.  This is the only path that may
                // over-strip, and only when positions are unknown.
                let (prop_caps, prop_origins) =
                    collect_args_taint(args, receiver, state, effective_params);
                return_bits |= prop_caps;
                for orig in &prop_origins {
                    push_origin_bounded(&mut return_origins, *orig);
                }
            }
        }

        // Summary sanitizer: apply the aggregate only when per-param
        // path narrowing above did not already strip per-argument.
        if !aggregate_sanitizer_applied {
            return_bits &= !resolved.sanitizer_caps;
        }

        // Behaviour-based open-redirect confiner (CVE-2026-42259):
        // when the callee normalises its input and rejects
        // protocol-relative (`//`) and `scheme:` URLs before
        // returning the confined value, its return is provably
        // same-origin — strip OPEN_REDIRECT so redirecting to the
        // result no longer fires.  Sound because the recogniser
        // requires backslash normalisation + `//`-prefix rejection +
        // scheme rejection (see `detect_open_redirect_normalizer`);
        // the weak `!url.includes("//")` form is not recognised.
        // (Applied at the universal result-commit point below so it
        // runs regardless of which resolution path handled the call.)

        // Validated-flow propagation through callee summaries.
        //
        // When the callee's body validates a parameter on every
        // return path (regex allowlist, type check, validation
        // call, etc. — see
        // [`crate::summary::ssa_summary::SsaFuncSummary::validated_params_to_return`]),
        // a normal-returning call site is the validating arm by
        // construction: control could not reach the post-call
        // instruction unless the helper's predicate(s) accepted
        // the argument.  Mark each tainted argument's `var_name`
        // and the call's result `var_name` in the caller's
        // `validated_must` / `validated_may` sets so subsequent
        // sinks observe `all_validated = true`, the same way an
        // inline `if (!regex.test(x)) throw` validates the
        // surviving branch.  Closes the helper-validator
        // propagation gap surfaced by CVE-2026-25544 (Payload
        // `sanitizeValue` SQLi).
    }

    // Type-qualified receiver resolution: when normal callee resolution
    // failed and explicit labels are absent, try constructing a type-qualified
    // callee name from the receiver's inferred type (e.g., client.send →
    // HttpClient.send when client is typed as HttpClient).
    if !local_java_map_call && !resolved_callee && info.taint.labels.is_empty() {
        let declared = info.call.receiver_decl_type.as_ref();
        if (receiver.is_some() && (transfer.type_facts.is_some() || state.path_env.is_some()))
            || declared.is_some()
        {
            let tq_labels = resolve_type_qualified_labels(
                callee,
                *receiver,
                transfer.type_facts,
                state.path_env.as_deref(),
                declared,
                transfer.lang,
                transfer.extra_labels,
                Some(ssa),
            );
            // A callee whose own text already matches a Source rule but
            // reached here without the label had it withdrawn at CFG
            // construction (a process-output `readLine`, an excluded
            // callee).  The qualified form (`FileHandle.readLine`)
            // matches the same bare rule and would bring it back.
            let plain_text_is_source = tq_labels.iter().any(|l| matches!(l, DataLabel::Source(_)))
                && crate::labels::classify_all(
                    transfer.lang.as_str(),
                    callee,
                    transfer.extra_labels,
                )
                .iter()
                .any(|l| matches!(l, DataLabel::Source(_)));
            for lbl in &tq_labels {
                match lbl {
                    // A typed client's request for a path on the page's own
                    // origin returns the program's own data.
                    DataLabel::Source(bits)
                        if *bits == Cap::REMOTE_CONTENT && info.call.same_origin_http_instance => {}
                    DataLabel::Source(bits) if !has_source_label && !plain_text_is_source => {
                        return_bits |= *bits;
                        let source_kind = crate::labels::infer_source_kind(*bits, callee);
                        let origin = TaintOrigin {
                            node: inst.cfg_node,
                            source_kind,
                            source_span: None,
                        };
                        if !return_origins.iter().any(|o| o.node == inst.cfg_node) {
                            return_origins.push(origin);
                        }
                        // A typed read that fills a buffer argument
                        // (`file.read_to_end(&mut buf)`): the buffer
                        // carries the bytes, as for a direct Source.
                        // The call may end in `.unwrap()` / `?`, so the
                        // read's own name is found past those.
                        if transfer.lang == Lang::Rust
                            && let Some(positions) =
                                method_candidates_from_chain(callee, transfer.lang)
                                    .iter()
                                    .find_map(|m| {
                                        crate::labels::output_param_source_positions(
                                            transfer.lang.as_str(),
                                            m,
                                        )
                                    })
                        {
                            for &pos in positions {
                                for &arg_v in args.get(pos).into_iter().flatten() {
                                    state.set(
                                        arg_v,
                                        VarTaint {
                                            caps: *bits,
                                            origins: return_origins.clone(),
                                            uses_summary: false,
                                        },
                                    );
                                    forget_abstract_value(state, arg_v);
                                }
                            }
                        }
                    }
                    DataLabel::Sanitizer(bits) => {
                        sanitizer_bits |= *bits;
                    }
                    DataLabel::Sink(_) => {
                        // Sink detection is handled separately in
                        // collect_block_events via resolve_sink_caps_typed
                    }
                    _ => {}
                }
            }
        }
    }

    // Apply explicit sanitizer labels.  When a callee summary has
    // already resolved the call, `return_bits` reflects the summary's
    // precise propagation + sanitization; re-unioning `use_caps` here
    // would restore taint the summary already stripped and clobber
    // any cross-procedural sanitization (e.g. an interprocedural
    // path-traversal sanitizer whose caller also carries a label-only
    // sanitizer matching on callee name).  Only collect `use_caps`
    // when no summary applied, that is the original pure-label
    // sanitizer-wrapper code path.
    if !sanitizer_bits.is_empty() {
        if !resolved_callee {
            let (use_caps, use_origins) = collect_args_taint(args, receiver, state, &[]);
            return_bits |= use_caps;
            for orig in &use_origins {
                push_origin_bounded(&mut return_origins, *orig);
            }
        }
        return_bits &= !sanitizer_bits;

        // A builder chain that holds an escaper
        // (`sb.append(n).append(escapeHtml4(x))`) is one node whose
        // callee label is the sanitizer.  The escaper clears the
        // node's return value, not the other operands appended to
        // the builder, so the append is still stored, each operand
        // narrowed by the calls that wrap it.
        if transfer.lang == Lang::Java {
            for c in [Some(callee), info.call.outer_callee.as_deref()]
                .into_iter()
                .flatten()
            {
                if java_builder_store_op(info, args, receiver, transfer, c, state).is_some() {
                    #[cfg(feature = "dynamic")]
                    try_container_propagation(inst, info, args, receiver, state, transfer, c, ssa);

                    #[cfg(not(feature = "dynamic"))]
                    try_container_propagation(
                        inst, info, args, receiver, state, transfer, c, ssa, None,
                    );

                    break;
                }
            }
        }

        // UNAUTHORIZED_ID models a caller-supplied id that must
        // clear an ownership/membership guard. Sanitizers for
        // this cap don't pass inputs through a return value ,
        // the ownership proof is the side effect. Strip the bit
        // from each argument's SSA value so downstream uses see
        // it cleared. Isolated to UNAUTHORIZED_ID; other caps
        // keep return-only sanitizer semantics.
        if sanitizer_bits.contains(Cap::UNAUTHORIZED_ID) {
            strip_cap_from_call_args(args, receiver, state, Cap::UNAUTHORIZED_ID);
        }
    } else if !resolved_callee {
        #[cfg(feature = "dynamic")]
        // Container operation propagation (push/pop/get/set/etc.)
        // Try the primary callee first, then fall back to outer_callee
        // (set when find_classifiable_inner_call overrides the callee,
        // e.g. `parts.add(req.getParameter("input"))`, callee is
        // "req.getParameter" but outer_callee is "parts.add").
        let mut container_handled =
            try_container_propagation(inst, info, args, receiver, state, transfer, callee, ssa);

        #[cfg(feature = "dynamic")]
        if !container_handled {
            if let Some(ref oc) = info.call.outer_callee {
                container_handled =
                    try_container_propagation(inst, info, args, receiver, state, transfer, oc, ssa);
            }
        }

        #[cfg(feature = "dynamic")]
        if container_handled {
            // When this call node is also a Source (e.g. items.push(req.query.item)
            // where req.query.item triggers a Source label on the call), merge
            // the source taint into the container receiver too.
            if !return_bits.is_empty() {
                let recv_callee = info.call.outer_callee.as_deref().unwrap_or(callee);
                if let Some(container_val) =
                    find_container_receiver(recv_callee, receiver, args, ssa, transfer.lang)
                {
                    // Also store into heap objects when available.  A proven
                    // Rust element slot comes from a literal key or position,
                    // so the source is in the stored value.
                    if let Some(pts) = lookup_pts(transfer, container_val) {
                        state.heap.store_set(
                            &pts,
                            rust_proven_slot(transfer, inst.value).unwrap_or(HeapSlot::Elements),
                            return_bits,
                            &return_origins,
                        );
                    }
                    merge_taint_into(state, container_val, return_bits, &return_origins);
                }
            }
            // Fall through to write return_bits to inst.value if non-empty
            if return_bits.is_empty() {
                // Container ELEM read counterpart fires for
                // container_handled calls with no source label
                // (e.g. `cmd := arr.shift()`) whose taint comes
                // from the cell rather than an inline source.
                apply_container_elem_read_w4(inst, ssa, transfer, state);
                apply_container_read_receiver_validation(inst, ssa, transfer, state);
                if let Some(sib) = &sibling
                    && !sib.caps.is_empty()
                {
                    merge_taint_into(state, inst.value, sib.caps, &sib.origins);
                }
                return ControlFlow::Break(());
            }
        } else {
            // Curl special case: propagate URL taint to handle
            if try_curl_url_propagation(inst, info, args, state) {
                if let Some(sib) = &sibling
                    && !sib.caps.is_empty()
                {
                    merge_taint_into(state, inst.value, sib.caps, &sib.origins);
                }
                return ControlFlow::Break(());
            }

            // Arg-to-arg propagation for known C/C++ functions (e.g.,
            // inet_pton). When an input arg is tainted, propagate to
            // all SSA values in the output arg positions.
            if let Some(prop) = crate::labels::arg_propagation(transfer.lang.as_str(), callee) {
                let mut input_caps = Cap::empty();
                let mut input_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
                let sizes = propagation_size_args(info, callee, prop);
                for &from_pos in prop.from_args {
                    if sizes.contains(&from_pos) {
                        continue;
                    }
                    if let Some(arg_group) = args.get(from_pos) {
                        for &v in arg_group {
                            if let Some(taint) = state.get(v) {
                                input_caps |= taint.caps;
                                for orig in &taint.origins {
                                    push_origin_bounded(&mut input_origins, *orig);
                                }
                            }
                        }
                    }
                }
                if !input_caps.is_empty() {
                    for &to_pos in prop.to_args {
                        if let Some(arg_group) = args.get(to_pos) {
                            for &arg_v in arg_group {
                                state.set(
                                    arg_v,
                                    VarTaint {
                                        caps: input_caps,
                                        origins: input_origins.clone(),
                                        uses_summary: false,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            clear_replaced_destination(transfer.lang, info, callee, args, state);

            // No labels and no summary, default propagation (gen/kill).
            // A SQL query call that declares its payload positions
            // (the query text) returns rows, not the text: values
            // bound through the other positions do not flow into the
            // result, only the receiver and the query text do.
            let (use_caps, use_origins) = match sql_query_payload_positions(info) {
                Some(payload) => {
                    let (mut caps, mut origins) = match sql_query_text_field_names(info) {
                        // Config-object form
                        // (`pool.query({ text, values })`): only the
                        // SQL text fields of the object are the
                        // query, `values` is bound.
                        Some(names) => collect_named_args_taint(args, state, ssa, &payload, &names),
                        None => collect_args_taint(args, &None, state, &payload),
                    };
                    if let Some(taint) = receiver.as_ref().and_then(|rv| state.get(*rv)) {
                        caps |= taint.caps;
                        for orig in &taint.origins {
                            push_origin_bounded(&mut origins, *orig);
                        }
                    }
                    (caps, origins)
                }
                None if own_response_source => response_destination_taint(info, args, state, ssa),
                None => collect_args_taint(args, receiver, state, &[]),
            };
            if return_bits.is_empty() {
                return_bits = use_caps;
                return_origins = use_origins;
            } else if fresh_source_applied && own_response_source {
                // An attacker-selected endpoint controls the returned bytes. A
                // configured endpoint only contributes the fetched-body source.
                if use_caps.contains(Cap::HTML_ESCAPE) {
                    return_bits = use_caps;
                    return_origins = use_origins;
                    fresh_source_applied = false;
                }
            } else if fresh_source_applied
                && node_source_bits.difference(Cap::OPERATOR_CONFIG).is_empty()
                && crate::utils::analysis_options::env_reads_are_operator_input()
            {
                // An operator-config environment read stands for the read
                // alone, not for the rest of the statement (see
                // `prepend_operand_taint`).
                prepend_operand_taint(&mut return_bits, &mut return_origins, use_caps, use_origins);
            }

            // Validated-flow propagation through unresolved external
            // calls.  When every tainted argument's symbol is already
            // in `validated_must` at the call site, the call result
            // is derived solely from validated values, so its symbol
            // inherits the same `validated_must` / `validated_may`
            // status.  Without this, helper-validated taint that
            // crosses an external boundary (`db.execute(sanitisedSql)`,
            // `fetch(safeUrl)`, …) re-emerges as unvalidated taint at
            // the next sink (`res.json(result)`), reproducing the
            // residual finding in the patched fixture for
            // CVE-2026-25544 even though the SQL injection itself is
            // suppressed.
            if !return_bits.is_empty() && !fresh_source_applied {
                let mut all_args_validated = true;
                let mut any_tainted_arg = false;
                let check_value = |v: SsaValue, state: &SsaTaintState| -> Option<bool> {
                    // Returns Some(true) if validated_must, Some(false)
                    // if tainted-but-not-validated, None if not tainted.
                    let taint = state.get(v)?;
                    if taint.caps.is_empty() {
                        return None;
                    }
                    let name = ssa
                        .value_defs
                        .get(v.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())?;
                    let sym = transfer.interner.get(name)?;
                    Some(state.validated_must.contains(sym))
                };
                for arg_group in args {
                    for &v in arg_group {
                        if let Some(is_validated) = check_value(v, state) {
                            any_tainted_arg = true;
                            if !is_validated {
                                all_args_validated = false;
                                break;
                            }
                        }
                    }
                    if !all_args_validated {
                        break;
                    }
                }
                if all_args_validated {
                    if let Some(rv) = receiver {
                        if let Some(is_validated) = check_value(*rv, state) {
                            any_tainted_arg = true;
                            if !is_validated {
                                all_args_validated = false;
                            }
                        }
                    }
                }
                if any_tainted_arg && all_args_validated {
                    if let Some(name) = ssa
                        .value_defs
                        .get(inst.value.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())
                    {
                        if let Some(sym) = transfer.interner.get(name) {
                            state.validated_must.insert(sym);
                            state.validated_may.insert(sym);
                        }
                    }
                }
            }
        }

        #[cfg(not(feature = "dynamic"))]
        // Container operation propagation (push/pop/get/set/etc.)
        // Try the primary callee first, then fall back to outer_callee
        // (set when find_classifiable_inner_call overrides the callee,
        // e.g. `parts.add(req.getParameter("input"))`, callee is
        // "req.getParameter" but outer_callee is "parts.add").
        let inline_source = (!return_bits.is_empty()).then_some((return_bits, &return_origins));

        #[cfg(not(feature = "dynamic"))]
        let mut container_handled = try_container_propagation(
            inst,
            info,
            args,
            receiver,
            state,
            transfer,
            callee,
            ssa,
            inline_source,
        );

        #[cfg(not(feature = "dynamic"))]
        if !container_handled {
            if let Some(ref oc) = info.call.outer_callee {
                container_handled = try_container_propagation(
                    inst,
                    info,
                    args,
                    receiver,
                    state,
                    transfer,
                    oc,
                    ssa,
                    inline_source,
                );
            }
        }

        #[cfg(not(feature = "dynamic"))]
        if container_handled {
            // Fall through to write return_bits to inst.value if non-empty
            if return_bits.is_empty() {
                // Container ELEM read counterpart fires for
                // container_handled calls with no source label
                // (e.g. `cmd := arr.shift()`) whose taint comes
                // from the cell rather than an inline source.
                apply_container_elem_read_w4(inst, ssa, transfer, state);
                apply_container_read_receiver_validation(inst, ssa, transfer, state);
                if let Some(sib) = &sibling
                    && !sib.caps.is_empty()
                {
                    merge_taint_into(state, inst.value, sib.caps, &sib.origins);
                }
                return ControlFlow::Break(());
            }
        } else {
            // Curl special case: propagate URL taint to handle
            if try_curl_url_propagation(inst, info, args, state) {
                if let Some(sib) = &sibling
                    && !sib.caps.is_empty()
                {
                    merge_taint_into(state, inst.value, sib.caps, &sib.origins);
                }
                return ControlFlow::Break(());
            }

            // Arg-to-arg propagation for known C/C++ functions (e.g.,
            // inet_pton). When an input arg is tainted, propagate to
            // all SSA values in the output arg positions.
            if let Some(prop) = crate::labels::arg_propagation(transfer.lang.as_str(), callee) {
                let mut input_caps = Cap::empty();
                let mut input_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
                // A call nested in an input argument
                // (`curl_easy_escape(c, q, 0)`) applies its own
                // sanitizer or summary to the operands it wraps.
                let nested = operands::NestedOperands::new(info, transfer);
                let sizes = propagation_size_args(info, callee, prop);
                for &from_pos in prop.from_args {
                    if sizes.contains(&from_pos) {
                        continue;
                    }
                    if let Some(arg_group) = args.get(from_pos) {
                        for &v in arg_group {
                            if let Some(taint) = state.get(v) {
                                let caps = nested
                                    .as_ref()
                                    .and_then(|ops| ops.value_caps(v, taint.caps, ssa, state))
                                    .unwrap_or(taint.caps);
                                if caps.is_empty() {
                                    continue;
                                }
                                input_caps |= caps;
                                for orig in &taint.origins {
                                    push_origin_bounded(&mut input_origins, *orig);
                                }
                            }
                        }
                    }
                }
                if !input_caps.is_empty() {
                    for &to_pos in prop.to_args {
                        if let Some(arg_group) = args.get(to_pos) {
                            for &arg_v in arg_group {
                                state.set(
                                    arg_v,
                                    VarTaint {
                                        caps: input_caps,
                                        origins: input_origins.clone(),
                                        uses_summary: false,
                                    },
                                );
                            }
                        }
                    }
                }
            }
            clear_replaced_destination(transfer.lang, info, callee, args, state);

            // No labels and no summary, default propagation (gen/kill).
            // A SQL query call that declares its payload positions
            // (the query text) returns rows, not the text: values
            // bound through the other positions do not flow into the
            // result, only the receiver and the query text do.
            let (use_caps, use_origins) = match sql_query_payload_positions(info) {
                Some(payload) => {
                    let (mut caps, mut origins) = match sql_query_text_field_names(info) {
                        // Config-object form
                        // (`pool.query({ text, values })`): only the
                        // SQL text fields of the object are the
                        // query, `values` is bound.
                        Some(names) => collect_named_args_taint(args, state, ssa, &payload, &names),
                        None => collect_args_taint(args, &None, state, &payload),
                    };
                    if let Some(taint) = receiver.as_ref().and_then(|rv| state.get(*rv)) {
                        caps |= taint.caps;
                        for orig in &taint.origins {
                            push_origin_bounded(&mut origins, *orig);
                        }
                    }
                    (caps, origins)
                }
                None if own_response_source => response_destination_taint(info, args, state, ssa),
                None => collect_args_taint(args, receiver, state, &[]),
            };
            if return_bits.is_empty() {
                return_bits = use_caps;
                return_origins = use_origins;
            } else if fresh_source_applied && own_response_source {
                // An attacker-selected endpoint controls the returned bytes. A
                // configured endpoint only contributes the fetched-body source.
                if use_caps.contains(Cap::HTML_ESCAPE) {
                    return_bits = use_caps;
                    return_origins = use_origins;
                    fresh_source_applied = false;
                }
            } else if fresh_source_applied
                && node_source_bits.difference(Cap::OPERATOR_CONFIG).is_empty()
            {
                // An operator-config environment read stands for the
                // read alone, not for the rest of the statement:
                // `Paths.get(System.getenv("DIR"), name)` and
                // `ENV["DIR"] + "/" + name` still carry whatever
                // `name` carries.  The CFG builder keeps that label
                // only when no variable in the statement is spelled
                // like the read's own path (`cfg::env_reads`), so the
                // other operands are data.  Their origins go first,
                // so the flow is reported from the attacker source.
                prepend_operand_taint(&mut return_bits, &mut return_origins, use_caps, use_origins);
            } else if fresh_source_applied && !use_caps.difference(return_bits).is_empty() {
                // A source that covers only some caps (the output of
                // a child process is a source for SHELL_ESCAPE only)
                // adds to what the arguments carry instead of
                // replacing it: `execSync('whois ' + domain)` still
                // returns text derived from `domain`.  When the
                // arguments already carry every cap of the source,
                // the result is the argument taint and keeps its
                // origins and validation.  A source that covers
                // every cap the arguments carry is unchanged.
                if use_caps.contains(node_source_bits) {
                    return_bits = use_caps;
                    return_origins = use_origins;
                    fresh_source_applied = false;
                } else {
                    return_bits |= use_caps;
                    for orig in &use_origins {
                        push_origin_bounded(&mut return_origins, *orig);
                    }
                }
            }

            // Validated-flow propagation through unresolved external
            // calls.  When every tainted argument's symbol is already
            // in `validated_must` at the call site, the call result
            // is derived solely from validated values, so its symbol
            // inherits the same `validated_must` / `validated_may`
            // status.  Without this, helper-validated taint that
            // crosses an external boundary (`db.execute(sanitisedSql)`,
            // `fetch(safeUrl)`, …) re-emerges as unvalidated taint at
            // the next sink (`res.json(result)`), reproducing the
            // residual finding in the patched fixture for
            // CVE-2026-25544 even though the SQL injection itself is
            // suppressed.
            if !return_bits.is_empty() && !fresh_source_applied {
                let mut all_args_validated = true;
                let mut any_tainted_arg = false;
                let check_value = |v: SsaValue, state: &SsaTaintState| -> Option<bool> {
                    // Returns Some(true) if validated_must, Some(false)
                    // if tainted-but-not-validated, None if not tainted.
                    let taint = state.get(v)?;
                    if taint.caps.is_empty() {
                        return None;
                    }
                    let name = ssa
                        .value_defs
                        .get(v.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())?;
                    let sym = transfer.interner.get(name)?;
                    Some(state.validated_must.contains(sym))
                };
                for arg_group in args {
                    for &v in arg_group {
                        if let Some(is_validated) = check_value(v, state) {
                            any_tainted_arg = true;
                            if !is_validated {
                                all_args_validated = false;
                                break;
                            }
                        }
                    }
                    if !all_args_validated {
                        break;
                    }
                }
                if all_args_validated {
                    if let Some(rv) = receiver {
                        if let Some(is_validated) = check_value(*rv, state) {
                            any_tainted_arg = true;
                            if !is_validated {
                                all_args_validated = false;
                            }
                        }
                    }
                }
                if any_tainted_arg && all_args_validated {
                    if let Some(name) = ssa
                        .value_defs
                        .get(inst.value.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())
                    {
                        if let Some(sym) = transfer.interner.get(name) {
                            state.validated_must.insert(sym);
                            state.validated_may.insert(sym);
                        }
                    }
                }
            }
        }
    }

    // Receiver-side validator strip.  Some method-call validators
    // raise on failure rather than transforming a return value,
    // so the canonical `Sanitizer` mechanism (which clears the
    // return) is the wrong shape.  After the call returns, the
    // *receiver* (and any args carrying the same equivalence
    // class) is proven to satisfy the validated property.  Strip
    // the registered cap from receiver+args here so that
    // `path.relative_to(base)` clears `Cap::FILE_IO` from
    // `path` for downstream uses.  Motivated by CVE-2024-23334
    // (aiohttp StaticResource symlink-bypass): the patched code
    // calls `filepath.relative_to(self._directory)` inside a
    // try/except and serves `filepath` afterwards.
    if let Some(cap) = crate::labels::lookup_receiver_validator(transfer.lang.as_str(), callee) {
        strip_cap_from_call_args(args, receiver, state, cap);
    }

    // Alias-aware sanitization: propagate through must-aliased field paths
    if !sanitizer_bits.is_empty() {
        if let Some(aliases) = transfer.base_aliases {
            if !aliases.is_empty() {
                propagate_sanitization_to_aliases(
                    inst,
                    state,
                    sanitizer_bits,
                    aliases,
                    ssa,
                    transfer.lang,
                );
            }
        }
    }

    // Inter-procedural container identity propagation:
    // If callee returns the same container it received, propagate
    // the caller's points-to set for that argument to the call result.
    // Uses precise positional matching: param indices correspond to
    // call-site argument positions (ensured by lower_to_ssa_with_params).
    if !resolved_container_to_return.is_empty() {
        if let Some(dyn_ref) = transfer.dynamic_pts {
            let mut container_pts_list: SmallVec<[PointsToSet; 2]> = SmallVec::new();
            for &param_idx in &resolved_container_to_return {
                if let Some(arg_group) = args.get(param_idx) {
                    for &arg_v in arg_group {
                        if let Some(pts) = lookup_pts(transfer, arg_v) {
                            container_pts_list.push(pts);
                        }
                    }
                }
            }
            if !container_pts_list.is_empty() {
                let mut dyn_pts = dyn_ref.borrow_mut();
                for pts in &container_pts_list {
                    match dyn_pts.get(&inst.value) {
                        Some(existing) => {
                            let merged = existing.union(pts);
                            dyn_pts.insert(inst.value, merged);
                        }
                        None => {
                            dyn_pts.insert(inst.value, pts.clone());
                        }
                    }
                }
            }
        }
    }

    // Inter-procedural container store propagation:
    // If callee stores src_param taint into container_param's container,
    // use precise positional matching: param indices correspond to
    // call-site argument positions (ensured by lower_to_ssa_with_params).
    if !resolved_container_store.is_empty() {
        for &(src_param, container_param) in &resolved_container_store {
            // Collect container pts at the specific arg position
            let mut container_pts: SmallVec<[PointsToSet; 2]> = SmallVec::new();
            if let Some(arg_group) = args.get(container_param) {
                for &v in arg_group {
                    if let Some(pts) = lookup_pts(transfer, v) {
                        container_pts.push(pts);
                    }
                }
            }
            if container_pts.is_empty() {
                continue;
            }
            // Collect source taint at the specific arg position
            let mut src_caps = Cap::empty();
            let mut src_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
            if let Some(arg_group) = args.get(src_param) {
                for &v in arg_group {
                    if let Some(taint) = state.get(v) {
                        src_caps |= taint.caps;
                        for orig in &taint.origins {
                            push_origin_bounded(&mut src_origins, *orig);
                        }
                    }
                }
            }
            // When the primary callee is a Source (e.g. req.query.input
            // overrode storeInto as the callee), the source taint is
            // produced as the call's return, not yet in args. Use
            // return_bits as the source taint for the container store.
            if src_caps.is_empty() && !return_bits.is_empty() {
                src_caps = return_bits;
                src_origins = return_origins.clone();
            }
            // Store source taint into container's heap objects
            if !src_caps.is_empty() {
                for pts in &container_pts {
                    state
                        .heap
                        .store_set(pts, HeapSlot::Elements, src_caps, &src_origins);
                }
            }
        }
    }

    // Parameter-granularity points-to summary application.
    //
    // Extends the container-store channel above (which catches
    // `arr.push(v)` / `map.set(k, v)`) to direct field writes like
    // `obj.x = val` that `classify_container_op` does not recognise.
    // The callee's `PointsToSummary` records May-alias edges between
    // parameter positions and the return; at the call site we replay
    // each edge against the caller's taint state.
    //
    //   * `Param(src) → Param(dst)`, union caller-arg[src]'s taint
    //     into caller-arg[dst]'s heap slot.  Sound because the
    //     callee *may* have stored data derived from arg[src] into
    //     an alias of arg[dst]; the caller must assume any later
    //     read from arg[dst] could surface that taint.
    //   * `Param(src) → Return`, union caller-arg[src]'s points-to
    //     set into the call's return value, giving the result the
    //     same heap identity as its input argument.  Overlaps with
    //     `param_container_to_return`; both channels are idempotent
    //     so re-propagation is safe.
    //
    // Fresh-container factory synthesis: when the callee's
    // `PointsToSummary` marks a return path as a fresh allocation
    // (container literal or known constructor not tracing to any
    // parameter), synthesise a `HeapObjectId` keyed on the call's
    // SSA value and seed it into `dynamic_pts`.  This closes the
    // factory-pattern cross-file gap, `const bag = makeBag()`
    // gives `bag` a stable heap identity so subsequent
    // `fillBag(bag, …)` / `bag[0]` operations have a heap cell
    // to store into or read from.
    //
    // Strictly additive: the existing `Param(i) → Return` edge
    // handling below joins the caller's argument pts when the
    // function also returns a parameter on some path, so a mixed
    // factory (`if (x) return []; else return arg`) carries both
    // the synthetic fresh cell and the aliased argument cells.
    if resolved_points_to.returns_fresh_alloc
        && let Some(dyn_ref) = transfer.dynamic_pts
    {
        let fresh = PointsToSet::singleton(HeapObjectId(inst.value));
        let mut dyn_pts = dyn_ref.borrow_mut();
        match dyn_pts.get(&inst.value) {
            Some(existing) => {
                let merged = existing.union(&fresh);
                dyn_pts.insert(inst.value, merged);
            }
            None => {
                dyn_pts.insert(inst.value, fresh);
            }
        }
    }

    // Overflow (the callee's alias graph exceeded
    // `MAX_ALIAS_EDGES`): conservatively treat *every* parameter
    // as aliasing every other parameter and the return.
    if resolved_points_to.overflow || !resolved_points_to.edges.is_empty() {
        use crate::summary::points_to::AliasPosition;

        // Effective edge set: when overflow is signalled, synthesise
        // the conservative all-pairs graph instead of reading the
        // possibly-truncated edge vector.
        type ParamToParamEdges = SmallVec<[(usize, usize); 8]>;
        type ParamToReturnEdges = SmallVec<[usize; 4]>;
        let (param_to_param_edges, param_to_return_edges): (ParamToParamEdges, ParamToReturnEdges) =
            if resolved_points_to.overflow {
                let n = args.len();
                let mut p2p: SmallVec<[(usize, usize); 8]> = SmallVec::new();
                let mut p2r: SmallVec<[usize; 4]> = SmallVec::new();
                for i in 0..n {
                    p2r.push(i);
                    for j in 0..n {
                        if i != j {
                            p2p.push((i, j));
                        }
                    }
                }
                (p2p, p2r)
            } else {
                let mut p2p: SmallVec<[(usize, usize); 8]> = SmallVec::new();
                let mut p2r: SmallVec<[usize; 4]> = SmallVec::new();
                for edge in &resolved_points_to.edges {
                    match (edge.source, edge.target) {
                        (AliasPosition::Param(s), AliasPosition::Param(t)) => {
                            p2p.push((s as usize, t as usize));
                        }
                        (AliasPosition::Param(s), AliasPosition::Return) => {
                            p2r.push(s as usize);
                        }
                        // Return → Param / Return → Return are not emitted
                        // by the points-to analysis; ignore defensively.
                        _ => {}
                    }
                }
                (p2p, p2r)
            };

        // Apply Param → Param edges: caller-arg[src] taint into
        // caller-arg[dst]'s heap objects *and* directly onto the
        // destination SSA value.  Store-into-heap handles later
        // container-style reads from `dst`'s pts set; the direct
        // taint ensures field reads expressed as `Assign uses=[dst]`
        // (the common case when the caller's heap analysis did
        // not register an allocation site for `dst`) still surface
        // the aliased taint.
        //
        // The loop must borrow `state` mutably (for the heap
        // store and the direct taint merge), so it is written
        // inline instead of split across helper closures.
        for (src, dst) in &param_to_param_edges {
            // Collect src arg taint.
            let mut src_caps = Cap::empty();
            let mut src_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
            if let Some(arg_vals) = args.get(*src) {
                for &v in arg_vals {
                    if let Some(taint) = state.get(v) {
                        src_caps |= taint.caps;
                        for orig in &taint.origins {
                            push_origin_bounded(&mut src_origins, *orig);
                        }
                    }
                }
            }
            if src_caps.is_empty() {
                continue;
            }
            // Collect dst arg points-to for heap-level
            // propagation (cloned out so the mutable
            // `state.heap` borrow below is independent of the
            // immutable PTS lookup).
            let mut dst_pts: SmallVec<[PointsToSet; 2]> = SmallVec::new();
            let mut dst_ssa_vals: SmallVec<[SsaValue; 2]> = SmallVec::new();
            if let Some(arg_vals) = args.get(*dst) {
                for &v in arg_vals {
                    dst_ssa_vals.push(v);
                    if let Some(pts) = lookup_pts(transfer, v) {
                        dst_pts.push(pts);
                    }
                }
            }
            for pts in &dst_pts {
                state
                    .heap
                    .store_set(pts, HeapSlot::Elements, src_caps, &src_origins);
            }
            // Direct-taint the dst SSA value(s).  Required when
            // the caller's heap analysis has no allocation site
            // for `dst` (common for plain class constructors in
            // Python / JS / Java without fine-grained
            // points-to).  Without this, later reads expressed
            // as Assigns over `dst` would see no taint.
            for dv in &dst_ssa_vals {
                merge_taint_into(state, *dv, src_caps, &src_origins);
            }
        }

        // Apply Param → Return edges: the call result inherits the
        // source argument's points-to set.  Re-runs the same
        // channel `resolved_container_to_return` drives a few
        // lines above, safe (idempotent union), and catches
        // cases where the callee returned a param through a
        // non-identity chain (e.g. `return Box::new(x)`).
        if !param_to_return_edges.is_empty()
            && let Some(dyn_ref) = transfer.dynamic_pts
        {
            for src in &param_to_return_edges {
                let mut src_pts: SmallVec<[PointsToSet; 2]> = SmallVec::new();
                if let Some(arg_vals) = args.get(*src) {
                    for &v in arg_vals {
                        if let Some(pts) = lookup_pts(transfer, v) {
                            src_pts.push(pts);
                        }
                    }
                }
                if src_pts.is_empty() {
                    continue;
                }
                let mut dyn_pts = dyn_ref.borrow_mut();
                for pts in &src_pts {
                    match dyn_pts.get(&inst.value) {
                        Some(existing) => {
                            let merged = existing.union(pts);
                            dyn_pts.insert(inst.value, merged);
                        }
                        None => {
                            dyn_pts.insert(inst.value, pts.clone());
                        }
                    }
                }
            }
        }
    }

    // Alias-aware taint propagation: when a.field becomes tainted and
    // a/b are base aliases, b.field should also be tainted.
    if !return_bits.is_empty() {
        if let Some(aliases) = transfer.base_aliases {
            if !aliases.is_empty() {
                propagate_taint_to_aliases(
                    inst,
                    state,
                    return_bits,
                    &return_origins,
                    aliases,
                    ssa,
                    transfer.lang,
                );
            }
        }
    }

    // Outer-callee taint suppression: when find_classifiable_inner_call
    // overrode the callee (e.g. transform(req.query.data) → callee becomes
    // "req.query.data" Source, outer_callee="transform"), the Source label
    // produces return_bits. Check if the wrapper function blocks taint:
    // if its SSA summary shows no propagation, no source_caps, and no
    // container identity return, the return value is independent of its
    // arguments, clear return_bits.  Additionally apply the wrapper's
    // sanitizer caps (StripBits transforms) so a sanitising wrapper
    // like `validate(<source>)` clears the relevant cap bits even
    // when the wrapper still propagates other taint.
    if !return_bits.is_empty() && has_source_label {
        if let Some(ref oc) = info.call.outer_callee {
            if let Some(ref oc_sum) = resolve_callee_hinted(
                transfer,
                oc,
                caller_func,
                info.call.call_ordinal,
                arity_hint,
            ) {
                if !oc_sum.propagates_taint && oc_sum.source_caps.is_empty() {
                    // Outer callee blocks taint: no param→return flow,
                    // no internal sources reaching return.
                    return_bits = Cap::empty();
                    return_origins.clear();
                } else if !oc_sum.sanitizer_caps.is_empty() {
                    // The aggregate strip would let a wrapper that
                    // escapes one parameter clean a source passed in
                    // another (`card(req.query.t, req.query.b)`).
                    // When the inline sources are bound to argument
                    // positions, each keeps what its own parameter
                    // lets through.
                    let src_positions: SmallVec<[usize; 2]> = info
                        .call
                        .arg_uses
                        .iter()
                        .enumerate()
                        .filter(|(_, g)| g.iter().any(|u| u.starts_with("__nyx_src_")))
                        .map(|(i, _)| i)
                        .collect();
                    if src_positions.is_empty() {
                        return_bits &= !oc_sum.sanitizer_caps;
                    } else {
                        let bits = return_bits;
                        return_bits = Cap::empty();
                        for p in src_positions {
                            if oc_sum.propagating_params.is_empty()
                                || oc_sum.propagating_params.contains(&p)
                            {
                                return_bits |= bits & !effective_param_sanitizer(oc_sum, p, state);
                            }
                        }
                    }
                    if return_bits.is_empty() {
                        return_origins.clear();
                    }
                }
            }
        }
    }

    // Chain-wrapper sanitizer suppression: when the chain shape
    // `outer(... wrapper(<source>) ...)` puts a sanitising wrapper
    // function between the inner Source and the outer call,
    // mark the call result's symbol as validated so any
    // downstream sink event over the same value fires with
    // `all_validated = true`, suppressing the taint finding and
    // (via [`record_path_safe_suppressed_span`]) the
    // `state-unauthed-access` finding on the same span.
    // `chain_wrapper_sanitizer_caps` is computed up-front above
    // so the container-element-write hook can also consult it.
    if has_source_label && !chain_wrapper_sanitizer_caps.is_empty() {
        if let Some(name) = ssa
            .value_defs
            .get(inst.value.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
        {
            if let Some(sym) = transfer.interner.get(name) {
                state.validated_must.insert(sym);
                state.validated_may.insert(sym);
            }
        }
    }

    // JS/TS array-method validator-callback narrowing.  When a
    // call shape matches `<arr>.filter(<recognised-validator>)`
    // (or `find` / `findLast`), strip the caps that flowed into
    // `return_bits` from the receiver — the result holds only
    // elements the validator approved.  Strict-additive: the
    // helper is a no-op when the callback name does not match
    // the BooleanTrueIsValid bucket, leaving the default
    // propagation result unchanged.  See
    // [`try_array_method_validator_callback_narrowing`] for the
    // motivating CVE pair.
    try_array_method_validator_callback_narrowing(
        inst,
        info,
        callee,
        args,
        &mut return_bits,
        &mut return_origins,
        state,
        transfer,
        ssa,
    );

    // Constructor cap narrowing: a `new X(...)` call returns an object
    // instance, not a string. Caps that name a string-shaped sink
    // pattern (path argument, format string, URL component, JSON
    // input) cannot fire on a wrapper object, so they must not
    // survive the construction. Without this narrowing, a tainted
    // argument to `new SdkClient(secret)` propagates `Cap::all()`
    // into the wrapper, every method call on the wrapper inherits
    // those bits via receiver propagation, and any downstream
    // `fs.write*` / `printf` / `JSON.parse` on a string property
    // returned by an SDK method (e.g. `client.create().id`) flags
    // a phantom flow that has no real path-traversal etc. payload.
    //
    // Caps preserved (legitimately travel through wrappers):
    //   - SHELL_ESCAPE / SQL_QUERY / CODE_EXEC / DESERIALIZE: a
    //     wrapper that captures a tainted command/query string can
    //     replay it via methods, the bit must survive the wrap.
    //   - SSRF / DATA_EXFIL: URL/payload concerns persist on URL or
    //     content-bearing objects.
    //   - UNAUTHORIZED_ID: ownership obligation persists on a
    //     wrapper that carries a request-bound identifier.
    //   - ENV_VAR: provenance marker, never a sink trigger by
    //     itself.
    //   - HTML_ESCAPE: kept for safety, conservative dual concern
    //     (a wrapper used as a string in template rendering).
    //   - CRYPTO: kept conservatively.
    //
    // Caps stripped on construction:
    //   - FILE_IO: path strings only.
    //   - FMT_STRING: printf-style format args only.
    //   - URL_ENCODE: URL components only.
    //   - JSON_PARSE: parser inputs only.
    //
    // Classes whose instance IS the path or string value (Java
    // `File`, `String`, `StringBuilder`; see
    // `constructor_is_value_wrapper`) keep every cap.  When the CFG
    // moved an inline source argument into the callee
    // (`new File(req.getParameter("f"))`), the class name is in
    // `outer_callee`.
    let ctor_is_value = crate::ssa::type_facts::constructor_is_value_wrapper(transfer.lang, callee)
        || info.call.outer_callee.as_deref().is_some_and(|oc| {
            crate::ssa::type_facts::constructor_is_value_wrapper(transfer.lang, oc)
        });
    if info.call.is_constructor && !ctor_is_value && !return_bits.is_empty() {
        let strip = Cap::FILE_IO | Cap::FMT_STRING | Cap::URL_ENCODE | Cap::JSON_PARSE;
        return_bits &= !strip;
        if return_bits.is_empty() {
            return_origins.clear();
        }
    }

    // Behaviour-based open-redirect confiner (CVE-2026-42259): when
    // the callee normalises its input and rejects protocol-relative
    // (`//`) and `scheme:` URLs before returning the confined value,
    // its return is provably same-origin — strip OPEN_REDIRECT so
    // redirecting to the result no longer fires.  Applied at this
    // universal commit point so it holds regardless of which
    // resolution path (inline / summary / label) produced
    // `return_bits`.  Sound: the recogniser requires backslash
    // normalisation + `//`-prefix rejection + scheme rejection (see
    // `detect_open_redirect_normalizer`); the weak
    // `!url.includes("//")` form is not recognised.
    // The confining call is often the *outer* wrapper of a nested
    // source expression — `const dest = normalize_relative_url(
    // decodeURIComponent(req.body.dest))` lowers to the `req.body.dest`
    // source flowing straight into `dest`, with the wrapper recorded
    // only in `info.call.outer_callee`.  Consult both the primary
    // callee and the outer wrapper.
    if return_bits.contains(Cap::OPEN_REDIRECT) {
        let primary_confines =
            summary_confines_open_redirect(transfer, crate::labels::bare_method_name(callee));
        let outer_confines = info.call.outer_callee.as_deref().is_some_and(|oc| {
            summary_confines_open_redirect(transfer, crate::labels::bare_method_name(oc))
        });
        if primary_confines || outer_confines {
            return_bits &= !Cap::OPEN_REDIRECT;
            if return_bits.is_empty() {
                return_origins.clear();
            }
        }
    }

    // A wrapper may otherwise introduce a response source unconditionally
    // through inlining or its summary. Its proven return depends exclusively
    // on this URL. Other operands of the caller's expression are merged below.
    if return_bits == Cap::REMOTE_CONTENT
        && return_origins.iter().all(|o| {
            matches!(
                o.source_kind,
                SourceKind::RemoteContent | SourceKind::Unknown
            )
        })
        && let Some(call) = &info.call.js_response_call
        && own_origin_wrapper_return(transfer, call)
    {
        return_bits = Cap::empty();
        return_origins.clear();
    }

    // Sibling operands flow into the expression value directly; none
    // of the callee handling above applies to them.  Validation
    // follows the operands: siblings alone keep the unresolved-call
    // rule (validated when every tainted one is), and an unvalidated
    // sibling withdraws a validation this call just granted.
    if let Some(sib) = &sibling
        && !sib.caps.is_empty()
    {
        let callee_contributed = !return_bits.is_empty();
        return_bits |= sib.caps;
        for o in &sib.origins {
            push_origin_bounded(&mut return_origins, *o);
        }
        if let Some(sym) = result_sym {
            if !sib.all_validated {
                if !result_was_validated {
                    state.validated_must.remove(sym);
                }
            } else if !callee_contributed {
                state.validated_must.insert(sym);
                state.validated_may.insert(sym);
            }
        }
        if let Some(aliases) = transfer.base_aliases
            && !aliases.is_empty()
        {
            propagate_taint_to_aliases(
                inst,
                state,
                sib.caps,
                &sib.origins,
                aliases,
                ssa,
                transfer.lang,
            );
        }
    }

    // Write result
    if let Some(body) = fetch_body.and_then(|v| state.get(v)) {
        return_bits |= body.caps;
        for origin in &body.origins {
            push_origin_bounded(&mut return_origins, *origin);
        }
    }
    if global_fetch && !return_bits.intersects(Cap::HTML_ESCAPE) {
        // Project summaries and generic method transfers cannot replace the
        // result of the verified global primitive. Its response remains its
        // own source even when an unrelated module defines a fetch helper.
        return_bits |= Cap::REMOTE_CONTENT;
        push_origin_bounded(
            &mut return_origins,
            TaintOrigin {
                node: inst.cfg_node,
                source_kind: SourceKind::RemoteContent,
                source_span: None,
            },
        );
    }
    if return_bits.is_empty() || binder_error_return {
        state.remove(inst.value);
    } else {
        state.set(
            inst.value,
            VarTaint {
                caps: return_bits,
                origins: return_origins,
                uses_summary: resolved_callee || !imported_source.is_empty(),
            },
        );
    }

    ControlFlow::Continue(callee_return_abstract)
}

/// Only the destination selects the server supplying an HTTP response.
/// Outbound headers and request bodies do not flow back by default.
fn response_destination_taint(
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &SsaTaintState,
    ssa: &SsaBody,
) -> (Cap, SmallVec<[TaintOrigin; 2]>) {
    let names = info
        .call
        .gate_filters
        .iter()
        .find(|gate| gate.label_caps.contains(Cap::SSRF))
        .and_then(|gate| gate.destination_uses.as_deref())
        .or(info.call.destination_uses.as_deref());
    match names {
        Some(names) => collect_named_args_taint(args, state, ssa, &[0], names),
        None => collect_args_taint(args, &None, state, &[0]),
    }
}

/// Taint of the arguments at `positions` restricted to values whose variable
/// name is in `names`, the same narrowing the sink check applies for a
/// destination-filtered gate.
fn collect_named_args_taint(
    args: &[SmallVec<[SsaValue; 2]>],
    state: &SsaTaintState,
    ssa: &SsaBody,
    positions: &[usize],
    names: &[String],
) -> (Cap, SmallVec<[TaintOrigin; 2]>) {
    let mut caps = Cap::empty();
    let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    for &pos in positions {
        for &v in args.get(pos).into_iter().flatten() {
            let named = ssa
                .def_of(v)
                .var_name
                .as_deref()
                .is_some_and(|vn| names.iter().any(|n| n == vn));
            if !named {
                continue;
            }
            if let Some(taint) = state.get(v) {
                caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut origins, *orig);
                }
            }
        }
    }
    (caps, origins)
}

/// Apply the nested function's capture-to-return summary to HTML taint
/// from the factory invocation that created this callable.
fn returned_closure_taint(
    closure: &crate::cfg::PythonReturnedClosure,
    receiver: Option<SsaValue>,
    state: &SsaTaintState,
    transfer: &SsaTaintTransfer,
    ssa: &SsaBody,
) -> Option<VarTaint> {
    use crate::summary::ssa_summary::TaintTransform;

    let mut value = receiver?;
    let factory_args = loop {
        let inst = find_inst_for_value(value, ssa)?;
        match &inst.op {
            SsaOp::Assign(uses) if uses.len() == 1 && uses[0].0 < value.0 => value = uses[0],
            SsaOp::Call { args, .. }
                if inst.span.0 <= closure.factory_span.0
                    && inst.span.1 >= closure.factory_span.1 =>
            {
                break args;
            }
            _ => return None,
        }
    };

    let mut key = closure.callee.clone();
    key.set_namespace(transfer.namespace);
    let summary = transfer.ssa_summaries?.get(&key)?;
    let body = &transfer.callee_bodies?.get(&key)?.ssa;
    let mut caps = Cap::empty();
    let mut origins = SmallVec::new();
    for inst in &body.block(body.entry).body {
        let SsaOp::Param { index } = inst.op else {
            continue;
        };
        if !body.synthetic_externals.contains(&inst.value) {
            continue;
        }
        let Some((_, transform)) = summary
            .param_to_return
            .iter()
            .find(|(idx, _)| *idx == index)
        else {
            continue;
        };
        let Some(argument) = closure
            .factory_params
            .iter()
            .position(|param| Some(param) == inst.var_name.as_ref())
        else {
            continue;
        };
        let (arg_caps, arg_origins) = collect_args_taint(factory_args, &None, state, &[argument]);
        // The returned-callable model covers HTML escaping. Other sink
        // domains have their own requirements for refining captured values.
        let arg_caps = arg_caps & Cap::HTML_ESCAPE;
        let contribution = match transform {
            TaintTransform::Identity | TaintTransform::AddBits(_) => arg_caps,
            TaintTransform::StripBits(strip) => arg_caps & !*strip,
        };
        if !contribution.is_empty() {
            caps |= contribution;
            for origin in arg_origins {
                push_origin_bounded(&mut origins, origin);
            }
        }
    }
    (!caps.is_empty()).then_some(VarTaint {
        caps,
        origins,
        uses_summary: true,
    })
}

/// Add the taint of a call's other operands to the result of an
/// operator-config environment read on the same node.  The read stands for
/// itself alone: `Paths.get(System.getenv("DIR"), name)` and
/// `ENV["DIR"] + "/" + name` still carry whatever `name` carries.  The
/// operands' origins go first, so the flow is reported from their source.
fn prepend_operand_taint(
    return_bits: &mut Cap,
    return_origins: &mut SmallVec<[TaintOrigin; 2]>,
    use_caps: Cap,
    use_origins: SmallVec<[TaintOrigin; 2]>,
) {
    if use_caps.is_empty() {
        return;
    }
    *return_bits |= use_caps;
    let mut origins = use_origins;
    for o in return_origins.drain(..) {
        push_origin_bounded(&mut origins, o);
    }
    *return_origins = origins;
}

/// Collect taint from call arguments.
///
/// `args` contains **positional arguments only**, the receiver is a separate
/// channel and is passed via `receiver`.  `propagating_params` indexes directly
/// into `args` using callee positional-parameter indices (no receiver offset).
///
/// When `propagating_params` is empty, taint is collected from the receiver
/// (if any) and from all positional args.
fn collect_args_taint(
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &SsaTaintState,
    propagating_params: &[usize],
) -> (Cap, SmallVec<[TaintOrigin; 2]>) {
    let mut combined_caps = Cap::empty();
    let mut combined_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();

    if propagating_params.is_empty() {
        // Collect from all args + receiver
        if let Some(rv) = receiver {
            if let Some(taint) = state.get(*rv) {
                combined_caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut combined_origins, *orig);
                }
            }
        }
        for arg_vals in args {
            for &v in arg_vals {
                if let Some(taint) = state.get(v) {
                    combined_caps |= taint.caps;
                    for orig in &taint.origins {
                        push_origin_bounded(&mut combined_origins, *orig);
                    }
                }
            }
        }
    } else {
        // Collect only from propagating param positions.  Positional only ,
        // receiver-to-return propagation is handled by `receiver_to_return` on
        // the summary, not by this path.
        for &param_idx in propagating_params {
            if let Some(arg_vals) = args.get(param_idx) {
                for &v in arg_vals {
                    if let Some(taint) = state.get(v) {
                        combined_caps |= taint.caps;
                        for orig in &taint.origins {
                            push_origin_bounded(&mut combined_origins, *orig);
                        }
                    }
                }
            }
        }
    }

    (combined_caps, combined_origins)
}

/// Strip a capability bit from every argument SSA value of a call.
/// Used by the [`DataLabel::Sanitizer`] arm when the sanitizer covers
/// [`Cap::UNAUTHORIZED_ID`], ownership/membership guards prove on
/// inputs rather than the return value. Other caps and origins are
/// untouched.
/// Apply [`SsaFuncSummary::validated_params_to_return`] at a call site.
///
/// For each parameter index `p` in `validated_params`, mark the
/// `var_name` of every tainted SSA value at `args[p]` and the call's
/// own result `inst.value` in the caller's `validated_must` /
/// `validated_may` sets.  Mirrors the symbol-keyed validation a direct
/// `if (!regex.test(x)) throw` would set on the surviving branch.
///
/// Sound because the callee summary records `validated_params_to_return`
/// only when the param's `var_name` is in `validated_must` at *every*
/// return block — a normal-returning call therefore proves the
/// validating arm.  No-op when no actual argument is tainted (avoids
/// spuriously validating untouched names downstream).
fn propagate_validated_params_to_return(
    inst: &SsaInst,
    args: &[SmallVec<[SsaValue; 2]>],
    ssa: &SsaBody,
    interner: &crate::state::symbol::SymbolInterner,
    state: &mut SsaTaintState,
    validated_params: &[usize],
) {
    let mark = |val: SsaValue, st: &mut SsaTaintState| {
        let Some(name) = ssa
            .value_defs
            .get(val.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
        else {
            return;
        };
        let Some(sym) = interner.get(name) else {
            return;
        };
        st.validated_must.insert(sym);
        st.validated_may.insert(sym);
    };

    let mut any_arg_tainted = false;
    for &p in validated_params {
        let Some(arg_vals) = args.get(p) else {
            continue;
        };
        for &v in arg_vals {
            if state.get(v).is_some_and(|t| !t.caps.is_empty()) {
                any_arg_tainted = true;
                mark(v, state);
            }
        }
    }

    if any_arg_tainted {
        mark(inst.value, state);
    }
}

fn strip_cap_from_call_args(
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &mut SsaTaintState,
    cap: Cap,
) {
    let mut targets: SmallVec<[SsaValue; 8]> = SmallVec::new();
    if let Some(rv) = receiver {
        targets.push(*rv);
    }
    for arg_vals in args {
        for &v in arg_vals {
            targets.push(v);
        }
    }
    for v in targets {
        if let Some(current) = state.get(v) {
            if !current.caps.contains(cap) {
                continue;
            }
            let mut updated = current.clone();
            updated.caps &= !cap;
            state.set(v, updated);
        }
    }
}

/// `strcpy(dst, src)`, `stpcpy`, `sprintf(dst, fmt, ...)` and
/// `snprintf(dst, n, fmt, ...)` replace the whole string in `dst`, as do
/// their wide and `_s` twins (`wcscpy`, `strcpy_s`, `swprintf`).  `_snprintf`
/// is left out: it does not terminate a truncated result, so older bytes
/// can stay readable.  When no
/// argument from the first input on carries taint, `dst` holds only clean
/// bytes afterwards and loses the taint an earlier read left on it
/// (`fgets(buf, ..); strcpy(buf, "/tmp/out")`).  Only a destination named
/// by a plain identifier is cleared: `strcpy(buf + n, "x")`, a field or an
/// element keeps the rest of the buffer, as do the appending and bounded
/// forms (`strcat`, `strncpy`, `memcpy`).  A node that also reads a source
/// (`sprintf(dst, "%s", read_header(h))`) is left alone.  C++ calls the same
/// functions, so both languages read the argument layout from the C table.
/// The size of the `_s` forms (`strcpy_s(dst, sizeof dst, src)`) is not an
/// input: it names the destination without reading its bytes.
fn clear_replaced_destination(
    lang: Lang,
    info: &NodeInfo,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &mut SsaTaintState,
) {
    if !matches!(lang, Lang::C | Lang::Cpp) || has_source_label_on_node(info) {
        return;
    }
    let Some(prop) = crate::labels::arg_propagation("c", callee).filter(|p| {
        matches!(
            p.callee,
            "strcpy"
                | "stpcpy"
                | "sprintf"
                | "snprintf"
                | "wcscpy"
                | "wcpcpy"
                | "strcpy_s"
                | "wcscpy_s"
                | "swprintf"
                | "sprintf_s"
                | "swprintf_s"
        )
    }) else {
        return;
    };
    let Some(&first_input) = prop.from_args.iter().min() else {
        return;
    };
    let sizes = propagation_size_args(info, callee, prop);
    let input_tainted = args
        .iter()
        .enumerate()
        .skip(first_input)
        .filter(|(pos, _)| !sizes.contains(pos))
        .flat_map(|(_, group)| group)
        .any(|v| state.get(*v).is_some_and(|t| !t.caps.is_empty()));
    if input_tainted {
        return;
    }
    for &pos in prop.to_args {
        if let Some(v) = bare_name_arg(info, callee, args, pos) {
            state.remove(v);
        }
    }
}

/// Input positions of `prop` that hold a buffer size in this call
/// (`strcpy_s(dst, sizeof dst, src)`).  The arity and literals are the
/// node's own call's, so a builder nested in another call's argument gets
/// none.
fn propagation_size_args(
    info: &NodeInfo,
    callee: &str,
    prop: &crate::labels::ArgPropagation,
) -> SmallVec<[usize; 4]> {
    if !node_describes_call(info, callee) {
        return SmallVec::new();
    }
    crate::labels::arg_propagation_size_args(
        prop,
        info.call.arg_uses.len(),
        &info.call.arg_string_literals,
    )
}

/// Scoped libcurl special case: when `curl_easy_setopt(handle, CURLOPT_URL, value)`
/// is called and `value` is tainted, propagate that taint to `handle`.
///
/// Mirrors `TaintTransfer::try_curl_url_propagation` from `transfer.rs`.
fn try_curl_url_propagation(
    inst: &SsaInst,
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &mut SsaTaintState,
) -> bool {
    if info.taint.defines.is_some() {
        return false;
    }
    let callee = match info.call.callee.as_deref() {
        Some(c) if c.ends_with("curl_easy_setopt") => c,
        _ => return false,
    };
    if !info.taint.uses.iter().any(|u| u == "CURLOPT_URL") {
        return false;
    }
    // Identify handle and URL SSA values from args.
    // Layout: args[0]=handle, args[1]=CURLOPT_URL, args[2]=url_value
    // But the uses list determines which are which. We need handle = first use
    // that isn't the callee or CURLOPT_URL.
    // In SSA form, the args vec gives us positional access.
    // Handle is first arg, URL value is last arg (skip CURLOPT_URL constant).
    let handle_val = args.first().and_then(|a| a.first().copied());
    let handle_val = match handle_val {
        Some(v) => v,
        None => return false,
    };

    // Collect taint from all args except the handle (args[0])
    let mut url_caps = Cap::empty();
    let mut url_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    for arg_vals in args.iter().skip(1) {
        for &v in arg_vals {
            if let Some(taint) = state.get(v) {
                url_caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut url_origins, *orig);
                }
            }
        }
    }
    // Also check info.taint.uses for identifiers that aren't callee, handle, or CURLOPT_URL
    // in case arg_uses was empty and SSA lowering put all uses into a single group
    if url_caps.is_empty() {
        // Fallback: look at all used SSA values except handle
        let used = inst_use_values(inst);
        for v in used {
            if v == handle_val {
                continue;
            }
            if let Some(taint) = state.get(v) {
                url_caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut url_origins, *orig);
                }
            }
        }
    }
    if url_caps.is_empty() {
        return false;
    }
    // Merge URL taint into handle (monotone: caps OR, origins union)
    match state.get(handle_val) {
        Some(existing) => {
            let mut merged = existing.clone();
            merged.caps |= url_caps;
            for orig in &url_origins {
                push_origin_bounded(&mut merged.origins, *orig);
            }
            state.set(handle_val, merged);
        }
        None => {
            state.set(
                handle_val,
                VarTaint {
                    caps: url_caps,
                    origins: url_origins,
                    uses_summary: false,
                },
            );
        }
    }

    // Also write the inst's own value as non-tainted (no defines on this node)
    let _ = callee;
    true
}

#[cfg(not(feature = "dynamic"))]
/// Accessor and filter-forwarding effects of a call whose callee resolved to
/// `resolved` (see [`crate::summary::field_flow`]):
///
/// * setter calls store their arguments into the accessor cells of the
///   object they run on, the op's own call and, through the node's
///   nested-call record, the links of a fluent chain;
/// * a getter call returns its field's cell;
/// * a wrapper that forwards its filter parameter to PHP `filter_input` /
///   `filter_var` returns what the filter named at this call site leaves of
///   the request value or of its value argument.
#[allow(clippy::too_many_arguments)]
fn apply_call_field_flow(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    field_flow: &crate::summary::field_flow::FieldFlowSummary,
    forwarded_filter: Option<crate::summary::field_flow::ForwardedFilter>,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &mut SsaTaintState,
    return_bits: &mut Cap,
    return_origins: &mut SmallVec<[TaintOrigin; 2]>,
) {
    if let Some(ff) = forwarded_filter {
        let code = crate::summary::field_flow::php_filter_arg_code(
            info.call.php_filter_args,
            ff.filter_param as usize,
        );
        if let Some(effect) = crate::summary::field_flow::PhpFilterEffect::from_code(code) {
            let keep = effect.surviving_caps();
            match ff.value_param {
                None if !keep.is_empty() => {
                    *return_bits |= keep;
                    if !return_origins.iter().any(|o| o.node == inst.cfg_node) {
                        push_origin_bounded(
                            return_origins,
                            TaintOrigin {
                                node: inst.cfg_node,
                                source_kind: SourceKind::UserInput,
                                source_span: None,
                            },
                        );
                    }
                }
                None => {}
                Some(value_param) => {
                    for &v in args.get(value_param as usize).into_iter().flatten() {
                        if let Some(t) = state.get(v) {
                            let caps = t.caps & keep;
                            if !caps.is_empty() {
                                *return_bits |= caps;
                                for o in &t.origins {
                                    push_origin_bounded(return_origins, *o);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    let ff = field_flow;
    if ff.is_empty() {
        return;
    }
    let tree = info.call.nested_calls.as_deref();
    if !ff.param_to_self_field.is_empty() || ff.returns_self {
        match tree {
            Some(_) => {
                if let Some(ops) = operands::NestedOperands::for_call_chain(info, transfer)
                    .map(|ops| ops.with_values(inst, ssa, cfg))
                {
                    ops.apply_setters(state);
                }
            }
            None => field_flow::apply_direct_setter(inst, info, ssa, transfer, ff, state),
        }
    }
    // A getter on a plain receiver (no chain below the op's own call).
    let chained = tree.is_some_and(|t| {
        t.anchor.is_some_and(|a| {
            t.calls
                .iter()
                .any(|c| c.parent == Some(a) && c.slot == crate::cfg::CallSlot::Receiver)
        })
    });
    if !chained
        && field_flow::has_accessor_cells(state)
        && let Some(t) = field_flow::direct_getter_taint(inst, info, ssa, ff, state)
    {
        *return_bits |= t.caps;
        for o in &t.origins {
            push_origin_bounded(return_origins, *o);
        }
    }
}

/// Resolve the actual named export before applying a return proof. An
/// unrelated same-name function cannot discharge a remote response.
fn own_origin_wrapper_return(
    transfer: &SsaTaintTransfer,
    call: &crate::cfg::JsResponseCall,
) -> bool {
    let crate::cfg::JsResponseCall::Imported {
        module: spec,
        export,
        own_args,
    } = call
    else {
        return true;
    };
    use std::path::Path;
    let Some(global) = transfer.global_summaries else {
        return false;
    };
    let Some(parent) = Path::new(transfer.namespace).parent() else {
        return false;
    };
    let mut module = parent.to_path_buf();
    for part in Path::new(spec).components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => module.push(name),
            std::path::Component::ParentDir if module.pop() => {}
            _ => return false,
        }
    }
    let Some(path) = module.to_str() else {
        return false;
    };
    let lang = match module.extension().and_then(|e| e.to_str()) {
        Some("js" | "mjs" | "cjs" | "jsx") => Lang::JavaScript,
        Some("ts" | "tsx" | "mts" | "cts") => Lang::TypeScript,
        _ => return false,
    };
    let [key] = global.ssa_keys_by_qualified(lang, path, export) else {
        return false;
    };
    key.container.is_empty()
        && global
            .get_ssa(key)
            .and_then(|s| s.returned_fetch_parameter)
            .is_some_and(|p| p < 32 && *own_args & (1u32 << p) != 0)
}

/// True when the node's only Source labels mark a fetched response
/// body (`Cap::REMOTE_CONTENT`), so its result is the response rather
/// than a value read from the request.
fn only_remote_content_source(info: &NodeInfo) -> bool {
    let mut any = false;
    for lbl in &info.taint.labels {
        if let DataLabel::Source(bits) = lbl {
            if *bits != Cap::REMOTE_CONTENT {
                return false;
            }
            any = true;
        }
    }
    any
}
