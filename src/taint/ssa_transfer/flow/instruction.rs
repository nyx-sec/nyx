use super::call_transfer::transfer_call;
use crate::taint::ssa_transfer::calls::confinement::{
    apply_call_post_confinement, apply_call_return_confinement, apply_path_validator_confinement,
};
use crate::taint::ssa_transfer::flow::abstract_values::transfer_abstract;
use crate::taint::ssa_transfer::flow::aliases::{
    propagate_sanitization_to_aliases, propagate_taint_to_aliases,
};
use crate::taint::ssa_transfer::flow::containers::{
    apply_container_elem_read_w4, apply_container_read_receiver_validation,
};
use crate::taint::ssa_transfer::flow::entry_sources::request_bound_formal;
use crate::taint::ssa_transfer::worklist::PredStates;
use crate::taint::ssa_transfer::*;

/// Transfer a single block: process phis then body, return exit state.
pub(in crate::taint) fn transfer_block(
    block: &SsaBlock,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    mut state: SsaTaintState,
    induction_vars: &HashSet<SsaValue>,
    pred_states: Option<&PredStates>,
    // Which path-confinement post-conditions can fire for this body (computed
    // once per body via `compute_confinement_gates`); skips the per-call string
    // work when no confiner summary exists.  See [`ConfinementGates`].
    confinement: ConfinementGates,
) -> SsaTaintState {
    // Process phis
    let block_idx = block.id.0 as usize;
    for phi in &block.phis {
        if let SsaOp::Phi(ref operands) = phi.op {
            // Induction variable optimization: skip back-edge operands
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

                // Skip predecessor operands from infeasible paths
                if let Some(ps) = pred_states {
                    if let Some(pred_st) = ps.get(&(block_idx, pred_blk.0 as usize)) {
                        if pred_st.path_env.as_ref().is_some_and(|e| e.is_unsat()) {
                            continue;
                        }
                    }
                }

                // Use predecessor-specific state when available (path sensitivity)
                let operand_taint = if let Some(ps) = pred_states {
                    ps.get(&(block_idx, pred_blk.0 as usize))
                        .and_then(|pred_st| pred_st.get(operand_val))
                } else {
                    None
                };
                // Fall back to joined entry state
                let operand_taint = operand_taint.or_else(|| state.get(operand_val));

                if let Some(taint) = operand_taint {
                    any_tainted = true;
                    combined_caps |= taint.caps;
                    for orig in &taint.origins {
                        push_origin_bounded(&mut combined_origins, *orig);
                    }

                    // Path sensitivity: check if this operand is validated in its predecessor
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

                // Path sensitivity: if all tainted predecessors validated, propagate to phi result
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

    // Abstract value phi join (from predecessor exit states)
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

    // Process body
    for inst in &block.body {
        transfer_inst(inst, cfg, ssa, transfer, &mut state);
        // Assert-guard path confinement (CVE-2021-21234): if this call is to a
        // helper whose SSA summary records `asserts_path_confined_params` (a
        // `void` guard that `Assert.isTrue(p.startsWith(base))`-throws unless
        // its path arg is contained under a fixed prefix), strip `Cap::FILE_IO`
        // from the confined arguments.  Runs *after* `transfer_inst` so the
        // clearing lands on the args' current caps, and *before* the same
        // block's later sink call (`streamContent(path, …)`) reads them.
        if confinement.assert {
            apply_call_post_confinement(inst, ssa, transfer, &mut state);
        }
        // Path-safety-validator rejection confinement (CVE-2026-53956): if this
        // call is to a path-safety-named validator whose summary records
        // `result_reject_guard_params`, strip `Cap::FILE_IO` from the rejected
        // arguments so a downstream `path.join(segment)` -> `fs::write` does not
        // fire on the `?`-guarded value.
        if confinement.path_validator {
            apply_path_validator_confinement(inst, ssa, transfer, &mut state);
        }
        // Return-value path confinement (CVE-2020-5221): if this call is to a
        // helper whose summary records `confines_path_return`, strip
        // `Cap::FILE_IO` from the call *result* so a downstream `fopen(result)`
        // does not fire.
        if confinement.return_confiner {
            apply_call_return_confinement(inst, transfer, &mut state);
        }
    }

    state
}

/// Drop the name-keyed facts a new definition makes stale.
///
/// `validated_must` / `validated_may` and `predicates` are keyed by variable
/// name, so they describe whichever SSA value of that name is current.  A
/// definition that does not read the old value (`x = req.query.other`, a Go
/// `:=` shadow, a foreach binder that reuses the name) starts with none of
/// them.  A self-update keeps the old value's validation only when nothing
/// unvalidated is mixed in: `x = x.trim()` stays validated, while
/// `x = x + req.query.extra` or `x = x + y` with an unvalidated `y` does not.
/// `validated_may` survives a mixed self-update because part of the new
/// value is still the validated one.  Predicate bits (null, empty and error
/// checks) describe one value and go on every redefinition.
///
/// Runs before the op arm, so the arms that validate a definition on their
/// own terms (every tainted operand validated, a validating wrapper, a
/// validated-param summary) insert into a state that no longer holds the
/// stale bit.  Field projections read a location rather than redefine a
/// name, and the synthetic base update behind `obj.f = rhs` updates `obj`
/// in place, so neither drops anything.
fn kill_redefined_symbol_facts(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    if state.validated_must.is_empty()
        && state.validated_may.is_empty()
        && state.predicates.is_empty()
    {
        return;
    }
    if matches!(
        inst.op,
        SsaOp::Phi(_)
            | SsaOp::Param { .. }
            | SsaOp::SelfParam
            | SsaOp::Nop
            | SsaOp::Undef
            | SsaOp::FieldProj { .. }
    ) || ssa.field_writes.contains_key(&inst.value)
    {
        return;
    }
    let value_name =
        |v: SsaValue| -> Option<&str> { ssa.value_defs.get(v.0 as usize)?.var_name.as_deref() };
    let Some(name) = value_name(inst.value) else {
        return;
    };
    let Some(sym) = transfer.interner.get(name) else {
        return;
    };
    if let Ok(idx) = state.predicates.binary_search_by_key(&sym, |(id, _)| *id) {
        state.predicates.remove(idx);
    }
    let must = state.validated_must.contains(sym);
    if !must && !state.validated_may.contains(sym) {
        return;
    }
    let operands = inst_use_values(inst);
    let self_update = operands.iter().any(|&v| value_name(v) == Some(name));
    let introduces_source = (info
        .taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Source(_)))
        && !ssa.slot_scoped_assigns.contains(&inst.value))
        || operands::may_hold_nested_sources(info);
    if !self_update || introduces_source {
        state.validated_must.remove(sym);
        state.validated_may.remove(sym);
        return;
    }
    let mixes_unvalidated = must
        && operands.iter().any(|&v| {
            value_name(v) != Some(name)
                && state.get(v).is_some_and(|t| !t.caps.is_empty())
                && !ssa_value_validated_bits(v, ssa, transfer.interner, state).0
        });
    if mixes_unvalidated {
        state.validated_must.remove(sym);
    }
}

/// Forget every validated constant-index element (`parts[0]`) when a
/// statement stores into an indexed location.  The store may reach the
/// element through another name for the same backing array (`q := parts;
/// q[0] = x`), which the element's own base name does not show, so no
/// element stays validated across any indexed store.
fn kill_elem_facts_on_index_store(
    info: &NodeInfo,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    if info.map_stores.is_empty()
        || (state.validated_must.is_empty() && state.validated_may.is_empty())
    {
        return;
    }
    for i in 0..transfer.interner.len() {
        let id = crate::state::symbol::SymbolId(i as u32);
        let name = transfer.interner.resolve(id);
        if name.ends_with(']') && name.contains('[') {
            state.validated_must.remove(id);
            state.validated_may.remove(id);
        }
    }
}

/// Transfer a single SSA instruction.
pub(in crate::taint) fn transfer_inst(
    inst: &SsaInst,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    let info = &cfg[inst.cfg_node];
    transfer_inst_value(inst, info, cfg, ssa, transfer, state);
    if let Some(proof) = info.literal_arm_value {
        if proof.supported_at(inst, ssa, cfg, transfer.type_facts) {
            // The choice can still carry an authorization or confidentiality
            // decision. Only its spelling is restricted to program literals.
            super::super::branch::validation::clear_value_cap(
                state,
                inst.value,
                Cap::SQL_QUERY
                    | Cap::SHELL_ESCAPE
                    | Cap::CODE_EXEC
                    | Cap::HTML_ESCAPE
                    | Cap::FMT_STRING
                    | Cap::LDAP_INJECTION
                    | Cap::XPATH_INJECTION
                    | Cap::HEADER_INJECTION
                    | Cap::SSTI,
            );
        }
    }
}

fn transfer_inst_value(
    inst: &SsaInst,
    info: &NodeInfo,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    kill_redefined_symbol_facts(inst, info, ssa, transfer, state);
    kill_elem_facts_on_index_store(info, transfer, state);

    // Cross-file abstract return fact from callee resolution.
    // Set inside the Call arm, applied after transfer_abstract to override Top.
    let mut callee_return_abstract: Option<crate::abstract_interp::AbstractValue> = None;

    match &inst.op {
        SsaOp::Source => {
            // Apply source labels from NodeInfo
            let mut source_caps = Cap::empty();
            for lbl in &info.taint.labels {
                if let DataLabel::Source(bits) = lbl {
                    source_caps |= *bits;
                }
            }
            // `$n = (int) $_GET['n']`: the value is a number, not the source.
            if !source_caps.is_empty() && !info.yields_number {
                let callee = info.call.callee.as_deref().unwrap_or("");
                let source_kind = crate::labels::infer_source_kind(source_caps, callee);
                let origin = TaintOrigin {
                    node: inst.cfg_node,
                    source_kind,
                    source_span: None,
                };
                state.set(
                    inst.value,
                    VarTaint {
                        caps: source_caps,
                        origins: SmallVec::from_elem(origin, 1),
                        uses_summary: false,
                    },
                );
            }
        }

        SsaOp::CatchParam => {
            let origin = TaintOrigin {
                node: inst.cfg_node,
                source_kind: SourceKind::CaughtException,
                source_span: None,
            };
            state.set(
                inst.value,
                VarTaint {
                    caps: Cap::CAUGHT_EXCEPTION,
                    origins: SmallVec::from_elem(origin, 1),
                    uses_summary: false,
                },
            );
        }

        SsaOp::Call {
            callee,
            args,
            receiver,
            ..
        } => {
            let std::ops::ControlFlow::Continue(abstract_return) = transfer_call(
                inst, info, cfg, ssa, transfer, state, callee, args, receiver,
            ) else {
                return;
            };
            callee_return_abstract = abstract_return;
        }

        SsaOp::Assign(uses) => {
            // Check for sanitizer labels
            let mut sanitizer_bits = Cap::empty();
            for lbl in &info.taint.labels {
                if let DataLabel::Sanitizer(bits) = lbl {
                    sanitizer_bits |= *bits;
                }
            }

            // Collect taint from operands.  Equality-with-constant comparisons
            // (`x === 'literal'`) produce a boolean result that carries no
            // attacker-controlled data, so skip unioning operand caps into the
            // result.  Source/sanitizer labels on this same node still apply
            // normally below.
            let mut combined_caps = Cap::empty();
            let mut combined_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
            let mut inherited_summary = false;

            if !info.is_eq_with_const {
                for &use_val in uses {
                    // `container[key]`: the key selects an element, the value
                    // comes from the container.
                    if let Some(key) = info.index_read_key.as_deref()
                        && ssa
                            .value_defs
                            .get(use_val.0 as usize)
                            .and_then(|vd| vd.var_name.as_deref())
                            == Some(key)
                    {
                        continue;
                    }
                    if let Some(taint) = state.get(use_val) {
                        combined_caps |= taint.caps;
                        inherited_summary |= taint.uses_summary;
                        for orig in &taint.origins {
                            push_origin_bounded(&mut combined_origins, *orig);
                        }
                    }
                }
            }

            // Synthetic field-write inheritance.  When SSA lowering emits
            // `u_new = Assign(rhs)` to model `u.f = rhs` (an obj-update
            // synth), `u_new` represents the same logical object after the
            // field write, it retains every other field's taint.  The
            // base-only Assign uses include only the rhs, so without this
            // step a clean rhs (`u.Path = "/foo"`) would zero out every
            // tainted field on the prior `u`.  Owncast CVE-2023-3188 hit
            // this: `requestURL.Path = "/.well-known/webfinger"` killed the
            // tainted host carried by `requestURL` from `url.Parse(tainted)`.
            if let Some((receiver, _fid)) = ssa.field_writes.get(&inst.value).copied() {
                if let Some(taint) = state.get(receiver) {
                    combined_caps |= taint.caps;
                    inherited_summary |= taint.uses_summary;
                    for orig in &taint.origins {
                        push_origin_bounded(&mut combined_origins, *orig);
                    }
                }
            }

            // Apply sanitizer
            combined_caps &= !sanitizer_bits;

            // Only the primary field owns the sanitizer. Its synthetic
            // parent represents the whole object and cannot clean aliases.
            let parent_update =
                info.call.go_log_clean_result && ssa.field_writes.contains_key(&inst.value);
            if !sanitizer_bits.is_empty() && !parent_update {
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

            // Check for source labels.  Skip outer-node Source pickup when
            // this Assign was emitted by the bare-array slot-scoped kill arm
            // in `src/ssa/lower.rs` (per-slot Source classification puts the
            // SsaValue into `ssa.slot_scoped_assigns`).  Operand union still
            // ran above, so transitive taint via inner uses propagates.
            let suppress_node_source = ssa.slot_scoped_assigns.contains(&inst.value);
            let mut node_source_applied = false;
            if !suppress_node_source {
                for lbl in &info.taint.labels {
                    if let DataLabel::Source(bits) = lbl {
                        node_source_applied |= !bits.is_empty();
                        combined_caps |= *bits;
                        let callee_str = info.call.callee.as_deref().unwrap_or("");
                        let source_kind = crate::labels::infer_source_kind(*bits, callee_str);
                        let origin = TaintOrigin {
                            node: inst.cfg_node,
                            source_kind,
                            source_span: None,
                        };
                        push_origin_bounded(&mut combined_origins, origin);
                    }
                }
            }

            // A numeric conversion or arithmetic result carries no payload,
            // whatever its operands (or a source on this node) contributed.
            if info.yields_number {
                combined_caps = Cap::empty();
            }

            // Alias-aware taint propagation
            if !combined_caps.is_empty() {
                if let Some(aliases) = transfer.base_aliases {
                    if !aliases.is_empty() {
                        propagate_taint_to_aliases(
                            inst,
                            state,
                            combined_caps,
                            &combined_origins,
                            aliases,
                            ssa,
                            transfer.lang,
                        );
                    }
                }
            }

            if combined_caps.is_empty() {
                state.remove(inst.value);
            } else {
                state.set(
                    inst.value,
                    VarTaint {
                        caps: combined_caps,
                        origins: combined_origins.clone(),
                        uses_summary: inherited_summary,
                    },
                );

                // Validated-reconstruction propagation: when a tainted value is
                // rebuilt from operands that are themselves all validated (e.g.
                // `$target = $octet[0] . '.' . $octet[1] . '.' . $octet[2]`
                // where each `$octet[i]` inherited an `is_numeric` branch-guard
                // validation), the result is validated too.  We AND `must` /
                // OR `may` over the TAINTED operands only — string literals and
                // other untainted operands carry no taint into the sink, so
                // they neither contribute to nor block validation.  This is the
                // scalar counterpart to the field-cell `must_all`/`may_any`
                // lift below and closes the "validate-each-part then rebuild"
                // idiom (DVWA exec/source/impossible.php).
                // A Source label on this node is fresh taint that no
                // operand vouches for, so it counts as an unvalidated part.
                let mut tainted_must_all = !node_source_applied;
                let mut tainted_may_any = false;
                let mut saw_tainted = node_source_applied;
                for &u in uses {
                    if state.get(u).is_some() {
                        saw_tainted = true;
                        let (am, av) = ssa_value_validated_bits(u, ssa, transfer.interner, state);
                        tainted_must_all &= am;
                        tainted_may_any |= av;
                    }
                }
                if saw_tainted
                    && (tainted_must_all || tainted_may_any)
                    && let Some(name) = ssa
                        .value_defs
                        .get(inst.value.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())
                    && let Some(sym) = transfer.interner.get(name)
                {
                    if tainted_must_all {
                        state.validated_must.insert(sym);
                    }
                    if tainted_may_any {
                        state.validated_may.insert(sym);
                    }
                }
            }

            // Synthetic base-update Assign emitted by SSA lowering for
            // `obj.f = rhs`. The side-table maps this synth assign's
            // value → (prior_receiver, FieldId), so we lift it into a
            // field WRITE: union rhs taint into every `(loc, field)`
            // cell for non-Top `loc ∈ pt(prior_receiver)`.
            if let Some(pf) = transfer.pointer_facts {
                if let Some((receiver, fid)) = ssa.field_writes.get(&inst.value).copied() {
                    let pt = pf.pt(receiver);
                    if !pt.is_empty() && !pt.is_top() && !combined_caps.is_empty() {
                        let rhs_taint = VarTaint {
                            caps: combined_caps,
                            origins: combined_origins.clone(),
                            uses_summary: inherited_summary,
                        };
                        // W4: validation channels lift from the rhs's
                        // symbol-level bits.  An anonymous SSA temp on
                        // the rhs has no name → contributes (false,
                        // false), matching "no validation".  An Assign
                        // with multiple operands ANDs `must` (every
                        // operand must be must-validated for the cell)
                        // and ORs `may`.
                        let mut must_all = true;
                        let mut may_any = false;
                        let mut saw_use = false;
                        if let SsaOp::Assign(uses) = &inst.op {
                            for &u in uses {
                                saw_use = true;
                                let (am, av) =
                                    ssa_value_validated_bits(u, ssa, transfer.interner, state);
                                must_all &= am;
                                may_any |= av;
                            }
                        }
                        if !saw_use {
                            must_all = false;
                        }
                        for loc in pt.iter() {
                            let key = crate::taint::ssa_transfer::state::FieldTaintKey {
                                loc,
                                field: fid,
                            };
                            state.add_field(key, rhs_taint.clone(), must_all, may_any);
                        }
                    }
                }
            }
            if info.call.go_log_clean_result {
                restore_sibling_fields(inst.value, sanitizer_bits, state, ssa);
            }
        }

        SsaOp::Const(_) | SsaOp::Nop => {
            // No taint, this is the kill mechanism for `x = "literal"` after
            // `x = source()`.  The fresh SsaValue carries zero caps.
        }

        SsaOp::Param { .. } | SsaOp::SelfParam => {
            #[cfg(not(feature = "dynamic"))]
            // Summary field probe: the probed field of the probed formal.
            if let (Some((probe_idx, field)), SsaOp::Param { index }) =
                (transfer.field_seed, &inst.op)
                && *index == probe_idx
            {
                field_flow::seed_probe_field(state, inst, field);
            }

            // Seeding order for inbound taint on this body's param:
            //   1. Per-call-site seed (inline analysis only).
            //      `param_seed[index]` for `Param { index }`, or
            //      `receiver_seed` for `SelfParam`.  Takes precedence
            //      because it reflects the exact caller argument taint
            //      for this specific call.
            //   2. Lexical-scope seed (`global_seed`), read in ancestor
            //      order: parent body first, then the top-level scope
            //      (`BodyId(0)`) to pick up re-keyed JS/TS combined_exit
            //      entries (see `filter_seed_to_toplevel`).
            //
            // `SelfParam` receives the same treatment as positional `Param`:
            // both represent inbound values whose taint comes from the
            // surrounding scope.
            let mut seeded_from_scope = false;

            // Step 1: per-call-site seed for inline analysis.
            let per_call_taint: Option<&VarTaint> = match &inst.op {
                SsaOp::Param { index } => transfer
                    .param_seed
                    .and_then(|ps| ps.get(*index))
                    .and_then(|slot| slot.as_ref()),
                SsaOp::SelfParam => transfer.receiver_seed,
                _ => None,
            };
            if let Some(taint) = per_call_taint {
                let remapped_origins: SmallVec<[TaintOrigin; 2]> = taint
                    .origins
                    .iter()
                    .map(|o| TaintOrigin {
                        node: inst.cfg_node,
                        source_kind: o.source_kind,
                        source_span: o.source_span,
                    })
                    .collect();
                state.set(
                    inst.value,
                    VarTaint {
                        caps: taint.caps,
                        origins: remapped_origins,
                        uses_summary: true,
                    },
                );
                seeded_from_scope = true;
            }

            // Step 2: lexical-scope seed via ancestor-chain lookup.
            if !seeded_from_scope {
                if let Some(seed) = &transfer.global_seed {
                    if let Some(var_name) = ssa
                        .value_defs
                        .get(inst.value.0 as usize)
                        .and_then(|vd| vd.var_name.as_deref())
                    {
                        // Ancestor chain: parent body first (for direct
                        // lexical captures), then BodyId(0) (for JS/TS
                        // pass-2 re-keyed entries).  Deduplicated so a
                        // body whose parent is already the top-level
                        // only looks up once.
                        let mut ancestors: SmallVec<[BodyId; 2]> = SmallVec::new();
                        if let Some(pid) = transfer.parent_body_id {
                            ancestors.push(pid);
                        }
                        if !ancestors.contains(&BodyId(0)) {
                            ancestors.push(BodyId(0));
                        }

                        for body_id in ancestors {
                            let key = BindingKey::new(var_name, body_id);
                            if let Some(taint) = seed_lookup(seed, &key) {
                                // Remap origins to this body's Param cfg_node:
                                // the meaningful anchor where taint enters
                                // this body.  Preserve source_span for
                                // diagnostics (captured in
                                // extract_ssa_exit_state).
                                let remapped_origins: SmallVec<[TaintOrigin; 2]> = taint
                                    .origins
                                    .iter()
                                    .map(|o| TaintOrigin {
                                        node: inst.cfg_node,
                                        source_kind: o.source_kind,
                                        source_span: o.source_span,
                                    })
                                    .collect();
                                state.set(
                                    inst.value,
                                    VarTaint {
                                        caps: taint.caps,
                                        origins: remapped_origins,
                                        uses_summary: true,
                                    },
                                );
                                seeded_from_scope = true;
                                break;
                            }
                        }
                    }
                }
            }

            // Handler-param auto-seed: formal parameters whose names imply
            // user input (e.g. `userInput`, `payload`, `cmd`) start tainted
            // so downstream sinks still fire when a function has no
            // registered caller (typical for controller methods, handler
            // dispatch functions, and stream lambda bodies). Skipped in
            // summary-extraction mode so baseline probes keep their
            // intrinsic-source contract. Gate is set by the caller: for
            // JS/TS only bodies with no known caller in the file or the
            // call graph (and never inlined callees), for Java only
            // AnonymousFunction bodies.
            //
            // The `Param` branch fires for both real formal parameters and
            // synthetic externals injected by lowering for free / closure-
            // captured variables (`SsaBody.synthetic_externals`).  Only real
            // formals should receive the heuristic seed: a closure capturing
            // an out-of-scope `userId` / `cmd` / `payload` is NOT a handler
            // entry point — the variable is supplied by the enclosing scope
            // and seeding it here produces phantom sources anchored to the
            // function's declaration line.
            if transfer.auto_seed_handler_params
                && !seeded_from_scope
                && matches!(&inst.op, SsaOp::Param { .. })
                && !ssa.synthetic_externals.contains(&inst.value)
            {
                if let Some(var_name) = ssa
                    .value_defs
                    .get(inst.value.0 as usize)
                    .and_then(|vd| vd.var_name.as_deref())
                {
                    // Direct match: the Param's name itself is a handler
                    // identifier (e.g. `input`, `cmd`, `userId`).
                    //
                    // Root-prefix match: dotted-path Params produced by
                    // lowering for member-expression uses inside the body
                    // (`input.cmd` — an unbacked phantom Param) inherit the
                    // seed when their *root* is a handler-param formal.
                    // Without this, the field-aware suppression downstream
                    // sees `input.cmd` as a "clean field" and strips
                    // `input`'s taint, even though `input.cmd` is just a
                    // structural projection of the auto-seeded formal.
                    let root_is_handler = var_name
                        .split_once('.')
                        .map(|(root, _)| crate::labels::is_js_ts_handler_param_name(root))
                        .unwrap_or(false);
                    // Destructured Express request param (`({ query }, res) =>
                    // …`): `query` lowers as a bare `Param`, so the textual
                    // `req.query` source label never matches. Seed it only when
                    // a sibling response param is present (the route-handler
                    // signal), so a plain `paginate(query)` stays un-seeded.
                    let is_destructured_request_field =
                        crate::labels::is_express_request_field_name(var_name) && {
                            let eb = &ssa.blocks[ssa.entry.0 as usize];
                            eb.phis.iter().chain(eb.body.iter()).any(|i| {
                                matches!(i.op, SsaOp::Param { .. })
                                    && ssa
                                        .value_defs
                                        .get(i.value.0 as usize)
                                        .and_then(|vd| vd.var_name.as_deref())
                                        .map(crate::labels::is_handler_response_param_name)
                                        .unwrap_or(false)
                            })
                        };
                    // Request-bound formal (`@Query('q') q`, `@Body() dto`) or
                    // a field path rooted at one (`dto.cmd`): the framework
                    // fills it from the request whatever its name.
                    let root = var_name.split('.').next().unwrap_or(var_name);
                    // Only TypeScript decorators set the flag for this seed;
                    // other languages fill it for their own routing and the
                    // seeding passes for those read it elsewhere.
                    let is_request_bound = matches!(transfer.lang, Lang::TypeScript)
                        && transfer
                            .param_route_capture
                            .is_some_and(|flags| flags.iter().any(|f| *f))
                        && request_bound_formal(ssa, transfer, root);
                    if crate::labels::is_js_ts_handler_param_name(var_name)
                        || root_is_handler
                        || is_destructured_request_field
                        || is_request_bound
                    {
                        let origin = TaintOrigin {
                            node: inst.cfg_node,
                            source_kind: SourceKind::UserInput,
                            source_span: None,
                        };
                        state.set(
                            inst.value,
                            VarTaint {
                                caps: Cap::all(),
                                origins: SmallVec::from_elem(origin, 1),
                                uses_summary: false,
                            },
                        );
                    }
                }
            }
        }

        SsaOp::Phi(_) => {
            // Phis processed separately above, shouldn't appear in body
        }

        SsaOp::Undef => {
            // Undef is a phi-operand sentinel that lives in block 0's
            // body so it has a valid `value_defs` entry. It contributes
            // no taint: leave `state` unchanged so the phi operand
            // lookup (`state.get(operand_val)`) returns `None` for
            // predecessors whose incoming edge carries no definition.
        }

        SsaOp::FieldProj {
            receiver, field, ..
        } => {
            // Field projection: pass the receiver's full taint record
            // through to the projected value. Untainted receiver →
            // untainted projection (no entry inserted).
            let mut combined: Option<VarTaint> = state.get(*receiver).cloned();

            // W4: collect cell validation channels alongside taint.
            // `must` AND-intersects across the contributing cells; a
            // single un-validated cell wins because it represents a
            // path on which the projection isn't validated.  `may`
            // OR-unions.
            let mut cell_must_all: Option<bool> = None;
            let mut cell_may_any = false;

            // When per-body PointsToFacts are available, also union
            // taint from each `(loc, field)` cell for `loc ∈ pt(receiver)`.
            // Carries cross-method field flow within a single body.
            if let Some(pf) = transfer.pointer_facts {
                let pt = pf.pt(*receiver);
                if !pt.is_empty() && !pt.is_top() {
                    for loc in pt.iter() {
                        // Read the specific `(loc, *field)` cell first
                        // (per-field-name flow from cross-call writes).
                        // When it's absent, fall back to the
                        // `(loc, ANY_FIELD)` wildcard, populated by the
                        // [`ContainerOp::Writeback`] handler for sinks
                        // like `json.NewDecoder(r.Body).Decode(&dest)`
                        // that taint every field of the destination
                        // wholesale.  The fallback is gated on
                        // specific-field absence so existing field-cell
                        // semantics are bit-identical when the writer
                        // used a named field. ANY_FIELD is distinct
                        // from `ELEM` (container-element wildcard) to
                        // avoid a struct-with-`length`-field reading
                        // taint from a sibling array's `push` writes.
                        let mut hit_specific = false;
                        for field_id in [*field, crate::ssa::ir::FieldId::ANY_FIELD].iter().copied()
                        {
                            if field_id == crate::ssa::ir::FieldId::ANY_FIELD && hit_specific {
                                break;
                            }
                            if field_id == crate::ssa::ir::FieldId::ANY_FIELD
                                && *field == crate::ssa::ir::FieldId::ANY_FIELD
                            {
                                continue;
                            }
                            let key = crate::taint::ssa_transfer::state::FieldTaintKey {
                                loc,
                                field: field_id,
                            };
                            if let Some(cell) = state.get_field(key) {
                                if field_id == *field {
                                    hit_specific = true;
                                }
                                let t = cell.taint.clone();
                                cell_must_all = Some(match cell_must_all {
                                    Some(prev) => prev && cell.validated_must,
                                    None => cell.validated_must,
                                });
                                cell_may_any |= cell.validated_may;
                                combined = Some(match combined {
                                    Some(mut acc) => {
                                        acc.caps |= t.caps;
                                        acc.uses_summary |= t.uses_summary;
                                        // A7 audit: route the cell's origins
                                        // through `push_origin_bounded` so the
                                        // cap-driven survivor selection (sorted
                                        // by `origin_sort_key`, deterministic
                                        // truncation when over cap, observability
                                        // counter increments) applies the same
                                        // way as the per-SSA-value lattice.  The
                                        // pre-A7 inline walk only deduped by
                                        // node and silently grew past
                                        // `effective_max_origins` when the cell
                                        // had a wider origin set than the cap.
                                        for o in &t.origins {
                                            push_origin_bounded(&mut acc.origins, *o);
                                        }
                                        acc
                                    }
                                    None => {
                                        // First contribution: still apply the
                                        // bounded-push so a cell built up
                                        // above-cap upstream gets re-bounded
                                        // here at read time.  `push_origin_bounded`
                                        // dedups by node, sorts deterministically.
                                        let mut bounded: SmallVec<[TaintOrigin; 2]> =
                                            SmallVec::new();
                                        for o in &t.origins {
                                            push_origin_bounded(&mut bounded, *o);
                                        }
                                        VarTaint {
                                            caps: t.caps,
                                            origins: bounded,
                                            uses_summary: t.uses_summary,
                                        }
                                    }
                                });
                            }
                        }
                    }
                }
            }

            if let Some(t) = combined {
                state.set(inst.value, t);
            }

            // W4: seed the projected value's symbol-level validation
            // bits from the cells that fed it.  This is the read-side
            // counterpart to the W1 / W2 / W3 cell-write hooks: if
            // every cell that contributed to this projection was
            // must-validated, the projected value is must-validated;
            // any may-validated cell sets may.  Skipped when no cell
            // contributed (`cell_must_all == None`).
            if let Some(must_all) = cell_must_all {
                if let Some(name) = ssa
                    .value_defs
                    .get(inst.value.0 as usize)
                    .and_then(|vd| vd.var_name.as_deref())
                {
                    if let Some(sym) = transfer.interner.get(name) {
                        if must_all {
                            state.validated_must.insert(sym);
                        }
                        if cell_may_any {
                            state.validated_may.insert(sym);
                        }
                    }
                }
            }
        }
    }

    if let Some(names) = info.bson_structure.as_deref()
        && !info.bson_inline_structure_source(names)
        && state
            .get(inst.value)
            .is_some_and(|t| t.caps.contains(Cap::NOSQL_QUERY))
        && !inst_use_values(inst).iter().any(|v| {
            ssa.value_defs
                .get(v.0 as usize)
                .and_then(|d| d.var_name.as_deref())
                .is_some_and(|n| names.binary_search_by(|s| s.as_str().cmp(n)).is_ok())
                && state
                    .get(*v)
                    .is_some_and(|t| t.caps.contains(Cap::NOSQL_QUERY))
        })
        && let Some(mut taint) = state.get(inst.value).cloned()
    {
        taint.caps.remove(Cap::NOSQL_QUERY);
        state.set(inst.value, taint);
    }
    // Container read counterpart, post-match. Also invoked inline
    // before container-handled early-returns inside the Call arm.
    if matches!(&inst.op, SsaOp::Call { .. }) {
        apply_container_elem_read_w4(inst, ssa, transfer, state);
        apply_container_read_receiver_validation(inst, ssa, transfer, state);
    }

    // Constraint propagation through instructions.
    //
    // `path_env` is `Arc`-shared (copy-on-write). Reads (`env.get`) borrow
    // through the `Arc` without cloning; `Arc::make_mut` is taken lazily,
    // only once a mutation is actually about to happen. Instructions that
    // fall through to the `_ =>` arm (the common case: calls, phis, sources,
    // multi-use assigns) never deep-copy the env, so a block performing no
    // constraint refinement shares its predecessor's `PathEnv` for free.
    if let Some(env_arc) = state.path_env.as_mut() {
        match &inst.op {
            SsaOp::Assign(uses) if uses.len() == 1 => {
                // Copy: propagate facts from source to destination.
                // Read first (immutable, no clone), decide whether any
                // mutation is needed, then `make_mut` once.
                let src_fact = env_arc.get(uses[0]);
                let do_copy = !src_fact.is_top()
                    && !(transfer.lang == Lang::Python
                        && src_fact
                            .types
                            .as_singleton()
                            .is_some_and(|kind| kind.is_ldap_connection())
                        && cfg[inst.cfg_node].python_value != Some(crate::cfg::PythonValue::Name));
                // Cast/assertion type narrowing.
                //
                // If this Assign's CFG node is a cast/type-assertion expression,
                // narrow the destination value's type in PathEnv.
                //
                // Semantics vary by language:
                // - Java casts: runtime-checked, type is reliably narrowed
                // - TypeScript `as`: compile-time assertion only, not runtime proof
                // - Go type assertions: runtime-checked (direct form)
                //
                // In ALL cases: taint is preserved. Narrowing the type does NOT
                // erase taint, a tainted value cast to String is still tainted.
                let node_info = &cfg[inst.cfg_node];
                let cast_kind = node_info
                    .cast_target_type
                    .as_ref()
                    .and_then(|cast_type| crate::constraint::solver::parse_type_name(cast_type));
                if do_copy || cast_kind.is_some() {
                    let env = Arc::make_mut(env_arc);
                    if do_copy {
                        env.refine(inst.value, &src_fact);
                        env.assert_equal(inst.value, uses[0]);
                    }
                    if let Some(kind) = cast_kind {
                        let mut fact = constraint::ValueFact::top();
                        fact.types = constraint::TypeSet::singleton(&kind);
                        fact.null = constraint::Nullability::NonNull;
                        env.refine(inst.value, &fact);
                    }
                }
            }
            SsaOp::Const(Some(text)) => {
                // Constant: seed fact from literal value
                if let Some(cv) = constraint::ConstValue::parse_literal(text) {
                    let env = Arc::make_mut(env_arc);
                    let mut fact = constraint::ValueFact::top();
                    fact.exact = Some(cv.clone());
                    match &cv {
                        constraint::ConstValue::Int(i) => {
                            fact.lo = Some(*i);
                            fact.hi = Some(*i);
                            fact.types = constraint::TypeSet::singleton(
                                &crate::ssa::type_facts::TypeKind::Int,
                            );
                            fact.null = constraint::Nullability::NonNull;
                        }
                        constraint::ConstValue::Bool(b) => {
                            fact.bool_state = if *b {
                                constraint::BoolState::True
                            } else {
                                constraint::BoolState::False
                            };
                            fact.types = constraint::TypeSet::singleton(
                                &crate::ssa::type_facts::TypeKind::Bool,
                            );
                            fact.null = constraint::Nullability::NonNull;
                        }
                        constraint::ConstValue::Null => {
                            fact.null = constraint::Nullability::Null;
                            fact.types = constraint::TypeSet::singleton(
                                &crate::ssa::type_facts::TypeKind::Null,
                            );
                        }
                        constraint::ConstValue::Str(_) => {
                            fact.types = constraint::TypeSet::singleton(
                                &crate::ssa::type_facts::TypeKind::String,
                            );
                            fact.null = constraint::Nullability::NonNull;
                        }
                    }
                    env.refine(inst.value, &fact);
                }
            }
            _ => {
                // All other ops: no constraint propagation (conservative)
            }
        }
    }

    // Forward abstract value transfer. `Arc::make_mut` forks the shared
    // AbstractState lazily, the first mutating instruction in a block pays
    // the single deep copy; all later instructions mutate the now-unique Arc
    // in place. Stored snapshots (exit-state, pred_states) keep sharing the
    // pre-fork Arc as refcount bumps.
    if let Some(ref mut abs) = state.abstract_state {
        transfer_abstract(inst, cfg, Arc::make_mut(abs), Some(transfer.lang));
    }

    // Cross-file abstract return injection.
    // Applied after transfer_abstract so summary-provided facts override the
    // default Top that transfer_abstract assigns to unknown callees.
    if let Some(ref abs_val) = callee_return_abstract {
        if let Some(ref mut abs) = state.abstract_state {
            Arc::make_mut(abs).set(inst.value, abs_val.clone());
        }
    }

    if transfer.lang == Lang::Rust {
        rust_rooted_format_path(inst, info, state, ssa, transfer);
    }
}

/// `format!("/srv/files/{}", name)` where every tainted argument is proven
/// free of `..` components: the result is a path under the literal root.
///
/// The CFG pass sets [`NodeInfo::format_path_root`] only when every
/// placeholder of the template fills whole components after a `/` and the
/// literal text has no `..`, so a component of the result is `..` only when
/// an argument has one.  Arguments the taint state does not mark are written
/// by the program itself and are not read.  The root is the template's
/// literal head, which ends in a separator, so a sibling directory sharing
/// its name (`/srv/files-old`) is not inside it.
fn rust_rooted_format_path(
    inst: &SsaInst,
    info: &NodeInfo,
    state: &mut SsaTaintState,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
) {
    let SsaOp::Call { callee, .. } = &inst.op else {
        return;
    };
    if callee != "format" {
        return;
    }
    if let Some(format) = info.directory_format.as_deref() {
        let Some(abs) = state.abstract_state.as_mut() else {
            return;
        };
        let Some(leaf) = inst
            .uses_iter()
            .into_iter()
            .find(|v| ssa.def_of(*v).var_name.as_deref() == Some(&format.leaf))
        else {
            return;
        };
        if abs.get(leaf).path.dotdot == crate::abstract_interp::Tri::No
            && format
                .accessors
                .iter()
                .all(|a| accessor_returns_string(a, transfer))
        {
            let abs = Arc::make_mut(abs);
            let mut value = abs.get(inst.value);
            value.path = crate::abstract_interp::PathFact::top()
                .with_dotdot_cleared()
                .with_prefix_lock(crate::abstract_interp::path_domain::OPAQUE_PREFIX_LOCK);
            value.path.absolute = crate::abstract_interp::Tri::Yes;
            abs.set(inst.value, value);
        }
        return;
    }
    let Some(root) = info.format_path_root.as_deref() else {
        return;
    };
    if !root.starts_with('/')
        || !crate::abstract_interp::path_domain::root_ends_with_separator(root)
    {
        return;
    }
    let Some(abs) = state.abstract_state.as_ref() else {
        return;
    };
    let mut tainted = 0usize;
    for v in inst_use_values(inst) {
        if state.get(v).is_none_or(|t| t.caps.is_empty()) {
            continue;
        }
        if abs.get(v).path.dotdot != crate::abstract_interp::Tri::No {
            return;
        }
        tainted += 1;
    }
    if tainted == 0 {
        return;
    }
    let mut fact = crate::abstract_interp::PathFact::top()
        .with_dotdot_cleared()
        .with_prefix_lock(root);
    fact.absolute = crate::abstract_interp::Tri::Yes;
    if let Some(abs) = state.abstract_state.as_mut() {
        let abs = Arc::make_mut(abs);
        let mut value = abs.get(inst.value);
        value.path = fact;
        abs.set(inst.value, value);
    }
}

/// Resolve inherent methods on a type from this file or an explicitly named
/// sibling module. A same-name method in another module cannot vouch for the
/// bytes an unknown `Display` implementation will write.
fn accessor_returns_string(
    accessor: &crate::cfg::rust_format_dirs::StringAccessor,
    transfer: &SsaTaintTransfer,
) -> bool {
    use crate::ssa::type_facts::TypeKind;
    use std::path::Path;
    let Some(global) = transfer.global_summaries else {
        return false;
    };
    let current = Path::new(transfer.namespace);
    let mut components = accessor.receiver_type.rsplit("::");
    let Some(owner) = components.next() else {
        return false;
    };
    let qualified = format!("{owner}::{}", accessor.method);
    let [key] = global.keys_qualified(Lang::Rust, &qualified) else {
        return false;
    };
    let method_file = Path::new(&key.namespace);
    let expected_module = match (components.next(), components.next(), components.next()) {
        (None, None, None) => method_file == current,
        (Some(module), Some("super"), None)
            if !matches!(
                current.file_stem().and_then(|n| n.to_str()),
                Some("lib" | "main" | "mod")
            ) =>
        {
            current.parent().is_some_and(|dir| {
                method_file == dir.join(module).with_extension("rs")
                    || method_file == dir.join(module).join("mod.rs")
            })
        }
        _ => false,
    };
    expected_module
        && global
            .get_ssa(key)
            .is_some_and(|s| s.return_type == Some(TypeKind::String))
}

/// Get all SSA values used by an instruction.
pub(in crate::taint::ssa_transfer) fn inst_use_values(inst: &SsaInst) -> Vec<SsaValue> {
    match &inst.op {
        SsaOp::Phi(operands) => operands.iter().map(|(_, v)| *v).collect(),
        SsaOp::Assign(uses) => uses.to_vec(),
        SsaOp::Call { args, receiver, .. } => {
            let mut vals = Vec::new();
            if let Some(rv) = receiver {
                vals.push(*rv);
            }
            for arg in args {
                vals.extend(arg.iter());
            }
            vals
        }
        SsaOp::FieldProj { receiver, .. } => vec![*receiver],
        SsaOp::Source
        | SsaOp::Const(_)
        | SsaOp::Param { .. }
        | SsaOp::SelfParam
        | SsaOp::CatchParam
        | SsaOp::Nop
        | SsaOp::Undef => Vec::new(),
    }
}

/// Rebuilding a struct after a sanitized field write preserves the other
/// fields. Replay only their most recent explicit writes so overwriting the
/// last raw field also cleans the aggregate. The stored field itself is
/// already transferred separately and receives no sibling taint.
fn restore_sibling_fields(target: SsaValue, masks: Cap, state: &mut SsaTaintState, ssa: &SsaBody) {
    let Some(&(mut prior, written)) = ssa.field_writes.get(&target) else {
        return;
    };
    if masks.is_empty() || !state.get(prior).is_some_and(|t| t.caps.intersects(masks)) {
        return;
    }
    let mut seen: SmallVec<[_; 4]> = smallvec::smallvec![written];
    for _ in 0..32 {
        let Some(&(previous, field)) = ssa.field_writes.get(&prior) else {
            break;
        };
        if !seen.contains(&field) {
            seen.push(field);
            if let Some(SsaOp::Assign(values)) = op_for_value(ssa, prior)
                && let [value] = values.as_slice()
                && let Some(taint) = state.get(*value).cloned()
            {
                let caps = masks & taint.caps;
                if !caps.is_empty() {
                    super::containers::merge_taint_into(state, target, caps, &taint.origins);
                }
            }
        }
        prior = previous;
    }
}
