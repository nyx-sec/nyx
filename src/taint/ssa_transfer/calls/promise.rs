use crate::taint::ssa_transfer::calls::inline_analysis::inline_analyse_callee_with_seeds;
use crate::taint::ssa_transfer::*;

/// Phase 03: handle JS/TS Promise-callback method calls (`.then(cb)`,
/// `.catch(cb)`, `.finally(cb)`).
///
/// Returns `true` when the call was recognised as a Promise callback and
/// fully handled here (caller returns from the Call arm without further
/// processing).  Returns `false` for any other call.
///
/// Semantics:
///   * `p.then(cb)` — `cb`'s first parameter receives `p`'s resolved-value
///     taint; result of `then(cb)` carries `cb`'s return taint plus a
///     conservative copy of `p`'s taint (subsequent `.then` calls in a
///     chain re-feed it).
///   * `p.catch(cb)` — same shape as `.then`.  The receiver may have
///     resolved or rejected, but at the taint level we treat both
///     identically (caps are coarse enough that a rejection-only flow
///     does not need a separate channel).
///   * `p.finally(cb)` — `cb` takes no value parameter; result is `p`'s
///     taint unchanged.
pub(in crate::taint::ssa_transfer) fn try_apply_promise_callback(
    inst: &SsaInst,
    info: &crate::cfg::NodeInfo,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &mut SsaTaintState,
    transfer: &SsaTaintTransfer,
    cfg: &Cfg,
    caller_ssa: &SsaBody,
) -> bool {
    let leaf = crate::callgraph::callee_leaf_name(callee);
    if !crate::labels::is_promise_callback_method(transfer.lang.as_str(), leaf) {
        return false;
    }

    // Upstream Promise taint = receiver taint + every non-callback arg's
    // taint.  When the upstream is a chained expression
    // (`Promise.resolve(req.body).then(cb)`), tree-sitter's receiver field
    // resolves to the chain-root identifier (`Promise` here), which has no
    // useful taint; the chained subexpression's taint instead surfaces in
    // the implicit-uses arg group emitted by SSA `build_call_args`.
    // Unioning both channels covers the named-promise (`p.then(cb)`),
    // chained (`Promise.resolve(x).then(cb)`), and `await`-wrapped
    // (`await p.then(cb)` lowered to `Assign` over the call result) shapes.
    let mut receiver_taint = VarTaint {
        caps: Cap::empty(),
        origins: SmallVec::new(),
        uses_summary: false,
    };
    if let Some(rv) = receiver {
        if let Some(t) = state.get(*rv) {
            receiver_taint.caps |= t.caps;
            for o in &t.origins {
                push_origin_bounded(&mut receiver_taint.origins, *o);
            }
            receiver_taint.uses_summary |= t.uses_summary;
        }
    }
    for (idx, arg_group) in args.iter().enumerate() {
        if idx == 0 {
            // Skip the callback argument itself; its taint is the function
            // reference, not the value flowed into the callback.
            continue;
        }
        for &v in arg_group {
            if let Some(t) = state.get(v) {
                receiver_taint.caps |= t.caps;
                for o in &t.origins {
                    push_origin_bounded(&mut receiver_taint.origins, *o);
                }
                receiver_taint.uses_summary |= t.uses_summary;
            }
        }
    }
    // Chained-receiver shape (`Promise.resolve(req.body).then(cb)`): the inner
    // `Promise.resolve` collapses into the outer `.then` CFG node, so the
    // resolved-value Source label rides on the `.then` node's labels rather
    // than on a separate SSA op the receiver/args reach.  Union those Source
    // caps so the chained shape seeds the callback's param[0] the same way
    // the named-promise shape does.  Synthesise a minimal origin pointing
    // at the `.then` node so the seed carries provenance.
    let label_source_caps = info
        .taint
        .labels
        .iter()
        .filter_map(|l| match l {
            DataLabel::Source(bits) => Some(*bits),
            _ => None,
        })
        .fold(Cap::empty(), |acc, b| acc | b);
    if !label_source_caps.is_empty() {
        receiver_taint.caps |= label_source_caps;
        let synthetic_origin = TaintOrigin {
            node: inst.cfg_node,
            source_kind: crate::labels::infer_source_kind(label_source_caps, callee),
            source_span: None,
        };
        if !receiver_taint
            .origins
            .iter()
            .any(|o| o.node == inst.cfg_node)
        {
            push_origin_bounded(&mut receiver_taint.origins, synthetic_origin);
        }
    }
    let receiver_taint: Option<VarTaint> = if receiver_taint.caps.is_empty() {
        None
    } else {
        Some(receiver_taint)
    };

    // Combine receiver taint into the result so chain-style `.then().then()`
    // continues to flow even when the callback's body is opaque or absent
    // (e.g. trailing `.then(console.log)`).  For `finally`, callback has no
    // value param and the chain just forwards `p`.
    let mut combined_caps = Cap::empty();
    let mut combined_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut combined_summary = false;
    if let Some(ref rt) = receiver_taint {
        combined_caps |= rt.caps;
        for o in &rt.origins {
            push_origin_bounded(&mut combined_origins, *o);
        }
        combined_summary |= rt.uses_summary;
    }

    if !matches!(leaf, "finally") {
        // Pull the callback function out of arg[0]; the .finally callback
        // has no resolved-value parameter so its inline analysis does not
        // need a seed and we leave the callback opaque (chain just
        // forwards `p`).
        if let Some(cb_arg) = args.first() {
            for &cb_v in cb_arg {
                let cb_name = caller_ssa
                    .value_defs
                    .get(cb_v.0 as usize)
                    .and_then(|vd| vd.var_name.as_deref());
                let Some(name) = cb_name else { continue };
                // Promise callbacks accept only the resolved value as
                // arg[0]; build synthetic args so the existing
                // `arg_uses → param_seed` path still runs (constants,
                // origin chain truncation, abstract-state seeding).
                // The dedicated `promise_callback_seeds` channel then
                // unions the receiver's taint into param[0]'s entry
                // state for callbacks whose declared arity is zero
                // (e.g. `() => doStuff()` reading from a closed-over
                // promise field).
                let synthetic_args: Vec<SmallVec<[SsaValue; 2]>> = Vec::new();
                let seeds: smallvec::SmallVec<[(usize, VarTaint); 1]> =
                    if let Some(ref rt) = receiver_taint {
                        smallvec::smallvec![(0, rt.clone())]
                    } else {
                        smallvec::SmallVec::new()
                    };
                if let Some(result) = inline_analyse_callee_with_seeds(
                    name,
                    &synthetic_args,
                    &None,
                    state,
                    transfer,
                    cfg,
                    caller_ssa,
                    inst,
                    seeds.as_slice(),
                ) {
                    if let Some(rt) = result.return_taint {
                        combined_caps |= rt.caps;
                        for o in &rt.origins {
                            push_origin_bounded(&mut combined_origins, *o);
                        }
                        combined_summary |= rt.uses_summary;
                    }
                }
            }
        }
    }

    // Source/sanitizer labels on the .then/.catch node itself stay
    // honoured: a custom rule that taints `then` (rare but possible) or
    // sanitises it should still apply.
    for lbl in &info.taint.labels {
        match lbl {
            DataLabel::Source(bits) => {
                combined_caps |= *bits;
                let source_kind = crate::labels::infer_source_kind(*bits, callee);
                let origin = TaintOrigin {
                    node: inst.cfg_node,
                    source_kind,
                    source_span: None,
                };
                if !combined_origins.iter().any(|o| o.node == inst.cfg_node) {
                    combined_origins.push(origin);
                }
            }
            DataLabel::Sanitizer(bits) => {
                combined_caps &= !*bits;
            }
            _ => {}
        }
    }

    if combined_caps.is_empty() {
        state.remove(inst.value);
    } else {
        state.set(
            inst.value,
            VarTaint {
                caps: combined_caps,
                origins: combined_origins,
                uses_summary: combined_summary,
            },
        );
    }
    true
}

/// Phase 03: handle JS/TS `Promise.resolve|all|allSettled|race(...)`.
///
/// For all four shapes the conservative approximation is: result = union
/// of every argument's taint.  `Promise.all` would in principle produce
/// a per-element-tainted array, but downstream destructuring already
/// taints all bindings via the existing destructuring handling, so the
/// scalar union is precise enough at the recall-gap level.
pub(in crate::taint::ssa_transfer) fn try_apply_promise_combinator(
    inst: &SsaInst,
    info: &crate::cfg::NodeInfo,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &mut SsaTaintState,
    transfer: &SsaTaintTransfer,
) -> bool {
    if crate::labels::is_promise_combinator(transfer.lang.as_str(), callee).is_none() {
        return false;
    }

    let mut caps = Cap::empty();
    let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut uses_summary = false;
    for arg_group in args {
        for &v in arg_group {
            if let Some(taint) = state.get(v) {
                caps |= taint.caps;
                uses_summary |= taint.uses_summary;
                for o in &taint.origins {
                    push_origin_bounded(&mut origins, *o);
                }
            }
        }
    }

    // Honour custom Source/Sanitizer labels on the Promise.* call node.
    for lbl in &info.taint.labels {
        match lbl {
            DataLabel::Source(bits) => {
                caps |= *bits;
                let source_kind = crate::labels::infer_source_kind(*bits, callee);
                let origin = TaintOrigin {
                    node: inst.cfg_node,
                    source_kind,
                    source_span: None,
                };
                if !origins.iter().any(|o| o.node == inst.cfg_node) {
                    origins.push(origin);
                }
            }
            DataLabel::Sanitizer(bits) => caps &= !*bits,
            _ => {}
        }
    }

    if caps.is_empty() {
        state.remove(inst.value);
    } else {
        state.set(
            inst.value,
            VarTaint {
                caps,
                origins,
                uses_summary,
            },
        );
    }
    true
}
