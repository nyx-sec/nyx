use crate::taint::ssa_transfer::calls::local_names::caller_container_for;
#[cfg(not(feature = "dynamic"))]
use crate::taint::ssa_transfer::calls::local_names::with_indexed_local_candidates;
use crate::taint::ssa_transfer::calls::resolve::receiver_type_prefix;
#[cfg(not(feature = "dynamic"))]
use crate::taint::ssa_transfer::calls::resolve::rust_method_target;
use crate::taint::ssa_transfer::*;

// ── Context-Sensitive Inline Analysis Functions ───────────────────────

/// Build a compact taint signature from the actual argument taint at a call site.
/// Cache-key builder.  Folds optional Phase 03 promise-callback seeds in.
///
/// Cap bits from `promise_callback_seeds[i] = (idx, taint)` are unioned
/// onto position `idx` of the signature so two cache lookups for the
/// same callback function but different receiver-promise taints map to
/// distinct entries.  Without this, an unseeded `cb()` call earlier in
/// the same file would poison the cache for a later seeded
/// `p.then(cb)`.
fn build_arg_taint_sig_with_seeds(
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &SsaTaintState,
    promise_callback_seeds: PromiseCallbackSeeds<'_>,
) -> ArgTaintSig {
    let mut sig: SmallVec<[(usize, u32); 4]> = SmallVec::new();

    // Receiver taint at position usize::MAX (sentinel)
    if let Some(rv) = receiver {
        if let Some(taint) = state.get(*rv) {
            sig.push((usize::MAX, taint.caps.bits()));
        }
    }

    // Per-argument-position taint
    for (i, arg_vals) in args.iter().enumerate() {
        let mut caps = Cap::empty();
        for v in arg_vals {
            if let Some(taint) = state.get(*v) {
                caps |= taint.caps;
            }
        }
        if !caps.is_empty() {
            sig.push((i, caps.bits()));
        }
    }

    // Phase 03: fold extra param seeds into the signature so two
    // callers seeding the same callback with different caps cache
    // separately.
    for (idx, seed) in promise_callback_seeds {
        if seed.caps.is_empty() {
            continue;
        }
        if let Some(slot) = sig.iter_mut().find(|(j, _)| *j == *idx) {
            slot.1 |= seed.caps.bits();
        } else {
            sig.push((*idx, seed.caps.bits()));
        }
    }

    sig.sort_by_key(|(idx, _)| *idx);
    ArgTaintSig(sig)
}

/// Attempt context-sensitive inline analysis of a callee at a specific call site.
///
/// Returns `Some(InlineResult)` if inline analysis succeeded, `None` if the
/// callee is unavailable, the body is too large, or we're already at depth limit.
///
/// Resolution ordering for the callee body:
///
/// 1. **Intra-file** (`transfer.callee_bodies`): resolve the callee via
///    [`resolve_local_func_key`] against this file's local summaries and
///    look up the body by canonical [`FuncKey`].  This is the intra-file
///    context-sensitive path.
/// 2. **Cross-file**: if (1) misses but
///    [`GlobalSummaries::resolve_callee`] resolves the call site to a
///    cross-file [`FuncKey`], look up the body in
///    `transfer.cross_file_bodies`.  Both in-memory and indexed-scan
///    bodies are usable here: the former arrives with `body_graph`
///    already set (pass 1), the latter has it rehydrated from
///    `node_meta` via [`rebuild_body_graph`] at load time.
///
/// The cache ([`InlineCache`]) is keyed by `(FuncKey, ArgTaintSig)`.
/// `FuncKey` carries the callee's namespace, so cross-file and intra-file
/// entries never collide even when two files define same-leaf helpers.
pub(in crate::taint::ssa_transfer) fn inline_analyse_callee(
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &SsaTaintState,
    transfer: &SsaTaintTransfer,
    cfg: &Cfg,
    caller_ssa: &SsaBody,
    call_inst: &SsaInst,
) -> Option<InlineResult> {
    inline_analyse_callee_with_seeds(
        callee,
        args,
        receiver,
        state,
        transfer,
        cfg,
        caller_ssa,
        call_inst,
        &[],
    )
}

/// Promise-callback seed entries plumbed into [`inline_analyse_callee_with_seeds`].
///
/// Each entry is `(param_idx, seed)`: when the inline-analyzed callee binds
/// `Param { index: param_idx }`, the corresponding parameter's entry-state
/// taint is unioned with `seed` *before* `run_ssa_taint_full` executes.
///
/// Phase 03 uses this to seed the first parameter of a `.then(cb)` /
/// `.catch(cb)` callback with the receiver Promise's resolved-value taint
/// when the callback itself is the inlined callee (the outer `.then` call's
/// receiver does not appear in `args`, so the existing `arg → param` seed
/// mechanism would otherwise lose the flow).
pub(crate) type PromiseCallbackSeeds<'a> = &'a [(usize, VarTaint)];

/// Resolve callback arguments: when a call argument refers to a known
/// function name (resolvable to a `FuncKey` in `local_summaries` and present
/// in `callee_bodies`), record the mapping `callee param name → target
/// FuncKey` so the callee's analysis can resolve calls through the
/// parameter.
///
/// This is consulted by `resolve_callee` step -1.  Because the resolved
/// bindings shape the callee's return taint but are NOT reflected in the
/// `(FuncKey, ArgTaintSig)` inline-cache key (function references are
/// typically untainted, so different callbacks produce identical sigs),
/// callers MUST skip the inline cache (both lookup and insert) whenever the
/// returned map is non-empty, otherwise a call site passing `safeCb` could
/// reuse / poison the cached shape of a call site passing `sourceCb`.
fn compute_callback_bindings(
    callee_ssa: &SsaBody,
    args: &[SmallVec<[SsaValue; 2]>],
    transfer: &SsaTaintTransfer,
    caller_ssa: &SsaBody,
) -> HashMap<String, FuncKey> {
    let mut callback_bindings: HashMap<String, FuncKey> = HashMap::new();
    for block in &callee_ssa.blocks {
        for inst in block.phis.iter().chain(block.body.iter()) {
            if let SsaOp::Param { index } = &inst.op {
                if let Some(param_name) = inst.var_name.as_ref() {
                    if *index < args.len() {
                        for v in &args[*index] {
                            if let Some(arg_var_name) = caller_ssa
                                .value_defs
                                .get(v.0 as usize)
                                .and_then(|vd| vd.var_name.as_deref())
                            {
                                let norm = callee_leaf_name(arg_var_name);
                                let hint_raw = callee_container_hint(arg_var_name);
                                let hint = if hint_raw.is_empty() {
                                    None
                                } else {
                                    Some(hint_raw)
                                };
                                if let Some(target_key) = resolve_local_func_key(
                                    transfer.local_summaries,
                                    transfer.lang,
                                    transfer.namespace,
                                    norm,
                                    hint,
                                ) {
                                    if transfer
                                        .callee_bodies
                                        .is_some_and(|cb| cb.contains_key(&target_key))
                                    {
                                        callback_bindings.insert(param_name.clone(), target_key);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    callback_bindings
}

#[cfg(not(feature = "dynamic"))]
/// Whether `q` is written on the caller's own instance with a self keyword
/// (`this.m(..)`, `self.m(..)`, `$this->m(..)`, `static::m(..)`) and the
/// caller's class defines a function named `q.name` in this file.  A bare
/// call is not counted (in JS, Python and PHP it never reaches a method),
/// nor is a Go receiver variable, which any value of another type can
/// spell the same way.
fn own_class_defines(transfer: &SsaTaintTransfer, callee: &str, q: &CalleeQuery<'_>) -> bool {
    let Some(cc) = q.caller_container.filter(|c| !c.is_empty()) else {
        return false;
    };
    // The whole receiver, not only its last segment: `this.repo.m(..)` is
    // a call on a field.
    let receiver = ["::", "->", "."]
        .iter()
        .filter_map(|sep| callee.rfind(sep).map(|i| &callee[..i]))
        .max_by_key(|r| r.len());
    if !receiver.is_some_and(|r| matches!(r, "this" | "self" | "$this" | "static" | "Self" | "cls"))
    {
        return false;
    }
    let defined = |keys: &[&FuncKey]| keys.iter().any(|k| k.container == cc);
    with_indexed_local_candidates(q.name, transfer.lang, defined).unwrap_or_else(|| {
        transfer
            .local_summaries
            .keys()
            .any(|k| k.lang == transfer.lang && k.name == q.name && k.container == cc)
    })
}

pub(in crate::taint::ssa_transfer) fn inline_analyse_callee_with_seeds(
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &SsaTaintState,
    transfer: &SsaTaintTransfer,
    cfg: &Cfg,
    caller_ssa: &SsaBody,
    call_inst: &SsaInst,
    promise_callback_seeds: PromiseCallbackSeeds<'_>,
) -> Option<InlineResult> {
    // Enforce k=1 depth limit
    if transfer.context_depth >= 1 {
        return None;
    }

    let cache_ref = transfer.inline_cache?;

    // Resolve the call site to a canonical FuncKey and the body to inline.
    // Step 1: intra-file.  Step 2: cross-file.
    //
    // Without a resolved key we cannot inline safely, bare-name lookup could
    // pick the wrong same-name sibling (e.g. `A::process/1` vs `B::process/1`).
    let normalized = callee_leaf_name(callee);
    let container_raw = callee_container_hint(callee);
    let go_receiver = cfg
        .node_weight(call_inst.cfg_node)
        .and_then(|info| info.call.go_receiver_type.as_deref());
    let container_hint =
        go_receiver.or_else(|| (!container_raw.is_empty()).then_some(container_raw));

    #[cfg(feature = "dynamic")]
    let intra_key = transfer.callee_bodies.and_then(|_| {
        resolve_local_func_key(
            transfer.local_summaries,
            transfer.lang,
            transfer.namespace,
            normalized,
            container_hint,
        )
    });

    #[cfg(not(feature = "dynamic"))]
    // A Rust method call only inlines a method that takes `self`.
    let rust_method_call =
        transfer.lang == Lang::Rust && crate::summary::rust_method_call_syntax(callee);

    #[cfg(not(feature = "dynamic"))]
    let method_target_ok =
        |key: &FuncKey| -> bool { !rust_method_call || rust_method_target(transfer, key) };

    #[cfg(not(feature = "dynamic"))]
    let intra_key = transfer
        .callee_bodies
        .and_then(|_| {
            resolve_local_func_key(
                transfer.local_summaries,
                transfer.lang,
                transfer.namespace,
                normalized,
                container_hint,
            )
        })
        .filter(|k| method_target_ok(k));

    let intra_key = intra_key.filter(|k| go_receiver.is_none_or(|ty| k.container == ty));
    let c_call = matches!(transfer.lang, Lang::C | Lang::Cpp);
    let positional = || {
        cfg.node_weight(call_inst.cfg_node).and_then(|info| {
            (!info.call.arg_uses.is_empty() || args.is_empty()).then_some(info.call.arg_uses.len())
        })
    };
    let intra_key = intra_key
        .filter(|k| !c_call || k.variadic_min_arity.is_none() || k.accepts_arity(positional()));

    // Locally proven record reads refer to a body in this file. CFG function
    // keys carry its raw path, while lowered bodies use the scan-relative path.
    let intra_key = intra_key.map(|mut key| {
        if cfg[call_inst.cfg_node].js_record_read.is_some() {
            key.set_namespace(transfer.namespace);
        }
        key
    });
    let intra_body = intra_key
        .as_ref()
        .and_then(|k| transfer.callee_bodies.and_then(|cb| cb.get(k)));

    // Set when the body came from another file.  Inline analysis reads
    // such a body by its rebased shape; see `note_inline_positions`.
    let mut xfile_source: Option<&crate::summary::GlobalSummaries> = None;
    let (callee_key, callee_body) = if let (Some(k), Some(b)) = (intra_key, intra_body) {
        (k, b)
    } else {
        let gs = transfer.global_summaries?;
        // Cross-file fallback.  Build a structured query mirroring
        // resolve_callee_full (qualifier/receiver_var/caller_container) so that
        // qualified-first policy is preserved.
        let (namespace_qualifier, receiver_var) = split_qualifier(callee);
        let caller_func = caller_ssa
            .blocks
            .iter()
            .flat_map(|b| b.phis.iter().chain(b.body.iter()))
            .filter_map(|inst| {
                cfg.node_weight(inst.cfg_node)
                    .and_then(|info| info.ast.enclosing_func.as_deref())
            })
            .next()
            .unwrap_or("");
        let caller_container_opt = caller_container_for(transfer, caller_func);
        let caller_container: Option<&str> = caller_container_opt.as_deref();
        let receiver_type = go_receiver.or_else(|| receiver_type_prefix(transfer, *receiver));
        #[cfg(feature = "dynamic")]
        let arity_hint = if c_call {
            positional()
        } else {
            Some(args.len())
        };

        #[cfg(feature = "dynamic")]
        let query = CalleeQuery {
            name: normalized,
            caller_lang: transfer.lang,
            caller_namespace: transfer.namespace,
            caller_container,
            receiver_type,
            namespace_qualifier,
            receiver_var,
            arity: arity_hint,
        };

        #[cfg(feature = "dynamic")]
        let key = gs.resolve_callee_unique(&query)?;

        #[cfg(not(feature = "dynamic"))]
        // SSA `args` may carry an implicit trailing group (chained-call
        // operands), so a Rust method call counts its positional arguments
        // from the CFG call, as the summary resolver does, before adding
        // the receiver formal.
        let positional = if c_call {
            positional()
        } else if rust_method_call {
            cfg.node_weight(call_inst.cfg_node).and_then(|info| {
                let uses = &info.call.arg_uses;
                (!uses.is_empty() || args.is_empty()).then_some(uses.len())
            })
        } else {
            Some(args.len())
        };

        #[cfg(not(feature = "dynamic"))]
        let arity_hint = crate::summary::call_site_arity(transfer.lang, callee, positional);

        #[cfg(not(feature = "dynamic"))]
        let query = CalleeQuery {
            name: normalized,
            caller_lang: transfer.lang,
            caller_namespace: transfer.namespace,
            caller_container,
            receiver_type,
            namespace_qualifier,
            receiver_var,
            arity: arity_hint,
            caller_name: (!caller_func.is_empty()).then_some(caller_func),
            receiver_class: cfg
                .node_weight(call_inst.cfg_node)
                .and_then(|info| info.call.receiver_decl_class.as_deref()),
        };

        #[cfg(not(feature = "dynamic"))]
        let key = gs
            .resolve_callee_unique(&query)
            .filter(|k| method_target_ok(k))?;

        #[cfg(not(feature = "dynamic"))]
        // A call written on the caller's own instance (`this.m(..)`,
        // `self.m(..)`) whose class defines `m` in this file targets that
        // method.  The lookup above may land on a different function of the
        // same leaf name (a free `m(req, res)` handler in another file, which
        // arity widening admits); that body is not the target, so nothing is
        // inlined and the call keeps its summary resolution.
        if key.container.as_str() != caller_container.unwrap_or("")
            && own_class_defines(transfer, callee, &query)
        {
            return None;
        }

        let xfile_bodies = transfer.cross_file_bodies?;
        let body = xfile_bodies.get_body_shape(&key)?;
        xfile_source = Some(xfile_bodies);
        // Indexed-scan bodies deserialized from SQLite
        // arrive with `body_graph: None`, but decoding
        // ([`rebuild_body_graph`] in `EncodedBody::decode`)
        // synthesizes a proxy `Cfg` from `node_meta` so the taint
        // engine can index `cfg[inst.cfg_node]` uniformly.  A
        // body that still has neither a real graph nor any
        // rehydrated metadata is structurally unusable, skip it.
        if body.body_graph.is_none() {
            tracing::debug!(
                callee = %normalized,
                "cross-file inline miss: body has no body_graph and no node_meta"
            );
            return None;
        }
        tracing::debug!(
            callee = %normalized,
            namespace = %key.namespace,
            "cross-file inline hit: using GlobalSummaries.bodies_by_key"
        );
        (key, body)
    };

    // Skip very large function bodies
    if callee_body.ssa.blocks.len() > MAX_INLINE_BLOCKS {
        tracing::debug!(
            callee = %callee_key.name,
            namespace = %callee_key.namespace,
            blocks = callee_body.ssa.blocks.len(),
            max = MAX_INLINE_BLOCKS,
            "inline miss: body too large (budget-exceeded)"
        );
        return None;
    }

    // SSA can append synthetic Param instructions for globals. A variadic
    // argument cannot seed one of those or participate in callback binding.
    let args = if callee_key.variadic_min_arity.is_some() {
        &args[..args.len().min(callee_body.param_count)]
    } else {
        args
    };

    // Build cache key from actual argument taint, folding any extra
    // promise-callback seeds into the signature.
    let sig = build_arg_taint_sig_with_seeds(args, receiver, state, promise_callback_seeds);

    // Resolve callback bindings BEFORE consulting the cache.  The cache key
    // `(FuncKey, ArgTaintSig)` does not capture WHICH function was passed as
    // a callback argument (function refs are typically untainted, so
    // `wrap(safeCb)` and `wrap(sourceCb)` produce identical sigs).  Since
    // the bound function's summary shapes the callee's return taint via
    // `resolve_callee` step -1, a cached shape is only sound to reuse / store
    // when there are no callback bindings.  When bindings exist we bypass the
    // cache entirely (both lookup below and insert later) to avoid poisoning.
    let callback_bindings = compute_callback_bindings(&callee_body.ssa, args, transfer, caller_ssa);
    let projection = cfg[call_inst.cfg_node]
        .js_record_read
        .as_deref()
        .filter(|read| {
            xfile_source.is_none()
                && callee_body.body_graph.as_ref().is_some_and(|g| {
                    g.node_weights().any(|n| {
                        n.kind == crate::cfg::StmtKind::Entry && n.ast.span.0 == read.factory_start
                    })
                })
        });
    let exact_projection = projection.is_some_and(|r| r.exact);
    if projection.is_some_and(|read| read.exact && read.inputs.is_empty()) {
        return Some(InlineResult {
            return_taint: None,
            record_projection: Some(true),
            return_path_fact: crate::abstract_interp::PathFact::top(),
        });
    }
    let mut projected_values = SmallVec::<[SsaValue; 4]>::new();
    if let Some(projection) = projection {
        let ssa = &callee_body.ssa;
        for input in &projection.inputs {
            match *input {
                crate::cfg::JsRecordInput::Value(node) => {
                    projected_values.extend(ssa.cfg_node_map.get(&node).copied());
                }
                crate::cfg::JsRecordInput::Binding(node, ref name) => {
                    let Some(&v) = ssa.cfg_node_map.get(&node) else {
                        continue;
                    };
                    if let Some(inst) = ssa.blocks[ssa.def_of(v).block.0 as usize]
                        .body
                        .iter()
                        .find(|inst| inst.value == v)
                    {
                        projected_values.extend(
                            inst_use_values(inst).into_iter().filter(|&u| {
                                ssa.def_of(u).var_name.as_deref() == Some(name.as_ref())
                            }),
                        );
                    }
                }
                crate::cfg::JsRecordInput::Arguments(node, index) => {
                    let Some(&v) = ssa.cfg_node_map.get(&node) else {
                        continue;
                    };
                    let block = ssa.def_of(v).block;
                    if let Some(SsaInst {
                        op: SsaOp::Call { args, .. },
                        ..
                    }) = ssa.blocks[block.0 as usize]
                        .body
                        .iter()
                        .find(|inst| inst.value == v)
                    {
                        let count = callee_body
                            .body_graph
                            .as_ref()
                            .map_or(0, |cfg| cfg[node].call.arg_uses.len());
                        if let Some(index) = index {
                            projected_values.extend(args.get(index).into_iter().flatten().copied());
                        } else {
                            projected_values.extend(args.iter().take(count).flatten().copied());
                        }
                    }
                }
            }
        }
    }
    // A whole-return cache entry contains no field identity.
    let cacheable = callback_bindings.is_empty() && projected_values.is_empty();

    // Check cache (keyed by FuncKey + arg signature).  The cached value
    // is a structural shape, re-attribute origins to the current call
    // site before returning so two callers with matching caps but
    // different origins see their own source chains.
    if cacheable {
        let cache = cache_ref.borrow();
        if let Some(cached) = cache.get(&(callee_key.clone(), sig.clone())) {
            record_engine_note(crate::engine_notes::EngineNote::InlineCacheReused);
            note_inline_positions(xfile_source, &callee_key, cached);
            return Some(apply_cached_shape(
                cached,
                args,
                receiver,
                state,
                call_inst.cfg_node,
            ));
        }
    }

    // Build per-call-site seed from actual argument taint, indexed by the
    // callee's formal parameter position (not by name).  A caller with N
    // arguments produces an N-entry `Vec<Option<VarTaint>>`; the callee's
    // `Param { index }` read picks up slot `index` directly via
    // `SsaTaintTransfer::param_seed`.  Receiver taint is carried on a
    // separate channel (`SsaTaintTransfer::receiver_seed`) consumed by
    // `SelfParam`.  Name-based keying is not needed here, the callee
    // analysis is scoped to this one call site and cannot merge with
    // another callee's param seed.

    // Cross-file note: `populate_span` lazily fills `source_span` from
    // the *caller's* CFG before the origin crosses into the callee.  The
    // Param-op branch of `transfer_inst` remaps `node` to the callee's
    // own `cfg_node` and preserves only `source_span`, so without this
    // pre-fill cross-file inline would lose the caller's source line
    // entirely (finding emission in `ast.rs` uses `source_span` first,
    // falls back to indexing the caller's CFG at `node`, which is now
    // the callee's NodeIndex and resolves to a wrong or missing span).
    let populate_span = |mut o: TaintOrigin| -> TaintOrigin {
        if o.source_span.is_none() {
            if let Some(info) = cfg.node_weight(o.node) {
                o.source_span = Some(info.classification_span());
            }
        }
        o
    };
    let combine_taint = |arg_vals: &SmallVec<[SsaValue; 2]>| -> Option<VarTaint> {
        let mut combined_caps = Cap::empty();
        let mut combined_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
        for v in arg_vals {
            if let Some(taint) = state.get(*v) {
                combined_caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut combined_origins, populate_span(*orig));
                }
            }
        }
        if combined_caps.is_empty() {
            None
        } else {
            Some(VarTaint {
                caps: combined_caps,
                origins: combined_origins,
                uses_summary: false,
            })
        }
    };

    let mut param_seed: Vec<Option<VarTaint>> = args.iter().map(combine_taint).collect();
    // Phase 03 promise-callback hook: union extra per-param seeds (from
    // `.then(cb)` / `.catch(cb)` resolved-value flows) into `param_seed`.
    // Cap union + origin merge keeps the cache key (`ArgTaintSig`) the
    // same shape as a normal call: the seeded caps end up reflected in
    // the `(idx, caps_bits)` signature, so two callbacks with different
    // receiver caps cache under different keys.
    if !promise_callback_seeds.is_empty() {
        for (idx, seed) in promise_callback_seeds {
            while param_seed.len() <= *idx {
                param_seed.push(None);
            }
            let merged = match param_seed[*idx].take() {
                None => seed.clone(),
                Some(mut existing) => {
                    existing.caps |= seed.caps;
                    for o in &seed.origins {
                        push_origin_bounded(&mut existing.origins, *o);
                    }
                    existing.uses_summary |= seed.uses_summary;
                    existing
                }
            };
            param_seed[*idx] = Some(merged);
        }
    }
    let receiver_seed: Option<VarTaint> = receiver.and_then(|rv| {
        state.get(rv).map(|taint| VarTaint {
            caps: taint.caps,
            origins: taint.origins.iter().map(|o| populate_span(*o)).collect(),
            uses_summary: false,
        })
    });

    // Callback argument bindings were resolved before the cache lookup
    // (see `compute_callback_bindings`) so a non-empty map could bypass the
    // inline cache.  Reuse the same map here to drive the child transfer's
    // `resolve_callee` step -1.

    let cb_ref = if callback_bindings.is_empty() {
        None
    } else {
        Some(&callback_bindings)
    };
    let param_seed_slice: Option<&[Option<VarTaint>]> = if param_seed.is_empty() {
        None
    } else {
        Some(param_seed.as_slice())
    };
    #[cfg(feature = "dynamic")]
    // INVARIANT (`inline_cache` correctness across JS/TS pass-2 rounds):
    // `global_seed` MUST remain `None` on the child transfer.  The
    // per-file [`InlineCache`] is reused across all iterations of the
    // pass-2 convergence loop in `taint::mod::analyse_multi_body`; the
    // cache is keyed by `(FuncKey, ArgTaintSig)` only, so if the
    // inlined callee could read from a caller's `global_seed`, which
    // is refined each round, the same cache key could map to two
    // different return shapes across rounds, producing a
    // non-reproducible fixed point.
    //
    // Today the invariant is preserved here (global_seed: None) so
    // cache reuse is safe without calling
    // [`inline_cache_clear_epoch`].  If a future refactor threads
    // `global_seed` into inline analysis, it MUST also clear the
    // inline cache at pass-2 round boundaries.  The test
    // `inline_analyse_callee_does_not_thread_global_seed` in
    // `ssa_transfer/tests.rs` fails loudly if this invariant is
    // broken.
    let child_transfer = SsaTaintTransfer {
        lang: transfer.lang,
        namespace: transfer.namespace,
        interner: transfer.interner,
        local_summaries: transfer.local_summaries,
        global_summaries: transfer.global_summaries,
        interop_edges: transfer.interop_edges,
        owner_body_id: BodyId(0),
        parent_body_id: None,
        global_seed: None,
        param_seed: param_seed_slice,
        receiver_seed: receiver_seed.as_ref(),
        const_values: Some(&callee_body.opt.const_values),
        type_facts: Some(&callee_body.opt.type_facts),
        xml_parser_config: Some(&callee_body.opt.xml_parser_config),
        xpath_config: Some(&callee_body.opt.xpath_config),
        ssa_summaries: transfer.ssa_summaries,
        extra_labels: transfer.extra_labels,
        base_aliases: Some(&callee_body.opt.alias_result),
        callee_bodies: None, // no recursion into further inline analysis
        inline_cache: None,
        context_depth: transfer.context_depth + 1,
        callback_bindings: cb_ref,
        points_to: Some(&callee_body.opt.points_to),
        dynamic_pts: None, // no inter-procedural container propagation at k>1
        import_bindings: transfer.import_bindings,
        promisify_aliases: transfer.promisify_aliases,
        module_aliases: None, // callee body has its own const_values; module aliases not propagated
        static_map: None, // static-map seeding is caller-body local, not propagated to inlined callees
        // A callee being inlined has a caller by definition, and its
        // `param_seed` says what that caller passes: an empty slot is an
        // untainted argument, which the JS/TS name-based seed would turn
        // into a phantom source.  Turning the seed off here also keeps the
        // shared inline cache independent of which body inlined first.
        auto_seed_handler_params: transfer.auto_seed_handler_params
            && !matches!(transfer.lang, Lang::JavaScript | Lang::TypeScript),
        cross_file_bodies: transfer.cross_file_bodies,
        // Inline analysis re-lowers the callee in its own body-local
        // location space; pointer facts are body-relative, so we don't
        // forward the caller's facts. `PointsToSummary` is the
        // cross-call substitute.
        pointer_facts: None,
        // The inlined callee body lives in another file with its own
        // import view; the caller's `cross_package_imports` would
        // resolve the callee's local names against the wrong package
        // boundary. Each `CalleeSsaBody` carries its own map populated
        // at lowering time from the source file's
        // [`crate::cfg::FileCfg::resolved_imports`], so we can forward
        // the *callee's* view here for transitive Phase 09 step 0.7
        // resolution. SQLite-cached bodies (loaded with `node_meta`
        // populated and `body_graph: None`) carry an empty map; we then
        // recover the callee's import view from
        // [`crate::summary::GlobalSummaries::get_cross_package_imports`]
        // (populated in pass 1 from each file's resolved imports), so
        // indexed-mode scans see the same step 0.7 hits as in-memory
        // scans for transitive cross-package IPA inside the inlined
        // frame.
        cross_package_imports: if !callee_body.cross_package_imports.is_empty() {
            Some(callee_body.cross_package_imports.as_ref())
        } else {
            transfer
                .global_summaries
                .and_then(|gs| gs.get_cross_package_imports(&callee_key.namespace))
                .map(|arc| arc.as_ref())
        },
        entry_kind: None,
        param_route_capture: None,
        recording_summary: transfer.recording_summary,
    };

    #[cfg(not(feature = "dynamic"))]
    // INVARIANT (`inline_cache` correctness across JS/TS pass-2 rounds):
    // `global_seed` MUST remain `None` on the child transfer.  The
    // per-file [`InlineCache`] is reused across all iterations of the
    // pass-2 convergence loop in `taint::mod::analyse_multi_body`; the
    // cache is keyed by `(FuncKey, ArgTaintSig)` only, so if the
    // inlined callee could read from a caller's `global_seed`, which
    // is refined each round, the same cache key could map to two
    // different return shapes across rounds, producing a
    // non-reproducible fixed point.
    //
    // Today the invariant is preserved here (global_seed: None) so
    // cache reuse is safe without calling
    // [`inline_cache_clear_epoch`].  If a future refactor threads
    // `global_seed` into inline analysis, it MUST also clear the
    // inline cache at pass-2 round boundaries.  The test
    // `inline_analyse_callee_does_not_thread_global_seed` in
    // `ssa_transfer/tests.rs` fails loudly if this invariant is
    // broken.
    let child_transfer = SsaTaintTransfer {
        lang: transfer.lang,
        namespace: transfer.namespace,
        interner: transfer.interner,
        local_summaries: transfer.local_summaries,
        global_summaries: transfer.global_summaries,
        interop_edges: transfer.interop_edges,
        owner_body_id: BodyId(0),
        parent_body_id: None,
        global_seed: None,
        param_seed: param_seed_slice,
        receiver_seed: receiver_seed.as_ref(),
        const_values: Some(&callee_body.opt.const_values),
        type_facts: Some(&callee_body.opt.type_facts),
        xml_parser_config: Some(&callee_body.opt.xml_parser_config),
        xpath_config: Some(&callee_body.opt.xpath_config),
        ssa_summaries: transfer.ssa_summaries,
        extra_labels: transfer.extra_labels,
        base_aliases: Some(&callee_body.opt.alias_result),
        callee_bodies: None, // no recursion into further inline analysis
        inline_cache: None,
        context_depth: transfer.context_depth + 1,
        callback_bindings: cb_ref,
        points_to: Some(&callee_body.opt.points_to),
        dynamic_pts: None, // no inter-procedural container propagation at k>1
        import_bindings: transfer.import_bindings,
        promisify_aliases: transfer.promisify_aliases,
        module_aliases: None, // callee body has its own const_values; module aliases not propagated
        static_map: None, // static-map seeding is caller-body local, not propagated to inlined callees
        // A callee being inlined has a caller by definition, and its
        // `param_seed` says what that caller passes: an empty slot is an
        // untainted argument, which the JS/TS name-based seed would turn
        // into a phantom source.  Turning the seed off here also keeps the
        // shared inline cache independent of which body inlined first.
        auto_seed_handler_params: transfer.auto_seed_handler_params
            && !matches!(transfer.lang, Lang::JavaScript | Lang::TypeScript),
        cross_file_bodies: transfer.cross_file_bodies,
        // Inline analysis re-lowers the callee in its own body-local
        // location space; pointer facts are body-relative, so we don't
        // forward the caller's facts. `PointsToSummary` is the
        // cross-call substitute.
        pointer_facts: None,
        // The inlined callee body lives in another file with its own
        // import view; the caller's `cross_package_imports` would
        // resolve the callee's local names against the wrong package
        // boundary. Each `CalleeSsaBody` carries its own map populated
        // at lowering time from the source file's
        // [`crate::cfg::FileCfg::resolved_imports`], so we can forward
        // the *callee's* view here for transitive Phase 09 step 0.7
        // resolution. SQLite-cached bodies (loaded with `node_meta`
        // populated and `body_graph: None`) carry an empty map; we then
        // recover the callee's import view from
        // [`crate::summary::GlobalSummaries::get_cross_package_imports`]
        // (populated in pass 1 from each file's resolved imports), so
        // indexed-mode scans see the same step 0.7 hits as in-memory
        // scans for transitive cross-package IPA inside the inlined
        // frame.
        cross_package_imports: if !callee_body.cross_package_imports.is_empty() {
            Some(callee_body.cross_package_imports.as_ref())
        } else {
            transfer
                .global_summaries
                .and_then(|gs| gs.get_cross_package_imports(&callee_key.namespace))
                .map(|arc| arc.as_ref())
        },
        entry_kind: None,
        param_route_capture: None,
        recording_summary: transfer.recording_summary,
        field_seed: None,
    };

    // Use the callee's own body graph for inline analysis (per-body CFGs
    // have body-local NodeIndex spaces, so the caller's graph is wrong).
    let callee_cfg = callee_body.body_graph.as_ref().unwrap_or(cfg);
    let (_, callee_block_states, callee_block_exit_states) =
        run_ssa_taint_full_with_exits(&callee_body.ssa, callee_cfg, &child_transfer);

    // Extract the structural return shape from return-block exit states.
    // `block_exit_states` lets the extractor consult each return-block
    // predecessor's own exit state, which is needed to recover PathFacts
    // that would otherwise be diluted by the return-block entry join
    // (see the "merged return block" pattern the Rust SSA lowering
    // produces for `if cond { return X } Y`).
    let empty_induction = HashSet::new();
    let shape = extract_inline_return_taint(
        &callee_body.ssa,
        callee_cfg,
        &child_transfer,
        &callee_block_states,
        &callee_block_exit_states,
        &empty_induction,
        &projected_values,
        exact_projection,
    );

    // Cache the structural shape under the canonical FuncKey, then
    // re-attribute to this call site's actual arg/receiver origins.
    //
    // Only cache shapes that do not depend on callback identity.  When
    // `callback_bindings` is non-empty the resolved return taint is shaped by
    // step -1 callback resolution, which is invisible to the
    // `(FuncKey, ArgTaintSig)` key, so caching would poison sibling call
    // sites that pass a different callback.
    note_inline_positions(xfile_source, &callee_key, &shape);
    if cacheable {
        let mut cache = cache_ref.borrow_mut();
        cache.insert((callee_key, sig), shape.clone());
    }

    let mut result = apply_cached_shape(&shape, args, receiver, state, call_inst.cfg_node);
    result.record_projection = (!projected_values.is_empty()).then_some(exact_projection);
    Some(result)
}

/// Record that this analysis depends on where a cross-file callee body sits
/// in its file, when its inline result carries positions from that body.
///
/// The body itself was read by its rebased shape.  The only absolute
/// positions an inline result hands back are the `source_span`s of origins
/// that arose inside the callee; with none, the result is the same wherever
/// the callee's function sits in its file.
fn note_inline_positions(
    xfile_source: Option<&crate::summary::GlobalSummaries>,
    callee_key: &FuncKey,
    shape: &CachedInlineShape,
) {
    if let Some(gs) = xfile_source
        && shape
            .0
            .as_ref()
            .is_some_and(|s| !s.internal_origins.is_empty())
    {
        gs.note_body_positions(callee_key);
    }
}

/// Per-NodeIndex provenance bits for the callee's Param/SelfParam ops.
///
/// Multiple synthetic `Param` ops can share the same `cfg_node` (the
/// lowering emits them all at the function entry; see
/// [`crate::ssa::lower::reorder_external_vars`]).  When that happens, an
/// origin whose `node` points at the shared entry cannot be attributed to
/// a single param position from node identity alone.  This struct unions
/// the provenance of every Param/SelfParam sitting on the same node.
///
/// Over-attribution is safe: at apply time, set-bit indices beyond the
/// caller's actual argument count are skipped, and set bits whose param
/// contributed no taint union an empty set of caller origins.
#[derive(Copy, Clone, Debug, Default)]
struct CalleeParamNodeBits {
    /// Bit i = a `Param { index: i }` op sits on this node.
    params: u64,
    /// At least one `SelfParam` op sits on this node.
    receiver: bool,
}

/// Extract the structural shape of the return value taint from an
/// inline-analyzed callee.
///
/// Replays `transfer_block` on converged return-block states and classifies
/// each contributing origin as either **callee-internal** (originated from a
/// `Source`/`CatchParam` op inside the callee body) or **caller-seeded**
/// (propagated through a `Param`/`SelfParam` op; its `node` points at the
/// callee's Param NodeIndex).
///
/// Caller-seeded origins are *not* baked into the cached shape, their
/// identity depends on the caller's argument chain, which varies across call
/// sites with matching cap signatures.  Instead, the origin position is
/// recorded as a bit in [`ReturnShape::param_provenance`] (or the
/// `receiver_provenance` flag), and the actual caller origins are re-unioned
/// in by [`apply_cached_shape`] on each cache hit.
///
/// Callee-internal origins *are* baked in: they carry `source_span` from the
/// callee CFG (stable across callers) and a placeholder `node` that the
/// applying caller overwrites with its own call-site NodeIndex.
fn extract_inline_return_taint(
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    block_states: &[Option<SsaTaintState>],
    block_exit_states: &[Option<SsaTaintState>],
    induction_vars: &HashSet<SsaValue>,
    projected_values: &[SsaValue],
    exact_projection: bool,
) -> CachedInlineShape {
    let confinement = compute_confinement_gates(transfer);
    // Collect all param SSA values to separate from derived values
    let param_values: HashSet<SsaValue> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter().chain(b.body.iter()))
        .filter(|i| matches!(i.op, SsaOp::Param { .. }))
        .map(|i| i.value)
        .collect();

    // Map callee Param/SelfParam NodeIndex → union of provenance bits so
    // we can identify caller-seeded origins by inspecting `orig.node`
    // (which was rewritten to the Param's cfg_node in
    // `transfer_inst::SsaOp::Param`).  Multiple Param ops may share a
    // cfg_node (synthetic external-var params emitted at the entry), so
    // a HashMap<NodeIndex, single-value> would lose information; we
    // union provenance bits per node instead.
    let mut param_node_map: HashMap<NodeIndex, CalleeParamNodeBits> = HashMap::new();
    for block in &ssa.blocks {
        for inst in block.phis.iter().chain(block.body.iter()) {
            match &inst.op {
                SsaOp::Param { index } => {
                    let entry = param_node_map.entry(inst.cfg_node).or_default();
                    if *index < 64 {
                        entry.params |= 1u64 << *index;
                    }
                }
                SsaOp::SelfParam => {
                    let entry = param_node_map.entry(inst.cfg_node).or_default();
                    entry.receiver = true;
                }
                _ => {}
            }
        }
    }

    // Callee-internal origins carry their span from the callee CFG (lazily
    // filled when missing) but have `node` set to a placeholder, the
    // applying call site fills in its own call-site NodeIndex via
    // `apply_cached_shape`.
    //
    // `node` is initialized to `NodeIndex::end()` (the max-u32 sentinel) so
    // a forgotten override is loud (indexing it later panics) rather than
    // silently rendering wrong spans.
    let placeholder_node = NodeIndex::end();
    let prep_internal = |o: &TaintOrigin| -> TaintOrigin {
        let mut out = *o;
        if out.source_span.is_none() {
            if let Some(info) = cfg.node_weight(o.node) {
                out.source_span = Some(info.classification_span());
            }
        }
        out.node = placeholder_node;
        out
    };

    // Internal origins all share `placeholder_node`, so the standard
    // [`push_origin_bounded`] (which dedups by node) would collapse them
    // to one entry.  Dedup by `(source_span, source_kind)` here and
    // account for truncation explicitly so the engine-note signal
    // matches the rest of the pipeline.
    let push_internal = |target: &mut SmallVec<[TaintOrigin; 2]>, orig: &TaintOrigin| {
        let new_orig = prep_internal(orig);
        if target
            .iter()
            .any(|o| o.source_span == new_orig.source_span && o.source_kind == new_orig.source_kind)
        {
            return;
        }
        if target.len() < effective_max_origins() {
            target.push(new_orig);
        } else {
            ORIGINS_TRUNCATION_COUNT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            record_engine_note(crate::engine_notes::EngineNote::OriginsTruncated { dropped: 1 });
        }
    };

    let mut derived_caps = Cap::empty();
    let mut derived_internal: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut derived_params: u64 = 0;
    let mut derived_receiver: bool = false;

    // Explicit-return param passthrough: return paths whose return value IS
    // a formal parameter (`return x;`).  This channel is JOINED with the
    // derived channel below so a mixed-return helper
    // (`if (c) return src(); return x;`) propagates BOTH the derived source
    // taint and the parameter passthrough provenance.
    let mut param_caps = Cap::empty();
    let mut param_internal: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut param_params: u64 = 0;
    let mut param_receiver: bool = false;

    // Return(None) fallback param passthrough: caps swept from ALL live
    // param-derived values on implicit-return paths.  Kept separate because
    // it is noisy (it re-adds caps the callee may have sanitized), so it
    // only acts as a last-resort fallback, never joined into the derived
    // channel.
    let mut param_fallback_caps = Cap::empty();
    let mut param_fallback_internal: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut param_fallback_params: u64 = 0;
    let mut param_fallback_receiver: bool = false;

    // Join of the return value's [`PathFact`] across every return block.
    // Seeded with `None` (no observation) and widened conservatively to
    // [`PathFact::top`] if any return block gives Top or the value is
    // unobservable.  Only set to a non-Top fact when every observed return
    // path proves it.
    let mut return_path_fact_acc: Option<crate::abstract_interp::PathFact> = None;

    // Per-return-block PathFact observations.  Each entry records one
    // return block's PathFact under its own predicate gate so match-arm-
    // sensitive callers can pick the arm-specific fact.  The joined
    // fallback in `return_path_fact_acc` stays the default for callers
    // that cannot distinguish paths.
    let mut per_return_path_entries: SmallVec<
        [crate::summary::ssa_summary::PathFactReturnEntry; 2],
    > = SmallVec::new();

    let classify_and_push = |orig: &TaintOrigin,
                             internal: &mut SmallVec<[TaintOrigin; 2]>,
                             provenance: &mut u64,
                             receiver_prov: &mut bool| {
        match param_node_map.get(&orig.node) {
            Some(bits) => {
                *provenance |= bits.params;
                if bits.receiver {
                    *receiver_prov = true;
                }
            }
            None => {
                push_internal(internal, orig);
            }
        }
    };

    let explicit_returns = summary_extract::explicit_return_blocks(ssa, cfg, transfer.lang);
    for (bid, block) in ssa.blocks.iter().enumerate() {
        let ret_val = match &block.terminator {
            Terminator::Return(rv) if exact_projection => projected_values.first().copied().or(*rv),
            Terminator::Return(rv) => *rv,
            _ => continue,
        };
        if !explicit_returns.is_empty() && !explicit_returns.contains(&bid) {
            continue;
        }
        if let Some(entry_state) = &block_states[bid] {
            let exit = transfer_block(
                block,
                cfg,
                ssa,
                transfer,
                entry_state.clone(),
                induction_vars,
                None,
                confinement,
            );

            if let Some(rv) = ret_val {
                // Open records can retain inputs that a later sibling write
                // did not replace. Their ordinary return also contributes.
                for rv in std::iter::once(rv).chain(
                    projected_values
                        .iter()
                        .copied()
                        .filter(|&projected| projected != rv),
                ) {
                    let Some(taint) = exit.get(rv) else { continue };
                    if param_values.contains(&rv) {
                        param_caps |= taint.caps;
                        for orig in &taint.origins {
                            classify_and_push(
                                orig,
                                &mut param_internal,
                                &mut param_params,
                                &mut param_receiver,
                            );
                        }
                    } else {
                        derived_caps |= taint.caps;
                        for orig in &taint.origins {
                            classify_and_push(
                                orig,
                                &mut derived_internal,
                                &mut derived_params,
                                &mut derived_receiver,
                            );
                        }
                    }
                }
                // Collect the return value's PathFact.  For return blocks
                // with a single predecessor (or no predecessors) the
                // replayed `exit` state is sufficient.  For multi-predecessor
                // return blocks the entry state's AbstractState has already
                // been diluted by the join, so we additionally replay
                // `transfer_block` once per predecessor seeded from that
                // predecessor's `block_exit_states` entry, yielding a
                // predecessor-specific exit whose PathFact on `rv` still
                // carries that path's narrowing.  The per-predecessor facts
                // are then joined to describe the callee-intrinsic
                // (Top-seeded) return narrowing.
                //
                // Additionally collect per-block observations
                // (`block_fact`, `variant_inner_fact`) so the cached
                // shape's `return_path_facts` lets match-arm-sensitive
                // callers pick one path's fact without going through the
                // dilutive join.
                let single_pred = block.preds.len() <= 1;
                let mut block_outer_fact: Option<crate::abstract_interp::PathFact> = None;
                let mut block_variant_inner: Option<crate::abstract_interp::PathFact> = None;
                if single_pred {
                    if let Some(ref abs) = exit.abstract_state {
                        let fact = abs.get(rv).path;
                        block_outer_fact = Some(fact);
                        block_variant_inner = detect_variant_inner_fact(rv, ssa, &exit);
                    }
                } else {
                    for pred in &block.preds {
                        let pred_idx = pred.0 as usize;
                        if let Some(pred_exit) =
                            block_exit_states.get(pred_idx).and_then(|o| o.as_ref())
                        {
                            let per_pred_exit = transfer_block(
                                block,
                                cfg,
                                ssa,
                                transfer,
                                pred_exit.clone(),
                                induction_vars,
                                None,
                                confinement,
                            );
                            if let Some(ref abs) = per_pred_exit.abstract_state {
                                let fact = abs.get(rv).path;
                                block_outer_fact = Some(match block_outer_fact {
                                    None => fact,
                                    Some(prev) => prev.join(&fact),
                                });
                                let inner_this = detect_variant_inner_fact(rv, ssa, &per_pred_exit);
                                block_variant_inner = match (block_variant_inner, inner_this) {
                                    (Some(a), Some(b)) => Some(a.join(&b)),
                                    (Some(a), None) => Some(a),
                                    (None, Some(b)) => Some(b),
                                    (None, None) => None,
                                };
                            }
                        }
                    }
                }

                // Pick this block's contribution to the joined
                // `return_path_fact`.  When the rv is a one-arg variant
                // constructor (structurally: upper-camel-case leaf, 1 arg,
                // no receiver), the *inner* fact is what a destructuring
                // caller would see on the match-bound variable, the outer
                // variant-wrapper fact is semantically irrelevant because
                // `Option<String>` / `Result<String, _>` / `Box<String>`
                // values are not themselves path values.  Summary-level
                // unwrapping keeps the joined fact precise for the common
                // "`sanitize(...) -> Option<String>`; `let safe = match …
                // { Some(s) => s, None => return }`" idiom without
                // teaching the CFG/SSA layer about per-arm path
                // narrowing.
                //
                // Additionally, a return path whose rv carries no data
                // (nullary variant like `None`, or a constant `null` /
                // `nil`) is skipped from the joined fact: a
                // destructuring caller cannot extract a path value
                // from that path, so it is semantically unreachable at
                // any path-typed sink.  Skipping avoids diluting an
                // otherwise proven narrowing on the data-producing
                // arms.
                let rv_carries_no_data = is_non_data_return(rv, ssa);
                let block_contribution = if rv_carries_no_data {
                    None
                } else {
                    block_variant_inner
                        .clone()
                        .or_else(|| block_outer_fact.clone())
                };
                if let Some(fact) = block_contribution {
                    return_path_fact_acc = Some(match return_path_fact_acc.clone() {
                        None => fact,
                        Some(prev) => prev.join(&fact),
                    });
                }

                // Emit a per-return-path entry when we have a fact for
                // this block.  The predicate hash and known-true/false
                // come from the *entry* predicate gate (the exit
                // replay's predicates describe the gate under which
                // this return is reached).  Per-path entries carry both
                // the outer `path_fact` and the optional
                // `variant_inner_fact` so match-arm-sensitive callers
                // can distinguish the two.
                if let Some(outer) = block_outer_fact {
                    let (predicate_hash, known_true, known_false) =
                        summary_extract::summarise_return_predicates(&exit);

                    let entry = crate::summary::ssa_summary::PathFactReturnEntry {
                        predicate_hash,
                        known_true,
                        known_false,
                        path_fact: outer,
                        variant_inner_fact: block_variant_inner,
                    };
                    crate::summary::ssa_summary::merge_path_fact_return_paths(
                        &mut per_return_path_entries,
                        &[entry],
                    );
                }
            } else {
                // Return(None): implicit return / empty body.
                // Fall back to collecting all live values.
                for (val, taint) in &exit.values {
                    if param_values.contains(val) {
                        param_fallback_caps |= taint.caps;
                        for orig in &taint.origins {
                            classify_and_push(
                                orig,
                                &mut param_fallback_internal,
                                &mut param_fallback_params,
                                &mut param_fallback_receiver,
                            );
                        }
                    } else {
                        derived_caps |= taint.caps;
                        for orig in &taint.origins {
                            classify_and_push(
                                orig,
                                &mut derived_internal,
                                &mut derived_params,
                                &mut derived_receiver,
                            );
                        }
                    }
                }
            }
        }
    }

    // Join the derived channel (taint produced inside the callee) with the
    // explicit-return param-passthrough channel (return paths whose return
    // value IS a formal parameter).  A mixed-return helper
    // (`if (c) return src(); return x;`) has a non-empty derived channel on
    // one path AND a param passthrough on another; the correct return-value
    // abstraction across paths is the union of both, not a choose-one.
    // The noisy Return(None) fallback (`param_fallback_*`) is used only when
    // BOTH structured channels are empty, so it never re-adds caps the
    // callee sanitized on an explicit-return path.
    let (final_caps, final_internal, final_params, final_receiver) =
        if !derived_caps.is_empty() || !param_caps.is_empty() {
            let mut internal = derived_internal;
            for orig in &param_internal {
                push_internal(&mut internal, orig);
            }
            (
                derived_caps | param_caps,
                internal,
                derived_params | param_params,
                derived_receiver || param_receiver,
            )
        } else {
            (
                param_fallback_caps,
                param_fallback_internal,
                param_fallback_params,
                param_fallback_receiver,
            )
        };

    let return_path_fact =
        return_path_fact_acc.unwrap_or_else(crate::abstract_interp::PathFact::top);

    // Surface per-return-path signal in the gate below: at least two
    // distinct entries with non-Top path_fact or a variant_inner_fact.
    // Single-entry lists are no finer than the joined `return_path_fact`.
    let has_per_return_path_signal = per_return_path_entries.len() >= 2
        && per_return_path_entries
            .iter()
            .any(|e| !e.path_fact.is_top() || e.variant_inner_fact.is_some());

    // Even when the callee produces no return taint and no param/receiver
    // provenance, a non-Top PathFact on the return is still meaningful
    // (it tells callers "this helper's return is sanitised along a path
    // axis").  Keep the shape when *any* of the four signals is present.
    if final_caps.is_empty()
        && final_params == 0
        && !final_receiver
        && final_internal.is_empty()
        && return_path_fact.is_top()
        && !has_per_return_path_signal
    {
        return CachedInlineShape(None);
    }

    CachedInlineShape(Some(ReturnShape {
        caps: final_caps,
        internal_origins: final_internal,
        param_provenance: final_params,
        receiver_provenance: final_receiver,
        uses_summary: true, // inline analysis is a form of summary
        return_path_fact,
    }))
}

/// Structural predicate: does `rv` represent a "non-data" return ,
/// a value that cannot carry path-typed content on this return path?
///
/// Recognises the common failure-arm idioms without hard-coding
/// specific identifier names:
///   * [`SsaOp::Const`] whose text is a recognised nullary tag
///     (`None`, `null`, `nil`, `NULL`, `()`, `Err`, `Nothing`, …) ,
///     tree-sitter-rust emits `None` as a constant path identifier
///     rather than a call; across other languages `null` / `nil`
///     cover the equivalents.
///   * [`SsaOp::Call`] with *zero* arguments and no receiver whose
///     callee leaf segment looks like a Rust-grammar variant /
///     struct constructor (ASCII upper-case start, alphanumeric /
///     underscore body), covers user-defined nullary variants like
///     `Nothing` or `Default` without naming them.  Zero-arg
///     constructors carry no attacker-controlled content by
///     definition, so they are provably not a path-typed payload.
///
/// Returns `false` for taint-carrying returns (calls with arguments,
/// string literals that could be interpreted as paths, identifiers
/// that resolve to user input, etc.); skipping them would lose
/// soundness of path-safety narrowing.
pub(in crate::taint::ssa_transfer) fn is_non_data_return(rv: SsaValue, ssa: &SsaBody) -> bool {
    for block in &ssa.blocks {
        for inst in block.phis.iter().chain(block.body.iter()) {
            if inst.value != rv {
                continue;
            }
            match &inst.op {
                SsaOp::Const(Some(text)) => {
                    // Match the nullary sentinels used across the
                    // supported languages.  Intentionally narrow ,
                    // any non-sentinel constant may be a path
                    // literal that must participate in the join.
                    let trimmed = text.trim();
                    return matches!(
                        trimmed,
                        "None"
                            | "NONE"
                            | "null"
                            | "NULL"
                            | "nil"
                            | "undefined"
                            | "Nothing"
                            | "()"
                            | ""
                    );
                }
                SsaOp::Call {
                    callee,
                    args,
                    receiver,
                    ..
                } => {
                    if receiver.is_none()
                        && args.is_empty()
                        && crate::abstract_interp::path_domain::is_structural_variant_ctor(callee)
                    {
                        return true;
                    }
                    return false;
                }
                _ => return false,
            }
        }
    }
    false
}

/// Structural detector for "return value is a one-argument variant
/// constructor" at the callee's exit.
///
/// Returns `Some(inner_fact)` when:
///   * `rv` is defined by [`SsaOp::Call`] in `ssa`;
///   * the call's callee leaf segment is a Rust-grammar variant / type
///     constructor (upper-camel-case start, alphanumeric/underscore
///     tail, see
///     [`crate::abstract_interp::path_domain::is_structural_variant_ctor`]);
///   * the call has no receiver and exactly one positional argument
///     group whose size is 1 (a single SSA value);
///
/// where `inner_fact` is the [`PathFact`] on that inner argument's SSA
/// value at the callee's exit state.  Name-agnostic: `Some`, `Ok`,
/// `Err`, `Box::new`, and any user-defined single-field enum variant
/// or tuple struct constructor all participate on the same footing.
pub(in crate::taint) fn detect_variant_inner_fact(
    rv: SsaValue,
    ssa: &SsaBody,
    exit: &state::SsaTaintState,
) -> Option<crate::abstract_interp::PathFact> {
    for block in &ssa.blocks {
        for inst in block.phis.iter().chain(block.body.iter()) {
            if inst.value != rv {
                continue;
            }
            let SsaOp::Call {
                callee,
                args,
                receiver,
                ..
            } = &inst.op
            else {
                return None;
            };
            if receiver.is_some() {
                return None;
            }
            if !crate::abstract_interp::path_domain::is_structural_variant_ctor(callee) {
                return None;
            }
            // Single positional argument in the first group.  SSA
            // lowering appends an implicit chained-call uses group
            // after the positional ones, so we cannot read positional
            // arity from `args.len()` alone, however the *first*
            // group still captures the positional arg 0's contributing
            // SsaValues.  Join PathFacts across every value in that
            // group so chained inner calls (`Some(s.to_string())`
            // surfaces both `s` and `s.to_string`'s result) contribute
            // their most precise narrowing.
            let group = args.first()?;
            if group.is_empty() {
                return None;
            }
            let abs = exit.abstract_state.as_ref()?;
            let mut joined: Option<crate::abstract_interp::PathFact> = None;
            for &v in group {
                let fact = abs.get(v).path;
                if fact.is_top() {
                    continue;
                }
                joined = Some(match joined {
                    None => fact,
                    Some(prev) => prev.join(&fact),
                });
            }
            return joined;
        }
    }
    None
}

/// Re-attribute a [`CachedInlineShape`] to a specific call site.
///
/// Called on every inline-analysis return (both cache miss and cache hit) so
/// that `InlineResult.return_taint.origins` always reflect the *current*
/// caller's argument chain.  See the module-level note on cache-vs-origin
/// attribution.
///
/// # Attribution rules
///
/// * **Internal origins** (recorded by the callee's `Source` ops): cloned
///   with `node` overwritten to `call_site_node`; `source_span` preserved
///   from the callee CFG.
/// * **Param-provenance bits**: for each set bit `i`, union caller's arg
///   origins at position `i` into the result.  Receiver provenance does the
///   same for `receiver`.
/// * **Truncation**: the combined origin set is capped at
///   [`effective_max_origins`]; when any origins are dropped,
///   [`EngineNote::OriginsTruncated`] is recorded via
///   [`record_engine_note`].
pub(in crate::taint::ssa_transfer) fn apply_cached_shape(
    shape: &CachedInlineShape,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &SsaTaintState,
    call_site_node: NodeIndex,
) -> InlineResult {
    let Some(ret) = shape.0.as_ref() else {
        return InlineResult {
            return_taint: None,
            record_projection: None,
            return_path_fact: crate::abstract_interp::PathFact::top(),
        };
    };

    let cap = effective_max_origins();
    let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut dropped: u32 = 0;

    let push =
        |origins: &mut SmallVec<[TaintOrigin; 2]>, dropped: &mut u32, new_orig: TaintOrigin| {
            if origins.iter().any(|o| {
                o.node == new_orig.node
                    && o.source_span == new_orig.source_span
                    && o.source_kind == new_orig.source_kind
            }) {
                return;
            }
            if origins.len() < cap {
                origins.push(new_orig);
            } else {
                *dropped += 1;
            }
        };

    // 1. Callee-internal origins: rewrite `node` to the current call site.
    for orig in &ret.internal_origins {
        let mut o = *orig;
        o.node = call_site_node;
        push(&mut origins, &mut dropped, o);
    }

    // 2. Caller-attributed origins from param-provenance bits.
    let mut bits = ret.param_provenance;
    while bits != 0 {
        let idx = bits.trailing_zeros() as usize;
        bits &= bits - 1;
        if let Some(arg_vals) = args.get(idx) {
            for v in arg_vals {
                if let Some(taint) = state.get(*v) {
                    for orig in &taint.origins {
                        push(&mut origins, &mut dropped, *orig);
                    }
                }
            }
        }
    }

    // 3. Receiver-attributed origins (SelfParam provenance).
    if ret.receiver_provenance {
        if let Some(rv) = receiver {
            if let Some(taint) = state.get(*rv) {
                for orig in &taint.origins {
                    push(&mut origins, &mut dropped, *orig);
                }
            }
        }
    }

    if dropped > 0 {
        // Mirror the counter increment the shared helper does, so the
        // global `origins_truncation_count()` observability hook covers
        // this site too.
        ORIGINS_TRUNCATION_COUNT.fetch_add(dropped as usize, std::sync::atomic::Ordering::Relaxed);
        record_engine_note(crate::engine_notes::EngineNote::OriginsTruncated { dropped });
    }

    // If the return taint is empty (no caps, no origins) we still need to
    // surface the PathFact contribution; represent "no return taint" with
    // `None` to preserve the existing InlineResult invariant while letting
    // callers apply the path fact regardless.
    let return_taint = if ret.caps.is_empty() && origins.is_empty() {
        None
    } else {
        Some(VarTaint {
            caps: ret.caps,
            origins,
            uses_summary: ret.uses_summary,
        })
    };
    InlineResult {
        return_taint,
        record_projection: None,
        return_path_fact: ret.return_path_fact.clone(),
    }
}

/// Apply a callee's [`FieldPointsToSummary`] field writes at a caller
/// call site.
///
/// For each `(param_idx, field_names)` in
/// [`FieldPointsToSummary::param_field_writes`], substitute the callee
/// `Param(callee, i)` with the caller's `pt(arg_i)` and union the
/// argument's taint into each `(loc, field_id)` cell on the caller's
/// `field_taint`.
///
/// * `param_idx == u32::MAX` is the receiver sentinel, resolve via
///   the call's `receiver` SsaValue rather than positional args.
/// * `field_name == "<elem>"` translates to [`FieldId::ELEM`] without
///   going through the caller's interner, matches the wire-format
///   convention from
///   [`crate::pointer::extract_field_points_to`].
/// * Any other field name is *looked up* (read-only) in the caller's
///   [`FieldInterner`].  Names the caller never referenced are skipped
///   , no FieldProj read in the caller could observe such a cell.
/// * `pt(arg)` saturated to `{Top}` is conservatively skipped (matches
///   the W1/W2 hooks' over-approximation policy).
///
/// Strict-additive: when [`FieldPointsToSummary::overflow`] is `true`
/// the helper does nothing, the conservative interpretation is "every
/// param touches every field on every other param", which would
/// require a body-wide field cell flood the lattice cannot
/// efficiently represent.  The bit is informational; consumers
/// already fall back to today's pre-W3 behaviour.
pub(in crate::taint::ssa_transfer) fn apply_field_points_to_writes(
    summary: &crate::summary::points_to::FieldPointsToSummary,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &mut SsaTaintState,
    ssa: &SsaBody,
    pf: &crate::pointer::PointsToFacts,
    interner: &crate::state::symbol::SymbolInterner,
) {
    if summary.is_empty() || summary.overflow {
        return;
    }
    for (param_idx, field_names) in &summary.param_field_writes {
        // Resolve the caller-side SSA values for the arg position.
        let caller_vals: SmallVec<[SsaValue; 2]> = if *param_idx == u32::MAX {
            match receiver {
                Some(rv) => smallvec::smallvec![*rv],
                None => continue,
            }
        } else {
            let idx = *param_idx as usize;
            match args.get(idx) {
                Some(group) if !group.is_empty() => group.clone(),
                _ => continue,
            }
        };

        // Compute combined arg taint from every contributing SSA value.
        let mut combined_caps = crate::labels::Cap::empty();
        let mut combined_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
        let mut combined_summary = false;
        // W4: combine validation channels across the caller-side SSA
        // values for this argument position.  Vacuous AND for empty
        // values is `true`, but `caller_vals` here is non-empty (we
        // filtered above), so the AND fold is meaningful.
        let mut combined_must = true;
        let mut combined_may = false;
        for &v in &caller_vals {
            if let Some(t) = state.get(v) {
                combined_caps |= t.caps;
                combined_summary |= t.uses_summary;
                for o in &t.origins {
                    push_origin_bounded(&mut combined_origins, *o);
                }
            }
            let (am, av) = ssa_value_validated_bits(v, ssa, interner, state);
            combined_must &= am;
            combined_may |= av;
        }
        if combined_caps.is_empty() {
            continue;
        }
        let cell_taint = VarTaint {
            caps: combined_caps,
            origins: combined_origins,
            uses_summary: combined_summary,
        };

        // For each field name, intern through the caller's FieldInterner
        // (read-only) and apply to every caller pt(arg_v) loc.
        for name in field_names {
            let fid = if name == "<elem>" {
                crate::ssa::ir::FieldId::ELEM
            } else {
                match ssa.field_interner.lookup(name) {
                    Some(id) => id,
                    None => continue,
                }
            };
            for &v in &caller_vals {
                let pt = pf.pt(v);
                if pt.is_empty() || pt.is_top() {
                    continue;
                }
                for loc in pt.iter() {
                    let key = crate::taint::ssa_transfer::state::FieldTaintKey { loc, field: fid };
                    state.add_field(key, cell_taint.clone(), combined_must, combined_may);
                }
            }
        }
    }
}
