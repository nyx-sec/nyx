use crate::taint::ssa_transfer::flow::abstract_values::{int_const_value, string_const_value};
use crate::taint::ssa_transfer::flow::entry_sources::is_body_model_field;
use crate::taint::ssa_transfer::sinks::emission::collect_block_events;
use crate::taint::ssa_transfer::*;

/// Per-predecessor state tracking for path-sensitive phi evaluation.
/// Maps (successor_block_idx, predecessor_block_idx) → predecessor's exit state.
pub(in crate::taint::ssa_transfer) type PredStates = HashMap<(usize, usize), SsaTaintState>;

struct SsaTaintRunResult {
    events: Vec<SsaTaintEvent>,
    block_states: Vec<Option<SsaTaintState>>,
    block_exit_states: Vec<Option<SsaTaintState>>,
}

/// Run SSA-based taint analysis, returning events AND converged block states.
pub fn run_ssa_taint_full(
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> (Vec<SsaTaintEvent>, Vec<Option<SsaTaintState>>) {
    // `block_exit_states` is discarded here, so skip building it entirely —
    // that elides one full `SsaTaintState` clone per block pop on the entire
    // main taint path (summary extraction + main analysis + sink augmentation,
    // all 10 languages).  See `run_ssa_taint_internal`'s `track_exit_states`.
    let result = run_ssa_taint_internal(ssa, cfg, transfer, false);
    (result.events, result.block_states)
}

/// Run SSA-based taint analysis, returning events plus converged entry and
/// exit states for each block. Intended for debug/introspection views.
pub fn run_ssa_taint_full_with_exits(
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> (
    Vec<SsaTaintEvent>,
    Vec<Option<SsaTaintState>>,
    Vec<Option<SsaTaintState>>,
) {
    let result = run_ssa_taint_internal(ssa, cfg, transfer, true);
    (result.events, result.block_states, result.block_exit_states)
}

/// Request-bound flag of a Spring / JAX-RS entry `Param` (see
/// `BodyMeta::param_route_capture`).  A formal reads its own flag.  A Param
/// past the formals is a dotted projection of one (`dto.name`) and takes the
/// flag of its root formal.  Without flags every Param counts as bound.
fn java_param_is_request_bound(
    ssa: &SsaBody,
    inst: &SsaInst,
    param_index: Option<usize>,
    flags: Option<&[bool]>,
) -> bool {
    let Some(flags) = flags else {
        return true;
    };
    let Some(index) = param_index else {
        return false;
    };
    if let Some(&bound) = flags.get(index) {
        return bound;
    }
    let Some((root, _)) = inst.var_name.as_deref().and_then(|n| n.split_once('.')) else {
        return false;
    };
    ssa.blocks[ssa.entry.0 as usize]
        .body
        .iter()
        .find_map(|i| match i.op {
            SsaOp::Param { index } if i.var_name.as_deref() == Some(root) => {
                flags.get(index).copied()
            }
            _ => None,
        })
        .unwrap_or(false)
}

fn run_ssa_taint_internal(
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    // When `false`, the per-block exit states are never stored into
    // `block_exit_states` (it stays all-`None`).  The dominant callers
    // (`run_ssa_taint_full`: summary extraction, main analysis, and
    // parent/child sink augmentation) discard `block_exit_states`, so
    // filling it means cloning the full `SsaTaintState` once per block pop
    // for a value that is thrown away.  Only `run_ssa_taint_full_with_exits`
    // (the k=1 inline-callee return-shape extractor and the debug endpoint)
    // consults it, and it passes `true`.  When `true`, the exit state is
    // *moved* into `block_exit_states` after its last borrow rather than
    // cloned, so even the tracking path pays no clone here.
    track_exit_states: bool,
) -> SsaTaintRunResult {
    let num_blocks = ssa.blocks.len();

    // Callee resolutions are reused across the worklist visits and the event
    // replay of this run.
    let _resolve_memo = ResolveMemoScope::enter(transfer);
    #[cfg(not(feature = "dynamic"))]
    let _public_address_memo = public_address::ProofMemoScope::enter(transfer);

    // Path-confinement gates: computed once for the whole body so the per-call
    // confinement passes (and their string-grammar name checks) are skipped in
    // both the worklist and the event-collection replays when the file has no
    // confiner summary.  See [`ConfinementGates`].
    let confinement = compute_confinement_gates(transfer);

    // Detect induction variables before analysis
    let back_edges = detect_back_edges(ssa);
    let induction_vars = detect_induction_phis(ssa, &back_edges);

    // Per-block entry states
    let mut block_states: Vec<Option<SsaTaintState>> = vec![None; num_blocks];
    let mut block_exit_states: Vec<Option<SsaTaintState>> = vec![None; num_blocks];
    block_states[ssa.entry.0 as usize] = Some(SsaTaintState::initial());

    // Phase 10 + Phase 16 — entry-point parameter seeding.  When the
    // body under analysis is a recognised framework entry (Next.js,
    // Express, Django, FastAPI, Flask, Spring, JAX-RS, Rails, Sinatra,
    // axum, actix-web, rocket, net/http, gin, ...), seed the relevant
    // formal `Param` operations in the entry block with `Cap::all()` and
    // a `TaintOrigin::UserInput` so the engine treats request-bound
    // inputs as adversary-controlled without waiting for a caller-side
    // flow.  Per-variant policy below selects which formals to seed:
    // most variants seed every named formal; Express seeds only the
    // first (`req`); `net/http` seeds only the second (`r` after `w`);
    // class-method shapes (Django CBV) skip implicit `self`.
    // Entry-kind seeding paints framework handler formals as
    // adversary-controlled.  Suppress entirely when the body lives in a
    // test file: closures with the right shape (`func(c *gin.Context)`,
    // `func(req, res)`, etc.) appear in unit tests as scaffolding, not
    // as request-reachable production routes.  Painting their formals
    // as Source surfaces every internal sink the test exercises as a
    // finding whose "attacker" is the test author.
    let body_in_test_file = !transfer.namespace.is_empty()
        && crate::ast::is_test_file(std::path::Path::new(transfer.namespace));
    if !body_in_test_file
        && let (Some(entry_kind), Some(state)) = (
            transfer.entry_kind.as_ref(),
            block_states[ssa.entry.0 as usize].as_mut(),
        )
    {
        use crate::entry_points::EntryKind;
        let source_kind = SourceKind::UserInput;
        // (skip_self_param, only_param_index, seed_at_all) —
        // `only_param_index = Some(i)` restricts seeding to the `i`-th
        // non-self formal Param op (counted in SSA insertion order).
        // `None` seeds every Param.  `seed_at_all = false` skips seeding
        // entirely; the engine relies on existing label rules instead.
        let (skip_self, only_index, seed_at_all): (bool, Option<usize>, bool) = match entry_kind {
            // Param-only handlers.  Every named formal is a candidate; the
            // per-formal gates below narrow Flask, Sinatra, FastAPI, Spring,
            // JAX-RS and the Rust frameworks to the request-bound ones.
            EntryKind::AppRouteHandler { .. }
            | EntryKind::UseServerDirective
            | EntryKind::FormAction
            | EntryKind::FastApiRoute { .. }
            | EntryKind::FlaskRoute { .. }
            | EntryKind::SpringMapping { .. }
            | EntryKind::JaxRsResource
            | EntryKind::SinatraRoute { .. }
            | EntryKind::AxumHandler
            | EntryKind::ActixHandler
            | EntryKind::RocketRoute => (true, None, true),
            // Class-method shapes — `self` is the controller instance,
            // not adversary input.
            EntryKind::DjangoView { .. } | EntryKind::RailsAction => (true, None, true),
            // Express handler `(req, res, next)` — `req.body` /
            // `req.query` / `req.params` / `req.headers` already classify
            // as Source via the JS label rules shipped before phase 16,
            // so the SSA engine sees user input via member-access paths
            // without needing a flat `req` seed.  Seeding `req` itself
            // as `Source(Cap::all())` adds nothing for those flows but
            // re-fires every excluded `req.session.*` / `req.app.*`
            // lifecycle method as a structural sink (FP regression in
            // `session_destroy_safe.js` /
            // `session_destroy_with_query.js`).  Skip seeding for
            // Express; the existing label rules carry the request.
            EntryKind::ExpressRoute { .. } => (true, Some(0), false),
            // Gin (`*gin.Context`), echo (`echo.Context`), fiber
            // (`*fiber.Ctx`), iris (`iris.Context`) — `c.Query` /
            // `c.Param` / `c.PostForm` / `c.QueryArray` /
            // `c.PostFormArray` / `c.QueryParam` are classified as
            // `Source(Cap::all())` by the framework-aware label rules
            // in `src/labels/go.rs` (gated on `DetectedFramework::Gin`).
            // The receiver-method calls flow that taint through to
            // local variables without painting the bare `c` object,
            // which avoids the FP shape where excluded lifecycle
            // methods (`c.AbortWithStatus`, `c.Set`, `c.Next`) get
            // re-classified as sinks consuming an adversary-painted
            // receiver.  Same precedent as Express above.
            EntryKind::GinRoute => (true, None, false),
            // net/http `(w http.ResponseWriter, r *http.Request)` —
            // `r.FormValue` / `r.URL.Query` / `r.URL.Query.Get` /
            // `r.Header.Get` / `r.Header.Values` / `r.Body` /
            // `r.Cookie` / `r.Cookies` are classified as
            // `Source(Cap::all())` by the global Go label rules.
            // The access-path label rules carry every adversary byte
            // through to local variables.  Painting the bare `r`
            // object as `Source(Cap::all())` would re-fire excluded
            // methods like `r.Context()` and `r.WithContext(...)` as
            // structural sinks, mirroring the Express FP risk.
            EntryKind::GoNetHttp => (true, Some(1), false),
        };
        let entry_block = &ssa.blocks[ssa.entry.0 as usize];
        for inst in entry_block.phis.iter().chain(entry_block.body.iter()) {
            if !seed_at_all {
                continue;
            }
            let (is_self, param_index) = match &inst.op {
                SsaOp::SelfParam => (true, None),
                SsaOp::Param { index } => (false, Some(*index)),
                _ => continue,
            };
            if skip_self && is_self {
                continue;
            }
            // A dotted free name rooted at a seeded FastAPI body model
            // (`item.name` for `item: Item`) is a field of that formal, not a
            // free variable, so it carries the formal's taint.
            let body_model_field = matches!(entry_kind, EntryKind::FastApiRoute { .. })
                && is_body_model_field(ssa, transfer, inst.value);
            if ssa.synthetic_externals.contains(&inst.value) && !body_model_field {
                continue;
            }
            let seed_this = match (only_index, param_index) {
                (Some(want), Some(idx)) => idx == want,
                (Some(_), None) => false,
                (None, _) => true,
            };
            if !seed_this {
                continue;
            }
            // Rust framework handlers (axum / actix-web / Rocket):
            // skip seeding when the formal isn't a recognised typed
            // extractor.  `param_types` is recovered at CFG
            // construction time via `rust_type_to_kind`, which only
            // matches `Query<T>` / `Json<T>` / `Form<T>` / `Path<T>`
            // / `web::*` wrappers (Hard Rule 3 — bare primitives and
            // denylist wrappers like `State<T>`, `Extension<T>`,
            // `Pool<T>`, `Db<T>` return `None`).  The downstream
            // type-fact pass propagates the recovered `TypeKind` onto
            // the SSA `Param` value, so `type_facts.get_type(value)`
            // returning `None` means "no extractor wrapper" → don't
            // paint as adversary input.  Without this gate, lifting
            // scoped lowering for Rust handlers would FP-fire every
            // database / shared-state sink that accepts a DI handle.
            if !is_self
                && matches!(
                    entry_kind,
                    EntryKind::AxumHandler | EntryKind::ActixHandler | EntryKind::RocketRoute,
                )
            {
                // Treat both missing facts and the explicit `Unknown`
                // bottom element as "no extractor wrapper".
                // `analyze_types_with_param_types` materialises
                // `Some(&TypeKind::Unknown)` for every Param whose
                // `BodyMeta.param_types` entry was None (denylist
                // wrappers like `State<T>` / `Extension<T>`, bare
                // primitives, unrecognised user types), so excluding
                // `is_some` alone would still let them through.
                let seed_extractor = transfer
                    .type_facts
                    .and_then(|tf| tf.get_type(inst.value))
                    .is_some_and(|t| !matches!(t, crate::ssa::type_facts::TypeKind::Unknown));
                if !seed_extractor {
                    continue;
                }
            }
            if !is_self
                && matches!(
                    entry_kind,
                    EntryKind::FlaskRoute { .. } | EntryKind::SinatraRoute { .. }
                )
            {
                // Python Flask handlers carry path-bound captures
                // (`@app.route("/u/<name>")` + `def view(name):`) alongside
                // implicit globals (`request`, `g`) and DI-injected
                // formals (webargs, dependency injection). Only the
                // path-bound captures qualify as adversary input.
                //
                // Ruby Sinatra handlers (`get "/u/:name" do |name| ... end`)
                // share the same per-formal model: the block formal `name`
                // is path-bound; other formals are unusual but possible
                // (`do |name, captures| ...`) and must come from a
                // recognised capture in the route pattern to seed.
                //
                // `BodyMeta.param_route_capture` is populated at CFG
                // construction time from `extract_route_path_captures`;
                // formals not in the capture set fall back to existing
                // label rules (`request.json()`, `params['x']`, ...)
                // for source attribution.
                let seed_capture = param_index
                    .and_then(|idx| {
                        transfer
                            .param_route_capture
                            .and_then(|m| m.get(idx).copied())
                    })
                    .unwrap_or(false);
                if !seed_capture {
                    continue;
                }
            }
            if !is_self && matches!(entry_kind, EntryKind::FastApiRoute { .. }) {
                // FastAPI / Starlette handlers mix four formal shapes:
                //   - path captures (`@app.get("/u/{name}")` + `name: str`)
                //   - request-bound formals (`q: str`, `q: str = Query(None)`,
                //     `q: Annotated[int, Query()]`, `item: Item` for a
                //     Pydantic model)
                //   - DI handles (`db: Session = Depends(get_db)`,
                //     `session: SessionDep`)
                //   - implicit globals (`request: Request`)
                //
                // Seed only when the formal is either a path capture
                // (`param_route_capture[idx]`) OR classified as request-bound.
                // `classify_param_type_python` populates `BodyMeta.param_types`
                // with `Some(TypeKind)` for a scalar, container or same-file
                // Pydantic annotation on a FastAPI route and for the
                // `Query()` / `Body()` / ... markers; everything else
                // (`Session`, `Request`, `Depends(..)` defaults, unknown
                // dependency aliases, unannotated) returns `None`.
                // `analyze_types_with_param_types` then materialises
                // `Some(&TypeKind::Unknown)` for `None` entries, so the gate
                // must reject both missing facts and explicit `Unknown`.
                let seed_capture = param_index
                    .and_then(|idx| {
                        transfer
                            .param_route_capture
                            .and_then(|m| m.get(idx).copied())
                    })
                    .unwrap_or(false);
                let seed_extractor = transfer
                    .type_facts
                    .and_then(|tf| tf.get_type(inst.value))
                    .is_some_and(|t| !matches!(t, crate::ssa::type_facts::TypeKind::Unknown));
                if !seed_capture && !seed_extractor && !body_model_field {
                    continue;
                }
            }
            if !is_self
                && matches!(
                    entry_kind,
                    EntryKind::SpringMapping { .. } | EntryKind::JaxRsResource
                )
                && !java_param_is_request_bound(
                    ssa,
                    inst,
                    param_index,
                    transfer.param_route_capture,
                )
            {
                // Spring and JAX-RS inject infrastructure objects next to the
                // request-bound formals: the servlet response and request,
                // `HttpSession`, `Model`, `Principal`,
                // `@AuthenticationPrincipal`, `@Context SecurityContext`, ...
                // Painting those makes a constant `resp.getWriter().write(..)`
                // or `resp.addCookie(..)` fire on the receiver alone.
                continue;
            }
            let origin = TaintOrigin {
                node: inst.cfg_node,
                source_kind,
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

    // Seed entry block's PathEnv from optimization results
    if let Some(ref mut entry_state) = block_states[ssa.entry.0 as usize] {
        if let Some(env) = entry_state.path_env.as_mut() {
            if let (Some(cv), Some(tf)) = (transfer.const_values, transfer.type_facts) {
                Arc::make_mut(env).seed_from_optimization(cv, tf);
            }
        }
    }

    // Seed entry block's AbstractState from optimization results
    if let Some(ref mut entry_state) = block_states[ssa.entry.0 as usize] {
        if let Some(ref mut abs) = entry_state.abstract_state {
            if let Some(cv) = transfer.const_values {
                use crate::abstract_interp::{AbstractValue, ConstFacts};
                use crate::ssa::const_prop::ConstLattice;
                // The body's constants go into one table shared by every
                // block's state, not into each state's own entries: they are
                // fixed per body, so copying them would only crowd out the
                // facts the flow derives.
                let mut facts: Vec<(SsaValue, AbstractValue)> = Vec::new();
                for (v, cl) in cv.iter() {
                    match cl {
                        ConstLattice::Int(n) => facts.push((v, int_const_value(*n))),
                        ConstLattice::Str(s) => facts.push((v, string_const_value(s))),
                        _ => {}
                    }
                }
                if !facts.is_empty() {
                    // COW fork: an entry block with no const-prop facts keeps
                    // sharing its `initial()` Arc.
                    let abs = Arc::make_mut(abs);
                    let seeded = std::mem::replace(abs, AbstractState::empty())
                        .with_constants(Arc::new(ConstFacts::from_facts(facts)));
                    *abs = seeded;
                }
            }
            // Static-map seeding is intentionally NOT fused into the
            // AbstractState here.  A blanket `StringFact::finite_set` would
            // compose with `StringFact::exact` facts emitted by
            // `transfer_abstract` for every string literal, and downstream
            // suppression logic can't distinguish "single-literal exact"
            // from "multi-literal bounded lookup".  Instead the sink check
            // consults `transfer.static_map` directly via the dedicated
            // `is_static_map_shell_safe` predicate, which only fires when
            // the value was proved bounded by the HashMap idiom detector.
        }
    }

    // Compute loop heads for widening
    let loop_heads: HashSet<usize> = back_edges
        .iter()
        .map(|(_, target)| target.0 as usize)
        .collect();

    // Per-predecessor exit states for path-sensitive phi evaluation
    let mut pred_states: PredStates = HashMap::new();

    // Fixed-point iteration
    let mut worklist: VecDeque<usize> = VecDeque::new();
    let mut in_worklist: HashSet<usize> = HashSet::new();
    worklist.push_back(ssa.entry.0 as usize);
    in_worklist.insert(ssa.entry.0 as usize);

    // Initialize orphan blocks (no predecessors, not entry) with initial state.
    // This handles catch blocks that are disconnected after exception edge stripping.
    for (bid, block) in ssa.blocks.iter().enumerate() {
        if bid != ssa.entry.0 as usize && block.preds.is_empty() {
            block_states[bid] = Some(SsaTaintState::initial());
            worklist.push_back(bid);
            in_worklist.insert(bid);
        }
    }
    if !ssa.exception_edges.is_empty() {
        tracing::debug!(
            count = ssa.exception_edges.len(),
            "SSA taint: exception edges for catch-block seeding"
        );
    }
    let mut iterations: usize = 0;
    let budget = effective_worklist_cap();
    let mut worklist_capped = false;

    while let Some(bid) = worklist.pop_front() {
        in_worklist.remove(&bid);
        iterations += 1;
        if iterations >= budget {
            tracing::warn!("SSA taint: worklist budget exceeded");
            worklist_capped = true;
            break;
        }

        let entry_state = match &block_states[bid] {
            Some(s) => s.clone(),
            None => continue,
        };

        let block = &ssa.blocks[bid];
        let exit_state = transfer_block(
            block,
            cfg,
            ssa,
            transfer,
            entry_state,
            &induction_vars,
            Some(&pred_states),
            confinement,
        );

        // Build per-successor states (branch-aware for Branch terminators)
        let succ_states = compute_succ_states(block, cfg, ssa, transfer, &exit_state);

        // Store predecessor-specific states before joining
        for &(succ_id, ref succ_state) in &succ_states {
            let succ_idx = succ_id.0 as usize;
            pred_states.insert((succ_idx, bid), succ_state.clone());
        }

        // Propagate to successors
        for (succ_id, succ_state) in succ_states {
            let succ_idx = succ_id.0 as usize;

            let new_succ_state = match &block_states[succ_idx] {
                Some(existing) => {
                    let mut joined = existing.join(&succ_state);
                    // Widen abstract values at loop heads
                    if loop_heads.contains(&succ_idx) {
                        if let (Some(new_abs), Some(old_abs)) =
                            (&joined.abstract_state, &existing.abstract_state)
                        {
                            let widened = old_abs.widen(new_abs);
                            joined.abstract_state = Some(Arc::new(widened));
                        }
                    }
                    joined
                }
                None => succ_state,
            };

            let changed = block_states[succ_idx]
                .as_ref()
                .is_none_or(|existing| *existing != new_succ_state);

            if changed {
                block_states[succ_idx] = Some(new_succ_state);
                if in_worklist.insert(succ_idx) {
                    worklist.push_back(succ_idx);
                }
            }
        }

        // Propagate taint to catch blocks via exception edges.
        // Mirrors legacy semantics: variable taint carries across exception
        // edges but predicates are cleared (exception bypasses try conditions).
        let bid_id = BlockId(bid as u32);
        for &(src_blk, catch_blk) in &ssa.exception_edges {
            if src_blk != bid_id {
                continue;
            }
            let catch_idx = catch_blk.0 as usize;
            let mut exc_state = exit_state.clone();
            exc_state.predicates.clear();
            exc_state.path_env = None; // constraints don't survive exceptions

            let new_catch_state = match &block_states[catch_idx] {
                Some(existing) => existing.join(&exc_state),
                None => exc_state,
            };

            let changed = block_states[catch_idx]
                .as_ref()
                .is_none_or(|existing| *existing != new_catch_state);

            if changed {
                block_states[catch_idx] = Some(new_catch_state);
                if in_worklist.insert(catch_idx) {
                    worklist.push_back(catch_idx);
                }
            }
        }

        // Store the block's exit state ONLY for callers that consult it
        // (`track_exit_states`).  This is the last use of `exit_state`, so it
        // is *moved* here rather than cloned — the store used to sit before
        // `compute_succ_states` / the exception-edge loop and paid a full
        // `SsaTaintState::clone` on every block pop; those consumers borrow
        // `exit_state`, so deferring the store past them lets it be moved.
        // `block_exit_states[bid]` is write-once and read only after the
        // worklist converges, so this reorder is output-identical.
        if track_exit_states {
            block_exit_states[bid] = Some(exit_state);
        }
    }

    MAX_WORKLIST_ITERATIONS.fetch_max(iterations, std::sync::atomic::Ordering::Relaxed);
    if worklist_capped {
        WORKLIST_CAP_HITS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        record_engine_note(crate::engine_notes::EngineNote::WorklistCapped {
            iterations: iterations as u32,
        });
    }

    // Post-hoc origin-truncation detection.  If any converged block state
    // has a `VarTaint` whose origin list reached the cap, assume at least
    // one origin was dropped during the fixed-point iteration.  Coarse
    // but useful signal, `merge_origins` already emits the precise-count
    // note on the merge path; this complements push sites inside transfer.
    let cap = effective_max_origins();
    let mut saturated = 0u32;
    for state in block_states.iter().flatten() {
        for (_v, taint) in &state.values {
            if taint.origins.len() >= cap {
                saturated = saturated.saturating_add(1);
            }
        }
    }
    if saturated > 0 {
        ORIGINS_TRUNCATION_COUNT
            .fetch_add(saturated as usize, std::sync::atomic::Ordering::Relaxed);
        record_engine_note(crate::engine_notes::EngineNote::OriginsTruncated {
            dropped: saturated,
        });
    }

    let bson_inputs = std::cell::OnceCell::new();
    // Single pass over converged states to collect events
    let mut events: Vec<SsaTaintEvent> = Vec::new();

    for bid in 0..num_blocks {
        let entry_state = match &block_states[bid] {
            Some(s) => s.clone(),
            None => continue,
        };

        let block = &ssa.blocks[bid];
        collect_block_events(
            block,
            cfg,
            ssa,
            transfer,
            entry_state,
            &mut events,
            &bson_inputs,
            &induction_vars,
            Some(&pred_states),
            confinement,
        );
    }

    SsaTaintRunResult {
        events,
        block_states,
        block_exit_states,
    }
}

/// Convenience wrapper: returns only events (existing signature).
pub fn run_ssa_taint(ssa: &SsaBody, cfg: &Cfg, transfer: &SsaTaintTransfer) -> Vec<SsaTaintEvent> {
    run_ssa_taint_full(ssa, cfg, transfer).0
}

/// Project SsaValue-keyed taint back to [`BindingKey`]-keyed taint via var_name.
///
/// Recomputes exit states from converged entry states, then maps
/// SsaValue → var_name → `BindingKey`.  The returned map is suitable
/// for seeding child bodies via `global_seed`.
///
/// `owner_body_id` is the id of the body being summarised; it tags
/// every key via [`BindingKey::new`] so that same-named bindings from
/// different bodies do not silently alias when the seed is later
/// merged (e.g. in the JS/TS two-level solve).
pub fn extract_ssa_exit_state(
    block_states: &[Option<SsaTaintState>],
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    owner_body_id: BodyId,
) -> HashMap<BindingKey, VarTaint> {
    // Compute exit states by replaying transfer on converged entry states
    let empty_induction = HashSet::new();
    let confinement = compute_confinement_gates(transfer);
    let mut joined = SsaTaintState::initial();
    for (bid, entry_state) in block_states.iter().enumerate() {
        if let Some(state) = entry_state {
            let exit_state = transfer_block(
                &ssa.blocks[bid],
                cfg,
                ssa,
                transfer,
                state.clone(),
                &empty_induction,
                None,
                confinement,
            );
            joined = joined.join(&exit_state);
        }
    }

    // Map SsaValue → var_name → BindingKey, scoped to the owning body.
    let mut result: HashMap<BindingKey, VarTaint> = HashMap::new();
    for (val, taint) in &joined.values {
        let var_name = ssa
            .value_defs
            .get(val.0 as usize)
            .and_then(|vd| vd.var_name.as_deref());
        if let Some(name) = var_name {
            let key = BindingKey::new(name, owner_body_id);
            result
                .entry(key)
                .and_modify(|existing| {
                    existing.caps |= taint.caps;
                    for orig in &taint.origins {
                        push_origin_bounded(&mut existing.origins, *orig);
                    }
                })
                .or_insert_with(|| taint.clone());
        }
    }

    // Capture source spans on all origins before the seed crosses a body
    // boundary.  At consumption time the parent's graph is not in scope,
    // so we snapshot each origin's span now.  Use the classification span
    // so the recorded origin points at the labeled sub-expression (e.g.
    // the inner `req.query.x` call) rather than the enclosing statement.
    for taint in result.values_mut() {
        for origin in taint.origins.iter_mut() {
            if origin.source_span.is_none() {
                if let Some(info) = cfg.node_weight(origin.node) {
                    origin.source_span = Some(info.classification_span());
                }
            }
        }
    }

    result
}

/// Join two [`BindingKey`]-keyed seed maps (OR caps, merge origins).
pub fn join_seed_maps(
    a: &HashMap<BindingKey, VarTaint>,
    b: &HashMap<BindingKey, VarTaint>,
) -> HashMap<BindingKey, VarTaint> {
    let mut result = a.clone();
    for (key, taint) in b {
        result
            .entry(key.clone())
            .and_modify(|existing| {
                existing.caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut existing.origins, *orig);
                }
            })
            .or_insert_with(|| taint.clone());
    }
    result
}

/// Filter a per-body exit seed map down to the top-level scope.
///
/// `toplevel` is the set of binding names that appear syntactically at
/// the top level (always keyed with `BodyId(0)`).  Every matching entry
/// in `seed` is kept but **re-keyed** to `BodyId(0)` so the resulting
/// map is single-scope: same-name entries from different bodies merge
/// via the normal OR-and-push-origins path in
/// [`join_seed_maps`] instead of coexisting as distinct keys.
///
/// This is the one legitimate place where a binding's owning scope
/// changes: the JS/TS two-level solve joins exit states from many
/// sibling function bodies into a single `combined_exit`, and each
/// sibling's surviving bindings conceptually belong to the top-level
/// scope they all write into.  Every other writer in the pipeline
/// preserves the owner's id.
///
/// `exporter_declared` is the sorted list of names the exporting body
/// binds itself (formals and locals, see `BodyMeta::declared_names`).
/// Such a binding is private to the exporter and can never be the
/// top-level variable of the same name, so it is not exported.  An
/// empty slice disables the check.
pub fn filter_seed_to_toplevel(
    seed: &HashMap<BindingKey, VarTaint>,
    toplevel: &HashSet<BindingKey>,
    exporter_declared: &[String],
) -> HashMap<BindingKey, VarTaint> {
    let toplevel_names: HashSet<&str> = toplevel.iter().map(|k| k.name.as_str()).collect();
    let mut out: HashMap<BindingKey, VarTaint> = HashMap::new();
    for (key, taint) in seed.iter() {
        if !toplevel_names.contains(key.name.as_str()) {
            continue;
        }
        let root = key.name.split('.').next().unwrap_or(key.name.as_str());
        if exporter_declared
            .binary_search_by(|d| d.as_str().cmp(root))
            .is_ok()
        {
            continue;
        }
        let rekeyed = BindingKey::new(key.name.clone(), BodyId(0));
        out.entry(rekeyed)
            .and_modify(|existing| {
                existing.caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut existing.origins, *orig);
                }
                existing.uses_summary |= taint.uses_summary;
            })
            .or_insert_with(|| taint.clone());
    }
    out
}

// ── Loop Induction Variable Detection ────────────────────────────────────

/// Detect back edges using block numbering heuristic.
/// A back edge is (pred, block) where pred.0 >= block.0, valid because
/// `form_blocks()` builds blocks in BFS order.
fn detect_back_edges(ssa: &SsaBody) -> HashSet<(BlockId, BlockId)> {
    let mut back_edges = HashSet::new();
    for block in &ssa.blocks {
        for &pred in &block.preds {
            if pred.0 >= block.id.0 {
                back_edges.insert((pred, block.id));
            }
        }
    }
    back_edges
}

/// Check if `inc_val` is defined as a simple increment of `phi_val`:
/// `inc_val = phi_val + const` or `inc_val = phi_val - const`.
fn is_simple_increment(ssa: &SsaBody, inc_val: SsaValue, phi_val: SsaValue) -> bool {
    let def = ssa.def_of(inc_val);
    let block = ssa.block(def.block);
    // Look in the block body for the defining instruction
    for inst in &block.body {
        if inst.value == inc_val {
            if let SsaOp::Assign(ref uses) = inst.op {
                // Pattern: assign([phi_val, const_val]), simple binary op
                if uses.len() == 2 && uses.contains(&phi_val) {
                    let other = if uses[0] == phi_val { uses[1] } else { uses[0] };
                    // Check if the other operand is a constant
                    let other_def = ssa.def_of(other);
                    let other_block = ssa.block(other_def.block);
                    for other_inst in other_block.phis.iter().chain(other_block.body.iter()) {
                        if other_inst.value == other && matches!(other_inst.op, SsaOp::Const(_)) {
                            return true;
                        }
                    }
                }
            }
            break;
        }
    }
    false
}

/// Detect phi nodes that represent loop induction variables.
/// Returns the set of SsaValues (phi results) that are simple induction variables.
fn detect_induction_phis(
    ssa: &SsaBody,
    back_edges: &HashSet<(BlockId, BlockId)>,
) -> HashSet<SsaValue> {
    let mut induction_vars = HashSet::new();

    for block in &ssa.blocks {
        for phi in &block.phis {
            if let SsaOp::Phi(ref operands) = phi.op {
                if operands.len() != 2 {
                    continue;
                }

                // Identify which operand comes via back edge
                let mut back_edge_op = None;
                let mut init_op = None;
                for &(pred_blk, operand_val) in operands {
                    if back_edges.contains(&(pred_blk, block.id)) {
                        back_edge_op = Some(operand_val);
                    } else {
                        init_op = Some(operand_val);
                    }
                }

                if let (Some(back_val), Some(_init_val)) = (back_edge_op, init_op) {
                    if is_simple_increment(ssa, back_val, phi.value) {
                        induction_vars.insert(phi.value);
                    }
                }
            }
        }
    }

    induction_vars
}
