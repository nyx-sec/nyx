use crate::taint::ssa_transfer::flow::containers::lookup_pts;
use crate::taint::ssa_transfer::sinks::fields::apply_field_aware_suppression;
use crate::taint::ssa_transfer::sinks::safety::{
    apply_arg_type_safe_suppression, apply_rust_value_fact_suppression,
};
use crate::taint::ssa_transfer::*;

pub(in crate::taint::ssa_transfer) fn refine_exec_argv_array_shell_taint(
    inst: &SsaInst,
    lang: Lang,
    state: &SsaTaintState,
    ssa: &SsaBody,
    tainted: &mut Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
) {
    if !matches!(lang, Lang::C | Lang::Cpp) {
        return;
    }
    let SsaOp::Call { callee, args, .. } = &inst.op else {
        return;
    };
    let method = crate::labels::bare_method_name(callee);
    if !matches!(method, "execv" | "execve" | "execvp" | "execvpe") {
        return;
    }
    let Some(argv_values) = args.get(1) else {
        return;
    };
    if argv_values.is_empty() {
        return;
    }

    for (value, caps, origins) in tainted.iter_mut() {
        let Some(vector) = exec_argv_vector_for(*value, argv_values, ssa) else {
            continue;
        };
        let Some((argv_caps, argv_origins)) =
            exec_argv_non_executable_shell_taint(vector, inst.value, state, ssa)
        else {
            continue;
        };
        *caps = (*caps & !Cap::SHELL_ESCAPE) | argv_caps;
        if argv_caps.contains(Cap::SHELL_ESCAPE) {
            *origins = argv_origins;
        }
    }

    tainted.retain(|(_, caps, _)| caps.contains(Cap::SHELL_ESCAPE));
}

/// Resolve the argv vector that a tainted `execv*` operand speaks for.
///
/// Returns the vector itself when `value` IS the argv argument, and the
/// container it was read out of when `value` is the synthetic `__index_get__`
/// result the CFG pre-emits for a subscript argument.  The alias matters
/// because the executable path is idiomatically read back out of the vector
/// (`execvp(args[0], (char *const *)args)`): with pointer analysis on, arg 0
/// binds to a `__nyx_idxget_*` element read, a value distinct from `args`, so
/// a plain membership test sees the two operands as unrelated.
///
/// Both operands are governed by the same rule.  Taint that only reaches the
/// executable slot of the vector chooses *which* binary the vector runs — the
/// `GIT_SSH` shape behind CVE-2017-1000117 — which
/// [`exec_argv_non_executable_shell_taint`] already separates from argv
/// injection.  Resolving arg 0 back to the vector keeps that separation now
/// that the executable path is a payload position of the `execv*` gates.
///
/// `None` for an operand unrelated to the vector, so a program path that does
/// NOT come out of argv (`execvp(getenv("PROG_PATH"), NULL)`) keeps its
/// SHELL_ESCAPE taint: nothing about the argv vector says anything about it.
fn exec_argv_vector_for(
    value: SsaValue,
    argv_values: &[SsaValue],
    ssa: &SsaBody,
) -> Option<SsaValue> {
    if argv_values.contains(&value) {
        return Some(value);
    }
    for block in &ssa.blocks {
        for candidate in block.phis.iter().chain(block.body.iter()) {
            if candidate.value != value {
                continue;
            }
            let SsaOp::Call {
                callee,
                receiver: Some(receiver),
                ..
            } = &candidate.op
            else {
                return None;
            };
            if callee == "__index_get__" && argv_values.contains(receiver) {
                return Some(*receiver);
            }
            return None;
        }
    }
    None
}

fn exec_argv_non_executable_shell_taint(
    argv: SsaValue,
    sink_value: SsaValue,
    state: &SsaTaintState,
    ssa: &SsaBody,
) -> Option<(Cap, SmallVec<[TaintOrigin; 2]>)> {
    let mut stores: Vec<(u32, SmallVec<[SsaValue; 2]>)> = Vec::new();
    for block in &ssa.blocks {
        for candidate in block.phis.iter().chain(block.body.iter()) {
            if candidate.value.0 >= sink_value.0 {
                continue;
            }
            let SsaOp::Call {
                callee,
                args,
                receiver: Some(receiver),
                ..
            } = &candidate.op
            else {
                continue;
            };
            if callee != "__index_set__" || *receiver != argv {
                continue;
            }
            stores.push((candidate.value.0, args.get(1).cloned().unwrap_or_default()));
        }
    }
    if stores.is_empty() {
        return None;
    }
    stores.sort_by_key(|(value, _)| *value);

    let mut caps = Cap::empty();
    let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    for (_, values) in stores.into_iter().skip(1) {
        for value in values {
            let Some(taint) = state.get(value) else {
                continue;
            };
            if !taint.caps.contains(Cap::SHELL_ESCAPE) {
                continue;
            }
            let non_env_origins: SmallVec<[TaintOrigin; 2]> = taint
                .origins
                .iter()
                .copied()
                .filter(|origin| origin.source_kind != SourceKind::EnvironmentConfig)
                .collect();
            if non_env_origins.is_empty() {
                continue;
            }
            caps |= Cap::SHELL_ESCAPE;
            for origin in non_env_origins {
                push_origin_bounded(&mut origins, origin);
            }
        }
    }

    Some((caps, origins))
}

pub(in crate::taint::ssa_transfer) fn is_noreturn_call(lang: Lang, callee: &str) -> bool {
    if !matches!(lang, Lang::C | Lang::Cpp) {
        return false;
    }
    // Only free-function calls terminate the process.  A receiver-qualified
    // method whose trailing segment happens to be `exit`/`abort`/etc.
    // (e.g. `transaction.abort()`, `app.exit()`) is an ordinary call and
    // must NOT wipe the taint state.  Reject any callee carrying a receiver
    // (`.` member access or `->` pointer access) and match the full text.
    if callee.contains('.') || callee.contains("->") {
        return false;
    }
    matches!(callee, "exit" | "_Exit" | "quick_exit" | "abort")
}

/// Argument positions holding the SQL text of a SQL query sink call.
///
/// `Some` only when the call is classified as a `SQL_QUERY` sink and its gate
/// declares explicit payload positions (`pool.query(text, binds)`,
/// `cursor.execute(text, params)`); the remaining positions are bind
/// parameters, which the driver sends apart from the text.  `None` for every
/// other call, including SQL sinks that treat all arguments as the query.
pub(in crate::taint::ssa_transfer) fn sql_query_payload_positions(
    info: &NodeInfo,
) -> Option<Vec<usize>> {
    let sql = Cap::SQL_QUERY;
    let mut positions: Vec<usize> = Vec::new();
    if !info.call.gate_filters.is_empty() {
        for gate in info
            .call
            .gate_filters
            .iter()
            .filter(|g| g.label_caps.intersects(sql))
        {
            positions.extend(gate.payload_args.iter().copied());
        }
        // A callee carrying other gates (a non-SQL one) is not a plain query
        // call; only an all-SQL gate set describes the return value.
        if info
            .call
            .gate_filters
            .iter()
            .any(|g| !g.label_caps.intersects(sql))
        {
            return None;
        }
    } else if info
        .taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(sql)))
    {
        positions.extend(info.call.sink_payload_args.as_deref()?.iter().copied());
    }
    positions.sort_unstable();
    positions.dedup();
    (!positions.is_empty()).then_some(positions)
}

/// Identifiers read by the SQL text fields of an object-literal query
/// argument (`pool.query({ text: sql, values })` gives `["sql"]`), when every
/// SQL gate of the call narrows its destination to such fields.  `None` for a
/// call whose SQL argument is not an object-literal config.
pub(in crate::taint::ssa_transfer) fn sql_query_text_field_names(
    info: &NodeInfo,
) -> Option<Vec<String>> {
    let mut names: Vec<String> = Vec::new();
    let mut any = false;
    for gate in info
        .call
        .gate_filters
        .iter()
        .filter(|g| g.label_caps.intersects(Cap::SQL_QUERY))
    {
        names.extend(gate.destination_uses.as_ref()?.iter().cloned());
        any = true;
    }
    any.then_some(names)
}

/// Collect tainted SSA values at a sink instruction.
///
/// When `param_to_sink` is non-empty, only arguments at those positions are
/// checked, enables per-parameter sink precision from cross-file summaries.
///
/// `positions_override` and `destination_override`, when `Some`, supersede
/// `info.call.sink_payload_args` and `info.call.destination_uses` for this
/// call.  Used by the multi-gate sink dispatch in [`collect_block_events`]
/// to attribute taint per-cap when a callee carries several gates (e.g.
/// `fetch` SSRF on the URL position vs `DATA_EXFIL` on the body position).
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn collect_tainted_sink_values(
    inst: &SsaInst,
    info: &NodeInfo,
    state: &SsaTaintState,
    sink_caps: Cap,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    param_to_sink: &[(usize, Cap)],
    positions_override: Option<&[usize]>,
    destination_override: Option<&[String]>,
) -> Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)> {
    let mut result = Vec::new();

    // Helper: check heap taint for an SSA value that may point to container(s).
    // At sinks we use Elements to conservatively see all indexed taint.
    let check_heap_taint =
        |v: SsaValue, result: &mut Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>| {
            if let Some(pts) = lookup_pts(transfer, v) {
                if let Some(ht) = state.heap.load_set(&pts, HeapSlot::Elements) {
                    let effective = ht.caps & sink_caps;
                    if !effective.is_empty() && !result.iter().any(|&(rv, _, _)| rv == v) {
                        result.push((v, ht.caps, ht.origins));
                    }
                }
            }
        };

    // Collect SSA values used by this instruction
    let used_values = inst_use_values(inst);

    // Priority 1: gated sink filtering (CFG-level sink_payload_args, or a
    // multi-gate per-filter override).  The position list indexes into
    // positional args (no receiver offset); the receiver is a separate
    // channel via `SsaOp::Call.receiver`.
    //
    // Destination-aware narrowing: when a destination filter is set,
    // restrict sink-taint checks to SSA values whose `var_name` matches one
    // of the listed destination field identifiers. This silences
    // `fetch({url: fixed, body: tainted})` while still firing on
    // `fetch({url: tainted, body: fixed})`.
    let positions: Option<&[usize]> = positions_override.or(info.call.sink_payload_args.as_deref());
    let destination_filter: Option<&[String]> =
        destination_override.or(info.call.destination_uses.as_deref());
    if let Some(positions) = positions {
        if let SsaOp::Call { args, .. } = &inst.op {
            for &pos in positions {
                if let Some(arg_vals) = args.get(pos) {
                    for &v in arg_vals {
                        if let Some(names) = destination_filter {
                            // Only proceed when this SSA value corresponds to
                            // a declared destination field identifier.
                            let var_name = ssa.def_of(v).var_name.as_deref();
                            let matches = var_name.is_some_and(|vn| names.iter().any(|n| n == vn));
                            if !matches {
                                continue;
                            }
                        }
                        if let Some(taint) = state.get(v) {
                            if (taint.caps & sink_caps) != Cap::empty() {
                                result.push((v, taint.caps, taint.origins.clone()));
                            }
                        }
                        check_heap_taint(v, &mut result);
                    }
                }
            }
            retain_inner_sink_reaching_uses(&mut result, info, ssa);
            apply_field_aware_suppression(&mut result, inst, info, state, sink_caps, ssa, cfg);
            apply_arg_type_safe_suppression(
                &mut result,
                sink_caps,
                transfer.type_facts,
                inst,
                info,
                ssa,
                transfer.lang,
            );
            apply_rust_value_fact_suppression(
                &mut result,
                sink_caps,
                info,
                ssa,
                cfg,
                transfer.lang,
            );
            return result;
        }
    }

    // Priority 2: summary-based per-parameter sink filtering.
    // `param_to_sink` indices refer to the callee's positional parameter
    // positions and map directly onto `args`.  The receiver channel is
    // handled via `receiver_to_sink` in the summary.
    if !param_to_sink.is_empty() {
        if let SsaOp::Call { args, .. } = &inst.op {
            for &(param_idx, per_param_caps) in param_to_sink {
                let effective_caps = per_param_caps & sink_caps;
                if effective_caps.is_empty() {
                    continue;
                }
                if let Some(arg_vals) = args.get(param_idx) {
                    for &v in arg_vals {
                        if let Some(taint) = state.get(v) {
                            if (taint.caps & effective_caps) != Cap::empty()
                                && !result.iter().any(|&(rv, _, _)| rv == v)
                            {
                                result.push((v, taint.caps, taint.origins.clone()));
                            }
                        }
                        check_heap_taint(v, &mut result);
                    }
                }
            }
            retain_inner_sink_reaching_uses(&mut result, info, ssa);
            apply_field_aware_suppression(&mut result, inst, info, state, sink_caps, ssa, cfg);
            apply_arg_type_safe_suppression(
                &mut result,
                sink_caps,
                transfer.type_facts,
                inst,
                info,
                ssa,
                transfer.lang,
            );
            apply_rust_value_fact_suppression(
                &mut result,
                sink_caps,
                info,
                ssa,
                cfg,
                transfer.lang,
            );
            return result;
        }
    }

    // Priority 3: aggregate fallback, check all used values
    for v in used_values {
        if let Some(taint) = state.get(v) {
            if (taint.caps & sink_caps) != Cap::empty() {
                result.push((v, taint.caps, taint.origins.clone()));
            }
        }
        check_heap_taint(v, &mut result);
    }

    retain_inner_sink_reaching_uses(&mut result, info, ssa);

    apply_field_aware_suppression(&mut result, inst, info, state, sink_caps, ssa, cfg);
    apply_arg_type_safe_suppression(
        &mut result,
        sink_caps,
        transfer.type_facts,
        inst,
        info,
        ssa,
        transfer.lang,
    );
    apply_rust_value_fact_suppression(&mut result, sink_caps, info, ssa, cfg, transfer.lang);
    result
}

/// Inner-nested-sink argument attribution.  When this node's `Sink` label was
/// contributed by a call nested inside a larger non-sink outer expression
/// (`Ok(Reader { meta: <tainted>, h: File::open(const) })`, `str(eval(x))`),
/// only values that syntactically appear inside that inner sink call are its
/// payload.  A tainted value occupying a DIFFERENT sub-position of the
/// enclosing aggregate is a sibling that reaches the aggregate's returned
/// value, not the sink's argument, so drop it.  Named values outside the set
/// are dropped; unnamed temporaries are kept (conservative - the inner sink's
/// payload may be an unnamed sub-call).
///
/// This runs on EVERY priority tier of [`collect_tainted_sink_values`], not
/// just the Priority-3 aggregate fallback.  A gated file-IO sink
/// (`sink_payload_args = [0]`, e.g. the Rust `File::open` path-confinement
/// gate) whose call is ALSO nested inside an `Ok(Struct { … })` aggregate hits
/// Priority 1, whose `positions` restriction lands on the flattened
/// aggregate's single `args[0]` - which lumps the path idents together with
/// every sibling struct field.  Without applying this retain there, the
/// FileSystem-tainted siblings survive the early return and re-introduce the
/// self-referential `file_system -> FILE_IO` flow the gate was meant to close
/// (meilisearch `crates/dump/src/reader/v6/mod.rs:140`).  It is a no-op when
/// `sink_reaching_uses` is `None` (the common non-nested sink), so the added
/// call on the Priority-1/2 fast paths never changes their result there.
fn retain_inner_sink_reaching_uses(
    result: &mut Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
    info: &NodeInfo,
    ssa: &SsaBody,
) {
    if let Some(reaching) = info.call.sink_reaching_uses.as_deref() {
        result.retain(|(v, _, _)| {
            match ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|vd| vd.var_name.as_deref())
            {
                Some(name) => reaching.iter().any(|n| n == name),
                None => true,
            }
        });
    }
}

/// Maximum backwards trace depth through Assign chains.
const MAX_TRACE_DEPTH: usize = 8;

/// Trace backwards through Assign chains to find the leaf tainted SSA values.
///
/// When a tainted value is a binary operation (e.g., string concatenation of
/// `"SELECT ..." + offset`), the concat result is String-typed but the tainted
/// operand (`offset`) may be Int-typed and bounded. This function finds those
/// leaf tainted values so dual-gate suppression can check them directly.
pub(in crate::taint::ssa_transfer) fn trace_tainted_leaf_values(
    inst: &SsaInst,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    lang: Lang,
) -> SmallVec<[SsaValue; 4]> {
    trace_leaves(inst, state, ssa, cfg, LeafTrace { lang, path: false })
}

/// The leaves whose [`crate::abstract_interp::PathFact`] decides a FILE_IO
/// sink.  As [`trace_tainted_leaf_values`], except that in Rust the walk
/// stops at a call that may rewrite the text of its input: a decoder turns
/// `%2e%2e` into `..` after the input passed its path check, so the call's
/// own result is the leaf there.
pub(in crate::taint::ssa_transfer) fn trace_path_leaf_values(
    inst: &SsaInst,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    lang: Lang,
) -> SmallVec<[SsaValue; 4]> {
    trace_leaves(inst, state, ssa, cfg, LeafTrace { lang, path: true })
}

/// What a leaf trace is for: the value types of the dual gates, or the
/// path facts of the FILE_IO gate.
#[derive(Clone, Copy)]
struct LeafTrace {
    lang: Lang,
    path: bool,
}

impl LeafTrace {
    /// Rust path facts survive only calls that keep the path text.
    fn stops_at(self, callee: &str) -> bool {
        self.path
            && self.lang == Lang::Rust
            && !crate::abstract_interp::path_domain::rust_call_keeps_path_text(callee)
    }
}

fn trace_leaves(
    inst: &SsaInst,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    mode: LeafTrace,
) -> SmallVec<[SsaValue; 4]> {
    let mut leaves = SmallVec::new();
    let used = inst_use_values(inst);
    for &v in &used {
        if state.get(v).is_some() {
            trace_single_leaf(v, state, ssa, cfg, mode, &mut leaves, 0);
        }
    }
    leaves
}

fn trace_single_leaf(
    v: SsaValue,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    mode: LeafTrace,
    leaves: &mut SmallVec<[SsaValue; 4]>,
    depth: usize,
) {
    if depth >= MAX_TRACE_DEPTH || leaves.len() >= 16 {
        leaves.push(v);
        return;
    }
    // Find the instruction defining v by scanning its block.
    let vd = &ssa.value_defs[v.0 as usize];
    let block = &ssa.blocks[vd.block.0 as usize];
    let inst = match block.body.iter().find(|i| i.value == v) {
        Some(i) => i,
        None => {
            // Phi or not found in body, treat as leaf
            leaves.push(v);
            return;
        }
    };
    // Numeric-length reads (`arr.length`, `map.size`, `vec.len()`, ...) yield
    // an integer whose decimal representation cannot contain injection
    // metacharacters.  Treat the result as a leaf so the dual-gate / HTML-
    // escape type check sees the Int-typed length value rather than tracing
    // through to the underlying container (which is typically String-typed
    // and would defeat suppression).
    if cfg
        .node_weight(inst.cfg_node)
        .is_some_and(|ni| ni.is_numeric_length_access)
    {
        leaves.push(v);
        return;
    }
    match &inst.op {
        SsaOp::Assign(uses) if uses.len() >= 2 => {
            // Numeric binary operations (bitwise, arithmetic except Add, comparisons)
            // always produce integers, treat the result as a leaf rather than tracing
            // through to the string-typed operands. Add is excluded because it may be
            // string concatenation.
            let bin_op = cfg.node_weight(inst.cfg_node).and_then(|ni| ni.bin_op);
            let is_numeric_op = matches!(
                bin_op,
                Some(
                    crate::cfg::BinOp::Sub
                        | crate::cfg::BinOp::Mul
                        | crate::cfg::BinOp::Div
                        | crate::cfg::BinOp::Mod
                        | crate::cfg::BinOp::BitAnd
                        | crate::cfg::BinOp::BitOr
                        | crate::cfg::BinOp::BitXor
                        | crate::cfg::BinOp::LeftShift
                        | crate::cfg::BinOp::RightShift
                        | crate::cfg::BinOp::Eq
                        | crate::cfg::BinOp::NotEq
                        | crate::cfg::BinOp::Lt
                        | crate::cfg::BinOp::LtEq
                        | crate::cfg::BinOp::Gt
                        | crate::cfg::BinOp::GtEq
                )
            );
            if is_numeric_op {
                leaves.push(v);
                return;
            }

            let mut found = false;
            for &u in uses {
                if state.get(u).is_some() {
                    trace_single_leaf(u, state, ssa, cfg, mode, leaves, depth + 1);
                    found = true;
                }
            }
            if !found {
                leaves.push(v);
            }
        }
        SsaOp::Call { callee, .. } if mode.stops_at(callee) => {
            leaves.push(v);
        }
        SsaOp::Call { callee, args, .. }
            if is_stringify_callee(callee)
                && !(mode.path
                    && mode.lang == Lang::Rust
                    && proves_path_traversal_safe(state, v)) =>
        {
            // String-producing conversion of already-bounded values.  Trace
            // through the arguments so the dual-gate check sees the upstream
            // Int/bounded leaves.  Examples: `x.to_string()`, `format!(...)`.
            let mut found = false;
            for arg in args {
                for &u in arg {
                    if state.get(u).is_some() {
                        trace_single_leaf(u, state, ssa, cfg, mode, leaves, depth + 1);
                        found = true;
                    }
                }
            }
            if !found {
                leaves.push(v);
            }
        }
        SsaOp::Call { callee, .. }
            if crate::ssa::type_facts::is_int_producing_callee(Some(mode.lang), callee) =>
        {
            // Int-producing conversion (`str.parse::<u32>()`, `Atoi`,
            // `parseInt`, ...).  Tracing past the Call would land on the
            // String-typed source and defeat the type-only HTML/FILE_IO
            // suppression below - but the Call's *result* is unambiguously
            // numeric, so the value itself is the right leaf.  Mirrors the
            // is_numeric_length_access stop-leaf at the top of this fn.
            leaves.push(v);
        }
        SsaOp::Call { args, .. } => {
            // For a Call whose node is not itself a Source (so the Call
            // introduces no fresh attacker-controlled taint), trace through
            // the arguments to find the upstream tainted leaves.  The Call's
            // return taint is a function of its args under this
            // classification, so the leaves are the Call's inputs.  Source-
            // labeled Calls keep the default leaf behavior, tracing past
            // them would erase the Source and over-suppress.
            let is_source = cfg
                .node_weight(inst.cfg_node)
                .map(|ni| {
                    ni.taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, crate::labels::DataLabel::Source(_)))
                })
                .unwrap_or(false);
            // PathFact-proven sanitisation: when the abstract state has
            // recorded a non-Top [`PathFact`] on this Call's result ,
            // typically because cross-function inline analysis narrowed
            // the return path's `dotdot` / `absolute` axis, the Call
            // is the *proof point*.  Tracing past it would land on the
            // upstream source (whose PathFact is still Top) and defeat
            // the narrowing.  Push the Call result as a leaf so
            // `is_path_safe_for_sink` reads the proven fact directly.
            //
            // Strictly additive, only fires when the abstract domain
            // proves a non-Top fact, so source-labeled Calls (already
            // caught above) and unrelated calls fall back to the
            // existing trace-through-args behaviour.
            if is_source || proves_path_traversal_safe(state, v) {
                leaves.push(v);
            } else {
                let mut found = false;
                for arg in args {
                    for &u in arg {
                        if state.get(u).is_some() {
                            trace_single_leaf(u, state, ssa, cfg, mode, leaves, depth + 1);
                            found = true;
                        }
                    }
                }
                if !found {
                    leaves.push(v);
                }
            }
        }
        SsaOp::Assign(uses) if uses.len() == 1 => {
            // Single-use Assign: pass through to the source value's leaf.
            // Covers the common pattern where SSA lowering emits both a Call
            // form carrying a sink expression and an outer Assign that binds
            // the Call's value to the defined variable, without this, the
            // Assign's tracing stops at the wrapped Call (String-typed by
            // default) and loses the Int / bounded leaf already known through
            // the Call's args.
            //
            // A Rust copy whose own PathFact proves path safety is the proof
            // point, as for a Call above: a guard such as
            // `canonical.starts_with(base)` refines the copy it tests, not
            // the value it was copied from (`let canonical = match
            // full.canonicalize() { Ok(p) => p, .. }` binds a copy of the
            // canonicalized value).
            let u = uses[0];
            if mode.lang == Lang::Rust && proves_path_traversal_safe(state, v) {
                leaves.push(v);
            } else if state.get(u).is_some() {
                trace_single_leaf(u, state, ssa, cfg, mode, leaves, depth + 1);
            } else {
                leaves.push(v);
            }
        }
        _ => {
            leaves.push(v);
        }
    }
}

/// The abstract state proves `v` a path that cannot leave its root, so a
/// call producing it is the proof point and its inputs are not traced.  A
/// string conversion qualifies too: `format!("/srv/files/{}", leaf)` builds
/// the path whose fact the taint transfer proved.
fn proves_path_traversal_safe(state: &SsaTaintState, v: SsaValue) -> bool {
    state.abstract_state.as_ref().is_some_and(|abs_state| {
        let f = abs_state.get(v).path;
        !f.is_top() && f.is_path_traversal_safe()
    })
}

/// Call verbs that convert a value to a String without introducing attacker-
/// controlled metacharacters.  Used by [`trace_single_leaf`] to peek past the
/// String-typed result when the upstream value is Int/bounded.
///
/// Normalizes the callee (strips `(…)` groups) and peels trailing identity
/// methods so chains like `.to_string().as_str()` resolve correctly.
fn is_stringify_callee(callee: &str) -> bool {
    let base = crate::ssa::type_facts::peel_identity_suffix(callee);
    let suffix = base.rsplit(['.', ':']).next().unwrap_or(&base);
    matches!(
        suffix,
        "to_string" | "to_owned" | "format" | "String" | "str"
    )
}
