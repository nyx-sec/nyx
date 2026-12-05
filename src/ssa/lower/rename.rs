use super::blocks::compute_entry_reachable;
use super::handlers::{HandlerSeeds, build_orphan_dom_tree_children};
use super::is_receiver_name;
use super::projections::{
    project_const_index_reads, strip_implicit_chain_root, try_lower_field_proj_chain,
};
use crate::cfg::{Cfg, EdgeKind, PythonValue, StmtKind};
use crate::ssa::ir::*;
use petgraph::Direction;
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use rustc_hash::{FxHashMap, FxHashSet};
use smallvec::SmallVec;
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Distinct named environment variables cannot overwrite one another. Walk
/// back only across known sibling stores. A write to the same key, a whole
/// object replacement, a computed write, or a control-flow join ends the walk.
fn env_before_sibling_writes(
    mut root: SsaValue,
    read: &str,
    writes: &FxHashMap<SsaValue, (SsaValue, FieldId)>,
    defs: &[ValueDef],
    cfg: &Cfg,
) -> SsaValue {
    while let Some(&(prior, _)) = writes.get(&root) {
        let Some(target) = cfg[defs[root.0 as usize].cfg_node].taint.defines.as_deref() else {
            break;
        };
        let Some(key) = target.strip_prefix("process.env.") else {
            break;
        };
        if target == read || key.is_empty() || key.contains('.') {
            break;
        }
        root = prior;
    }
    root
}

/// Rename variables: dominator tree preorder walk with per-variable stacks.
///
/// Returns (ssa_blocks, value_defs, cfg_node_map).
pub(super) fn rename_variables(
    cfg: &Cfg,
    blocks_nodes: &[Vec<NodeIndex>],
    block_succs: &[Vec<usize>],
    block_preds: &[Vec<usize>],
    phi_placements: &[BTreeSet<String>],
    dom_tree_children: &[Vec<usize>],
    filtered_edges: &[(NodeIndex, NodeIndex, EdgeKind)],
    external_vars: &[String],
    formal_params: &[String],
    with_params: bool,
    nop_nodes: &FxHashSet<NodeIndex>,
    handler_seeds: &mut HandlerSeeds,
) -> (
    Vec<SsaBlock>,
    Vec<ValueDef>,
    crate::ssa::ir::CfgNodeMap,
    crate::ssa::ir::FieldInterner,
    FxHashMap<SsaValue, (SsaValue, crate::ssa::ir::FieldId)>,
    FxHashSet<SsaValue>,
    FxHashSet<SsaValue>,
) {
    let num_blocks = blocks_nodes.len();
    let mut next_value: u32 = 0;
    let mut value_defs: Vec<ValueDef> = Vec::new();
    // Pre-sized to the CFG's node count so every `insert(node, _)` lands without
    // a reallocation (`NodeIndex::index() < node_count` for a Graph built
    // without node removals). Dense `Vec` side table — no hashing. See
    // [`crate::ssa::ir::CfgNodeMap`].
    let mut cfg_node_map = crate::ssa::ir::CfgNodeMap::with_node_count(cfg.node_count());
    // Per-body interner for FieldProj field names; populated when the
    // member-access decomposition (try_lower_field_proj_chain) emits a
    // chain for chained-receiver method calls (`a.b.c()`), and remains
    // empty otherwise so existing per-statement Call lowering is
    // bit-for-bit unchanged.
    let mut field_interner = crate::ssa::ir::FieldInterner::new();
    //side-table mapping each synthetic base-update
    // [`SsaOp::Assign`]'s defined value to its `(receiver, field)` pair.
    // Populated below at the synthetic-Assign emission site.  Read by
    // the taint engine to lift the assign into a structural field WRITE.
    let mut field_writes: FxHashMap<SsaValue, (SsaValue, crate::ssa::ir::FieldId)> =
        FxHashMap::default();
    // SSA values whose `Assign` comes from a bare-array destructure
    // slot-scoped kill arm; the taint engine consults this set to skip
    // outer-node Source label pickup while still unioning operand taint.
    let mut slot_scoped_assigns: FxHashSet<SsaValue> = FxHashSet::default();

    // Per-variable rename stacks
    // `FxHashMap` (rustc_hash) over stdlib SipHash: `var_stacks` is the
    // dominator-tree rename's per-variable SSA stack, probed and mutated on
    // every def/use/phi during `process_block` (a top SSA-lowering hotspot),
    // keyed on variable-name strings.  It is only ever iterated to snapshot
    // stack depths for rollback (per-key length restore, order-independent),
    // never in an output-observable order, so the faster hasher is
    // bit-identical.
    let mut var_stacks: FxHashMap<String, Vec<SsaValue>> = FxHashMap::default();

    // Pre-allocate SSA blocks
    let mut ssa_blocks: Vec<SsaBlock> = (0..num_blocks)
        .map(|i| SsaBlock {
            id: BlockId(i as u32),
            phis: Vec::new(),
            body: Vec::new(),
            terminator: Terminator::Unreachable,
            preds: SmallVec::new(),
            succs: SmallVec::new(),
        })
        .collect();

    // `BTreeMap` guarantees a deterministic (alphabetical) iteration order when
    // pushing phi values onto `var_stacks` and when filling operands on
    // successor phis, both sites are observable in SSA numbering if they
    // reordered between runs.
    let mut phi_values: Vec<BTreeMap<String, SsaValue>> = vec![BTreeMap::new(); num_blocks];

    // Pre-create phi instructions for all blocks (operands filled during rename)
    for (block_idx, vars) in phi_placements.iter().enumerate() {
        let block_id = BlockId(block_idx as u32);
        let cfg_node = blocks_nodes[block_idx][0]; // anchor to first node
        for var in vars {
            let v = SsaValue(next_value);
            next_value += 1;
            value_defs.push(ValueDef {
                var_name: Some(var.clone()),
                cfg_node,
                block: block_id,
            });
            phi_values[block_idx].insert(var.clone(), v);
            ssa_blocks[block_idx].phis.push(SsaInst {
                value: v,
                op: SsaOp::Phi(SmallVec::new()),
                cfg_node,
                var_name: Some(var.clone()),
                span: cfg[cfg_node].ast.span,
            });
        }
    }

    // Process blocks in dominator tree preorder
    // We need to track stack depths to restore after processing subtrees
    // Use iterative approach: process block, then process children, restore

    // Simpler approach: preorder walk with explicit save/restore
    fn process_block(
        block_idx: usize,
        cfg: &Cfg,
        blocks_nodes: &[Vec<NodeIndex>],
        block_succs: &[Vec<usize>],
        block_preds: &[Vec<usize>],
        phi_placements: &[BTreeSet<String>],
        dom_tree_children: &[Vec<usize>],
        filtered_edges: &[(NodeIndex, NodeIndex, EdgeKind)],
        var_stacks: &mut FxHashMap<String, Vec<SsaValue>>,
        ssa_blocks: &mut [SsaBlock],
        phi_values: &mut [BTreeMap<String, SsaValue>],
        value_defs: &mut Vec<ValueDef>,
        cfg_node_map: &mut crate::ssa::ir::CfgNodeMap,
        next_value: &mut u32,
        nop_nodes: &FxHashSet<NodeIndex>,
        field_interner: &mut crate::ssa::ir::FieldInterner,
        field_writes: &mut FxHashMap<SsaValue, (SsaValue, crate::ssa::ir::FieldId)>,
        slot_scoped_assigns: &mut FxHashSet<SsaValue>,
        seeds: &mut HandlerSeeds,
    ) {
        let block_id = BlockId(block_idx as u32);

        // Save stack depths for rollback
        let saved: Vec<(String, usize)> = var_stacks
            .iter()
            .map(|(k, v)| (k.clone(), v.len()))
            .collect();

        // 1. Push pre-created phi values onto var stacks
        for (var, &v) in &phi_values[block_idx] {
            var_stacks.entry(var.clone()).or_default().push(v);
        }

        // 2. Process body nodes
        for &node in &blocks_nodes[block_idx] {
            let info = &cfg[node];
            seeds.record(node, var_stacks);

            // Helper: build Call args from arg_uses, falling back to info.taint.uses
            let build_call_args = |info: &crate::cfg::NodeInfo,
                                   var_stacks: &FxHashMap<String, Vec<SsaValue>>|
             -> (Vec<SmallVec<[SsaValue; 2]>>, Option<SsaValue>) {
                let receiver = info
                    .call
                    .receiver
                    .as_ref()
                    .and_then(|r| var_stacks.get(r).and_then(|s| s.last().copied()));
                let args = if !info.call.arg_uses.is_empty() {
                    let mut args: Vec<SmallVec<[SsaValue; 2]>> = info
                        .call
                        .arg_uses
                        .iter()
                        .map(|arg_idents| {
                            // The root is also an operand of the property read.
                            // It may be rebased only when this occurrence accounts
                            // for the argument's sole use of `process`.
                            let env_read = info.call.callee.as_deref().filter(|read| {
                                info.call.global_env_read
                                    && arg_idents.iter().any(|name| name == read)
                                    && arg_idents
                                        .iter()
                                        .filter(|name| name.as_str() == "process")
                                        .count()
                                        == 1
                            });
                            arg_idents
                                .iter()
                                .filter_map(|ident| {
                                    let value = var_stacks.get(ident)?.last().copied()?;
                                    if ident == "process"
                                        && let Some(read) = env_read
                                    {
                                        return Some(env_before_sibling_writes(
                                            value,
                                            read,
                                            field_writes,
                                            value_defs,
                                            cfg,
                                        ));
                                    }
                                    Some(value)
                                })
                                .collect()
                        })
                        .collect();
                    // For chained calls (e.g. fetch(url).then(fn)), arg_uses only
                    // captures the final call's args. Variables used by intermediate
                    // calls (like `url` in fetch) are in info.taint.uses but not arg_uses.
                    // Add them as an extra group so sink detection can see them.
                    //
                    // Exclude the receiver ident: it's carried on its own typed
                    // channel (`SsaOp::Call.receiver`).  Callers that care about
                    // positional arity must read it from `info.call.arg_uses.len()`,
                    // not `args.len()`, since this implicit group inflates args.
                    let arg_uses_flat: HashSet<&str> = info
                        .call
                        .arg_uses
                        .iter()
                        .flat_map(|g| g.iter().map(|s| s.as_str()))
                        .collect();
                    let receiver_ident = info.call.receiver.as_deref();
                    let implicit: SmallVec<[SsaValue; 2]> = info
                        .taint
                        .uses
                        .iter()
                        .filter(|u| !arg_uses_flat.contains(u.as_str()))
                        .filter(|u| Some(u.as_str()) != receiver_ident)
                        .filter_map(|u| var_stacks.get(u).and_then(|s| s.last().copied()))
                        .collect();
                    if !implicit.is_empty() {
                        args.push(implicit);
                    }
                    args
                } else {
                    // Fallback: treat all uses as a single argument group
                    let all_uses: SmallVec<[SsaValue; 2]> = info
                        .taint
                        .uses
                        .iter()
                        .filter_map(|u| var_stacks.get(u).and_then(|s| s.last().copied()))
                        .collect();
                    if all_uses.is_empty() {
                        vec![]
                    } else {
                        vec![all_uses]
                    }
                };
                (args, receiver)
            };

            // Determine operation and collect uses
            // Out-of-scope nodes (nop_nodes) become Nop: they preserve graph
            // connectivity but don't participate in taint flow.
            let mut op = if nop_nodes.contains(&node) {
                SsaOp::Nop
            } else if info.catch_param {
                SsaOp::CatchParam
            } else if info.python_value == Some(PythonValue::ConstantDictRead) {
                // The selected dictionary value is fixed. The constant applies
                // only to this definition and keeps the dictionary's taint intact.
                SsaOp::Const(None)
            } else if info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Source(_)))
                && info.call.callee.is_none()
            {
                // Pure source (e.g. $_GET, env var), no callee, so no args to track.
                // Source-labeled calls (e.g. file_get_contents) fall through to Call
                // so argument taint and sink detection still work.
                SsaOp::Source
            } else if info.call.callee.is_some() {
                let callee = info.call.callee.as_deref().unwrap_or("").to_string();
                let (mut args, mut receiver) = build_call_args(info, var_stacks);
                // try decomposing chained-receiver method calls
                // (`a.b.c()`) into a FieldProj chain plus a bare-method Call
                // so downstream consumers can read the receiver structure
                // without re-parsing the callee text.  Bails to None on any
                // non-chain receiver (current behaviour preserved).
                // A member read hoisted from an argument is a source label. The
                // enclosing call keeps its own receiver and positional arguments.
                let projection = if info.call.callee_nesting == crate::cfg::CalleeNesting::Hoisted
                    && !info.call.arg_uses.is_empty()
                {
                    None
                } else {
                    try_lower_field_proj_chain(
                        &callee,
                        var_stacks,
                        field_interner,
                        block_idx,
                        block_id,
                        next_value,
                        ssa_blocks,
                        value_defs,
                        node,
                        info.ast.span,
                    )
                };
                let (final_callee, callee_text) = match projection {
                    Some((recv_v, bare_method)) => {
                        receiver = Some(recv_v);
                        // Strip the *implicit* chain-root arg group that
                        // `build_call_args` appends for `taint.uses` not present
                        // in `arg_uses`: the chain root has been replaced by the
                        // FieldProj chain receiver, so re-listing it as an
                        // argument would inflate arity / double-taint.
                        //
                        // Only do this when the chain root is NOT a genuine
                        // positional argument.  For `a.b.m(p, a)` the root `a`
                        // is a real second argument (present in `arg_uses`); the
                        // `[a]` group is that argument, not the implicit
                        // chain-root group, and must be kept — otherwise taint
                        // flowing through it into the callee is silently lost.
                        // Also remove at most one matching group (the appended
                        // implicit one) so a coincidental earlier `[base_v]`
                        // positional arg survives.
                        strip_implicit_chain_root(&callee, info, var_stacks, &mut args);
                        (bare_method, Some(callee.clone()))
                    }
                    None => (callee, None),
                };
                SsaOp::Call {
                    callee: final_callee,
                    callee_text,
                    args,
                    receiver,
                }
            } else if info.taint.defines.is_some()
                && info.taint.uses.is_empty()
                && !info
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, crate::labels::DataLabel::Source(_)))
            {
                // Reassignment kill: a node that defines a variable but has no
                // uses (operands) and is not a source is a constant/literal
                // assignment.  SSA rename allocates a fresh SsaValue, so
                // downstream references see this new (untainted) value, the
                // prior tainted definition is implicitly dead.
                SsaOp::Const(info.taint.const_text.clone())
            } else if info.taint.defines.is_some() {
                let mut uses: SmallVec<[SsaValue; 4]> = info
                    .taint
                    .uses
                    .iter()
                    .filter_map(|u| var_stacks.get(u).and_then(|s| s.last().copied()))
                    .collect();
                // Combine node of a split `q += fmt(x)`: the right-hand
                // operand is the value of the call node feeding it.
                if info.rmw_rhs_from_pred
                    && let Some(rhs_v) = rmw_call_operand(cfg, node, cfg_node_map)
                {
                    uses.push(rhs_v);
                }
                // Value of a read-modify-write target before this node
                // (`x` in `x += " -l"`), `None` when it has no reaching def.
                let rmw_target_v = if info.rmw_assign {
                    info.taint
                        .uses
                        .first()
                        .and_then(|u| var_stacks.get(u).and_then(|s| s.last().copied()))
                } else {
                    None
                };
                // Inject Const for binary expression literal operand.
                // When a binary expression has one identifier and one numeric literal
                // (e.g., `flags & 0x07`), the literal isn't in `uses`. Inject a
                // synthetic Const instruction so the Assign has 2 uses, preventing
                // copy propagation from eliminating the operation.
                if uses.len() == 1 && info.bin_op.is_some() && info.bin_op_const.is_some() {
                    let const_val = info.bin_op_const.unwrap();
                    let const_v = SsaValue(*next_value);
                    *next_value += 1;
                    let const_inst = SsaInst {
                        value: const_v,
                        op: SsaOp::Const(Some(const_val.to_string())),
                        cfg_node: node,
                        var_name: None,
                        span: info.ast.span,
                    };
                    ssa_blocks[block_idx].body.push(const_inst);
                    value_defs.push(ValueDef {
                        var_name: None,
                        cfg_node: node,
                        block: block_id,
                    });
                    uses.push(const_v);
                }
                // A read-modify-write whose right-hand side resolved to no
                // value (`s += " -l"`, `x ||= "dflt"`, `n += 1.5`) would be a
                // one-operand Assign, which const-prop and copy-prop read as
                // a plain copy of the old value: `s = "a"; s += "b"` would
                // fold to "a" and `n = 0; n += 2` to 0.  Add an opaque
                // operand so the result is a fresh value that still carries
                // the old value's taint.
                if rmw_target_v.is_some_and(|t| uses.as_slice() == [t]) {
                    let const_v = SsaValue(*next_value);
                    *next_value += 1;
                    ssa_blocks[block_idx].body.push(SsaInst {
                        value: const_v,
                        op: SsaOp::Const(None),
                        cfg_node: node,
                        var_name: None,
                        span: info.ast.span,
                    });
                    value_defs.push(ValueDef {
                        var_name: None,
                        cfg_node: node,
                        block: block_id,
                    });
                    uses.push(const_v);
                }
                SsaOp::Assign(uses)
            } else if matches!(info.kind, StmtKind::Return | StmtKind::Throw)
                && !info.taint.uses.is_empty()
            {
                // `return s` / `throw e` with identifier uses: emit an
                // `Assign(uses)` so the SSA carries an explicit pass-through
                // for the returned/thrown value.  Without this, the Return
                // node was lowered as a `Nop` and the terminator-setup
                // "last non-Nop body inst" search returned None, producing
                // `Terminator::Return(None)` for a function that visibly
                // returns an identifier.  That broke per-return-path
                // PathFact narrowing for non-Rust languages where the
                // returned identifier wasn't computed in the same block
                // (e.g. Python `def f(s): return s`, `s` is a Param in
                // block 0, the Return block itself has no body insts).
                let uses: SmallVec<[SsaValue; 4]> = info
                    .taint
                    .uses
                    .iter()
                    .filter_map(|u| var_stacks.get(u).and_then(|s| s.last().copied()))
                    .collect();
                if uses.is_empty() {
                    SsaOp::Nop
                } else {
                    SsaOp::Assign(uses)
                }
            } else if info.is_await_forward
                && info.call.callee.is_none()
                && !info.taint.uses.is_empty()
            {
                // `await x` resolves to the same value as `x` — model as a 1:1
                // copy so taint, origins, and abstract-domain facts forward
                // unchanged.  Gated on `callee.is_none()` so an await-wrapped
                // call still lowers as a Call op rather than being collapsed
                // to Assign (today CFG splits `await foo(x)` into two nodes,
                // but the guard keeps the invariant explicit).
                let uses: SmallVec<[SsaValue; 4]> = info
                    .taint
                    .uses
                    .iter()
                    .filter_map(|u| var_stacks.get(u).and_then(|s| s.last().copied()))
                    .collect();
                if uses.is_empty() {
                    SsaOp::Nop
                } else {
                    SsaOp::Assign(uses)
                }
            } else {
                SsaOp::Nop
            };

            // Preserve this projection separately so copy propagation can
            // rewrite the value without losing its role as the HTML body.
            if let SsaOp::Call { args, .. } = &mut op
                && let Some(body) = &info.call.flask_html_body_uses
            {
                args.push(
                    body.iter()
                        .filter_map(|name| var_stacks.get(name)?.last().copied())
                        .collect(),
                );
            }

            if !info.elem_reads.is_empty() && !nop_nodes.contains(&node) {
                project_const_index_reads(
                    &mut op, info, var_stacks, block_idx, block_id, next_value, ssa_blocks,
                    value_defs, node,
                );
            }

            // Allocate SSA value
            let v = SsaValue(*next_value);
            *next_value += 1;
            let var_name_for_ssa = if nop_nodes.contains(&node) {
                None
            } else if info.taint.defines.is_some() {
                info.taint.defines.clone()
            } else if info.kind == StmtKind::Seq
                && info.call.callee.is_none()
                && info.taint.uses.len() == 1
                && !var_stacks.contains_key(&info.taint.uses[0])
            {
                // Implicit definition for uninitialized declarations (e.g.,
                // C/C++ `char buf[256]`).  Creates a reaching definition so
                // output-parameter sources like fgets() can taint the buffer
                // and subsequent uses (e.g., system(buf)) see the tainted value.
                Some(info.taint.uses[0].clone())
            } else {
                None
            };
            value_defs.push(ValueDef {
                var_name: var_name_for_ssa.clone(),
                cfg_node: node,
                block: block_id,
            });

            // Push defined variable onto stack (skip nop nodes)
            if let Some(ref d) = var_name_for_ssa {
                var_stacks.entry(d.clone()).or_default().push(v);
            }

            cfg_node_map.insert(node, v);

            // Promise.all-style array-destructure precision: when a CallWrapper
            // node binds an array_pattern (`const [a, b] = await Promise.all(
            // [x, y])` or `let (a, b) = tokio::join!(x, y)`) and the value is a
            // promise combinator that produces an array/tuple of per-element
            // results (`Promise.all`, `Promise.allSettled`, `asyncio.gather`,
            // `tokio::join!` and friends), rewrite the per-binding SSA so each
            // binding sees only its own index's taint instead of the scalar
            // union that `try_apply_promise_combinator` would produce.
            //
            // Two argument shapes are supported:
            //   (a) literal-array (JS/Python): one positional arg whose
            //       collected idents represent the array elements in order,
            //       e.g. `Promise.all([x, y])` → args = [[x, y]].
            //   (b) positional (Rust macros): N positional args, each one
            //       ident, e.g. `tokio::join!(x, y)` → args = [[x], [y]].
            //
            // `Promise.race` and `Promise.resolve` are excluded: the awaited
            // value of a race is whichever promise wins (a single value, not
            // an array), and destructuring that value index-by-index does not
            // correspond to the args.
            // The rewrite fires when:
            //   - the call is a promise combinator that produces an array of
            //     per-element results (`All` / `AllSettled`), AND
            //   - the LHS destructures into >= 2 bindings (sequential case
            //     where `extra_defines` is non-empty), OR
            //   - the LHS is an array_pattern with at least one skip slot
            //     (`array_pattern_indices` is non-empty, even if `extra_defines`
            //     itself is empty — `const [, b]` is a single-binding pattern
            //     whose index is 1, not 0).
            let is_combinator_rewrite_target = matches!(
                info.call
                    .callee
                    .as_deref()
                    .and_then(crate::labels::is_any_promise_combinator),
                Some(
                    crate::labels::PromiseCombinatorKind::All
                        | crate::labels::PromiseCombinatorKind::AllSettled
                )
            );
            // Indices for each binding in source order: primary at index 0,
            // then extras. Falls back to sequential 0..N when the AST didn't
            // record explicit indices (non-array_pattern destructures and
            // tuple_pattern shapes that contain no wildcards).
            let binding_indices: SmallVec<[usize; 4]> =
                if !info.taint.array_pattern_indices.is_empty() {
                    info.taint.array_pattern_indices.clone()
                } else if !info.taint.extra_defines.is_empty() {
                    (0..=info.taint.extra_defines.len()).collect()
                } else {
                    SmallVec::new()
                };
            let promise_destruct_args: Option<SmallVec<[SsaValue; 4]>> =
                if is_combinator_rewrite_target && !binding_indices.is_empty() {
                    let max_index = binding_indices.iter().copied().max().unwrap_or(0);
                    let needed = max_index + 1;
                    // Use `info.call.arg_uses` directly rather than the
                    // build_call_args-derived `args`, which may include an
                    // implicit "uses not in arg_uses" group appended for chain
                    // bookkeeping that would inflate the apparent arity.
                    let arg_uses = &info.call.arg_uses;
                    let map_idents = |idents: &[String]| -> Option<SmallVec<[SsaValue; 4]>> {
                        let mapped: SmallVec<[SsaValue; 4]> = idents
                            .iter()
                            .take(needed)
                            .filter_map(|ident| {
                                var_stacks.get(ident).and_then(|s| s.last().copied())
                            })
                            .collect();
                        if mapped.len() == needed {
                            Some(mapped)
                        } else {
                            None
                        }
                    };
                    if arg_uses.len() == 1 && arg_uses[0].len() >= needed {
                        // Shape (a): single positional arg whose idents are the
                        // array elements in source order (`Promise.all([x, y])`,
                        // `asyncio.gather([x, y])`).
                        map_idents(&arg_uses[0])
                    } else if arg_uses.len() >= needed
                        && arg_uses.iter().take(needed).all(|g| g.len() == 1)
                    {
                        // Shape (b): N positional args, each with one ident
                        // (`tokio::join!(x, y)`).
                        let names: Vec<&String> =
                            arg_uses.iter().take(needed).map(|g| &g[0]).collect();
                        let mapped: SmallVec<[SsaValue; 4]> = names
                            .iter()
                            .filter_map(|ident| {
                                var_stacks
                                    .get(ident.as_str())
                                    .and_then(|s| s.last().copied())
                            })
                            .collect();
                        if mapped.len() == needed {
                            Some(mapped)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };

            // Bare-array RHS destructure precision: when the LHS is an
            // array_pattern / tuple_pattern / pattern_list / left_assignment_list
            // AND the RHS is a bare array-literal, build per-source-position
            // ops so each binding sees only its index's element instead of
            // the scalar union of every RHS ident.
            //
            // Three slot shapes are recognised by `collect_rhs_array_literal_elements`:
            //
            //   * `Ident(name)` — bare identifier. Emit `Assign(reaching_def)`.
            //   * `Literal` — syntactic literal (string/number/etc.). Emit
            //     `Const(None)` so the binding carries no taint.
            //   * `Complex(uses)` — call / binary / subscript / member access /
            //     interpolated string / nested array literal / etc. Emit
            //     `Assign(union of inner ident reaching defs)` — slot-scoped
            //     union, not the whole-RHS union the legacy path produced.
            //     Falls back to `Const(None)` when no inner idents resolve
            //     (pure literal subexpression like `1 + 2`).
            //
            // Closes FPs like `const [a, b] = [safe, tainted]; exec(b);`
            // (Ident shape) and `const [c, d] = [fn(req.x), 'lit']; exec(d);`
            // (Complex shape) where the legacy union painted the safe binding.
            //
            // The promise-combinator path above has already populated
            // `promise_destruct_args` when its preconditions held, so the
            // mutual exclusion is gated through `promise_destruct_args.is_none()`
            // rather than `info.call.callee.is_none()`. The earlier
            // callee-none gate was wrong because the outer
            // variable_declarator node picks up `info.call.callee` whenever
            // the RHS text matches a Source label — which is exactly the
            // case where we need the per-slot rewrite most.
            // The outer node may carry a `DataLabel::Source(_)` whose
            // classification matched somewhere in the RHS expression text
            // (`req.body.cmd`, `process.env.X`, etc.). For multi-slot
            // RHS we can't statically partition WHICH slot caused that
            // match, but it must originate from a Complex slot (Literal
            // and bare-Ident slots whose names resolve through
            // `var_stacks` carry their own SsaValue identity). Treat
            // Complex slots as Source-emitting when the outer label set
            // included Source — strict precision improvement over the
            // legacy union path which painted EVERY slot, including
            // Literal, with the outer Source.
            let outer_is_source = info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Source(_)));

            // Per-slot Source classification (see `RhsArraySlot::Complex.source_cap`):
            // when at least one Complex slot's own subtree classified as
            // Source, we know which slot(s) carried the source pattern, so
            // sibling Complex slots without their own source_cap stay
            // slot-scoped (Assign / Const).  Otherwise (the outer node
            // matched but no per-slot classifier fired — typical of subscript
            // chains and other shapes whose source flows via reaching-def
            // rather than static text), fall back to the conservative
            // "all-Complex-are-Source" emission for legacy preservation.
            use crate::cfg::RhsArraySlot;
            let any_slot_has_source_cap = info.taint.rhs_array_elements.iter().any(|s| {
                matches!(
                    s,
                    RhsArraySlot::Complex { source_cap, .. }
                        if !source_cap.is_empty()
                )
            });
            let effective_outer_fallback = outer_is_source && !any_slot_has_source_cap;

            let bare_array_ops: Option<(SmallVec<[SsaOp; 4]>, SmallVec<[bool; 4]>)> =
                if !info.taint.rhs_array_elements.is_empty()
                    && !binding_indices.is_empty()
                    && promise_destruct_args.is_none()
                {
                    let max_index = binding_indices.iter().copied().max().unwrap_or(0);
                    let needed = max_index + 1;
                    if info.taint.rhs_array_elements.len() < needed {
                        None
                    } else {
                        let mut per_pos: SmallVec<[SsaOp; 4]> = SmallVec::new();
                        let mut slot_scoped_mask: SmallVec<[bool; 4]> = SmallVec::new();
                        let mut bail = false;
                        for slot in info.taint.rhs_array_elements.iter().take(needed) {
                            let mut is_slot_scoped = false;
                            let slot_op = match slot {
                                RhsArraySlot::Ident(ident) => {
                                    match var_stacks
                                        .get(ident.as_str())
                                        .and_then(|s| s.last().copied())
                                    {
                                        Some(sv) => SsaOp::Assign(SmallVec::from_elem(sv, 1)),
                                        None => {
                                            bail = true;
                                            break;
                                        }
                                    }
                                }
                                RhsArraySlot::Literal => SsaOp::Const(None),
                                RhsArraySlot::Complex {
                                    uses: inner_uses,
                                    source_cap,
                                } => {
                                    let mut mapped: SmallVec<[SsaValue; 4]> = SmallVec::new();
                                    for ident in inner_uses.iter() {
                                        if let Some(sv) = var_stacks
                                            .get(ident.as_str())
                                            .and_then(|s| s.last().copied())
                                        {
                                            if !mapped.contains(&sv) {
                                                mapped.push(sv);
                                            }
                                        }
                                    }
                                    if !source_cap.is_empty() {
                                        // Per-slot classification found a Source
                                        // pattern (e.g. `req.body.cmd`) inside
                                        // THIS slot's subtree.  Emit Source so the
                                        // binding inherits the outer-node Source
                                        // caps for this slot's index.
                                        SsaOp::Source
                                    } else if outer_is_source && any_slot_has_source_cap {
                                        // Some OTHER slot's subtree classified as
                                        // Source; this slot did NOT.  Emit
                                        // Assign(mapped) and mark the slot as
                                        // slot-scoped so the taint transfer's
                                        // Assign arm skips outer-node Source
                                        // label pickup for this binding (without
                                        // losing transitive taint through inner
                                        // uses).  When `mapped` is empty, fall
                                        // back to Const(None) — the binding
                                        // carries no taint anyway.
                                        if mapped.is_empty() {
                                            SsaOp::Const(None)
                                        } else {
                                            is_slot_scoped = true;
                                            SsaOp::Assign(mapped.clone())
                                        }
                                    } else if effective_outer_fallback {
                                        // Outer-node Source label but no
                                        // per-slot classifier fired on any slot
                                        // (typical of subscript-on-tainted-local
                                        // shapes). Preserve legacy conservative
                                        // emission for unrecognised shapes.
                                        SsaOp::Source
                                    } else if mapped.is_empty() {
                                        SsaOp::Const(None)
                                    } else {
                                        SsaOp::Assign(mapped)
                                    }
                                }
                            };
                            per_pos.push(slot_op);
                            slot_scoped_mask.push(is_slot_scoped);
                        }
                        if bail {
                            None
                        } else {
                            Some((per_pos, slot_scoped_mask))
                        }
                    }
                } else {
                    None
                };

            // Clone op for potential extra_defines before moving into SsaInst.
            // For the destructure-promise / bare-array rewrites, the
            // per-extra ops are built explicitly below, so the shared clone
            // path is bypassed.
            let primary_op_for_extras = if info.taint.extra_defines.is_empty()
                || promise_destruct_args.is_some()
                || bare_array_ops.is_some()
            {
                None
            } else {
                Some(op.clone())
            };

            // Override primary op to single-operand Assign when the
            // destructure-promise rewrite fires. The primary's source-order
            // index is `binding_indices[0]` — non-zero for skip-leading
            // patterns like `const [, b]` where `b` is the FIRST (and only)
            // binding but lives at pattern position 1.
            let primary_op = if let Some(ref args) = promise_destruct_args {
                let primary_idx = binding_indices.first().copied().unwrap_or(0);
                let pick = args.get(primary_idx).copied().unwrap_or(args[0]);
                SsaOp::Assign(SmallVec::from_elem(pick, 1))
            } else if let Some((ref per_pos, ref slot_scoped_mask)) = bare_array_ops {
                let primary_idx = binding_indices.first().copied().unwrap_or(0);
                if slot_scoped_mask.get(primary_idx).copied().unwrap_or(false) {
                    slot_scoped_assigns.insert(v);
                }
                per_pos
                    .get(primary_idx)
                    .cloned()
                    .unwrap_or(SsaOp::Const(None))
            } else {
                op
            };

            ssa_blocks[block_idx].body.push(SsaInst {
                value: v,
                op: primary_op,
                cfg_node: node,
                var_name: var_name_for_ssa.clone(),
                span: info.ast.span,
            });

            // Synthetic base update: when a dotted path is defined (e.g. `obj.data`),
            // create synthetic Assign instructions for parent prefixes (e.g. `obj`)
            // so that subsequent reads of the base variable see the field write.
            // Only includes the new field value (not the old base) so that field
            // overwrites properly kill taint: if obj.data is re-assigned to a
            // constant, the base `obj` no longer carries that field's taint.
            //
            //each synthetic Assign also records its
            // structural identity into `field_writes`, `(receiver_old_value,
            // FieldId(field_name))`, so the taint engine can recognise the
            // synthetic assign as a field WRITE and mirror the rhs taint
            // into the matching `(loc, field)` cell on `SsaTaintState`.
            // The "old" parent value is the reaching def of `parent` BEFORE
            // we push the new `synth_v`; when no prior def exists (the
            // parent is undefined at this point), we skip the side-table
            // entry so the consumer's `pt(receiver)` walk produces no work.
            if !nop_nodes.contains(&node) {
                if let Some(ref d) = info.taint.defines {
                    let mut current = d.as_str();
                    let mut child_value = v;
                    while let Some(dot_pos) = current.rfind('.') {
                        let parent = &current[..dot_pos];
                        let field_name = &current[dot_pos + 1..];
                        // Snapshot prior reaching def of `parent` BEFORE we
                        // push the new synth_v.  Used by the field-write
                        // side-table as the receiver SsaValue.
                        let prior_parent_value: Option<SsaValue> =
                            var_stacks.get(parent).and_then(|s| s.last().copied());
                        let synth_v = SsaValue(*next_value);
                        *next_value += 1;
                        let synth_uses: SmallVec<[SsaValue; 4]> =
                            SmallVec::from_elem(child_value, 1);
                        value_defs.push(ValueDef {
                            var_name: Some(parent.to_string()),
                            cfg_node: node,
                            block: block_id,
                        });
                        var_stacks
                            .entry(parent.to_string())
                            .or_default()
                            .push(synth_v);
                        ssa_blocks[block_idx].body.push(SsaInst {
                            value: synth_v,
                            op: SsaOp::Assign(synth_uses),
                            cfg_node: node,
                            var_name: Some(parent.to_string()),
                            span: info.ast.span,
                        });
                        // Record `(synth_v -> (prior_parent, field_id))` so
                        // the taint engine can lift the synthetic assign
                        // into a field-write hook.  The field name is
                        // interned through the per-body `FieldInterner` so
                        // FieldProj reads downstream resolve to the same id.
                        if let Some(rcv) = prior_parent_value {
                            let fid = field_interner.intern(field_name);
                            field_writes.insert(synth_v, (rcv, fid));
                        }
                        child_value = synth_v;
                        current = parent;
                    }
                }
            }

            // Emit extra SSA instructions for destructuring bindings.
            // Each extra define inherits the same op (Source/Call/Assign) as the primary.
            //
            // For the destructure-promise rewrite, each extra emits an Assign
            // on its corresponding indexed argument so per-element taint is
            // preserved instead of the scalar union. The source-order index
            // for `extra_defines[i]` is `binding_indices[i + 1]` — accounts
            // for skip slots like `const [a, , b]` where `b` sits at index 2,
            // not at index 1.
            if let Some(ref pd_args) = promise_destruct_args {
                for (i, extra_def) in info.taint.extra_defines.iter().enumerate() {
                    let ev = SsaValue(*next_value);
                    *next_value += 1;
                    value_defs.push(ValueDef {
                        var_name: Some(extra_def.clone()),
                        cfg_node: node,
                        block: block_id,
                    });
                    var_stacks.entry(extra_def.clone()).or_default().push(ev);
                    let extra_idx = binding_indices.get(i + 1).copied().unwrap_or(i + 1);
                    let arg = pd_args.get(extra_idx).copied().unwrap_or(pd_args[0]);
                    ssa_blocks[block_idx].body.push(SsaInst {
                        value: ev,
                        op: SsaOp::Assign(SmallVec::from_elem(arg, 1)),
                        cfg_node: node,
                        var_name: Some(extra_def.clone()),
                        span: info.ast.span,
                    });
                }
            } else if let Some((ref per_pos, ref slot_scoped_mask)) = bare_array_ops {
                // Bare-array RHS destructure: each extra emits the op for its
                // source-order RHS position. Ident slots emit Assign of the
                // ident's reaching SSA value; literal slots emit Const(None).
                // Slot-scoped Assigns are registered in
                // `slot_scoped_assigns` so the taint transfer skips
                // outer-node Source pickup for those bindings.
                for (i, extra_def) in info.taint.extra_defines.iter().enumerate() {
                    let ev = SsaValue(*next_value);
                    *next_value += 1;
                    value_defs.push(ValueDef {
                        var_name: Some(extra_def.clone()),
                        cfg_node: node,
                        block: block_id,
                    });
                    var_stacks.entry(extra_def.clone()).or_default().push(ev);
                    let extra_idx = binding_indices.get(i + 1).copied().unwrap_or(i + 1);
                    let op_for_extra = per_pos
                        .get(extra_idx)
                        .cloned()
                        .unwrap_or(SsaOp::Const(None));
                    if slot_scoped_mask.get(extra_idx).copied().unwrap_or(false) {
                        slot_scoped_assigns.insert(ev);
                    }
                    ssa_blocks[block_idx].body.push(SsaInst {
                        value: ev,
                        op: op_for_extra,
                        cfg_node: node,
                        var_name: Some(extra_def.clone()),
                        span: info.ast.span,
                    });
                }
            } else if let Some(ref primary_op) = primary_op_for_extras {
                for extra_def in &info.taint.extra_defines {
                    let ev = SsaValue(*next_value);
                    *next_value += 1;
                    value_defs.push(ValueDef {
                        var_name: Some(extra_def.clone()),
                        cfg_node: node,
                        block: block_id,
                    });
                    var_stacks.entry(extra_def.clone()).or_default().push(ev);
                    ssa_blocks[block_idx].body.push(SsaInst {
                        value: ev,
                        op: primary_op.clone(),
                        cfg_node: node,
                        var_name: Some(extra_def.clone()),
                        span: info.ast.span,
                    });
                }
            }
        }

        // 3. Set terminator
        let succs = &block_succs[block_idx];
        let last_node = *blocks_nodes[block_idx].last().unwrap();

        // A block that returns through a `finally` clause ends in the return
        // terminator like any other return, but keeps its successor: the
        // clause copy it runs next (see `NodeInfo::finally_return`).
        let returns_through_finally = blocks_nodes[block_idx]
            .iter()
            .any(|&n| cfg[n].kind == StmtKind::Return && cfg[n].finally_return);
        ssa_blocks[block_idx].terminator = if succs.is_empty() || returns_through_finally {
            // A block with no successors at the block level is one of:
            //   (1) a block containing a Throw, terminates with an
            //       exception; no normal fall-through.
            //   (2) a block containing a Return, terminates with a value
            //       (or void).  After form_blocks strips the bookkeeping
            //       Seq edge from Return → fn_exit, every explicit-return
            //       block lands here, including `if cond { return X; }`
            //       early returns.
            //   (3) the function-exit (fn_exit) block itself when the
            //       function falls off the end (implicit return).
            //
            // Distinguish them by inspecting the block's CFG nodes.
            let return_node = blocks_nodes[block_idx]
                .iter()
                .copied()
                .find(|&n| cfg[n].kind == StmtKind::Return);
            let has_throw_node = blocks_nodes[block_idx]
                .iter()
                .any(|&n| cfg[n].kind == StmtKind::Throw);

            if blocks_nodes[block_idx].iter().any(|&n| cfg[n].finally_tail) {
                // The end of a clause copy a return ran through.  The value
                // was returned by the original Return block.
                Terminator::Unreachable
            } else if has_throw_node && return_node.is_none() {
                // Throw terminates control flow with an exception.  No
                // structured Throw terminator exists today; downstream
                // analyses rely on `exception_edges` (recorded separately)
                // for catch-block dispatch.  Mark the normal-flow exit as
                // Unreachable so successor consumers do not invent a
                // synthetic fall-through edge.
                Terminator::Unreachable
            } else if let Some(rn) = return_node {
                let return_info = &cfg[rn];
                // Return-value resolution.  Mirror the legacy
                // `has_const_return` path so callers see exactly the same
                // SSA shape they did before the merged-return fix, only
                // the *terminator* changes (Goto(exit) → Return(_)), not
                // the value selection.
                //
                //   (a) Literal return (`return 'x'`, `return None`,
                //       `return []`, `return;`).  Marked by
                //       `taint.uses.is_empty()` on the Return CFG node.
                //       Emit a synthetic Const inst so taint never leaks
                //       from an unrelated inst earlier in the same block
                //       (regression guard: C-1 inline-return precision).
                //   (b) Computed / passthrough return, last non-Nop body
                //       inst.  Covers `return foo()` (Call sits before the
                //       Return Nop), `return x + y` (Assign), and the
                //       implicit tail expression collapsed into a single
                //       block by the leader-following loop.  When the
                //       Return carries identifier uses (`return req`,
                //       `return { req.session, ... }`), the SSA defs for
                //       those identifiers are already on the body as
                //       Param / Assign / Source insts, picking the last
                //       one matches pre-fix behaviour exactly.
                //   (c) Void / unresolved, `Return(None)`.
                if return_info.taint.uses.is_empty() {
                    let const_text = return_info.taint.const_text.clone();
                    let const_v = SsaValue(*next_value);
                    *next_value += 1;
                    let block_id = BlockId(block_idx as u32);
                    value_defs.push(ValueDef {
                        var_name: None,
                        cfg_node: rn,
                        block: block_id,
                    });
                    ssa_blocks[block_idx].body.push(SsaInst {
                        value: const_v,
                        op: SsaOp::Const(const_text),
                        cfg_node: rn,
                        var_name: None,
                        span: return_info.ast.span,
                    });
                    Terminator::Return(Some(const_v))
                } else {
                    let from_body = ssa_blocks[block_idx]
                        .body
                        .iter()
                        .rev()
                        .find(|inst| !matches!(inst.op, SsaOp::Nop))
                        .map(|inst| inst.value);
                    Terminator::Return(from_body)
                }
            } else {
                // (3) fn_exit / true fall-off, no Return CFG node in this
                // block.  Use the last non-Nop body instruction as the
                // implicit return value (e.g. the function's tail-position
                // expression in Rust).
                let ret_val = ssa_blocks[block_idx]
                    .body
                    .iter()
                    .rev()
                    .find(|inst| !matches!(inst.op, SsaOp::Nop))
                    .map(|inst| inst.value);
                Terminator::Return(ret_val)
            }
        } else if succs.len() == 1 {
            Terminator::Goto(BlockId(succs[0] as u32))
        } else if succs.len() == 2 {
            // Find the If/Loop node that branches
            let cond_node = blocks_nodes[block_idx]
                .iter()
                .rev()
                .find(|&&n| matches!(cfg[n].kind, StmtKind::If | StmtKind::Loop))
                .copied()
                .unwrap_or(last_node);

            // Determine which successor is true/false by looking at edge kinds
            let mut true_blk = succs[0];
            let mut false_blk = succs[1];

            // Check filtered edges from any node in this block to successors
            for &(src, tgt, kind) in filtered_edges {
                if blocks_nodes[block_idx].contains(&src) {
                    let tgt_blk_opt = succs.iter().position(|&s| {
                        blocks_nodes
                            .get(s)
                            .is_some_and(|nodes| nodes.contains(&tgt))
                    });
                    if let Some(tgt_blk_pos) = tgt_blk_opt {
                        match kind {
                            EdgeKind::True => true_blk = succs[tgt_blk_pos],
                            EdgeKind::False => false_blk = succs[tgt_blk_pos],
                            _ => {}
                        }
                    }
                }
            }

            // Lower structured condition from CFG metadata
            let cond_info = &cfg[cond_node];
            let condition = if cond_info.condition_text.is_some()
                && !cond_info.condition_vars.is_empty()
            {
                let expr =
                    crate::constraint::lower::lower_condition_with_stacks(cond_info, var_stacks);
                if matches!(expr, crate::constraint::lower::ConditionExpr::Unknown) {
                    None
                } else {
                    Some(Box::new(expr))
                }
            } else {
                None
            };

            Terminator::Branch {
                cond: cond_node,
                true_blk: BlockId(true_blk as u32),
                false_blk: BlockId(false_blk as u32),
                condition,
            }
        } else {
            // More than 2 successors, model as a multi-way Switch.
            //
            // This replaces the previous `Goto(first)` collapse: the
            // structured terminator now enumerates every target instead
            // of hiding N-1 of them behind `block.succs`. Flow consumers
            // (taint, const-prop, symex) still iterate `succs` as
            // authoritative, but downstream tooling that inspects the
            // terminator shape gets the full fanout.
            //
            // Note: today's switch-statement CFG construction decomposes
            // cases into a cascade of binary `Branch` headers (see
            // `build_switch` in src/cfg.rs), so real switch statements
            // never reach this arm. Folding the cascade back into a
            // single Switch node is a follow-up; in the meantime, this
            // arm fires only on genuine multi-way CFG fanouts (e.g.
            // future Go-switch / Java-arrow / Rust-match lowerings).
            //
            // Scrutinee: use the primary SSA value defined at the last
            // node in this block when one exists; fall back to
            // `SsaValue(0)` (a valid index, SSA numbering is 1-based
            // only conceptually, and value 0 is always present in a
            // non-empty body) when no value is defined. Downstream
            // consumers that care about the scrutinee (abstract interp,
            // symex per-case constraints) treat a missing/degenerate
            // scrutinee as "unknown" rather than panicking.
            let scrutinee = cfg_node_map.get(&last_node).copied().unwrap_or(SsaValue(0));
            let targets: SmallVec<[BlockId; 4]> =
                succs.iter().skip(1).map(|&s| BlockId(s as u32)).collect();
            let default = BlockId(succs[0] as u32);
            // Synthetic ≥3-way fanouts have no per-case literal metadata ,
            // every entry is None (unknown), so the executor falls back to
            // first-reachable behavior on this terminator.
            let case_values: SmallVec<[Option<crate::constraint::domain::ConstValue>; 4]> =
                std::iter::repeat_with(|| None)
                    .take(targets.len())
                    .collect();
            tracing::debug!(
                block = block_idx,
                num_succs = succs.len(),
                "emitting Terminator::Switch for ≥3-way fanout",
            );
            Terminator::Switch {
                scrutinee,
                targets,
                default,
                case_values,
            }
        };

        // 4. Fill phi operands in successor blocks
        for &succ in succs {
            for (var, &phi_val) in &phi_values[succ] {
                // The version of `var` reaching from this block
                let reaching_val = var_stacks.get(var).and_then(|s| s.last().copied());
                if let Some(rv) = reaching_val {
                    // Find the phi instruction and add this operand
                    for phi in &mut ssa_blocks[succ].phis {
                        if phi.value == phi_val {
                            if let SsaOp::Phi(ref mut operands) = phi.op {
                                operands.push((block_id, rv));
                            }
                        }
                    }
                }
            }
        }

        // 5. Recurse into dominator tree children
        for &child in &dom_tree_children[block_idx] {
            process_block(
                child,
                cfg,
                blocks_nodes,
                block_succs,
                block_preds,
                phi_placements,
                dom_tree_children,
                filtered_edges,
                var_stacks,
                ssa_blocks,
                phi_values,
                value_defs,
                cfg_node_map,
                next_value,
                nop_nodes,
                field_interner,
                field_writes,
                slot_scoped_assigns,
                seeds,
            );
        }

        // 6. Restore stacks
        for (var, depth) in &saved {
            if let Some(stack) = var_stacks.get_mut(var) {
                stack.truncate(*depth);
            }
        }
        // Remove any new variables that weren't in saved
        let saved_vars: HashSet<&String> = saved.iter().map(|(k, _)| k).collect();
        var_stacks.retain(|k, _| saved_vars.contains(k));
    }

    // Inject synthetic Param instructions at START of block 0 for external variables.
    // These create SSA definitions so the rename pass can reference them.
    // Pre-seed var_stacks so process_block sees them.
    //
    // `external_vars` contains both real formal parameters and free / closure-
    // captured variables (variables read by the body but not declared as a
    // formal and not assigned anywhere).  Both end up emitted as
    // [`SsaOp::Param`] in block 0; we record the SSA values that correspond
    // to free vars in `synthetic_externals` so downstream analyses (the JS/TS
    // handler-name auto-seed in particular) can avoid treating closure
    // captures as if they were parameters of the function under analysis.
    //
    // **Conservative behaviour when the caller didn't supply formal-param
    // info.** Several call sites (`lower_to_ssa`, `lower_to_ssa_scoped_nop`)
    // don't supply formal parameter names; in that case we cannot distinguish
    // formals from free vars structurally, so we leave `synthetic_externals`
    // empty and the auto-seed pass keeps its pre-fix behaviour of treating
    // every `Param` op as a candidate.  Callers that opt in via
    // `lower_to_ssa_with_params` set `with_params=true`, signalling that
    // `formal_params` is the authoritative formal list — even when empty
    // (arrow `() => {…}`).  In that case every external becomes synthetic
    // unless it appears in `formal_params`, so the auto-seed pass cannot
    // mistake a bubbled-up free var (like `userId` lifted from a nested
    // jest test callback) for a formal of the outer body.
    let mut synthetic_externals: FxHashSet<SsaValue> = FxHashSet::default();
    let formal_set: HashSet<&str> = formal_params.iter().map(|s| s.as_str()).collect();
    let track_synthetic = with_params;
    if !external_vars.is_empty() {
        let entry_cfg_node = blocks_nodes[0][0];
        let mut synthetic_body = Vec::with_capacity(external_vars.len());
        let mut positional_idx: usize = 0;
        for var in external_vars.iter() {
            let v = SsaValue(next_value);
            next_value += 1;
            value_defs.push(ValueDef {
                var_name: Some(var.clone()),
                cfg_node: entry_cfg_node,
                block: BlockId(0),
            });
            let is_receiver = is_receiver_name(var);
            let op = if is_receiver {
                SsaOp::SelfParam
            } else {
                let op = SsaOp::Param {
                    index: positional_idx,
                };
                positional_idx += 1;
                op
            };
            // A non-receiver var is "synthetic" (a free / closure capture)
            // when it is *not* one of the function's declared formals AND
            // not a dotted access on a formal (`input.cmd` where `input` is
            // a formal — it represents a structural projection of the
            // formal, not a free variable; the auto-seed should still treat
            // it as part of the formal's own taint surface).  Receivers are
            // intentionally excluded: `this` / `self` represent the implicit
            // receiver, which always belongs to the function.
            //
            // Only fire when the caller supplied formal-parameter names; see
            // the `track_synthetic` rationale above.
            let root_is_formal = var
                .split_once('.')
                .map(|(root, _)| formal_set.contains(root))
                .unwrap_or(false);
            if track_synthetic
                && !is_receiver
                && !formal_set.contains(var.as_str())
                && !root_is_formal
            {
                synthetic_externals.insert(v);
            }
            synthetic_body.push(SsaInst {
                value: v,
                op,
                cfg_node: entry_cfg_node,
                var_name: Some(var.clone()),
                span: (0, 0),
            });
            var_stacks.entry(var.clone()).or_default().push(v);
        }
        // Prepend synthetic params before any existing body instructions
        synthetic_body.append(&mut ssa_blocks[0].body);
        ssa_blocks[0].body = synthetic_body;
    }

    process_block(
        0, // entry block
        cfg,
        blocks_nodes,
        block_succs,
        block_preds,
        phi_placements,
        dom_tree_children,
        filtered_edges,
        &mut var_stacks,
        &mut ssa_blocks,
        &mut phi_values,
        &mut value_defs,
        &mut cfg_node_map,
        &mut next_value,
        nop_nodes,
        &mut field_interner,
        &mut field_writes,
        &mut slot_scoped_assigns,
        handler_seeds,
    );

    // Process orphan blocks (e.g. catch blocks disconnected after exception edge removal).
    // These blocks have no predecessors and weren't reached by the dominator tree walk.
    //
    // An "orphan domain" is the set of blocks unreachable from the entry block
    // after exception-edge stripping — the catch entry plus everything it
    // dominates (internal `if`/`for`/`while`/`switch`/`try` blocks).  The main
    // `simple_fast` dominator walk is rooted at block 0 and never reaches these
    // blocks, so their `immediate_dominator` is `None` and
    // `build_dom_tree_children` links neither the catch entry nor its internal
    // subtree.  Processing only the catch *entry* (which has empty preds) via
    // the global `dom_tree_children` therefore leaves every catch-internal
    // block body empty — dropping all Source/Sink/Assign instructions past the
    // catch's first basic block (a soundness false-negative).  To fix this we
    // build a *local* dominator tree over the orphan domain (rooted at a
    // virtual super-root that reaches every orphan entry) and recurse through
    // it, so the whole catch subtree is renamed and populated.
    let entry_reachable = compute_entry_reachable(num_blocks, block_succs);
    let has_orphans = (1..num_blocks).any(|bid| !entry_reachable[bid]);
    if has_orphans {
        // Baseline seed for variables no exception source recorded: the
        // definition closest to the entry.
        //
        // The stacks are rebuilt from the *entry-reachable* blocks (orphan
        // blocks are renamed below, not used as a seed) in DESCENDING block-id
        // order, so `.last()` lands on the LOWEST-id, most entry-dominating
        // definition of each variable.  Block 0 dominates every block,
        // including the handler, so it wins over a reassignment after the
        // try/catch join, which does not reach the handler (an ascending
        // rebuild resolved a handler-side `sink(x)` to such a post-join kill and
        // masked the pre-try, possibly tainted, value).  A variable defined
        // only inside the `try` body still keeps a `try`-side definition.
        //
        // Each handler then overrides this for every variable that was live at
        // one of its exception sources (see `HandlerSeeds`), which is exact for
        // variables redefined along the protected region.
        var_stacks.clear();
        for bid in (0..num_blocks).rev() {
            if !entry_reachable[bid] {
                continue;
            }
            for inst in ssa_blocks[bid]
                .phis
                .iter()
                .chain(ssa_blocks[bid].body.iter())
            {
                if let Some(ref name) = inst.var_name {
                    var_stacks.entry(name.clone()).or_default().push(inst.value);
                }
            }
        }

        // Build a local dominator tree over the orphan domain so the catch
        // entry's internal successors are reached during renaming.
        let orphan_dom_children =
            build_orphan_dom_tree_children(num_blocks, block_succs, block_preds, &entry_reachable);

        // Orphan *entries* are orphan-domain blocks with no predecessors
        // (their only inbound edges were exception edges, now stripped).
        let entries: Vec<usize> = (1..num_blocks)
            .filter(|&bid| !entry_reachable[bid] && block_preds[bid].is_empty())
            .collect();
        for bid in handler_seeds.handler_order(&entries, block_succs, &entry_reachable) {
            // Seed the variables live at this handler's exception sources.
            let live = handler_seeds
                .live
                .get_mut(bid)
                .map(std::mem::take)
                .unwrap_or_default();
            let mut undo: Vec<(String, usize)> = Vec::with_capacity(live.len());
            let mut merges: Vec<SsaInst> = Vec::new();
            for (name, vals) in &live {
                let value = if vals.len() == 1 {
                    vals.iter().copied().next().expect("one value")
                } else {
                    // Several definitions reach the handler: merge them in a
                    // pred-less phi substitute so no real phi needs operands
                    // for an edge the block graph does not have.
                    let merged = SsaValue(next_value);
                    next_value += 1;
                    let anchor = blocks_nodes[bid][0];
                    value_defs.push(ValueDef {
                        var_name: Some(name.clone()),
                        cfg_node: anchor,
                        block: BlockId(bid as u32),
                    });
                    merges.push(SsaInst {
                        value: merged,
                        op: SsaOp::Assign(vals.iter().copied().collect()),
                        cfg_node: anchor,
                        var_name: Some(name.clone()),
                        span: cfg[anchor].ast.span,
                    });
                    merged
                };
                undo.push((name.clone(), var_stacks.get(name).map_or(0, Vec::len)));
                var_stacks.entry(name.clone()).or_default().push(value);
            }
            if !merges.is_empty() {
                merges.append(&mut ssa_blocks[bid].body);
                ssa_blocks[bid].body = merges;
            }

            process_block(
                bid,
                cfg,
                blocks_nodes,
                block_succs,
                block_preds,
                phi_placements,
                &orphan_dom_children,
                filtered_edges,
                &mut var_stacks,
                &mut ssa_blocks,
                &mut phi_values,
                &mut value_defs,
                &mut cfg_node_map,
                &mut next_value,
                nop_nodes,
                &mut field_interner,
                &mut field_writes,
                &mut slot_scoped_assigns,
                handler_seeds,
            );

            for (name, depth) in undo {
                if depth == 0 {
                    var_stacks.remove(&name);
                } else if let Some(stack) = var_stacks.get_mut(&name) {
                    stack.truncate(depth);
                }
            }
        }
    }

    (
        ssa_blocks,
        value_defs,
        cfg_node_map,
        field_interner,
        field_writes,
        synthetic_externals,
        slot_scoped_assigns,
    )
}

/// Right-hand operand of the combine node of a split read-modify-write
/// assignment (`q += fmt(x)`, see `cfg::split_rmw_call`): the SSA value of
/// the call node that is the combine node's only non-exception predecessor.
/// The call node dominates the combine node, so it is already lowered.
fn rmw_call_operand(
    cfg: &Cfg,
    node: NodeIndex,
    cfg_node_map: &crate::ssa::ir::CfgNodeMap,
) -> Option<SsaValue> {
    let mut preds = cfg
        .edges_directed(node, Direction::Incoming)
        .filter(|e| !matches!(e.weight(), EdgeKind::Exception))
        .map(|e| e.source());
    let pred = preds.next()?;
    if preds.next().is_some() {
        return None;
    }
    cfg_node_map.get(&pred).copied()
}
