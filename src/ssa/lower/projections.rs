use crate::ssa::ir::{BlockId, SsaBlock, SsaInst, SsaOp, SsaValue, ValueDef};
use petgraph::graph::NodeIndex;
use rustc_hash::FxHashMap;
use smallvec::SmallVec;

/// Try to decompose a chained-receiver method call (e.g. `a.b.c.method`)
/// into a `FieldProj` chain plus a bare-method `Call`.
///
/// **Returns** `Some((final_receiver_value, bare_method_name))` on success,
/// `None` to fall back to the existing single-Call lowering (current
/// behaviour).
///
/// On success, the caller should:
///   - Construct the `Call` op with `callee = bare_method_name`,
///     `callee_text = Some(original_callee.to_string())`,
///     `receiver = Some(final_receiver_value)`.
///   - Use the returned receiver as the implicit method receiver, do NOT
///     add the chain root or any intermediate field name to `args`.
///
/// **Decomposition rules**:
///   - Skip when the callee contains zero `.` characters (no member access)
///     or only one `.` (single-dot case is handled by the existing
///     `info.call.receiver` channel without needing a `FieldProj` op).
///   - Bail when any "complex" token appears in the callee, `(`, `)`,
///     `[`, `]`, `::`, `->`, `?`, `<`, `>`, `*`, `&`, `:` (other than `::`
///     already filtered), or whitespace, signaling the callee text isn't
///     a clean `<ident>.<ident>...` chain we can safely split on `.`.
///   - The first segment must be a known SSA variable in `var_stacks`;
///     otherwise the chain root is unresolvable and we bail.
///   - Each intermediate segment becomes a `FieldProj { receiver, field }`
///     instruction emitted onto `block.body` with a fresh `SsaValue`.
///   - The last segment is the bare method name returned to the caller.
///
/// FieldProj instructions are tagged with `var_name = Some("base.f1.f2")`
/// so debug output and downstream consumers that key on `var_name` can
/// recognise the projection chain provenance.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower_field_proj_chain(
    callee: &str,
    var_stacks: &FxHashMap<String, Vec<SsaValue>>,
    field_interner: &mut crate::ssa::ir::FieldInterner,
    block_idx: usize,
    block_id: BlockId,
    next_value: &mut u32,
    ssa_blocks: &mut [SsaBlock],
    value_defs: &mut Vec<ValueDef>,
    cfg_node: NodeIndex,
    span: (usize, usize),
) -> Option<(SsaValue, String)> {
    // Bail on any token that signals a complex callee expression.
    // `::` (Rust/C++ paths) is folded into the broader `:` check.
    for ch in callee.chars() {
        match ch {
            '(' | ')' | '[' | ']' | '<' | '>' | '?' | '*' | '&' | ':' | ' ' | '\t' | '\n' | '-'
            | '!' | ',' | ';' | '"' | '\'' | '\\' => return None,
            _ => {}
        }
    }
    let segments: Vec<&str> = callee.split('.').collect();
    // Need at least 3 segments: `base.field.method` → 1 FieldProj, 1 Call.
    if segments.len() < 3 {
        return None;
    }
    // Reject empty segments (would happen on leading/trailing/double dots).
    if segments.iter().any(|s| s.is_empty()) {
        return None;
    }

    let base = segments[0];
    let mut current = *var_stacks.get(base).and_then(|s| s.last())?;
    let mut chain_var = base.to_string();

    // Each intermediate segment becomes a FieldProj op.  segments[0] is the
    // base SSA variable, segments[len-1] is the bare method name.
    for field_name in &segments[1..segments.len() - 1] {
        let fid = field_interner.intern(field_name);
        let v = SsaValue(*next_value);
        *next_value += 1;
        chain_var.push('.');
        chain_var.push_str(field_name);
        ssa_blocks[block_idx].body.push(SsaInst {
            value: v,
            op: SsaOp::FieldProj {
                receiver: current,
                field: fid,
                projected_type: None,
            },
            cfg_node,
            var_name: Some(chain_var.clone()),
            span,
        });
        value_defs.push(ValueDef {
            var_name: Some(chain_var.clone()),
            cfg_node,
            block: block_id,
        });
        current = v;
    }

    let method = segments.last().unwrap().to_string();
    Some((current, method))
}

/// The value copied by the instruction defining `v`, when that instruction
/// is a plain single-operand copy.
fn copy_source(v: SsaValue, blocks: &[SsaBlock], value_defs: &[ValueDef]) -> Option<SsaValue> {
    let vd = value_defs.get(v.0 as usize)?;
    let block = blocks.get(vd.block.0 as usize)?;
    let inst = block
        .phis
        .iter()
        .chain(block.body.iter())
        .find(|i| i.value == v)?;
    match &inst.op {
        SsaOp::Assign(uses) if uses.len() == 1 => Some(uses[0]),
        _ => None,
    }
}

/// Give each constant-index element read of a node (see
/// [`NodeInfo::elem_reads`]) a value named `base[idx]` and point the node's
/// operands at it instead of at `base`.
///
/// The element value is a copy of the current value of `base`, so it carries
/// exactly the taint `base` does, and it is pushed on the rename stack under
/// its own name.  Later reads dominated by it reuse it while `base` still has
/// the value it was copied from; once `base` is redefined (reassigned,
/// appended to, element-stored) the next read makes a fresh copy, which is
/// what ends any validation recorded under the element name.
#[allow(clippy::too_many_arguments)]
pub(super) fn project_const_index_reads(
    op: &mut SsaOp,
    info: &crate::cfg::NodeInfo,
    var_stacks: &mut FxHashMap<String, Vec<SsaValue>>,
    block_idx: usize,
    block_id: BlockId,
    next_value: &mut u32,
    ssa_blocks: &mut [SsaBlock],
    value_defs: &mut Vec<ValueDef>,
    node: NodeIndex,
) {
    // (base value, element values replacing it), in read order.
    let mut swaps: Vec<(SsaValue, SmallVec<[SsaValue; 2]>)> = Vec::new();
    for name in &info.elem_reads {
        let Some((base, _)) = name.split_once('[') else {
            continue;
        };
        if info.taint.defines.as_deref() == Some(base) {
            continue;
        }
        // A base the array behind it can change through (aliased, passed to a
        // callee, captured, stored into) keeps its plain taint: no element
        // value, so no validation can attach to the element.
        if info.elem_base_unstable {
            continue;
        }
        let Some(rv) = var_stacks.get(base).and_then(|s| s.last().copied()) else {
            continue;
        };
        let reused = var_stacks
            .get(&**name)
            .and_then(|s| s.last().copied())
            .filter(|&pv| copy_source(pv, ssa_blocks, value_defs) == Some(rv));
        let pv = match reused {
            Some(pv) => pv,
            None => {
                let pv = SsaValue(*next_value);
                *next_value += 1;
                ssa_blocks[block_idx].body.push(SsaInst {
                    value: pv,
                    op: SsaOp::Assign(SmallVec::from_elem(rv, 1)),
                    cfg_node: node,
                    var_name: Some(name.to_string()),
                    span: info.ast.span,
                });
                value_defs.push(ValueDef {
                    var_name: Some(name.to_string()),
                    cfg_node: node,
                    block: block_id,
                });
                var_stacks.entry(name.to_string()).or_default().push(pv);
                pv
            }
        };
        match swaps.iter_mut().find(|(b, _)| *b == rv) {
            Some((_, pvs)) => pvs.push(pv),
            None => swaps.push((rv, SmallVec::from_elem(pv, 1))),
        }
    }
    let rewrite = |slots: &mut SmallVec<[SsaValue; 4]>| {
        let mut out: SmallVec<[SsaValue; 4]> = SmallVec::new();
        for &v in slots.iter() {
            match swaps.iter().find(|(b, _)| *b == v) {
                Some((_, pvs)) => out.extend(pvs.iter().copied()),
                None => out.push(v),
            }
        }
        *slots = out;
    };
    if swaps.is_empty() {
        return;
    }
    match op {
        SsaOp::Assign(uses) => rewrite(uses),
        SsaOp::Call { args, receiver, .. } => {
            // A synthetic `__index_get__` reads one element of its receiver.
            if let Some(r) = *receiver
                && let Some((_, pvs)) = swaps.iter().find(|(b, _)| *b == r)
                && pvs.len() == 1
            {
                *receiver = Some(pvs[0]);
            }
            for group in args.iter_mut() {
                let mut tmp: SmallVec<[SsaValue; 4]> = group.iter().copied().collect();
                rewrite(&mut tmp);
                *group = tmp.into_iter().collect();
            }
        }
        _ => {}
    }
}

/// Remove the *implicit* chain-root argument group that `build_call_args`
/// appends when decomposing a chained-receiver call (`a.b.m(...)`) into a
/// FieldProj chain plus a bare-method Call.
///
/// `build_call_args` adds any `info.taint.uses` entry not already in
/// `info.call.arg_uses` (and not the receiver) as a trailing "implicit" arg
/// group.  For a chained callee `a.b.m`, the chain root `a` lands in that
/// implicit group; once the FieldProj chain carries it on the typed `receiver`
/// channel, re-listing it as a positional argument inflates arity and
/// double-taints, so it must be dropped.
///
/// The previous implementation used `retain` to drop *every* group equal to
/// `[base_v]`, which also deleted a **genuine** positional argument that
/// happens to be the chain root identifier — e.g. the second `a` in
/// `a.b.m(p, a)` or `this` in `this.logger.log(this)`.  That silently lost the
/// taint flowing through that argument into the callee and shifted later arg
/// positions left.
///
/// This helper fixes that by:
///   1. Skipping the strip entirely when the chain root is a genuine
///      positional argument (present in `arg_uses`): there is no implicit
///      group to remove in that case, only the real argument.
///   2. Otherwise removing at most ONE matching group — the trailing implicit
///      one appended by `build_call_args` — so a coincidental earlier
///      `[base_v]` argument still survives.
pub(super) fn strip_implicit_chain_root(
    callee: &str,
    info: &crate::cfg::NodeInfo,
    var_stacks: &FxHashMap<String, Vec<SsaValue>>,
    args: &mut Vec<SmallVec<[SsaValue; 2]>>,
) {
    let Some(base_ident) = callee.split('.').next() else {
        return;
    };
    let Some(&base_v) = var_stacks.get(base_ident).and_then(|s| s.last()) else {
        return;
    };
    // If the chain root is itself a genuine positional argument, the matching
    // `[base_v]` group is that real argument — `build_call_args` did NOT append
    // an implicit chain-root group (the root is already in `arg_uses`). Keep it.
    let root_is_real_arg = info
        .call
        .arg_uses
        .iter()
        .any(|grp| grp.iter().any(|ident| ident.as_str() == base_ident));
    if root_is_real_arg {
        return;
    }
    // Remove only the last matching group (the appended implicit chain-root
    // group), preserving any earlier coincidental `[base_v]` argument.
    if let Some(pos) = args
        .iter()
        .rposition(|grp| grp.len() == 1 && grp.first() == Some(&base_v))
    {
        args.remove(pos);
    }
}
