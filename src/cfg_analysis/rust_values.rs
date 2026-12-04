//! Rust `cfg-unguarded-sink` findings that the values reaching the sink
//! rule out, kept in step with the taint engine's Rust value facts.
//!
//! * A value that prints only Rust values of a declared primitive number or
//!   `bool` type ([`crate::ssa::type_facts::rust_value_prints_declared_scalars`])
//!   cannot drive a SQL, shell, path, markup, header or redirect sink.
//! * A spawn that runs a fixed program and takes caller data only as argv
//!   words ([`crate::cfg::CallMeta::argv_only_spawn`], see
//!   `crate::cfg::rust_spawn`) is safe when every runtime value reaching it
//!   is bound once to a value that cannot begin with `-`.  That proof reads
//!   the binding's syntax, so it runs on the finding with the file's syntax
//!   tree, like [`super::go_spawn`].

use super::guards::{find_inst, sink_real_operands, taint_confirms_sink};
use super::{AnalysisContext, CfgFinding};
use crate::labels::{Cap, DataLabel};
use crate::ssa::ir::{SsaOp, SsaValue};
use crate::ssa::type_facts::{RUST_DECLARED_SCALAR_SAFE_CAPS, rust_value_prints_declared_scalars};
use crate::symbol::Lang;
use petgraph::graph::NodeIndex;
use tree_sitter::Tree;

/// Whether `finding` is a Rust `cfg-unguarded-sink` the taint engine left
/// silent whose runtime operands are all ruled out by one of the value
/// facts above.
pub(crate) fn suppresses_finding(ctx: &AnalysisContext, tree: &Tree, finding: &CfgFinding) -> bool {
    if ctx.lang != Lang::Rust || finding.rule_id != "cfg-unguarded-sink" {
        return false;
    }
    let Some(&sink) = finding.evidence.first() else {
        return false;
    };
    let Some(info) = ctx.cfg.node_weight(sink) else {
        return false;
    };
    let Some(facts) = ctx.body_const_facts else {
        return false;
    };
    let sink_caps = info
        .taint
        .labels
        .iter()
        .fold(Cap::empty(), |acc, l| match l {
            DataLabel::Sink(c) => acc | *c,
            _ => acc,
        });
    if sink_caps.is_empty() || taint_confirms_sink(ctx, sink) {
        return false;
    }
    let Some(mut values) = sink_real_operands(ctx, sink) else {
        return false;
    };
    // A sink with payload positions (`diesel::sql_query(sql).execute(conn)`)
    // reads its payload there; the connection handle is not query text.
    if let Some(payload) = payload_operands(ctx, sink) {
        values.retain(|v| payload.contains(v));
    }
    let scalar_safe = (sink_caps & !RUST_DECLARED_SCALAR_SAFE_CAPS).is_empty();
    let argv_word = info.call.argv_only_spawn && sink_caps == Cap::SHELL_ESCAPE;
    !values.is_empty()
        && values.iter().all(|v| {
            (scalar_safe && rust_value_prints_declared_scalars(*v, &facts.ssa, ctx.cfg))
                || (argv_word && operand_cannot_start_with_dash(ctx, tree, *v, 0))
        })
}

/// The SSA values in the sink's payload argument positions, when the sink
/// names them and each lies among the call's positional arguments.
fn payload_operands(ctx: &AnalysisContext, sink: NodeIndex) -> Option<Vec<SsaValue>> {
    let info = &ctx.cfg[sink];
    let positions = info.call.sink_payload_args.as_ref()?;
    let arity = info.call.arg_uses.len();
    if positions.is_empty() || positions.iter().any(|&p| p >= arity) {
        return None;
    }
    let facts = ctx.body_const_facts?;
    let &sink_val = facts.ssa.cfg_node_map.get(&sink)?;
    let SsaOp::Call { args, .. } = &find_inst(&facts.ssa, sink_val)?.op else {
        return None;
    };
    Some(
        positions
            .iter()
            .filter_map(|&p| args.get(p))
            .flat_map(|group| group.iter().copied())
            .collect(),
    )
}

/// A copy of a value that qualifies, or a value bound by a `let` that
/// [`crate::cfg::rust_spawn::let_value_cannot_start_with_dash`] accepts.
/// The binding is found from the value's SSA definition, never by name.
fn operand_cannot_start_with_dash(
    ctx: &AnalysisContext,
    tree: &Tree,
    v: SsaValue,
    depth: u32,
) -> bool {
    let Some(facts) = ctx.body_const_facts else {
        return false;
    };
    let Some(inst) = find_inst(&facts.ssa, v) else {
        return false;
    };
    match &inst.op {
        SsaOp::Assign(uses) if uses.len() == 1 && depth < 4 => {
            operand_cannot_start_with_dash(ctx, tree, uses[0], depth + 1)
        }
        SsaOp::Call { .. } | SsaOp::Assign(_) => {
            let node = &ctx.cfg[inst.cfg_node];
            if node.taint.defines.is_none() || node.taint.defines != inst.var_name {
                return false;
            }
            let (start, end) = node.ast.span;
            if start >= end || end > ctx.source_bytes.len() {
                return false;
            }
            tree.root_node()
                .descendant_for_byte_range(start, end)
                .is_some_and(|stmt| {
                    crate::cfg::rust_spawn::let_value_cannot_start_with_dash(stmt, ctx.source_bytes)
                })
        }
        _ => false,
    }
}
