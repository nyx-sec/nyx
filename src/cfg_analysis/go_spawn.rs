//! Go process spawns that `cfg-unguarded-sink` reports although no command
//! chosen by caller data can run.  The proofs read the shape of the call's
//! arguments, so they run on the finding with the file's syntax tree, like
//! [`super::java_sql`].

use super::go_values::{Bindings, operands};
use super::guards::{find_inst, sink_payload_uses_constant_with, taint_confirms_sink};
use super::{AnalysisContext, CfgFinding};
use crate::labels::{Cap, DataLabel};
use crate::symbol::Lang;
use petgraph::graph::NodeIndex;
use std::collections::HashSet;
use tree_sitter::{Node, Tree};

/// Whether `finding` is a Go `cfg-unguarded-sink` on a process spawn the
/// taint engine left silent and that either re-runs the program's own
/// executable with its own arguments ([`reexecs_self`]) or takes only
/// constants at its payload positions, a composite literal of literals
/// included (`os.StartProcess(tool, []string{"report"}, attr)`).
pub(crate) fn suppresses_finding(ctx: &AnalysisContext, tree: &Tree, finding: &CfgFinding) -> bool {
    if ctx.lang != Lang::Go || finding.rule_id != "cfg-unguarded-sink" {
        return false;
    }
    let Some(&sink) = finding.evidence.first() else {
        return false;
    };
    if ctx.cfg.node_weight(sink).is_none() || taint_confirms_sink(ctx, sink) {
        return false;
    }
    reexecs_self(ctx, tree, sink) || literal_payload(ctx, tree, sink)
}

/// Whether the sink's call takes only constants at its payload positions,
/// with a composite literal of literals counting as one.  The node's
/// argument facts describe one call, so every other spawn in the statement
/// must be one that cannot run a command (`e1, e2 := syscall.Exec(sh,
/// []string{"sh", "-c", "date"}, nil), syscall.Exec(sh, []string{"sh",
/// "-c", script}, nil)` keeps the finding).
fn literal_payload(ctx: &AnalysisContext, tree: &Tree, sink: NodeIndex) -> bool {
    let Some(call) = sink_call(ctx, tree, sink) else {
        return false;
    };
    let Some(stmt) = statement(ctx, tree, sink) else {
        return false;
    };
    let code = ctx.source_bytes;
    let extra = ctx.analysis_rules.map(|r| r.extra_labels.as_slice());
    if !crate::labels::go_spawn_calls_all(stmt, code, extra, |c| {
        c.id() == call.id() || crate::labels::go_spawn_call_is_benign(c, code)
    }) {
        return false;
    }
    let args: Vec<Node> = call
        .child_by_field_name("arguments")
        .map(|list| {
            let mut cursor = list.walk();
            list.named_children(&mut cursor)
                .filter(|n| n.kind() != "comment")
                .collect()
        })
        .unwrap_or_default();
    sink_payload_uses_constant_with(ctx, sink, &|pos| {
        args.get(pos)
            .is_some_and(|a| crate::labels::go_composite_of_literals(*a))
    })
}

/// The call a sink node's label names: the call at the node's
/// classification span whose callee reads like the node's.
fn sink_call<'t>(ctx: &AnalysisContext, tree: &'t Tree, sink: NodeIndex) -> Option<Node<'t>> {
    let info = &ctx.cfg[sink];
    let callee = info.call.callee.as_deref()?;
    let (start, end) = info.classification_span();
    if start >= end || end > ctx.source_bytes.len() {
        return None;
    }
    let mut stack = vec![tree.root_node().descendant_for_byte_range(start, end)?];
    while let Some(node) = stack.pop() {
        if node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .and_then(|f| f.utf8_text(ctx.source_bytes).ok())
                == Some(callee)
        {
            return Some(node);
        }
        if node.kind() != "func_literal" {
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
    }
    None
}

/// The syntax node a sink node's statement spans.
fn statement<'t>(ctx: &AnalysisContext, tree: &'t Tree, sink: NodeIndex) -> Option<Node<'t>> {
    let (start, end) = ctx.cfg[sink].ast.span;
    if start >= end || end > ctx.source_bytes.len() {
        return None;
    }
    tree.root_node().descendant_for_byte_range(start, end)
}

/// Whether the sink statement spawns the running program's own executable
/// with its own arguments, as a graceful restart does (`self, _ :=
/// os.Executable(); syscall.Exec(self, os.Args, env)`).  The program must
/// hold the path `os.Executable()` returns on every SSA definition that
/// reaches the call, possibly through `exec.LookPath`, `filepath.Abs`,
/// `filepath.EvalSymlinks` or `filepath.Clean`, and every argv entry must be
/// `os.Args`, a slice or element of it, or a literal (see
/// `crate::labels::go_spawn_reexecs_self`).  Each variable followed must have
/// no assignment the SSA form misses (`crate::labels::go_local_writes_visible`).
/// Any other spawn in the statement must be one that cannot run a command.
fn reexecs_self(ctx: &AnalysisContext, tree: &Tree, sink: NodeIndex) -> bool {
    let info = &ctx.cfg[sink];
    let sink_caps = info
        .taint
        .labels
        .iter()
        .fold(Cap::empty(), |acc, l| match l {
            DataLabel::Sink(c) => acc | *c,
            _ => acc,
        });
    if sink_caps != Cap::SHELL_ESCAPE {
        return false;
    }
    let Some(facts) = ctx.body_const_facts else {
        return false;
    };
    let Some(inst) = facts
        .ssa
        .cfg_node_map
        .get(&sink)
        .and_then(|v| find_inst(&facts.ssa, *v))
    else {
        return false;
    };
    let Some(stmt) = statement(ctx, tree, sink) else {
        return false;
    };
    let code = ctx.source_bytes;
    let cx = Bindings {
        cfg: ctx.cfg,
        ssa: &facts.ssa,
        root: tree.root_node(),
        code,
        binding: crate::labels::go_binding_is_own_executable,
    };
    let operands = operands(inst);
    let extra = ctx.analysis_rules.map(|r| r.extra_labels.as_slice());
    let mut reexec = false;
    crate::labels::go_spawn_calls_all(stmt, code, extra, |call| {
        if crate::labels::go_spawn_call_is_benign(call, code) {
            return true;
        }
        let own = crate::labels::go_spawn_reexecs_self(call, code, &mut |ident| {
            cx.ident_holds(&operands, ident, &mut HashSet::new(), 0)
        });
        reexec |= own;
        own
    }) && reexec
}
