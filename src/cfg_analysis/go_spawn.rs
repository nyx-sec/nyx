//! Go process spawns that `cfg-unguarded-sink` reports although no command
//! chosen by caller data can run.  The proofs read the shape of the call's
//! arguments, so they run on the finding with the file's syntax tree, like
//! [`super::java_sql`].

use super::guards::{
    find_inst, node_introduces_untrusted_data, sink_payload_uses_constant_with, taint_confirms_sink,
};
use super::{AnalysisContext, BodyConstFacts, CfgFinding};
use crate::labels::{Cap, DataLabel};
use crate::ssa::{SsaInst, SsaOp, SsaValue};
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
    let cx = OwnExecutable {
        ctx,
        facts,
        root: tree.root_node(),
    };
    let operands = operands(inst);
    let code = ctx.source_bytes;
    let extra = ctx.analysis_rules.map(|r| r.extra_labels.as_slice());
    let mut reexec = false;
    crate::labels::go_spawn_calls_all(stmt, code, extra, |call| {
        if crate::labels::go_spawn_call_is_benign(call, code) {
            return true;
        }
        let own = crate::labels::go_spawn_reexecs_self(call, code, &mut |ident| {
            cx.names_own_executable(&operands, ident, &mut HashSet::new(), 0)
        });
        reexec |= own;
        own
    }) && reexec
}

/// SSA values an instruction reads: call arguments and receiver, or the
/// operands of an assignment.
fn operands(inst: &SsaInst) -> Vec<SsaValue> {
    match &inst.op {
        SsaOp::Call { args, receiver, .. } => args
            .iter()
            .flatten()
            .copied()
            .chain(receiver.iter().copied())
            .collect(),
        SsaOp::Assign(vals) => vals.to_vec(),
        _ => Vec::new(),
    }
}

/// Decides whether a Go identifier holds the running program's own
/// executable by following its SSA definitions and reading each one's
/// statement with `crate::labels::go_binding_is_own_executable`.
struct OwnExecutable<'a, 't> {
    ctx: &'a AnalysisContext<'a>,
    facts: &'a BodyConstFacts,
    root: Node<'t>,
}

impl<'t> OwnExecutable<'_, 't> {
    /// Whether every value among `operands` that holds the name `ident`
    /// reads holds the executable.  `false` when none holds that name, or
    /// when the variable can change where its SSA definitions do not show.
    fn names_own_executable(
        &self,
        operands: &[SsaValue],
        ident: Node,
        visited: &mut HashSet<SsaValue>,
        depth: usize,
    ) -> bool {
        let Ok(name) = ident.utf8_text(self.ctx.source_bytes) else {
            return false;
        };
        if !crate::labels::go_local_writes_visible(ident, self.ctx.source_bytes) {
            return false;
        }
        let held: Vec<SsaValue> = operands
            .iter()
            .copied()
            .filter(|v| {
                self.facts
                    .ssa
                    .value_defs
                    .get(v.0 as usize)
                    .and_then(|d| d.var_name.as_deref())
                    == Some(name)
            })
            .collect();
        !held.is_empty()
            && held
                .into_iter()
                .all(|v| self.value_is_own_executable(v, visited, depth))
    }

    fn value_is_own_executable(
        &self,
        v: SsaValue,
        visited: &mut HashSet<SsaValue>,
        depth: usize,
    ) -> bool {
        if depth > 8 {
            return false;
        }
        if !visited.insert(v) {
            return true;
        }
        let Some(inst) = find_inst(&self.facts.ssa, v) else {
            return false;
        };
        match &inst.op {
            SsaOp::Phi(ops) => ops
                .iter()
                .all(|(_, o)| self.value_is_own_executable(*o, visited, depth + 1)),
            SsaOp::Call { .. } | SsaOp::Assign(_) => {
                let Some(name) = inst.var_name.as_deref() else {
                    return false;
                };
                let Some(info) = self.ctx.cfg.node_weight(inst.cfg_node) else {
                    return false;
                };
                if node_introduces_untrusted_data(info) {
                    return false;
                }
                let Some(stmt) = self.binding_statement(info.ast.span) else {
                    return false;
                };
                let operands = operands(inst);
                crate::labels::go_binding_is_own_executable(
                    stmt,
                    name,
                    self.ctx.source_bytes,
                    &mut |ident| self.names_own_executable(&operands, ident, visited, depth + 1),
                )
            }
            _ => false,
        }
    }

    /// The `:=`, `=` or `var` statement a definition node spans, not looking
    /// into nested blocks or function literals.
    fn binding_statement(&self, (start, end): (usize, usize)) -> Option<Node<'t>> {
        if start >= end || end > self.ctx.source_bytes.len() {
            return None;
        }
        let mut stack = vec![self.root.descendant_for_byte_range(start, end)?];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "short_var_declaration" | "assignment_statement" | "var_declaration" => {
                    return Some(node);
                }
                "func_literal" | "block" => {}
                _ => {
                    let mut cursor = node.walk();
                    stack.extend(node.named_children(&mut cursor));
                }
            }
        }
        None
    }
}
