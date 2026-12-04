//! What a Go variable holds, read from its SSA definitions and the syntax of
//! each defining statement.  SSA picks the definitions that reach a read
//! (after constant branches are folded); the syntax tree says what each one
//! assigns.  A variable followed must have no write the SSA form misses
//! (`crate::labels::go_local_writes_visible`).

use super::guards::{find_inst, node_introduces_untrusted_data};
use crate::cfg::{BodyCfg, Cfg, CondArith, StmtKind};
use crate::ssa::ir::Terminator;
use crate::ssa::{SsaBody, SsaInst, SsaOp, SsaValue};
use petgraph::graph::NodeIndex;
use std::collections::HashSet;
use tree_sitter::Node;

/// Reads what a Go statement binds a name to, resolving the identifiers it
/// reads through `resolve`, as `crate::labels::go_binding_is_own_executable`
/// does.
pub(crate) type BindingCheck = fn(Node, &str, &[u8], &mut dyn FnMut(Node) -> bool) -> bool;

/// SSA values an instruction reads: call arguments and receiver, or the
/// operands of an assignment.
pub(crate) fn operands(inst: &SsaInst) -> Vec<SsaValue> {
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

/// Decides whether a Go identifier holds a value `binding` accepts on every
/// SSA definition that reaches it.
pub(crate) struct Bindings<'a, 't> {
    pub cfg: &'a Cfg,
    pub ssa: &'a SsaBody,
    pub root: Node<'t>,
    pub code: &'a [u8],
    pub binding: BindingCheck,
}

impl<'t> Bindings<'_, 't> {
    /// Whether every value among `operands` that holds the name `ident`
    /// reads is accepted.  `false` when none holds that name, or when the
    /// variable can change where its SSA definitions do not show.
    pub(crate) fn ident_holds(
        &self,
        operands: &[SsaValue],
        ident: Node,
        visited: &mut HashSet<SsaValue>,
        depth: usize,
    ) -> bool {
        let Ok(name) = ident.utf8_text(self.code) else {
            return false;
        };
        if !crate::labels::go_local_writes_visible(ident, self.code) {
            return false;
        }
        let held: Vec<SsaValue> = operands
            .iter()
            .copied()
            .filter(|v| {
                self.ssa
                    .value_defs
                    .get(v.0 as usize)
                    .and_then(|d| d.var_name.as_deref())
                    == Some(name)
            })
            .collect();
        !held.is_empty()
            && held
                .into_iter()
                .all(|v| self.value_holds(v, visited, depth))
    }

    fn value_holds(&self, v: SsaValue, visited: &mut HashSet<SsaValue>, depth: usize) -> bool {
        if depth > 8 {
            return false;
        }
        if !visited.insert(v) {
            return true;
        }
        let Some(inst) = find_inst(self.ssa, v) else {
            return false;
        };
        match &inst.op {
            SsaOp::Phi(ops) => ops
                .iter()
                .all(|(_, o)| self.value_holds(*o, visited, depth + 1)),
            SsaOp::Call { .. } | SsaOp::Assign(_) | SsaOp::Const(_) => {
                let Some(name) = inst.var_name.as_deref() else {
                    return false;
                };
                let Some(info) = self.cfg.node_weight(inst.cfg_node) else {
                    return false;
                };
                if node_introduces_untrusted_data(info) {
                    return false;
                }
                let Some(stmt) = self.binding_statement(info.ast.span) else {
                    return false;
                };
                let operands = operands(inst);
                (self.binding)(stmt, name, self.code, &mut |ident| {
                    self.ident_holds(&operands, ident, visited, depth + 1)
                })
            }
            _ => false,
        }
    }

    /// The `:=`, `=` or `var` statement a definition node spans, not looking
    /// into nested blocks or function literals.  `None` unless there is
    /// exactly one, so a node spanning two assignments is not read as either.
    fn binding_statement(&self, (start, end): (usize, usize)) -> Option<Node<'t>> {
        if start >= end || end > self.code.len() {
            return None;
        }
        let mut found = None;
        let mut stack = vec![self.root.descendant_for_byte_range(start, end)?];
        while let Some(node) = stack.pop() {
            match node.kind() {
                "short_var_declaration" | "assignment_statement" | "var_declaration" => {
                    if found.replace(node).is_some() {
                        return None;
                    }
                }
                "func_literal" | "block" => {}
                _ => {
                    let mut cursor = node.walk();
                    stack.extend(node.named_children(&mut cursor));
                }
            }
        }
        found
    }
}

/// SSA of `body` with constant branches folded and no copy propagation or
/// dead code removal, so the value an identifier reads still carries that
/// identifier's name.  After copy propagation `alias := cmd` would hand
/// `cmd`'s value to every read of `alias`, and a name lookup could pick the
/// value of another variable.
pub(crate) fn lower_unpropagated(body: &BodyCfg) -> Option<SsaBody> {
    let mut ssa = crate::ssa::lower_to_ssa_with_params(
        &body.graph,
        body.entry,
        body.meta.name.as_deref(),
        body.meta.parent_body_id.is_none(),
        &body.meta.params,
    )
    .ok()?;
    let cp = crate::ssa::const_prop::const_propagate(&ssa);
    crate::ssa::const_prop::apply_const_prop(&mut ssa, &cp);
    crate::ssa::const_prop::fold_constant_branches(&mut ssa, &body.graph, &cp.values);
    Some(ssa)
}

/// Whether each of the Go expressions `exprs`, read at the CFG node `node`,
/// can only be a string spelled by literals in the code
/// (`crate::labels::go_expr_is_literal_string`): every identifier it reads
/// holds such a string on each SSA definition reaching the node.  `ssa` must
/// come from [`lower_unpropagated`]: the identifiers are matched by name to
/// the values the node's instructions read, so one SSA lowering dropped
/// fails.  A body where a branch was folded on a variable's value fails as
/// well: the fold trusts that value, and nothing here proves it.
pub(crate) fn literal_strings_at(
    cfg: &Cfg,
    ssa: &SsaBody,
    node: NodeIndex,
    root: Node,
    code: &[u8],
    exprs: &[Node],
) -> bool {
    if exprs.is_empty() || !branches_folded_on_literals_only(cfg, ssa) {
        return false;
    }
    let operands: Vec<SsaValue> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .filter(|inst| inst.cfg_node == node)
        .flat_map(|inst| inst.uses_iter())
        .collect();
    let walk = Bindings {
        cfg,
        ssa,
        root,
        code,
        binding: crate::labels::go_binding_is_literal_string,
    };
    exprs.iter().all(|e| {
        crate::labels::go_expr_is_literal_string(*e, &mut |ident| {
            walk.ident_holds(&operands, ident, &mut HashSet::new(), 0)
        })
    })
}

/// True unless some branch of the body lost an edge to constant folding on
/// anything but literal arithmetic (`if 7*42 > 200`).  A condition on a
/// variable (`if n > 50`) folds on the value SSA gives it, which a write
/// the SSA form misses can change.
pub(crate) fn branches_folded_on_literals_only(cfg: &Cfg, ssa: &SsaBody) -> bool {
    fn reads_variable(a: &CondArith) -> bool {
        match a {
            CondArith::Lit(_) => false,
            CondArith::Var(_) => true,
            CondArith::Neg(inner) => reads_variable(inner),
            CondArith::Bin(_, l, r) => reads_variable(l) || reads_variable(r),
        }
    }
    cfg.node_indices().all(|n| {
        let info = &cfg[n];
        if !matches!(info.kind, StmtKind::If | StmtKind::Loop) {
            return true;
        }
        let Some(block) = ssa
            .cfg_node_map
            .get(&n)
            .and_then(|v| ssa.value_defs.get(v.0 as usize))
            .and_then(|d| ssa.blocks.get(d.block.0 as usize))
        else {
            return true;
        };
        matches!(
            block.terminator,
            Terminator::Branch { .. } | Terminator::Switch { .. }
        ) || info.cond_arith.as_ref().is_some_and(|a| !reads_variable(a))
    })
}
