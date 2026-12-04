//! Rust `if` and `match` expressions whose value is bound:
//! `let x = if c { a } else { b };`, `let x = match s { p => a, _ => b };`
//! and the assignments `x = if ..;` and `x = match ..;`.
//!
//! The statement wrapper lowers the `if` or `match` as an ordinary branch, so
//! the arms get their own nodes, the condition stays control flow, a `match`
//! scrutinee with a call is a call node of its own and each arm's pattern
//! bindings are defined from the scrutinee.  Nothing defined the bound name,
//! though: it reached later uses as a free name, and a value carried by an
//! arm's tail expression was lost.  [`value_branch_binding`] finds the
//! binding and the tail expressions that produce the value, and
//! [`define_value_arm_tails`] makes the node built for each tail define the
//! name, so SSA joins the arm values with a phi like a two-armed assignment.

use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::literals::is_syntactic_literal;
use crate::cfg::{Cfg, NodeIndex, text_of};
use crate::labels::Kind;
use tree_sitter::Node;

/// Most `match` arms one bound value may have, nested matches included.  Each
/// arm becomes one more dispatch test, and SSA renaming recurses once per
/// test the arms are chained by; past this many the whole `match` stays one
/// node, as it was before value matches were split.
const MAX_VALUE_MATCH_ARMS: usize = 64;

/// A Rust `if` or `match` expression bound to a plain local, with the tail
/// expressions that give it its value.
pub(in crate::cfg) struct ValueBranch<'a> {
    pub(in crate::cfg) name: String,
    pub(in crate::cfg) expr: Node<'a>,
    tails: Vec<Node<'a>>,
}

/// Match `let <ident> = if ..` or `let <ident> = match ..` (optionally `mut`
/// or typed) and the statements `<ident> = if ..;` and `<ident> = match ..;`.
/// Returns `None` for any other shape, or when an arm ends in an expression
/// that does not lower to a single node of its own span (a loop, a closure,
/// a struct literal, a labeled block), or when a `match` arm has a guard:
/// those keep the old lowering.
pub(in crate::cfg) fn value_branch_binding<'a>(
    ast: Node<'a>,
    code: &[u8],
) -> Option<ValueBranch<'a>> {
    let (target, value) = match ast.fkind() {
        "let_declaration" => {
            if ast.child_by_field_name("alternative").is_some() {
                return None;
            }
            (
                ast.child_by_field_name("pattern")?,
                ast.child_by_field_name("value")?,
            )
        }
        "expression_statement" => {
            let assign = ast.named_child(0)?;
            if assign.fkind() != "assignment_expression" {
                return None;
            }
            (
                assign.child_by_field_name("left")?,
                assign.child_by_field_name("right")?,
            )
        }
        _ => return None,
    };
    if target.fkind() != "identifier"
        || !matches!(value.fkind(), "if_expression" | "match_expression")
    {
        return None;
    }
    let mut tails = Vec::new();
    let mut arm_budget = MAX_VALUE_MATCH_ARMS;
    if !collect_value_tails(value, &mut tails, &mut arm_budget) {
        return None;
    }
    Some(ValueBranch {
        name: text_of(target, code)?,
        expr: value,
        tails,
    })
}

/// The tail expressions that give the value of `expr`, an `if`, `match` or
/// block, or `None` when one of them does not lower to a single node of its
/// own span.
pub(in crate::cfg) fn value_tails(expr: Node<'_>) -> Option<Vec<Node<'_>>> {
    let mut tails = Vec::new();
    let mut arm_budget = MAX_VALUE_MATCH_ARMS;
    collect_value_tails(expr, &mut tails, &mut arm_budget).then_some(tails)
}

/// Collect the expressions whose value an `if`, `match` or block yields.
/// Returns false when one of them is a construct the branch lowering does
/// not build as one node spanning exactly that expression.
fn collect_value_tails<'a>(
    expr: Node<'a>,
    out: &mut Vec<Node<'a>>,
    arm_budget: &mut usize,
) -> bool {
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        match expr.fkind() {
            "if_expression" => {
                let Some(then) = expr.child_by_field_name("consequence") else {
                    return false;
                };
                if let Some(alt) = expr.child_by_field_name("alternative") {
                    let Some(other) = alt.named_child(0) else {
                        return false;
                    };
                    pending.push(other);
                }
                pending.push(then);
            }
            "match_expression" => {
                let Some(body) = expr.child_by_field_name("body") else {
                    return false;
                };
                let start = pending.len();
                let mut cursor = body.walk();
                for arm in body
                    .named_children(&mut cursor)
                    .filter(|arm| !arm.is_extra())
                {
                    let Some(rest) = arm_budget.checked_sub(1) else {
                        return false;
                    };
                    *arm_budget = rest;
                    let Some(value) = arm.child_by_field_name("value") else {
                        return false;
                    };
                    if arm.fkind() != "match_arm"
                        || !arm
                            .child_by_field_name("pattern")
                            .is_some_and(|p| p.child_by_field_name("condition").is_none())
                    {
                        return false;
                    }
                    pending.push(value);
                }
                pending[start..].reverse();
            }
            "unsafe_block" => {
                let mut cursor = expr.walk();
                let Some(block) = expr
                    .named_children(&mut cursor)
                    .find(|c| c.fkind() == "block")
                else {
                    return false;
                };
                pending.push(block);
            }
            "block" => {
                let mut cursor = expr.walk();
                let mut last = None;
                for child in expr.named_children(&mut cursor).filter(|c| !c.is_extra()) {
                    // A labeled break can yield a value before the tail.
                    if child.fkind() == "label" {
                        return false;
                    }
                    last = Some(child);
                }
                let Some(stmt) = last else {
                    continue;
                };
                match stmt.fkind() {
                    "expression_statement" if !ends_with_semicolon(stmt) => {
                        let Some(inner) = stmt.named_child(0) else {
                            return false;
                        };
                        pending.push(inner);
                    }
                    "expression_statement" | "let_declaration" | "empty_statement" => {}
                    _ => pending.push(stmt),
                }
            }
            _ => match lookup_node("rust", expr) {
                Kind::Return | Kind::Break | Kind::Continue => {}
                Kind::CallFn
                | Kind::CallMethod
                | Kind::CallMacro
                | Kind::AwaitForward
                | Kind::Other => out.push(expr),
                _ => return false,
            },
        }
    }
    true
}

/// Make each exit node built for a tail of `value` define the bound name and
/// mark it as an arm value ([`crate::cfg::NodeInfo::value_arm`]).  A literal
/// tail also records its text, so SSA lowers it to that constant.
pub(in crate::cfg) fn define_value_arm_tails(
    g: &mut Cfg,
    exits: &[NodeIndex],
    value: &ValueBranch,
    code: &[u8],
) {
    for &idx in exits {
        let span = g[idx].ast.span;
        let Some(tail) = value
            .tails
            .iter()
            .find(|t| (t.start_byte(), t.end_byte()) == span)
        else {
            continue;
        };
        let info = &mut g[idx];
        if info.taint.defines.is_some() {
            continue;
        }
        info.taint.defines = Some(value.name.clone());
        info.value_arm = true;
        if info.taint.uses.is_empty() && is_syntactic_literal(*tail, code) {
            info.taint.const_text = text_of(*tail, code);
        }
    }
}

fn ends_with_semicolon(stmt: Node) -> bool {
    let mut cursor = stmt.walk();
    stmt.children(&mut cursor)
        .last()
        .is_some_and(|t| t.fkind() == ";")
}
