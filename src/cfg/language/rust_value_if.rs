//! Rust `if` expressions whose value is bound: `let x = if c { a } else { b };`
//! and `x = if c { a } else { b };`.
//!
//! The statement wrapper lowers the `if` as an ordinary branch, so the arms
//! get their own nodes and the condition stays control flow.  Nothing defined
//! the bound name, though: it reached later uses as a free name, and a value
//! carried by an arm's tail expression was lost.  [`value_if_binding`] finds
//! the binding and the tail expressions that produce the value, and
//! [`define_value_if_tails`] makes the node built for each tail define the
//! name, so SSA joins the arm values with a phi like a two-armed assignment.

use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::literals::is_syntactic_literal;
use crate::cfg::{Cfg, NodeIndex, text_of};
use crate::labels::Kind;
use tree_sitter::Node;

/// A Rust `if` expression bound to a plain local, with the tail expressions
/// that give it its value.
pub(in crate::cfg) struct ValueIf<'a> {
    pub(in crate::cfg) name: String,
    pub(in crate::cfg) if_expr: Node<'a>,
    tails: Vec<Node<'a>>,
}

/// Match `let <ident> = if ..` (optionally `mut` or typed) and the statement
/// `<ident> = if ..;`.  Returns `None` for any other shape, or when an arm
/// ends in an expression that does not lower to a single node of its own
/// span (a `match`, a loop, a closure, a struct literal, a labeled block):
/// those keep the plain branch lowering.
pub(in crate::cfg) fn value_if_binding<'a>(ast: Node<'a>, code: &[u8]) -> Option<ValueIf<'a>> {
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
    if target.fkind() != "identifier" || value.fkind() != "if_expression" {
        return None;
    }
    let mut tails = Vec::new();
    if !collect_value_tails(value, &mut tails) {
        return None;
    }
    Some(ValueIf {
        name: text_of(target, code)?,
        if_expr: value,
        tails,
    })
}

/// Collect the expressions whose value an `if` or block yields.  Returns
/// false when one of them is a construct the branch lowering does not build
/// as one node spanning exactly that expression.
fn collect_value_tails<'a>(expr: Node<'a>, out: &mut Vec<Node<'a>>) -> bool {
    match expr.fkind() {
        "if_expression" => {
            let Some(then) = expr.child_by_field_name("consequence") else {
                return false;
            };
            if !collect_value_tails(then, out) {
                return false;
            }
            match expr.child_by_field_name("alternative") {
                // `else { .. }` or `else if ..`.
                Some(alt) => alt
                    .named_child(0)
                    .is_some_and(|inner| collect_value_tails(inner, out)),
                // No `else`: the value is `()`.
                None => true,
            }
        }
        "unsafe_block" => {
            let mut cursor = expr.walk();
            let block = expr
                .named_children(&mut cursor)
                .find(|c| c.fkind() == "block");
            block.is_some_and(|b| collect_value_tails(b, out))
        }
        "block" => {
            let mut cursor = expr.walk();
            // A labeled block also yields the value of any `break 'label v`
            // inside it, which no tail expression stands for.
            if expr
                .named_children(&mut cursor)
                .any(|c| c.fkind() == "label")
            {
                return false;
            }
            let last = expr
                .named_children(&mut cursor)
                .filter(|c| !c.is_extra())
                .last();
            match last {
                None => true,
                // A trailing `if`, `match` or block is wrapped in a statement
                // node even without a `;`, and still gives the block's value.
                Some(stmt)
                    if stmt.fkind() == "expression_statement" && !ends_with_semicolon(stmt) =>
                {
                    stmt.named_child(0)
                        .is_some_and(|inner| collect_value_tails(inner, out))
                }
                // A block ending in a statement yields `()`.
                Some(stmt)
                    if matches!(
                        stmt.fkind(),
                        "expression_statement" | "let_declaration" | "empty_statement"
                    ) =>
                {
                    true
                }
                Some(tail) => collect_value_tails(tail, out),
            }
        }
        _ => match lookup_node("rust", expr) {
            // Leaves the arm: no value reaches the binding on that path.
            Kind::Return | Kind::Break | Kind::Continue => true,
            // One node spanning the expression (a diverging call ends the
            // path itself).
            Kind::CallFn
            | Kind::CallMethod
            | Kind::CallMacro
            | Kind::AwaitForward
            | Kind::Other => {
                out.push(expr);
                true
            }
            _ => false,
        },
    }
}

/// Make each exit node built for a tail of `value` define the bound name and
/// mark it as an arm value ([`crate::cfg::NodeInfo::value_arm`]).  A literal
/// tail also records its text, so SSA lowers it to that constant.
pub(in crate::cfg) fn define_value_if_tails(
    g: &mut Cfg,
    exits: &[NodeIndex],
    value: &ValueIf,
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
