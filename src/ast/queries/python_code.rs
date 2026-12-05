//! Constant-argument proof for Python eval and exec pattern findings.

use super::literals::is_literal_or_named_scalar;
use crate::cfg::python_bindings::{PythonBindings, unparen};
use std::cell::Cell;
use std::collections::HashSet;
use tree_sitter::Node;

/// Suppress the syntactic finding when the source and any explicit evaluation
/// environment are provably fixed. Unresolved names and splats keep the alert.
pub(super) fn arguments_are_constant(call: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let Some(args) = call
        .child_by_field_name("arguments")
        .filter(|args| !args.has_error())
    else {
        return false;
    };
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let Some(source) = args.next() else {
        return false;
    };
    // Bound total work, including repeated reads of a shared assignment.
    let proof = ConstantProof {
        code,
        bindings,
        no_names: HashSet::new(),
        remaining: Cell::new(128),
    };
    proof.value_is_constant(source)
        && args.all(|arg| {
            let value = if arg.kind() == "keyword_argument" {
                arg.child_by_field_name("value")
            } else {
                Some(arg)
            };
            value.is_some_and(|value| proof.value_is_constant(value))
        })
}

struct ConstantProof<'code> {
    code: &'code [u8],
    bindings: &'code PythonBindings,
    no_names: HashSet<String>,
    remaining: Cell<u8>,
}

impl ConstantProof<'_> {
    fn take_step(&self) -> Option<()> {
        self.remaining.set(self.remaining.get().checked_sub(1)?);
        Some(())
    }

    fn value_is_constant(&self, expr: Node) -> bool {
        if self.take_step().is_none() {
            return false;
        }
        let expr = unparen(expr);
        let recurse = |node| self.value_is_constant(node);
        match expr.kind() {
            "identifier" => self
                .bindings
                .constant_candidate(expr, self.code)
                .is_some_and(recurse),
            "subscript" => {
                crate::cfg::python_constant_collection_read(expr, self.code, self.bindings)
            }
            "conditional_expression" => {
                let mut cursor = expr.walk();
                let mut children = expr
                    .named_children(&mut cursor)
                    .filter(|node| !node.is_extra());
                let (Some(yes), Some(condition), Some(no)) =
                    (children.next(), children.next(), children.next())
                else {
                    return false;
                };
                self.condition(condition)
                    .is_some_and(|test| recurse(if test { yes } else { no }))
            }
            "binary_operator" | "concatenated_string" => {
                let mut cursor = expr.walk();
                expr.named_children(&mut cursor)
                    .filter(|child| !child.is_extra())
                    .all(recurse)
            }
            "unary_operator" => expr.child_by_field_name("argument").is_some_and(recurse),
            "string" => {
                let mut cursor = expr.walk();
                expr.named_children(&mut cursor)
                    .filter(|child| child.kind() == "interpolation")
                    .all(|interpolation| {
                        interpolation
                            .child_by_field_name("expression")
                            .is_some_and(recurse)
                            && !interpolation
                                .child_by_field_name("format_specifier")
                                .is_some_and(|specifier| specifier.named_child_count() > 0)
                    })
            }
            _ => is_literal_or_named_scalar(expr, self.code, &self.no_names),
        }
    }

    fn condition(&self, expr: Node) -> Option<bool> {
        self.take_step()?;
        let expr = unparen(expr);
        match expr.kind() {
            "true" => Some(true),
            "false" | "none" => Some(false),
            "identifier" => self.condition(self.bindings.constant_candidate(expr, self.code)?),
            "comparison_operator" => {
                let mut cursor = expr.walk();
                let mut operands = expr
                    .named_children(&mut cursor)
                    .filter(|child| !child.is_extra());
                let left = self.integer(operands.next()?)?;
                let right = self.integer(operands.next()?)?;
                if operands.next().is_some() {
                    return None;
                }
                match expr.child_by_field_name("operators")?.kind() {
                    "==" => Some(left == right),
                    "!=" => Some(left != right),
                    "<" => Some(left < right),
                    "<=" => Some(left <= right),
                    ">" => Some(left > right),
                    ">=" => Some(left >= right),
                    _ => None,
                }
            }
            _ => self.integer(expr).map(|value| value != 0),
        }
    }

    fn integer(&self, expr: Node) -> Option<i64> {
        self.take_step()?;
        let expr = unparen(expr);
        match expr.kind() {
            "integer" => expr.utf8_text(self.code).ok()?.parse().ok(),
            "identifier" => self.integer(self.bindings.constant_candidate(expr, self.code)?),
            "unary_operator" if expr.child_by_field_name("operator")?.kind() == "-" => self
                .integer(expr.child_by_field_name("argument")?)?
                .checked_neg(),
            "binary_operator" => {
                let lhs = self.integer(expr.child_by_field_name("left")?)?;
                let rhs = self.integer(expr.child_by_field_name("right")?)?;
                match expr.child_by_field_name("operator")?.kind() {
                    "+" => lhs.checked_add(rhs),
                    "-" => lhs.checked_sub(rhs),
                    "*" => lhs.checked_mul(rhs),
                    // Python division and modulo differ from Rust's integer operations.
                    _ => None,
                }
            }
            _ => None,
        }
    }
}
