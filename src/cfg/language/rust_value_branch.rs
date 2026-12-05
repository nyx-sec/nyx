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
use crate::cfg::{Cfg, LiteralArmValue, NodeIndex, text_of};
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
    immutable_local: bool,
    /// The type a `let` declares (`let id: u64 = match ..`), which every
    /// arm value has.
    decl_type: Option<crate::ssa::type_facts::TypeKind>,
    /// An immutable `let` whose value cannot begin with `-` (see
    /// `cfg::rust_spawn::let_binding_facts`), so no arm value can.
    dash_free: bool,
    /// For such a `let` of a `match`, the spans of the arm patterns whose
    /// `Ok(x)` / `Some(x)` binding is the arm's value.
    dash_free_patterns: Vec<(usize, usize)>,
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
    let name = text_of(target, code)?;
    let (decl_type, dash_free) = if ast.fkind() == "let_declaration" {
        (
            crate::cfg::expressions::assignments::extract_decl_type(ast, "rust", code),
            crate::cfg::rust_spawn::let_binding_facts(ast, code, Some(&name)).0,
        )
    } else {
        (None, false)
    };
    let dash_free_patterns = if dash_free && value.fkind() == "match_expression" {
        crate::cfg::rust_spawn::binding_arm_patterns(value, code)
    } else {
        Vec::new()
    };
    Some(ValueBranch {
        name,
        expr: value,
        tails,
        immutable_local: ast.fkind() == "let_declaration"
            && !ast
                .children(&mut ast.walk())
                .any(|n| n.fkind() == "mutable_specifier"),
        decl_type,
        dash_free,
        dash_free_patterns,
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
                        || arm
                            .child_by_field_name("pattern")
                            .is_none_or(|p| p.child_by_field_name("condition").is_some())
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
/// tail also records its text, so SSA lowers it to that constant.  The
/// node also takes the facts the `let` states about the whole value: its
/// declared type and whether it can begin with `-`.  When it cannot, neither
/// can the `Ok(x)` / `Some(x)` binding an arm yields, which the node for the
/// arm's pattern defines (`let p = match path.canonicalize() { Ok(p) => p,
/// .. }` reads that `p` too).
pub(in crate::cfg) fn define_value_arm_tails(
    g: &mut Cfg,
    first_arm_node: usize,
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
        if value.immutable_local {
            info.literal_arm_value = literal_arm_value(*tail, code);
        }
        if info.decl_type.is_none() {
            info.decl_type = value.decl_type.clone();
        }
        info.call.rust_dash_free_binding = value.dash_free;
        if info.taint.uses.is_empty() && is_syntactic_literal(*tail, code) {
            info.taint.const_text = text_of(*tail, code);
        }
    }
    if value.dash_free_patterns.is_empty() {
        return;
    }
    for idx in first_arm_node..g.node_count() {
        let info = &mut g[NodeIndex::new(idx)];
        if info.taint.defines.is_some()
            && info.taint.extra_defines.is_empty()
            && !info.value_arm
            && value.dash_free_patterns.contains(&info.ast.span)
        {
            info.call.rust_dash_free_binding = true;
        }
    }
}

/// Read only a direct arm result. A statement between the test and the read
/// can rebind the local or mutate it through a borrow or a closure.
fn literal_arm_value(tail: Node, code: &[u8]) -> Option<LiteralArmValue> {
    let mut value = tail;
    while let Some(parent) = value.parent() {
        if parent.fkind() == "block" {
            let mut cursor = parent.walk();
            let mut expressions = parent.named_children(&mut cursor).filter(|n| !n.is_extra());
            if expressions.next() != Some(value) || expressions.next().is_some() {
                return None;
            }
            value = parent;
        } else {
            break;
        }
    }
    let arm = value.parent()?;
    if arm.fkind() != "match_arm" || arm.child_by_field_name("value")? != value {
        return None;
    }
    // Constructing the fallback from a literal identifier preserves its
    // exact value on the standard String type.
    if tail.fkind() == "call_expression"
        && tail
            .child_by_field_name("function")
            .and_then(|n| n.utf8_text(code).ok())
            == Some("String::from")
        && crate::cfg::rust_std_names::match_methods_available()
        && let Some(args) = tail.child_by_field_name("arguments")
        && args.named_child_count() == 1
        && let Some(arg) = args.named_child(0)
        && arg.fkind() == "string_literal"
        && literal_pattern(arg, code) == Some(true)
    {
        return Some(LiteralArmValue::Scalar);
    }
    let pattern = arm.child_by_field_name("pattern")?;
    let strings = literal_pattern(pattern, code)?;
    let scrutinee = arm.parent()?.parent()?.child_by_field_name("value")?;
    let (subject, via_method) = matched_local(scrutinee, code, strings)?;
    let (output, projected_output) = matched_local(tail, code, strings)?;
    if subject != output {
        return None;
    }
    if (via_method || projected_output) && !crate::cfg::rust_std_names::match_methods_available() {
        return None;
    }
    Some(if via_method {
        LiteralArmValue::StringReceiver
    } else {
        LiteralArmValue::Scalar
    })
}

/// Return whether this finite set contains strings (otherwise, integers).
fn literal_pattern(pattern: Node, code: &[u8]) -> Option<bool> {
    // Use all children: the wildcard is anonymous in tree-sitter Rust.
    let mut stack = vec![pattern];
    let mut strings = None;
    while let Some(node) = stack.pop() {
        if node.is_extra() {
            continue;
        }
        match node.fkind() {
            "match_pattern" | "or_pattern" | "negative_literal" => {
                let mut cursor = node.walk();
                stack.extend(node.children(&mut cursor));
            }
            "integer_literal" if strings != Some(true) => strings = Some(false),
            "string_literal" | "raw_string_literal" if strings != Some(false) => {
                // A selectable token containing punctuation could still change
                // the syntax at a sink. Escapes and byte strings stay unknown.
                let text = node.utf8_text(code).ok()?;
                if !text.starts_with(['"', 'r']) {
                    return None;
                }
                let (_, quoted) = text.split_once('"')?;
                let (token, _) = quoted.rsplit_once('"')?;
                if !token
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return None;
                }
                strings = Some(true);
            }
            "|" | "-" => {}
            _ => return None,
        }
    }
    strings
}

/// A bare local or a sequence of zero-argument value-preserving methods.
/// A method on the scrutinee also requires SSA evidence of a string receiver.
fn matched_local<'a>(mut value: Node, code: &'a [u8], strings: bool) -> Option<(&'a str, bool)> {
    let mut via_method = false;
    loop {
        match value.fkind() {
            "identifier" => return Some((value.utf8_text(code).ok()?, via_method)),
            "parenthesized_expression" => value = value.named_child(0)?,
            "call_expression" => {
                let args = value.child_by_field_name("arguments")?;
                if args.named_child_count() != 0 {
                    return None;
                }
                let function = value.child_by_field_name("function")?;
                let method = function
                    .child_by_field_name("field")?
                    .utf8_text(code)
                    .ok()?;
                // AsRef's target comes from the use context. The scrutinee
                // and an arm result can select different implementations.
                if !(matches!(method, "clone" | "to_string") || strings && method == "as_str") {
                    return None;
                }
                via_method = true;
                value = function.child_by_field_name("value")?;
            }
            _ => return None,
        }
    }
}

fn ends_with_semicolon(stmt: Node) -> bool {
    let mut cursor = stmt.walk();
    stmt.children(&mut cursor)
        .last()
        .is_some_and(|t| t.fkind() == ";")
}
