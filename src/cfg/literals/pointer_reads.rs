//! C / C++ pointer reads of one CFG node, for the use-after-free check of the
//! resource pass.

use super::argument_shapes::{is_c_unevaluated_operand, peel_c_value_wrappers};
use super::call_nodes::call_ident_of;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use crate::cfg::{BodyCfg, PointerReads};
use std::collections::HashSet;
use tree_sitter::Node;

/// Deeper expressions are left unread rather than risking the stack.
const MAX_DEPTH: usize = 128;

/// Whether an expression is evaluated for its value or only names storage
/// whose address `&` takes (`&p->f`, `&p[i]`, `&s.f` read nothing).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Value,
    Address,
}

/// The pointer reads of the node expression `scope`; `None` when there are
/// none.  `is_return` marks the `return` statement of a Return node.
pub(in crate::cfg) fn extract_c_pointer_reads(
    scope: Node,
    is_return: bool,
    lang: &str,
    code: &[u8],
) -> Option<Box<PointerReads>> {
    let mut out = PointerReads::default();
    walk(scope, Ctx::Value, lang, code, 0, &mut out);
    if is_return && scope.fkind() == "return_statement" {
        let mut cursor = scope.walk();
        out.returned = scope
            .named_children(&mut cursor)
            .find(|c| !c.is_extra())
            .and_then(|value| plain_name(peel_c_value_wrappers(value), code));
    }
    let empty = out.deref.is_empty()
        && out.passed.is_empty()
        && out.addressed.is_empty()
        && out.returned.is_none();
    (!empty).then(|| Box::new(out))
}

fn walk(n: Node, ctx: Ctx, lang: &str, code: &[u8], depth: usize, out: &mut PointerReads) {
    // A lambda body or a nested block runs elsewhere, not as part of this
    // node; an unevaluated operand never runs.
    if depth > MAX_DEPTH
        || matches!(
            n.fkind(),
            "lambda_expression" | "compound_statement" | "ERROR"
        )
        || is_c_unevaluated_operand(n, code)
    {
        return;
    }
    let depth = depth + 1;
    match n.fkind() {
        "pointer_expression" => {
            let Some(arg) = n.child_by_field_name("argument") else {
                return;
            };
            if n.child_by_field_name("operator").map(|o| o.fkind()) == Some("&") {
                if let Some(name) = plain_name(peel_parens(arg), code) {
                    push(&mut out.addressed, name);
                }
                walk(arg, Ctx::Address, lang, code, depth, out);
            } else {
                if ctx == Ctx::Value
                    && let Some(name) = pointer_base(arg, code)
                {
                    push(&mut out.deref, name);
                }
                walk(arg, Ctx::Value, lang, code, depth, out);
            }
        }
        "field_expression" => {
            let Some(arg) = n.child_by_field_name("argument") else {
                return;
            };
            if n.child_by_field_name("operator").map(|o| o.fkind()) == Some("->") {
                if ctx == Ctx::Value
                    && let Some(name) = pointer_base(arg, code)
                {
                    push(&mut out.deref, name);
                }
                walk(arg, Ctx::Value, lang, code, depth, out);
            } else {
                walk(arg, ctx, lang, code, depth, out);
            }
        }
        "subscript_expression" => {
            let arg = n.child_by_field_name("argument");
            if let Some(arg) = arg {
                if ctx == Ctx::Value
                    && let Some(name) = pointer_base(arg, code)
                {
                    push(&mut out.deref, name);
                }
                walk(arg, ctx, lang, code, depth, out);
            }
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                if Some(child) != arg {
                    walk(child, Ctx::Value, lang, code, depth, out);
                }
            }
        }
        "parenthesized_expression" => {
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                walk(child, ctx, lang, code, depth, out);
            }
        }
        "cast_expression" => {
            if let Some(value) = n.child_by_field_name("value") {
                walk(value, ctx, lang, code, depth, out);
            }
        }
        kind => {
            if matches!(kind, "call_expression" | "delete_expression") {
                record_passed(n, lang, code, out);
            }
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                walk(child, Ctx::Value, lang, code, depth, out);
            }
        }
    }
}

/// The pointers a call (or C++ `delete`) receives into a named block.
fn record_passed(call: Node, lang: &str, code: &[u8], out: &mut PointerReads) {
    let Some(callee) = call_ident_of(call, lang, code) else {
        return;
    };
    let mut cursor = call.walk();
    let args: Vec<Node> = if call.fkind() == "delete_expression" {
        call.named_children(&mut cursor)
            .filter(|c| !c.is_extra())
            .collect()
    } else {
        match call.child_by_field_name("arguments") {
            Some(list) => list
                .named_children(&mut cursor)
                .filter(|c| !c.is_extra())
                .collect(),
            None => return,
        }
    };
    for arg in args {
        let value = peel_c_value_wrappers(arg);
        let entry = if let Some(name) = plain_name(value, code) {
            Some((name, true))
        } else if value.fkind() == "binary_expression" {
            pointer_base(value, code).map(|name| (name, false))
        } else if value.fkind() == "pointer_expression"
            && value.child_by_field_name("operator").map(|o| o.fkind()) == Some("&")
        {
            value
                .child_by_field_name("argument")
                .and_then(|part| addressed_block(part, code))
                .map(|name| (name, false))
        } else {
            None
        };
        if let Some((name, whole)) = entry {
            let item = (callee.clone(), name, whole);
            if !out.passed.contains(&item) {
                out.passed.push(item);
            }
        }
    }
}

/// The name whose block `&part` points into: `p` for `p[i]`, `p->m` and
/// `p->a.b`.
fn addressed_block(part: Node, code: &[u8]) -> Option<String> {
    let part = peel_parens(part);
    match part.fkind() {
        "subscript_expression" => pointer_base(part.child_by_field_name("argument")?, code),
        "field_expression" => {
            let arg = part.child_by_field_name("argument")?;
            match part.child_by_field_name("operator")?.fkind() {
                "->" => pointer_base(arg, code),
                "." => addressed_block(arg, code),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The name a dereferenced expression points with: `p` in `*p`, `p[i]`,
/// `p->f`, `*(p + i)`, `*p++` and through parentheses and pointer casts.
fn pointer_base(expr: Node, code: &[u8]) -> Option<String> {
    let expr = peel_c_value_wrappers(expr);
    match expr.fkind() {
        "identifier" => text_of(expr, code),
        "update_expression" => plain_name(
            peel_c_value_wrappers(expr.child_by_field_name("argument")?),
            code,
        ),
        "binary_expression" => {
            let op = expr.child_by_field_name("operator")?.fkind();
            let left = expr.child_by_field_name("left").map(peel_c_value_wrappers);
            let right = expr.child_by_field_name("right").map(peel_c_value_wrappers);
            match op {
                "+" => left
                    .and_then(|l| plain_name(l, code))
                    .or_else(|| right.and_then(|r| plain_name(r, code))),
                "-" => left.and_then(|l| plain_name(l, code)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn plain_name(node: Node, code: &[u8]) -> Option<String> {
    (node.fkind() == "identifier")
        .then(|| text_of(node, code))
        .flatten()
}

fn peel_parens(node: Node) -> Node {
    let mut cur = node;
    while cur.fkind() == "parenthesized_expression" && cur.named_child_count() == 1 {
        match cur.named_child(0) {
            Some(inner) => cur = inner,
            None => break,
        }
    }
    cur
}

fn push(list: &mut Vec<String>, name: String) {
    if !list.contains(&name) {
        list.push(name);
    }
}

/// Drop from each C / C++ body's pointer reads the names whose address the
/// body takes somewhere (`&p`, `load(&p)`).  A write through that address can
/// happen at any later node, so no node can tell what such a pointer holds.
pub(in crate::cfg) fn drop_address_taken_pointer_reads(bodies: &mut [BodyCfg], lang: &str) {
    if !matches!(lang, "c" | "cpp") {
        return;
    }
    for body in bodies.iter_mut() {
        let mut taken: HashSet<String> = HashSet::new();
        for info in body.graph.node_weights() {
            taken.extend(info.call.out_param_names.iter().cloned());
            if let Some(reads) = info.pointer_reads.as_deref() {
                taken.extend(reads.addressed.iter().cloned());
            }
        }
        if taken.is_empty() {
            continue;
        }
        for info in body.graph.node_weights_mut() {
            let Some(reads) = info.pointer_reads.as_deref_mut() else {
                continue;
            };
            reads.deref.retain(|n| !taken.contains(n));
            reads.passed.retain(|(_, n, _)| !taken.contains(n));
            if reads.returned.as_ref().is_some_and(|n| taken.contains(n)) {
                reads.returned = None;
            }
        }
    }
}
