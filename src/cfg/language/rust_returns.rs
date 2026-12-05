//! Rust functions whose every return is a literal.
//!
//! The literal tail of a function body (`fn cmd(_: &str) -> &'static str {
//! "date" }`) lowers to a node that reads and defines nothing, so SSA drops
//! it and takes the return value from the instruction before it, often a
//! parameter.  [`mark_literal_tail_return`] makes that node a `Return` of the
//! literal.
//!
//! [`mark_constant_call_uses`] finds the calls in a file that can only reach
//! such a function and records on each CFG node the names it passes only to
//! them.  Those names cannot reach the value the node computes.

use crate::cfg::literals::{extract_rust_format_macro_named_idents, is_syntactic_literal};
use crate::cfg::{BodyCfg, Cfg, NodeIndex, StmtKind, collect_idents_with_paths, text_of};
use crate::labels::DataLabel;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Standard macros that evaluate their arguments and then yield a value or
/// diverge.  None of them returns from the function that invokes it.
const NON_RETURNING_STD_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "eprint",
    "eprintln",
    "format",
    "format_args",
    "panic",
    "print",
    "println",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// The tail expression of a Rust block when it is a literal.
fn literal_tail<'a>(block: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if block.kind() != "block" {
        return None;
    }
    let mut cursor = block.walk();
    let tail = block
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .last()?;
    is_syntactic_literal(tail, code).then_some(tail)
}

/// Turn the node built for the literal tail of a function body into a
/// `Return` of that literal, so SSA returns the literal instead of the last
/// value computed before it.
pub(in crate::cfg) fn mark_literal_tail_return(
    g: &mut Cfg,
    body: Node,
    exits: &[NodeIndex],
    code: &[u8],
) {
    let Some(tail) = literal_tail(body, code) else {
        return;
    };
    let span = (tail.start_byte(), tail.end_byte());
    for &idx in exits {
        let info = &mut g[idx];
        if info.ast.span == span
            && info.kind == StmtKind::Seq
            && info.taint.uses.is_empty()
            && info.taint.defines.is_none()
            && info.taint.labels.is_empty()
        {
            info.kind = StmtKind::Return;
            info.taint.const_text = text_of(tail, code);
        }
    }
}

/// True when `func`, a Rust `function_item`, returns a literal on every path:
/// its body ends in a literal and every `return` in it returns one.  A `?` or
/// a macro outside [`NON_RETURNING_STD_MACROS`] could return something else,
/// so either rejects the function, and so does a standard macro name the
/// file rebinds (`rebound`).  Closures and items nested in the body return
/// from themselves and are not walked.
fn returns_only_literals(func: Node, code: &[u8], rebound: &[&[u8]]) -> bool {
    if func.kind() != "function_item" || func.has_error() {
        return false;
    }
    let Some(body) = func.child_by_field_name("body") else {
        return false;
    };
    if literal_tail(body, code).is_none() {
        return false;
    }
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "closure_expression" | "function_item" | "async_block" | "macro_definition" => {
                continue;
            }
            "return_expression" => {
                let mut cursor = n.walk();
                let value = n.named_children(&mut cursor).find(|c| !c.is_extra());
                if !value.is_some_and(|v| is_syntactic_literal(v, code)) {
                    return false;
                }
                continue;
            }
            "try_expression" => return false,
            "macro_invocation" => {
                if !macro_cannot_return(n, code, rebound) {
                    return false;
                }
                continue;
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// A standard macro from [`NON_RETURNING_STD_MACROS`] whose arguments hold no
/// `return` and no `?`.  A bare name in `rebound` may expand to a local
/// `macro_rules!` or an imported macro instead, which can return.
fn macro_cannot_return(m: Node, code: &[u8], rebound: &[&[u8]]) -> bool {
    let Some(name) = m
        .child_by_field_name("macro")
        .and_then(|n| text_of(n, code))
    else {
        return false;
    };
    let qualified = name
        .strip_prefix("std::")
        .or_else(|| name.strip_prefix("core::"));
    if qualified.is_none() && rebound.contains(&name.as_bytes()) {
        return false;
    }
    let name = qualified.unwrap_or(&name);
    if !NON_RETURNING_STD_MACROS.contains(&name) {
        return false;
    }
    let mut stack = vec![m];
    while let Some(n) = stack.pop() {
        if n.child_count() == 0 && matches!(n.utf8_text(code), Ok("return" | "?")) {
            return false;
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    true
}

/// Names of the file's functions that return a literal on every path and
/// that every mention of the name in the file refers to.  The function must
/// be the only item of that name, declared at module or block scope (a method
/// is not reached by a plain call), and each other occurrence of the name
/// must be the callee of a plain call inside that scope and in the same
/// module.  Any other mention (a `use`, a path, a local or parameter of the
/// same name, a macro token) leaves the function out.
fn constant_functions(root: Node, code: &[u8]) -> HashSet<String> {
    resolved_functions(root, code, returns_only_literals)
}

/// Functions accepted by `qualifies` whose plain calls resolve uniquely in the file.
pub(in crate::cfg) fn resolved_functions(
    root: Node,
    code: &[u8],
    qualifies: impl Fn(Node, &[u8], &[&[u8]]) -> bool,
) -> HashSet<String> {
    let mut functions: Vec<Node> = Vec::new();
    // Every name a `macro_rules!` defines or a `use` mentions: a standard
    // macro name among them may stand for another macro in this file.
    let mut rebound: Vec<&[u8]> = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "function_item" => functions.push(n),
            "macro_definition" => {
                if let Some(name) = n.child_by_field_name("name") {
                    rebound.push(&code[name.byte_range()]);
                }
            }
            "use_declaration" => {
                let mut names = vec![n];
                while let Some(m) = names.pop() {
                    if m.kind() == "identifier" {
                        rebound.push(&code[m.byte_range()]);
                    }
                    let mut cursor = m.walk();
                    names.extend(m.named_children(&mut cursor));
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    let mut candidates: HashMap<&[u8], Node> = HashMap::new();
    for &f in &functions {
        // cfg can remove a declaration, and an attribute macro can replace
        // it. An outer binding may then be the one reached by a plain call.
        let uncertain_item =
            std::iter::successors(f.prev_named_sibling(), |n| n.prev_named_sibling())
                .filter(|n| !n.is_extra())
                .take_while(|n| n.kind() == "attribute_item")
                .any(|item| {
                    !matches!(
                        item.named_child(0)
                            .and_then(|a| a.named_child(0))
                            .and_then(|n| n.utf8_text(code).ok()),
                        Some(
                            "inline"
                                | "cold"
                                | "must_use"
                                | "doc"
                                | "allow"
                                | "warn"
                                | "deny"
                                | "forbid"
                                | "expect"
                                | "deprecated"
                                | "track_caller"
                        )
                    )
                });
        if uncertain_item {
            continue;
        }
        let scope_ok = f.parent().is_some_and(|p| match p.kind() {
            "source_file" | "block" => true,
            "declaration_list" => p.parent().is_some_and(|m| m.kind() == "mod_item"),
            _ => false,
        });
        if scope_ok && qualifies(f, code, &rebound) {
            let Some(name) = f.child_by_field_name("name") else {
                continue;
            };
            let spelling = &code[name.byte_range()];
            candidates.insert(spelling.strip_prefix(b"r#").unwrap_or(spelling), f);
        }
    }
    if candidates.is_empty() {
        return HashSet::new();
    }

    let mut rejected: HashSet<&[u8]> = HashSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
        // A shorthand struct pattern binds the field name in the value
        // namespace, just like an ordinary identifier pattern.
        if !matches!(n.kind(), "identifier" | "shorthand_field_identifier") {
            continue;
        }
        // A raw identifier and its plain spelling name the same value.
        let spelling = &code[n.byte_range()];
        let text = spelling.strip_prefix(b"r#").unwrap_or(spelling);
        let Some(&func) = candidates.get(text) else {
            continue;
        };
        if func.child_by_field_name("name") != Some(n) && !is_plain_call_in_scope(n, func) {
            rejected.insert(text);
        }
    }
    candidates
        .into_iter()
        .filter(|(name, _)| !rejected.contains(name))
        .filter_map(|(_, f)| text_of(f.child_by_field_name("name")?, code))
        .collect()
}

/// True when `ident` is the callee of a plain call `ident(..)` that lies in
/// the scope `func` is declared in, without an inline module in between.
fn is_plain_call_in_scope(ident: Node, func: Node) -> bool {
    let Some(call) = ident.parent() else {
        return false;
    };
    if call.kind() != "call_expression" || call.child_by_field_name("function") != Some(ident) {
        return false;
    }
    let Some(scope) = func.parent() else {
        return false;
    };
    let mut cur = call.parent();
    while let Some(n) = cur {
        if n == scope {
            return true;
        }
        if n.kind() == "mod_item" {
            return false;
        }
        cur = n.parent();
    }
    false
}

/// Record on each CFG node the names it passes only to calls of a function
/// from [`constant_functions`] (`CallMeta::constant_call_uses`).
///
/// A node whose labelled call sits inside one of those calls is left alone,
/// and so is a sink whose own call is one: there the arguments matter for
/// what the call does, not for the value it returns.
pub(in crate::cfg) fn mark_constant_call_uses(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let functions = constant_functions(root, code);
    if functions.is_empty() {
        return;
    }
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            if info.taint.uses.is_empty() || info.call.hoisted_sink.is_some() {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(node) = root.descendant_for_byte_range(start, end) else {
                continue;
            };
            if (node.start_byte(), node.end_byte()) != (start, end) {
                continue;
            }
            let Some((calls, names)) = uses_only_in_constant_calls(node, code, &functions) else {
                continue;
            };
            // The call the node's labels were taken from, when it is not the
            // whole node.
            let own_span = info.call.callee_span;
            let own_call_inside = own_span.is_some_and(|(s, e)| {
                calls.iter().any(|c| {
                    c.start_byte() <= s
                        && e <= c.end_byte()
                        && (s, e) != (c.start_byte(), c.end_byte())
                })
            });
            let own_call_constant = own_span
                .is_some_and(|s| calls.iter().any(|c| (c.start_byte(), c.end_byte()) == s))
                || info
                    .call
                    .callee
                    .as_deref()
                    .is_some_and(|c| functions.contains(c));
            let sink = info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(_)));
            if own_call_inside || (own_call_constant && sink) {
                continue;
            }
            info.call.constant_call_uses = names;
        }
    }
}

/// The outermost calls to `functions` in `node` and the names that occur in
/// `node` only inside them, sorted.  `None` when there is no such call or
/// when `node` reads `self` outside them: the CFG records no use for `self`,
/// so the names it does record are what keeps such a node from looking
/// constant.
fn uses_only_in_constant_calls<'a>(
    node: Node<'a>,
    code: &[u8],
    functions: &HashSet<String>,
) -> Option<(Vec<Node<'a>>, Vec<String>)> {
    let mut calls: Vec<Node> = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "self" {
            return None;
        }
        if n.kind() == "call_expression"
            && let Some(f) = n.child_by_field_name("function")
            && f.kind() == "identifier"
            && f.utf8_text(code).is_ok_and(|t| functions.contains(t))
        {
            calls.push(n);
            continue;
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    if calls.is_empty() {
        return None;
    }
    let total = occurrences(node, code);
    let mut inside: HashMap<String, usize> = HashMap::new();
    for &call in &calls {
        for (name, n) in occurrences(call, code) {
            *inside.entry(name).or_default() += n;
        }
    }
    let mut names: Vec<String> = total
        .into_iter()
        .filter(|(name, n)| inside.get(name) == Some(n))
        .map(|(name, _)| name)
        .collect();
    names.sort();
    Some((calls, names))
}

/// How often each identifier and member path occurs in `n`, counting the
/// names a format macro reads from its format string (`format!("{x}")`).
fn occurrences(n: Node, code: &[u8]) -> HashMap<String, usize> {
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    collect_idents_with_paths(n, code, &mut idents, &mut paths);
    let mut stack = vec![n];
    while let Some(m) = stack.pop() {
        if m.kind() == "macro_invocation" {
            idents.extend(extract_rust_format_macro_named_idents(m, code));
        }
        let mut cursor = m.walk();
        stack.extend(m.named_children(&mut cursor));
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for name in idents.into_iter().chain(paths) {
        *counts.entry(name).or_default() += 1;
    }
    counts
}
