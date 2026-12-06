//! Ordinary string equality used to decide access from an incoming credential.
use super::helpers::node_str;
use super::language::rust_returns::{resolved_functions, standard_name, standard_string_type};
use super::rust_format_dirs::{StringAccessor, accessor, method, method_key};
use super::rust_shell_words::{immutable_local, literal};
use crate::summary::GlobalSummaries;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ResponseOrHeader {
    KeyedHeader,
    Denial,
    Success,
}

fn one(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

/// Called only for concrete inherent methods whose transfer has already proven
/// that a standard string is copied from the receiver or stored in the response.
pub(super) fn method_role(
    function: Node,
    code: &[u8],
    string: bool,
    response: bool,
) -> Option<ResponseOrHeader> {
    let value = one(function.child_by_field_name("body")?)?;
    if response {
        let fields = value.child_by_field_name("body")?;
        let mut cursor = fields.walk();
        let status = fields
            .named_children(&mut cursor)
            .find(|f| {
                f.child_by_field_name("field")
                    .and_then(|n| node_str(n, code))
                    == Some("status")
            })?
            .child_by_field_name("value")?;
        return match node_str(status, code)?.parse::<u16>().ok()? {
            401 | 403 => Some(ResponseOrHeader::Denial),
            200..=299 => Some(ResponseOrHeader::Success),
            _ => None,
        };
    }
    if !string {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    if params.named_child_count() != 2 {
        return None;
    }
    let key = params.named_child(1)?.child_by_field_name("pattern")?;
    if key.kind() != "identifier" {
        return None;
    }
    let mut read = value;
    while read.kind() == "call_expression" {
        let (receiver, name, args) = method(read, code)?;
        match name {
            "cloned" | "unwrap_or_default" if args.named_child_count() == 0 => read = receiver,
            "get" if one(args).and_then(|n| node_str(n, code)) == node_str(key, code) => {
                return (receiver.kind() == "field_expression"
                    && receiver.child_by_field_name("value")?.kind() == "self"
                    && node_str(receiver.child_by_field_name("field")?, code)?
                        .eq_ignore_ascii_case("headers"))
                .then_some(ResponseOrHeader::KeyedHeader);
            }
            _ => return None,
        }
    }
    None
}

#[derive(Clone, Debug)]
pub struct Comparison {
    pub source: usize,
    pub comparison: usize,
    accessor: StringAccessor,
    denied: StringAccessor,
    accepted: StringAccessor,
}
impl Comparison {
    pub(crate) fn confirmed(&self, globals: &GlobalSummaries, namespace: &str) -> bool {
        let role = |method: &StringAccessor| {
            let key = method_key(method, globals, namespace)?;
            globals
                .get_body_shape(key)?
                .node_meta
                .get(&0)?
                .info
                .rust_credential_role
        };
        role(&self.accessor) == Some(ResponseOrHeader::KeyedHeader)
            && role(&self.denied) == Some(ResponseOrHeader::Denial)
            && role(&self.accepted) == Some(ResponseOrHeader::Success)
    }
}

fn fixed_string(function: Node, code: &[u8]) -> bool {
    let known = || {
        if function
            .child_by_field_name("parameters")?
            .named_child_count()
            != 0
        {
            return None;
        }
        let ty = node_str(function.child_by_field_name("return_type")?, code)?;
        let value = one(function.child_by_field_name("body")?)?;
        if !standard_string_type(ty) {
            return None;
        }
        let (text, copy, args) = method(value, code)?;
        (matches!(copy, "to_string" | "to_owned")
            && standard_name(copy)
            && args.named_child_count() == 0
            && !literal(text, code)?.is_empty())
        .then_some(())
    };
    known().is_some()
}

/// A free helper can forward a response without modifying its status.
fn response_wrapper(function: Node, code: &[u8]) -> Option<StringAccessor> {
    let tail = one(function.child_by_field_name("body")?)?;
    let (_, constructor) = super::rust_returned_text::returned_value(tail, function, code)?;
    constructor
}

fn wrappers(root: Node, code: &[u8]) -> HashMap<String, StringAccessor> {
    let resolved = resolved_functions(root, code, |f, bytes| response_wrapper(f, bytes).is_some());
    root.named_children(&mut root.walk())
        .filter_map(|f| {
            let name = node_str(f.child_by_field_name("name")?, code)?;
            if f.kind() != "function_item" || !resolved.contains(name) {
                return None;
            }
            Some((name.to_owned(), response_wrapper(f, code)?))
        })
        .collect()
}

/// A return, early exit, deferred computation or conditional in an initializer
/// requires separate reachability analysis before the final comparison.
fn straight_line(node: Node) -> bool {
    let mut pending = vec![node];
    while let Some(value) = pending.pop() {
        if matches!(
            value.kind(),
            "block"
                | "return_expression"
                | "break_expression"
                | "try_expression"
                | "macro_invocation"
                | "closure_expression"
                | "if_expression"
                | "match_expression"
                | "loop_expression"
                | "attribute_item"
        ) {
            return false;
        }
        pending.extend(value.named_children(&mut value.walk()));
    }
    true
}

pub(super) fn collect(root: Node, code: &[u8]) -> Vec<Comparison> {
    if root.has_error()
        || !root
            .utf8_text(code)
            .is_ok_and(|s| s.contains("==") || s.contains("!="))
    {
        return Vec::new();
    }
    let constants = std::cell::LazyCell::new(|| resolved_functions(root, code, fixed_string));
    let responses = std::cell::LazyCell::new(|| wrappers(root, code));
    root.named_children(&mut root.walk())
        .filter(|n| n.kind() == "function_item")
        .filter_map(|function| candidate(function, code, &constants, &responses))
        .collect()
}

fn candidate(
    function: Node,
    code: &[u8],
    constants: &std::cell::LazyCell<HashSet<String>, impl FnOnce() -> HashSet<String>>,
    responses: &std::cell::LazyCell<
        HashMap<String, StringAccessor>,
        impl FnOnce() -> HashMap<String, StringAccessor>,
    >,
) -> Option<Comparison> {
    let block = function.child_by_field_name("body")?;
    let mut statements = block
        .named_children(&mut block.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>();
    let branch = statements.pop()?;
    // A tail if is wrapped as an expression statement by tree-sitter-rust.
    // A semicolon discards its result, so that branch cannot select the response.
    let branch = if branch.kind() == "expression_statement" {
        if branch.children(&mut branch.walk()).any(|n| n.kind() == ";") {
            return None;
        }
        one(branch)?
    } else {
        branch
    };
    if branch.kind() != "if_expression"
        || !statements
            .iter()
            .all(|n| n.kind() == "let_declaration" && straight_line(*n))
    {
        return None;
    }
    let cond = branch.child_by_field_name("condition")?;
    if cond.kind() != "binary_expression" {
        return None;
    }
    let yes = one(branch.child_by_field_name("consequence")?)?;
    let no = one(one(branch.child_by_field_name("alternative")?)?)?;
    let (accepted_expr, denied) = match node_str(cond.child_by_field_name("operator")?, code)? {
        "==" => (yes, no),
        "!=" => (no, yes),
        _ => return None,
    };
    let (_, ctor) = super::rust_returned_text::returned_value(denied, function, code)?;
    let denied = ctor?;
    if !super::rust_request::is_handler_response_type(function, &denied.receiver_type)
        || !super::rust_request::has_handler_shape(function, code)
    {
        return None;
    }
    let accepted = super::rust_returned_text::returned_value(accepted_expr, function, code)
        .and_then(|(_, method)| method)
        .or_else(|| {
            let callee = accepted_expr.child_by_field_name("function")?;
            if accepted_expr.kind() != "call_expression" || callee.kind() != "identifier" {
                return None;
            }
            responses.get(node_str(callee, code)?).cloned()
        })?;
    if accepted.receiver_type != denied.receiver_type {
        return None;
    }
    let operands = [
        cond.child_by_field_name("left")?,
        cond.child_by_field_name("right")?,
    ];
    for [incoming, expected] in [operands, [operands[1], operands[0]]] {
        let binding = |n: Node<'_>| {
            (n.kind() == "identifier")
                .then(|| node_str(n, code))
                .flatten()
                .and_then(|name| immutable_local(cond, name, code))
        };
        let Some(read) = binding(incoming) else {
            continue;
        };
        let Some((_, _, args)) = method(read, code) else {
            continue;
        };
        let Some(key) = one(args).and_then(|v| literal(v, code)) else {
            continue;
        };
        if !["Authorization", "X-Api-Key"]
            .iter()
            .any(|k| key.eq_ignore_ascii_case(k))
        {
            continue;
        }
        let access = accessor(read, code)?;
        if !super::rust_request::is_handler_request_type(function, &access.receiver_type) {
            continue;
        }
        let expect = binding(expected).unwrap_or(expected);
        let fixed = literal(expect, code).is_some_and(|v| !v.is_empty())
            || (expect.kind() == "call_expression"
                && expect.child_by_field_name("arguments")?.named_child_count() == 0
                && expect.child_by_field_name("function")?.kind() == "identifier"
                && constants.contains(node_str(expect.child_by_field_name("function")?, code)?));
        if fixed {
            return Some(Comparison {
                source: read.start_byte(),
                comparison: cond.start_byte(),
                accessor: access,
                denied,
                accepted,
            });
        }
    }
    None
}
