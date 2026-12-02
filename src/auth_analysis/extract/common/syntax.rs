//! Tree-sitter traversal, names, and basic expression shapes.

use super::member_chain;
use crate::auth_analysis::config::strip_quotes;
use tree_sitter::Node;

pub fn visit_named_nodes(node: Node<'_>, visit: &mut impl FnMut(Node<'_>)) {
    visit(node);
    for child in named_children(node) {
        visit_named_nodes(child, visit);
    }
}

/// An inline function literal in any of the grammars the auth pass reads.
pub(super) fn is_inline_function(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "arrow_function"
            | "function_expression"
            | "function"
            | "generator_function"
            | "func_literal"
            | "lambda"
            | "lambda_expression"
            | "closure_expression"
    )
}

pub fn is_function_like(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_declaration"
            | "function_expression"
            | "arrow_function"
            | "function_definition"
            | "method_declaration"
            | "function_item"
            | "closure_expression"
            | "func_literal"
            | "decorated_definition"
            | "method"
            | "singleton_method"
            | "block"
            | "do_block"
    )
}

pub fn is_handler_reference(node: Node<'_>) -> bool {
    is_function_like(node)
        || matches!(
            node.kind(),
            "identifier"
                | "member_expression"
                | "attribute"
                | "selector_expression"
                | "field_expression"
                | "scoped_identifier"
                | "field_access"
                | "constant"
                | "scope_resolution"
        )
}

pub fn callee_name(node: Node<'_>, bytes: &[u8]) -> String {
    match node.kind() {
        // tree-sitter-typescript parses `await api.get<T>(url)` with the
        // `await` on the callee, so the call's function is an
        // `await_expression`.
        "await_expression" => node
            .named_child(0)
            .map(|inner| callee_name(inner, bytes))
            .unwrap_or_else(|| text(node, bytes)),
        "identifier" | "property_identifier" | "constant" | "field_identifier" => text(node, bytes),
        "member_expression"
        | "attribute"
        | "selector_expression"
        | "field_expression"
        | "scoped_identifier"
        | "field_access"
        | "scope_resolution"
        | "call"
        | "method_invocation"
        | "method_call_expression" => member_chain(node, bytes).join("."),
        _ => text(node, bytes),
    }
}

pub fn call_name(node: Node<'_>, bytes: &[u8]) -> String {
    if !matches!(
        node.kind(),
        "call_expression" | "call" | "method_invocation" | "method_call_expression"
    ) {
        return callee_name(node, bytes);
    }

    if let Some(function) = node.child_by_field_name("function") {
        return callee_name(function, bytes);
    }

    let method = node
        .child_by_field_name("method")
        .or_else(|| node.child_by_field_name("name"))
        .map(|child| text(child, bytes))
        .unwrap_or_default();
    let receiver = node
        .child_by_field_name("receiver")
        .or_else(|| node.child_by_field_name("object"))
        .or_else(|| node.child_by_field_name("scope"))
        .or_else(|| node.child_by_field_name("argument"))
        .map(|child| member_chain(child, bytes).join("."))
        .filter(|value| !value.is_empty());

    match (receiver, method.is_empty()) {
        (Some(receiver), false) => format!("{receiver}.{method}"),
        (_, false) => method,
        _ => text(node, bytes),
    }
}

/// Receiver of a method call, given the call's `function` node.
///
/// The grammars disagree on the field name: tree-sitter-rust spells
/// `a.b(..)` as `field_expression(value: a, field: b)`, JavaScript uses
/// `object`, Go `operand`, and some grammars `argument`.
pub fn method_call_receiver(function: Node<'_>) -> Option<Node<'_>> {
    ["value", "object", "operand", "argument"]
        .into_iter()
        .find_map(|field| function.child_by_field_name(field))
}

pub fn member_target(node: Node<'_>, bytes: &[u8]) -> Option<(String, String)> {
    let object = node
        .child_by_field_name("object")
        .or_else(|| node.child_by_field_name("operand"))
        .or_else(|| node.child_by_field_name("value"))
        .or_else(|| node.child_by_field_name("receiver"))
        .or_else(|| node.child_by_field_name("argument"))?;
    let property = node
        .child_by_field_name("property")
        .or_else(|| node.child_by_field_name("field"))
        .or_else(|| node.child_by_field_name("attribute"))
        .or_else(|| node.child_by_field_name("name"))?;
    Some((text(object, bytes), text(property, bytes)))
}

pub fn string_literal_value(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "string"
        | "template_string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal" => Some(strip_quotes(&text(node, bytes))),
        _ => None,
    }
}

pub fn object_property_value<'tree>(
    node: Node<'tree>,
    bytes: &[u8],
    names: &[&str],
) -> Option<Node<'tree>> {
    if node.kind() != "object" {
        return None;
    }

    for child in named_children(node) {
        match child.kind() {
            "pair" => {
                let Some(key) = child.child_by_field_name("key") else {
                    continue;
                };
                let key_name = strip_quotes(&text(key, bytes));
                if names.iter().any(|name| *name == key_name) {
                    return child.child_by_field_name("value");
                }
            }
            "shorthand_property_identifier" | "identifier" => {
                let key_name = text(child, bytes);
                if names.iter().any(|name| *name == key_name) {
                    return Some(child);
                }
            }
            _ => {}
        }
    }

    None
}

pub fn decorated_definition_child(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("definition")
}

pub fn function_definition_node(node: Node<'_>) -> Node<'_> {
    decorated_definition_child(node).unwrap_or(node)
}

pub fn named_children(node: Node<'_>) -> Vec<Node<'_>> {
    let count = node.named_child_count();
    if count > WIDE_NODE {
        // One cursor pass: `named_child(i)` re-walks from the first child, so
        // an index loop is quadratic in the node's width.
        let mut cursor = node.walk();
        return node.named_children(&mut cursor).collect();
    }
    let mut children = Vec::with_capacity(count);
    for idx in 0..count {
        if let Some(child) = node.named_child(idx as u32) {
            children.push(child);
        }
    }
    children
}

/// Child count above which a cursor walk beats indexed `named_child` calls.
pub(super) const WIDE_NODE: usize = 8;

pub fn text(node: Node<'_>, bytes: &[u8]) -> String {
    // `slice_str` takes the pre-validated source fast path (O(1) boundary slice)
    // when `bytes` is the file registered by the active `ValidSourceGuard`, else
    // falls back to a checked decode. Bit-identical to `node.utf8_text(bytes)`:
    // both yield the same `&str` for a valid range and `""` otherwise.
    crate::cfg::slice_str(bytes, node.start_byte(), node.end_byte())
        .unwrap_or("")
        .to_string()
}

pub fn span(node: Node<'_>) -> (usize, usize) {
    (node.start_byte(), node.end_byte())
}
