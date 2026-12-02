//! JAXP calls that consume an XPath expression.

use super::conditions::unwrap_parens;
use super::fast_kind::{FastKind, lookup_node};
use super::{
    find_call_node, find_call_node_deep, java_local_initialization, java_receiver_declared_type,
    java_subtree_assigns, java_type_refers_to, resolve_java_var_declared_type,
};
use crate::labels::Kind;
use tree_sitter::Node;

const XPATH: &str = "javax.xml.xpath.XPath";
const XPATH_FACTORY: &str = "javax.xml.xpath.XPathFactory";

pub(super) fn primary_call<'tree>(root: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    if !may_contain_sink(root, code) {
        return None;
    }
    find_call_node(root, "java").or_else(|| find_call_node_deep(root, "java", 8))
}

pub(super) fn expression_sink(call: Node, code: &[u8]) -> bool {
    let arity = match method(call, code) {
        Some("compile") => 1..=1,
        Some("evaluate" | "evaluateExpression") => 2..=3,
        _ => return false,
    };
    argument_count(call).is_some_and(|count| arity.contains(&count))
        && receiver_is(call, XPATH, code)
}

/// Each nested expression sink needs its own call node and argument positions.
/// The outer call can independently consume the evaluated result.
pub(super) fn nested_sinks<'tree>(root: Node<'tree>, code: &[u8]) -> Vec<Node<'tree>> {
    fn visit<'tree>(
        node: Node<'tree>,
        primary: Option<Node<'tree>>,
        code: &[u8],
        depth: u8,
        sinks: &mut Vec<Node<'tree>>,
    ) {
        if depth == 0
            || matches!(lookup_node("java", node), Kind::Block | Kind::Function)
            || matches!(
                node.fkind(),
                "class_body" | "ternary_expression" | "switch_expression"
            )
            || (node.fkind() == "binary_expression"
                && node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| matches!(operator.fkind(), "&&" | "||")))
        {
            return;
        }
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            visit(child, primary, code, depth - 1, sinks);
        }
        if Some(node) != primary && expression_sink(node, code) {
            sinks.push(node);
        }
    }

    let mut sinks = Vec::new();
    if may_contain_sink(root, code) {
        visit(root, primary_call(root, code), code, 32, &mut sinks);
    }
    sinks
}

fn may_contain_sink(node: Node, code: &[u8]) -> bool {
    node.utf8_text(code)
        .is_ok_and(|source| source.contains("compile") || source.contains("evaluate"))
}

fn method<'a>(call: Node, code: &'a [u8]) -> Option<&'a str> {
    if call.fkind() != "method_invocation" {
        return None;
    }
    call.child_by_field_name("name")?.utf8_text(code).ok()
}

fn argument_count(call: Node) -> Option<usize> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    Some(
        args.named_children(&mut cursor)
            .filter(|arg| !arg.is_extra())
            .count(),
    )
}

fn receiver_is(call: Node, expected: &str, code: &[u8]) -> bool {
    let Some(receiver) = call.child_by_field_name("object").map(unwrap_parens) else {
        return false;
    };
    if let Some(ty) = java_receiver_declared_type(call, code) {
        if ty != "var" {
            return java_type_refers_to(call, &ty, expected, code);
        }
        let Some(value) = stable_local_value(receiver, code) else {
            return false;
        };
        return created_by_factory(value, expected, code);
    }
    if receiver.fkind() == "cast_expression" {
        return receiver
            .child_by_field_name("type")
            .and_then(|ty| ty.utf8_text(code).ok())
            .is_some_and(|ty| java_type_refers_to(receiver, ty, expected, code));
    }
    created_by_factory(receiver, expected, code)
}

fn stable_local_value<'tree>(receiver: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    let name = receiver.utf8_text(code).ok()?;
    let (value, block) = java_local_initialization(receiver, name, code)?;
    (value.end_byte() <= receiver.start_byte() && !java_subtree_assigns(block, name, code))
        .then(|| unwrap_parens(value))
}

fn created_by_factory(value: Node, expected: &str, code: &[u8]) -> bool {
    match expected {
        XPATH => {
            method(value, code) == Some("newXPath")
                && argument_count(value) == Some(0)
                && receiver_is(value, XPATH_FACTORY, code)
        }
        XPATH_FACTORY => {
            matches!(
                (method(value, code), argument_count(value)),
                (Some("newInstance"), Some(0 | 1 | 3)) | (Some("newDefaultInstance"), Some(0))
            ) && value
                .child_by_field_name("object")
                .and_then(|class| class.utf8_text(code).ok())
                .is_some_and(|class| {
                    java_type_refers_to(value, class, XPATH_FACTORY, code)
                        && resolve_java_var_declared_type(
                            value,
                            class.split('.').next().unwrap_or(class).trim(),
                            code,
                        )
                        .is_none()
                })
        }
        _ => false,
    }
}
