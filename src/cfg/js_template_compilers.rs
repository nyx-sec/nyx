//! Template compilers consume source text separately from render-time data.
use super::js_package_calls::namespace_calls;
use crate::labels::{Cap, DataLabel, GateMatch};
use std::{cell::RefCell, collections::HashSet};
use tree_sitter::{Node, Tree};

type Spans = HashSet<(usize, usize)>;
thread_local! { static COMPILERS: RefCell<Option<Spans>> = const { RefCell::new(None) }; }
pub(super) struct FileScope(Option<Spans>);

impl FileScope {
    pub(super) fn enter(tree: &Tree, code: &[u8]) -> Self {
        let calls = if code.windows(3).any(|part| part == b"dot") {
            namespace_calls(tree, code, "dot", &["template", "compile"], false).map(|mut calls| {
                calls.retain(|&(start, end)| {
                    tree.root_node()
                        .named_descendant_for_byte_range(start, end)
                        .is_some_and(|call| {
                            can_evaluate(call, code) && !has_fixed_source(call, code)
                        })
                });
                calls
            })
        } else {
            None
        };
        Self(COMPILERS.with(|current| current.replace(calls)))
    }
}
impl Drop for FileScope {
    fn drop(&mut self) {
        COMPILERS.with(|current| current.replace(self.0.take()));
    }
}
pub(super) fn gate(call: Node) -> Option<GateMatch> {
    COMPILERS.with_borrow(|calls| {
        calls
            .as_ref()?
            .contains(&(call.start_byte(), call.end_byte()))
            .then_some(GateMatch {
                label: DataLabel::Sink(Cap::SSTI),
                payload_args: &[0],
                object_destination_fields: &[],
            })
    })
}

pub(super) fn nested_calls<'t>(ast: Node<'t>, lang: &str) -> Vec<Node<'t>> {
    COMPILERS.with_borrow(|calls| {
        let mut sinks = Vec::new();
        let Some(calls) = calls.as_ref().filter(|s| !s.is_empty()) else {
            return sinks;
        };
        let anchor = super::find_call_node(ast, lang);
        let mut pending = vec![ast];
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "statement_block"
                    | "arrow_function"
                    | "function_expression"
                    | "function_declaration"
                    | "method_definition"
                    | "class_body"
            ) {
                continue;
            }
            if Some(node) != anchor && calls.contains(&(node.start_byte(), node.end_byte())) {
                sinks.push(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        sinks.sort_unstable_by_key(|n| n.end_byte());
        sinks
    })
}

/// An inline request read can belong to a different field in the same object.
fn has_fixed_source(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(source) = args
        .named_children(&mut args.walk())
        .find(|n| !n.is_extra())
    else {
        return false;
    };
    let source = super::helpers::unwrap_ts_expression_wrappers(source);
    if source.kind() == "string" {
        return true;
    }
    if source.kind() != "member_expression" {
        return false;
    }
    if super::js_object_projection::reads_literal(source, code) {
        return true;
    }
    let Some(wanted) = source
        .child_by_field_name("property")
        .and_then(|property| super::js_returned_records::property_name(property, code))
        .filter(|name| *name != "__proto__")
    else {
        return false;
    };
    let Some(object) = source
        .child_by_field_name("object")
        .map(super::helpers::unwrap_ts_expression_wrappers)
        .filter(|n| n.kind() == "object")
    else {
        return false;
    };
    // A later spread, unknown key, or replacement invalidates the previous value.
    let mut fixed = false;
    for field in object
        .named_children(&mut object.walk())
        .filter(|n| !n.is_extra())
    {
        let key = field
            .child_by_field_name("key")
            .or_else(|| field.child_by_field_name("name"))
            .and_then(|key| super::js_returned_records::property_name(key, code));
        if key.is_none() {
            fixed = false;
        } else if key == Some(wanted) {
            fixed = field
                .child_by_field_name("value")
                .or_else(|| {
                    super::js_returned_records::simple_getter(field, code).map(|(_, value)| value)
                })
                .is_some_and(|value| value.kind() == "string");
        }
    }
    fixed
}

/// Nested sink nodes are emitted before their enclosing expression. Skip arms
/// that a literal JavaScript condition prevents from evaluating.
fn can_evaluate(mut node: Node, code: &[u8]) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "function_expression"
            | "function_declaration"
            | "arrow_function"
            | "method_definition" => break,
            "if_statement" | "ternary_expression" => {
                if let Some(condition) = parent.child_by_field_name("condition")
                    && let Some(truthy) = literal_truth(condition, code)
                    && parent.child_by_field_name(if truthy {
                        "alternative"
                    } else {
                        "consequence"
                    }) == Some(node)
                {
                    return false;
                }
            }
            "binary_expression" if parent.child_by_field_name("right") == Some(node) => {
                if let (Some(left), Some(op)) = (
                    parent.child_by_field_name("left"),
                    parent.child_by_field_name("operator"),
                ) {
                    let left = super::helpers::unwrap_ts_expression_wrappers(left);
                    let skipped = match op.kind() {
                        "&&" => literal_truth(left, code) == Some(false),
                        "||" => literal_truth(left, code) == Some(true),
                        "??" => matches!(
                            left.kind(),
                            "true"
                                | "false"
                                | "string"
                                | "template_string"
                                | "number"
                                | "object"
                                | "array"
                        ),
                        _ => false,
                    };
                    if skipped {
                        return false;
                    }
                }
            }
            _ => (),
        }
        node = parent;
    }
    true
}

fn literal_truth(node: Node, code: &[u8]) -> Option<bool> {
    let node = super::helpers::unwrap_ts_expression_wrappers(node);
    match node.kind() {
        "true" | "object" | "array" => Some(true),
        "false" | "null" => Some(false),
        "number" => super::node_str(node, code)?
            .parse::<f64>()
            .ok()
            .map(|n| n != 0.0),
        "string" => {
            let raw = super::node_str(node, code)?;
            (!raw.contains('\\')).then_some(raw.len() > 2)
        }
        _ => None,
    }
}
