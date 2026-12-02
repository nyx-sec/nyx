use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use crate::ssa::type_facts::TypeKind;
use tree_sitter::Node;

fn receiver_and_method<'tree, 'code>(
    call: Node<'tree>,
    code: &'code [u8],
) -> Option<(Node<'tree>, &'code str)> {
    if call.kind() != "call" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.kind() != "attribute" {
        return None;
    }
    let receiver = function.child_by_field_name("object")?;
    let method = function
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    Some((receiver, method))
}

pub(super) fn is_path_sink_call(call: Node, code: &[u8]) -> bool {
    receiver_and_method(call, code).is_some_and(|(_, method)| {
        matches!(
            method,
            "exists" | "open" | "read_text" | "read_bytes" | "write_text" | "write_bytes"
        )
    })
}

fn is_path(expr: Node, code: &[u8], bindings: &PythonBindings, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let expr = unparen(expr);
    let known_path = |node| is_path(node, code, bindings, depth - 1);
    match expr.kind() {
        "identifier" => bindings
            .constant_candidate(expr, code)
            .is_some_and(known_path),
        "call" => {
            expr.child_by_field_name("function")
                .and_then(|f| bindings.qualify_imported_alias(f, code))
                .is_some_and(|f| {
                    matches!(
                        f.as_str(),
                        "pathlib.Path" | "pathlib.PosixPath" | "pathlib.WindowsPath"
                    )
                })
                || receiver_and_method(expr, code).is_some_and(|(receiver, method)| {
                    matches!(
                        method,
                        "resolve"
                            | "absolute"
                            | "joinpath"
                            | "with_name"
                            | "with_suffix"
                            | "with_stem"
                            | "expanduser"
                    ) && known_path(receiver)
                })
        }
        "binary_operator"
            if expr
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "/") =>
        {
            expr.child_by_field_name("left").is_some_and(known_path)
                || expr.child_by_field_name("right").is_some_and(known_path)
        }
        _ => false,
    }
}

pub(super) fn expression_type(expr: Node, code: &[u8]) -> Option<TypeKind> {
    BINDINGS.with_borrow(|bindings| {
        let bindings = bindings
            .as_ref()
            .filter(|bindings| bindings.imports_module("pathlib"))?;
        if !is_path(expr, code, bindings, 12) {
            return None;
        }
        Some(TypeKind::PathlibPath)
    })
}

pub(super) fn sink_receiver<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (receiver, _) = receiver_and_method(call, code)?;
    (is_path_sink_call(call, code) && expression_type(receiver, code).is_some()).then_some(receiver)
}

/// Emit nested filesystem calls at their own spans so the wrapper's arguments
/// and labels still describe the wrapper.
pub(super) fn nested_path_sinks<'tree>(ast: Node<'tree>, code: &[u8]) -> Vec<Node<'tree>> {
    fn visit<'tree>(
        node: Node<'tree>,
        anchor: Option<(usize, usize)>,
        bindings: &PythonBindings,
        code: &[u8],
        sinks: &mut Vec<Node<'tree>>,
    ) {
        // Conditional bodies and deferred expressions have their own evaluation
        // context. This pass runs only for the current statement's operands.
        if matches!(
            node.kind(),
            "lambda"
                | "function_definition"
                | "class_definition"
                | "conditional_expression"
                | "boolean_operator"
                | "list_comprehension"
                | "dictionary_comprehension"
                | "set_comprehension"
                | "generator_expression"
        ) {
            return;
        }
        for child in node.named_children(&mut node.walk()) {
            visit(child, anchor, bindings, code, sinks);
        }
        if Some((node.start_byte(), node.end_byte())) != anchor
            && is_path_sink_call(node, code)
            && receiver_and_method(node, code)
                .is_some_and(|(receiver, _)| is_path(receiver, code, bindings, 12))
        {
            sinks.push(node);
        }
    }

    BINDINGS.with_borrow(|bindings| {
        let mut sinks = Vec::new();
        if let Some(bindings) = bindings
            .as_ref()
            .filter(|bindings| bindings.imports_module("pathlib"))
        {
            let anchor = super::find_call_node(ast, "python")
                .map(|call| (call.start_byte(), call.end_byte()));
            visit(ast, anchor, bindings, code, &mut sinks);
        }
        sinks
    })
}
