use super::PythonImportedMethod;
use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use tree_sitter::Node;

fn parameter_is_request(value: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let Some(annotation) = bindings
        .parameter(value, code)
        .and_then(|parameter| parameter.child_by_field_name("type"))
    else {
        return false;
    };
    let annotation = annotation.named_child(0).unwrap_or(annotation);
    matches!(
        bindings.qualify_imported_alias(annotation, code).as_deref(),
        Some("flask.Request" | "flask.wrappers.Request")
    )
}

fn first_parameter(function: Node) -> Option<Node> {
    let params = function.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    params
        .named_children(&mut cursor)
        .find(|param| !param.is_extra())
}

fn named(node: Node, code: &[u8], name: &str) -> bool {
    node.utf8_text(code).ok() == Some(name)
}

fn written_attribute(attribute: Node) -> Option<Node> {
    let mut target = attribute;
    loop {
        let parent = target.parent()?;
        match parent.kind() {
            "assignment" | "augmented_assignment" | "for_statement" => {
                return (parent.child_by_field_name("left") == Some(target)).then_some(parent);
            }
            "delete_statement" | "as_pattern" => return Some(parent),
            "pattern_list" | "tuple_pattern" | "list_pattern" | "parenthesized_expression" => {
                target = parent;
            }
            _ => return None,
        }
    }
}

/// A wrapper field retains the type of its initializer's request parameter.
fn field_is_request(field: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
    let receiver = field.child_by_field_name("object")?;
    let attr = field
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    let method = std::iter::successors(field.parent(), |node| node.parent())
        .find(|node| matches!(node.kind(), "function_definition" | "lambda"))?;
    if method.kind() != "function_definition"
        || bindings.parameter(receiver, code)? != first_parameter(method)?
    {
        return None;
    }
    let body = method.parent()?;
    let class = body.parent()?;
    if class.kind() != "class_definition"
        || class.child_by_field_name("superclasses").is_some()
        || class
            .parent()
            .is_some_and(|p| p.kind() == "decorated_definition")
    {
        return None;
    }
    let contains = |token| class.utf8_text(code).is_ok_and(|text| text.contains(token));
    if [
        "__getattr__",
        "__getattribute__",
        "setattr",
        "delattr",
        "__dict__",
    ]
    .into_iter()
    .any(contains)
    {
        return None;
    }
    let mut init = None;
    for child in body.named_children(&mut body.walk()) {
        let candidate = if child.kind() == "decorated_definition" {
            child.child_by_field_name("definition")?
        } else {
            child
        };
        if let Some(name) = candidate.child_by_field_name("name") {
            if named(name, code, attr) {
                return None;
            }
            if named(name, code, "__init__") {
                if init.is_some() || child != candidate {
                    return None;
                }
                init = Some(candidate);
            }
        }
    }
    let init = init?;
    let init_body = init.child_by_field_name("body")?;
    let instance = first_parameter(init)?;
    let mut found = false;
    let mut pending = vec![body];
    while let Some(node) = pending.pop() {
        if node.kind() == "attribute"
            && node
                .child_by_field_name("attribute")
                .is_some_and(|name| named(name, code, attr))
        {
            // Any direct mutation must be the one initializer assignment.
            if let Some(assignment) = written_attribute(node) {
                if found
                    || assignment.kind() != "assignment"
                    || assignment.child_by_field_name("left") != Some(node)
                    || assignment.parent()?.parent()? != init_body
                    || bindings.parameter(node.child_by_field_name("object")?, code)? != instance
                    || !parameter_is_request(
                        assignment.child_by_field_name("right")?,
                        code,
                        bindings,
                    )
                {
                    return None;
                }
                found = true;
            }
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    found.then_some(())
}

pub(super) fn typed_accessor_source(call: Node, code: &[u8]) -> Option<&'static str> {
    let method = call.child_by_field_name("function")?;
    if !named(method.child_by_field_name("attribute")?, code, "get") {
        return None;
    }
    let collection = method.child_by_field_name("object")?;
    let receiver = collection.child_by_field_name("object")?;
    let source = match collection
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?
    {
        "args" => "flask.request.args",
        "form" => "flask.request.form",
        "cookies" => "flask.request.cookies",
        "headers" => "flask.request.headers",
        "values" => "flask.request.values",
        _ => return None,
    };
    BINDINGS.with_borrow(|bindings| {
        let bindings = bindings.as_ref().filter(|b| b.imports_module("flask"))?;
        (matches!(
            bindings.qualify_imported_alias(receiver, code).as_deref(),
            Some("flask.request" | "flask.globals.request")
        ) || parameter_is_request(receiver, code, bindings)
            || field_is_request(receiver, code, bindings).is_some())
        .then_some(source)
    })
}

// The returned metadata describes only an outer, imported instance call.
pub(super) fn imported_method(call: Node, code: &[u8]) -> Option<PythonImportedMethod> {
    let function = call.child_by_field_name("function")?;
    let method = function
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    let mut receiver = unparen(function.child_by_field_name("object")?);
    BINDINGS.with_borrow(|bindings| {
        let bindings = bindings.as_ref().filter(|b| b.imports_module("flask"))?;
        for _ in 0..8 {
            if receiver.kind() == "call" {
                let ctor = receiver.child_by_field_name("function")?;
                let class = bindings.qualify_imported_alias(ctor, code)?;
                if bindings.attributes_may_be_written(&[method])
                    || class
                        .split('.')
                        .skip(1)
                        .any(|part| bindings.attributes_may_be_written(&[part]))
                    || bindings.instance_attributes_may_be_written(receiver, code)
                {
                    return None;
                }
                return Some(PythonImportedMethod {
                    class: class.into_boxed_str(),
                    method: method.into(),
                });
            }
            receiver = unparen(bindings.constant_candidate(receiver, code)?);
        }
        None
    })
}
