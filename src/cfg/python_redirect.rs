use super::conditions::comparison_parts;
use super::python_bindings::{BINDINGS, PythonBindings, unparen, visit_assignment_targets};
use super::python_literal_collections::string_key;
use smallvec::SmallVec;
use tree_sitter::Node;

fn children(node: Node) -> SmallVec<[Node; 4]> {
    node.named_children(&mut node.walk())
        .filter(|child| !child.is_extra())
        .collect()
}

fn preceding_statement(node: Node) -> Option<Node> {
    let mut previous = node.prev_named_sibling()?;
    while previous.is_extra() {
        previous = previous.prev_named_sibling()?;
    }
    Some(previous)
}

fn exits(block: Node) -> bool {
    children(block)
        .last()
        .is_some_and(|stmt| matches!(stmt.kind(), "return_statement" | "raise_statement"))
}

fn parse_and_guard(previous: Node) -> Option<(Node, Node)> {
    match previous.kind() {
        "if_statement" => Some((preceding_statement(previous)?, previous)),
        "try_statement" => {
            let body = previous.child_by_field_name("body")?;
            let body_statements = children(body);
            let [parse, guard] = body_statements.as_slice() else {
                return None;
            };
            for clause in children(previous).into_iter().filter(|n| *n != body) {
                // An exception handler that can fall through would bypass
                // the checks on both the parser call and its result.
                if clause.kind() != "except_clause"
                    || !children(clause).last().is_some_and(|body| exits(*body))
                {
                    return None;
                }
            }
            Some((*parse, *guard))
        }
        _ => None,
    }
}

fn is_imported_call(call: Node, qualified: &str, code: &[u8], bindings: &PythonBindings) -> bool {
    call.kind() == "call"
        && call
            .child_by_field_name("function")
            .and_then(|function| bindings.qualify_imported_alias(function, code))
            .as_deref()
            == Some(qualified)
}

fn single_identifier_argument<'a>(call: Node, code: &'a [u8]) -> Option<&'a str> {
    let args = children(call.child_by_field_name("arguments")?);
    let [arg] = args.as_slice() else {
        return None;
    };
    let arg = unparen(*arg);
    (arg.kind() == "identifier").then(|| arg.utf8_text(code).ok())?
}

fn literal_host(node: Node, code: &[u8]) -> bool {
    string_key(node, code).is_some_and(|host| {
        host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })
    })
}

fn protected_attribute(name: &str) -> bool {
    matches!(name, "parse" | "urlparse" | "redirect")
}

fn protected_module(node: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    matches!(
        bindings.qualify_imported_alias(node, code).as_deref(),
        Some("flask" | "urllib" | "urllib.parse")
    )
}

#[derive(Clone, Copy)]
enum Reflection {
    AttributeWrite,
    Namespace,
}

fn reflective_builtin(
    mut function: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<Reflection> {
    let classify = |name: &str| match name {
        "setattr" | "delattr" => Some(Reflection::AttributeWrite),
        "vars" => Some(Reflection::Namespace),
        _ => None,
    };
    for _ in 0..8 {
        function = unparen(function);
        if let Some(kind) = function.utf8_text(code).ok().and_then(classify) {
            return Some(kind);
        }
        let Some(value) = bindings.assigned_value(function, code) else {
            break;
        };
        function = value;
    }
    let qualified = bindings.qualify_imported_alias(function, code)?;
    classify(qualified.strip_prefix("builtins.")?)
}

fn has_rebound_import_attribute(call: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let root = std::iter::successors(Some(call), |n| n.parent())
        .last()
        .unwrap_or(call);
    let mut stack = vec![root];
    for _ in 0..8_192 {
        let Some(node) = stack.pop() else {
            return false;
        };
        // A module namespace can escape through an alias or be updated by
        // methods as well as by an assignment to a subscript.
        if node.kind() == "attribute"
            && node
                .child_by_field_name("attribute")
                .is_some_and(|name| name.utf8_text(code) == Ok("__dict__"))
            && node
                .child_by_field_name("object")
                .is_some_and(|object| protected_module(object, code, bindings))
        {
            return true;
        }
        if node.kind() == "call"
            && let Some(function) = node.child_by_field_name("function")
            && let Some(kind) = reflective_builtin(function, code, bindings)
            && let Some(args) = node.child_by_field_name("arguments")
        {
            let args = children(args);
            let protected_receiver = args
                .first()
                .is_some_and(|node| protected_module(*node, code, bindings));
            match kind {
                Reflection::Namespace if protected_receiver => return true,
                Reflection::AttributeWrite
                    if protected_receiver
                        || args
                            .iter()
                            .any(|arg| matches!(arg.kind(), "list_splat" | "dictionary_splat"))
                        || args.get(1).is_some_and(|name| {
                            string_key(*name, code).is_none_or(protected_attribute)
                        }) =>
                {
                    return true;
                }
                _ => {}
            }
        }
        let targets = match node.kind() {
            "assignment" | "augmented_assignment" | "for_statement" | "for_in_clause" => {
                node.child_by_field_name("left").into_iter().collect()
            }
            "as_pattern" => node.child_by_field_name("alias").into_iter().collect(),
            "delete_statement" => children(node),
            _ => SmallVec::new(),
        };
        let mut rebound = false;
        for target in targets {
            visit_assignment_targets(target, &mut |target| {
                rebound |= target.kind() == "attribute"
                    && (target
                        .child_by_field_name("attribute")
                        .and_then(|n| n.utf8_text(code).ok())
                        .is_some_and(protected_attribute)
                        || target
                            .child_by_field_name("object")
                            .is_some_and(|object| protected_module(object, code, bindings)));
            });
        }
        if rebound {
            return true;
        }
        stack.extend(children(node));
    }
    true
}

fn rejected_component<'a>(condition: Node, parsed: &str, code: &'a [u8]) -> Option<&'a str> {
    let (left, operator, right) = comparison_parts(unparen(condition), code)?;
    let left = unparen(left);
    let right = unparen(right);
    if left.kind() != "attribute" {
        return None;
    }
    let object = unparen(left.child_by_field_name("object")?);
    if object.kind() != "identifier" || object.utf8_text(code).ok()? != parsed {
        return None;
    }
    let component = left
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    match component {
        "scheme" if operator == "!=" && string_key(right, code) == Some("https") => Some(component),
        "netloc" if operator == "!=" && literal_host(right, code) => Some(component),
        "netloc"
            if operator.split_whitespace().eq(["not", "in"])
                && matches!(right.kind(), "list" | "tuple" | "set") =>
        {
            let hosts = children(right);
            (!hosts.is_empty() && hosts.iter().all(|host| literal_host(*host, code)))
                .then_some(component)
        }
        _ => None,
    }
}

/// Prove that a Flask redirect forwards the same URL whose entire authority
/// and HTTPS scheme were checked. Restrict the proof to adjacent statements
/// so every path to the sink passed both comparisons without a rewrite.
pub(super) fn forwards_checked_https_origin(call: Node, code: &[u8]) -> bool {
    BINDINGS.with_borrow(|active| {
        let check = || {
            let bindings = active.as_ref()?;
            if !is_imported_call(call, "flask.redirect", code, bindings) {
                return None;
            }
            let payload = single_identifier_argument(call, code)?;
            let mut expression = call;
            let mut statement = expression.parent()?;
            while statement.kind() == "parenthesized_expression" {
                expression = statement;
                statement = expression.parent()?;
            }
            if !matches!(
                statement.kind(),
                "expression_statement" | "return_statement"
            ) || statement.named_child(0) != Some(expression)
                || statement.parent()?.kind() != "block"
            {
                return None;
            }
            let (parse, guard) = parse_and_guard(preceding_statement(statement)?)?;
            if parse.kind() != "expression_statement"
                || guard.kind() != "if_statement"
                || guard.child_by_field_name("alternative").is_some()
                || !exits(guard.child_by_field_name("consequence")?)
            {
                return None;
            }
            let assignment = parse.named_child(0).filter(|n| n.kind() == "assignment")?;
            let target = assignment.child_by_field_name("left")?;
            let parsed = target.utf8_text(code).ok()?;
            let parser_call = unparen(assignment.child_by_field_name("right")?);
            if target.kind() != "identifier"
                || assignment.child_by_field_name("type").is_some()
                || parsed == payload
                || !is_imported_call(parser_call, "urllib.parse.urlparse", code, bindings)
                || single_identifier_argument(parser_call, code)? != payload
            {
                return None;
            }
            let condition = unparen(guard.child_by_field_name("condition")?);
            if condition.kind() != "boolean_operator"
                || condition.child_by_field_name("operator")?.kind() != "or"
            {
                return None;
            }
            let left = rejected_component(condition.child_by_field_name("left")?, parsed, code)?;
            let right = rejected_component(condition.child_by_field_name("right")?, parsed, code)?;
            (left != right && !has_rebound_import_attribute(call, code, bindings)).then_some(())
        };
        check().is_some()
    })
}
