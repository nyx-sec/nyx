use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::language::nest;
use crate::labels::Kind;
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    String,
    PlainQuery,
}

/// The receiver is a string whenever a string method on it can complete.
/// A missing header or split element would throw before reaching the sink.
pub(in crate::cfg) fn js_known_string_receiver(value: Node, code: &[u8]) -> bool {
    value_kind(value, code, 12) == Some(Value::String)
}

fn value_kind(node: Node, code: &[u8], depth: u8) -> Option<Value> {
    let depth = depth.checked_sub(1)?;
    let node = unwrap_parens(node);
    let classify = |node| value_kind(node, code, depth);
    match node.fkind() {
        "string" | "template_string" => Some(Value::String),
        "binary_expression" => {
            let left = node.child_by_field_name("left")?;
            let right = node.child_by_field_name("right")?;
            match node.child_by_field_name("operator")?.fkind() {
                "+" if [left, right].into_iter().any(|side| {
                    matches!(unwrap_parens(side).fkind(), "string" | "template_string")
                }) =>
                {
                    Some(Value::String)
                }
                "||" | "??" | "&&" => Some(combine(classify(left)?, classify(right)?)),
                _ => None,
            }
        }
        "ternary_expression" => Some(combine(
            classify(node.child_by_field_name("consequence")?)?,
            classify(node.child_by_field_name("alternative")?)?,
        )),
        "identifier" => {
            if let Some((declaration, initializer, destructured)) = const_binding(node, code) {
                if destructured {
                    return split_string_element(initializer, code, depth).then_some(Value::String);
                }
                let kind = classify(initializer)?;
                if kind == Value::PlainQuery {
                    let body = containing_block(node)?;
                    if !binding_used_only_at(node, Some(declaration), body, code) {
                        return None;
                    }
                }
                return Some(kind);
            }
            if nest::is_plain_query_input(node, code) {
                return Some(Value::PlainQuery);
            }
            nest::is_string_input(node, code).then_some(Value::String)
        }
        "member_expression" => nest::is_string_input(node, code).then_some(Value::String),
        "call_expression" => {
            let callee = node.child_by_field_name("function")?;
            if callee.fkind() == "identifier"
                && callee.utf8_text(code).ok() == Some("String")
                && is_unshadowed_string(callee, code)
            {
                return Some(Value::String);
            }
            if let Some((receiver, "join")) = method_call(node, code) {
                let literal_separator = no_arguments(node)
                    || argument(node).is_some_and(|separator| separator.fkind() == "string");
                return (literal_separator && split_string_element(receiver, code, depth))
                    .then_some(Value::String);
            }
            if let Some(receiver) = trim_receiver(node, code) {
                classify(receiver)?;
                return Some(Value::String);
            }
            let argument = trim_helper_argument(node, callee, code)?;
            classify(argument).map(|_| Value::String)
        }
        _ => None,
    }
}

fn combine(left: Value, right: Value) -> Value {
    if left == Value::String && right == Value::String {
        Value::String
    } else {
        Value::PlainQuery
    }
}

fn containing_statement(node: Node) -> Option<Node> {
    for parent in std::iter::successors(node.parent(), |node| node.parent()) {
        if lookup_node("typescript", parent) == Kind::Function
            || matches!(
                parent.fkind(),
                "for_statement" | "for_in_statement" | "switch_statement" | "with_statement"
            )
        {
            return None;
        }
        if parent
            .parent()
            .is_some_and(|block| block.fkind() == "statement_block")
        {
            return Some(parent);
        }
    }
    None
}

fn containing_block(node: Node) -> Option<Node> {
    containing_statement(node)?.parent()
}

fn const_binding<'t>(node: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Node<'t>, bool)> {
    let name = node.utf8_text(code).ok()?;
    let statement = containing_statement(node)?;
    for earlier in std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    }) {
        if earlier.fkind() != "lexical_declaration" {
            continue;
        }
        for declaration in earlier.named_children(&mut earlier.walk()) {
            let Some(pattern) = declaration.child_by_field_name("name") else {
                continue;
            };
            let binding = if pattern.fkind() == "array_pattern" && pattern.named_child_count() == 1
            {
                pattern.named_child(0)?
            } else {
                pattern
            };
            if binding.fkind() != "identifier" || binding.utf8_text(code).ok() != Some(name) {
                continue;
            }
            if !earlier
                .child_by_field_name("kind")
                .is_some_and(|kind| kind.fkind() == "const")
            {
                return None;
            }
            return Some((
                binding,
                declaration.child_by_field_name("value")?,
                pattern != binding,
            ));
        }
    }
    None
}

pub(in crate::cfg) fn js_has_single_read(read: Node, scope: Node, code: &[u8]) -> bool {
    binding_used_only_at(read, None, scope, code)
}

fn binding_used_only_at(read: Node, declaration: Option<Node>, scope: Node, code: &[u8]) -> bool {
    if read.fkind() != "identifier" {
        return false;
    }
    let Ok(name) = read.utf8_text(code) else {
        return false;
    };
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        if node.fkind() == "with_statement"
            || (node.fkind() == "identifier" && node.utf8_text(code).ok() == Some("eval"))
        {
            return false;
        }
        if matches!(
            node.fkind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) && node.utf8_text(code).ok() == Some(name)
            && node != read
            && declaration != Some(node)
        {
            return false;
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    true
}

fn split_string_element(node: Node, code: &[u8], depth: u8) -> bool {
    let Some((receiver, "split")) = method_call(node, code) else {
        return false;
    };
    argument(node).is_some_and(|separator| matches!(separator.fkind(), "string" | "regex"))
        && value_kind(receiver, code, depth) == Some(Value::String)
}

fn method_call<'a, 't>(node: Node<'t>, code: &'a [u8]) -> Option<(Node<'t>, &'a str)> {
    let callee = node
        .child_by_field_name("function")
        .filter(|callee| callee.fkind() == "member_expression")?;
    Some((
        callee.child_by_field_name("object")?,
        callee
            .child_by_field_name("property")?
            .utf8_text(code)
            .ok()?,
    ))
}

fn no_arguments(call: Node) -> bool {
    call.child_by_field_name("arguments").is_some_and(|args| {
        args.named_children(&mut args.walk())
            .all(|node| node.is_extra())
    })
}

fn argument(call: Node) -> Option<Node> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut arguments = args
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let first = arguments
        .next()
        .filter(|node| node.fkind() != "spread_element")?;
    arguments.next().is_none().then_some(first)
}

fn trim_receiver<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (receiver, "trim") = method_call(call, code)? else {
        return None;
    };
    no_arguments(call).then_some(receiver)
}

fn arrow_body(arrow: Node) -> Option<Node> {
    (arrow.fkind() == "arrow_function"
        && !arrow
            .children(&mut arrow.walk())
            .any(|node| node.fkind() == "async"))
    .then(|| arrow.child_by_field_name("body"))
    .flatten()
}

fn arrow_parameter(arrow: Node) -> Option<Node> {
    if let Some(parameter) = arrow.child_by_field_name("parameter") {
        return (parameter.fkind() == "identifier").then_some(parameter);
    }
    let params = arrow.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    let mut params = params
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let parameter = params.next()?;
    if parameter.child_by_field_name("value").is_some() {
        return None;
    }
    let binding = parameter
        .child_by_field_name("pattern")
        .unwrap_or(parameter);
    (params.next().is_none() && binding.fkind() == "identifier").then_some(binding)
}

fn trim_helper_argument<'t>(call: Node<'t>, callee: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (_, helper, false) = const_binding(callee, code)? else {
        return None;
    };
    let (arrow, trim, input) = if let Some(operand) = argument(call) {
        (helper, arrow_body(helper)?, operand)
    } else if no_arguments(call) && helper.fkind() == "call_expression" {
        let factory = helper
            .child_by_field_name("function")
            .filter(|node| node.fkind() == "identifier")?;
        let (_, factory, false) = const_binding(factory, code)? else {
            return None;
        };
        let closure = arrow_body(factory)?;
        let params = closure.child_by_field_name("parameters")?;
        if params
            .named_children(&mut params.walk())
            .any(|node| !node.is_extra())
        {
            return None;
        }
        (factory, arrow_body(closure)?, argument(helper)?)
    } else {
        return None;
    };
    let parameter = arrow_parameter(arrow)?;
    let receiver = trim_receiver(trim, code)?;
    (receiver.fkind() == "identifier"
        && receiver.utf8_text(code).ok()? == parameter.utf8_text(code).ok()?)
    .then_some(input)
}

/// Any use other than a direct call can bind, shadow, overwrite, or expose
/// the builtin. Bail out on files that exercise those possibilities.
pub(in crate::cfg) fn is_unshadowed_string(callee: Node, code: &[u8]) -> bool {
    let root = std::iter::successors(Some(callee), |node| node.parent()).last();
    if root.is_some_and(|node| node.has_error()) {
        return false;
    }
    let mut pending: Vec<_> = root.into_iter().collect();
    while let Some(node) = pending.pop() {
        if node.fkind() == "with_statement" {
            return false;
        }
        if matches!(node.fkind(), "string" | "template_string")
            && matches!(
                node.utf8_text(code).ok(),
                Some("'String'" | "\"String\"" | "`String`")
            )
        {
            return false;
        }
        if matches!(
            node.fkind(),
            "identifier"
                | "type_identifier"
                | "property_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            match node.utf8_text(code).ok() {
                Some("eval") => return false,
                Some(name) if name.contains("\\u") => return false,
                Some("String")
                    if !node.parent().is_some_and(|parent| {
                        parent.fkind() == "call_expression"
                            && parent.child_by_field_name("function") == Some(node)
                    }) =>
                {
                    return false;
                }
                _ => {}
            }
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    true
}
