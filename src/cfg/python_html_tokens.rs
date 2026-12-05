//! Finite token checks on text appended to Django responses.

use super::fast_kind::FastKind;
use super::python_bindings::{PythonBindings, unparen};
use super::python_shapes::positional_args;
use tree_sitter::Node;

pub(super) fn django_write_checks_tokens(
    call: Node,
    payload: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    let Some(statement) = std::iter::successors(Some(call), |node| node.parent()).find(|node| {
        node.parent()
            .is_some_and(|parent| parent.fkind() == "block")
    }) else {
        return false;
    };
    std::iter::successors(statement.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .take(32)
    .any(|guard| {
        let Some(checked) = rejected_unless_token(guard, code, bindings) else {
            return false;
        };
        text_element_value(payload, code)
            .and_then(|value| rendered_identifier(value, code, bindings))
            .is_some_and(|value| bindings.same_binding(value, checked, code))
    })
}

fn rejected_unless_token<'t>(
    guard: Node<'t>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<Node<'t>> {
    if guard.fkind() != "if_statement" || guard.child_by_field_name("alternative").is_some() {
        return None;
    }
    let body = guard.child_by_field_name("consequence")?;
    let mut cursor = body.walk();
    let mut statements = body
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    if !matches!(
        statements.next()?.fkind(),
        "return_statement" | "raise_statement"
    ) || statements.next().is_some()
    {
        return None;
    }
    let condition = unparen(guard.child_by_field_name("condition")?);
    if condition.fkind() != "not_operator" {
        return None;
    }
    let call = unparen(condition.child_by_field_name("argument")?);
    let callee = call.child_by_field_name("function")?;
    if bindings.qualify_imported_alias(callee, code).as_deref() != Some("re.fullmatch")
        || bindings.attributes_may_be_written(&["fullmatch"])
    {
        return None;
    }
    let [pattern, checked] = plain_args::<2>(call)?;
    let text = literal_text(pattern, code)?;
    let text = text.strip_prefix('^').unwrap_or(text);
    let text = text.strip_suffix('$').unwrap_or(text);
    let tokens = text
        .strip_prefix('(')
        .and_then(|text| text.strip_suffix(')'))
        .map_or(text, |group| group.strip_prefix("?:").unwrap_or(group));
    if !tokens.split('|').all(|token| {
        !token.is_empty()
            && token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    }) {
        return None;
    }
    rendered_identifier(checked, code, bindings)
}

/// Limit the proof to element text, where the tokens cannot introduce markup.
fn text_element_value<'t>(value: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    fn operands(node: Node) -> Option<(Node, Node)> {
        let node = unparen(node);
        (node.child_by_field_name("operator")?.fkind() == "+").then_some((
            node.child_by_field_name("left")?,
            node.child_by_field_name("right")?,
        ))
    }
    let (prefix, close) = operands(value)?;
    let (open, content) = operands(prefix)?;
    let tag = literal_text(unparen(open), code)?
        .strip_prefix('<')?
        .strip_suffix('>')?;
    let close = literal_text(unparen(close), code)?
        .strip_prefix("</")?
        .strip_suffix('>')?;
    (tag == close && matches!(tag, "p" | "div" | "span" | "li" | "pre" | "code")).then_some(content)
}

fn rendered_identifier<'t>(
    expression: Node<'t>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<Node<'t>> {
    let expression = unparen(expression);
    let mut value = if expression.fkind() == "call" {
        let function = expression.child_by_field_name("function")?;
        if !bindings.unshadowed_builtin(function, "str", code) {
            return None;
        }
        plain_args::<1>(expression)?[0]
    } else {
        expression
    };
    for _ in 0..8 {
        value = unparen(value);
        if value.fkind() != "identifier" {
            return None;
        }
        match bindings.constant_candidate(value, code).map(unparen) {
            Some(rhs) if rhs.fkind() == "identifier" => value = rhs,
            _ => return plain_string(value, code, bindings, 8).then_some(value),
        }
    }
    None
}

fn plain_string(value: Node, code: &[u8], bindings: &PythonBindings, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let value = unparen(value);
    let is_string = |value| plain_string(value, code, bindings, depth - 1);
    if literal_text(value, code).is_some() {
        return true;
    }
    if value.fkind() == "identifier" {
        return bindings
            .constant_candidate(value, code)
            .is_some_and(is_string)
            || bindings.unpacked_value(value, 3, code).is_some_and(|rhs| {
                method_receiver(rhs, "partition", code)
                    .or_else(|| method_receiver(rhs, "rpartition", code))
                    .is_some_and(is_string)
            });
    }
    let Some(function) = value.child_by_field_name("function").map(unparen) else {
        return false;
    };
    if bindings.unshadowed_builtin(function, "str", code) {
        return plain_args::<1>(value).is_some_and(|[argument]| is_string(argument));
    }
    if let Some(receiver) = strip_receiver(value, code) {
        return is_string(receiver);
    }
    if let Some(lambda) = bindings.constant_candidate(function, code).map(unparen)
        && lambda.fkind() == "lambda"
        && let Some(parameters) = lambda.child_by_field_name("parameters")
        && parameters.named_child_count() == 1
        && let Some(parameter) = parameters
            .named_child(0)
            .filter(|node| node.fkind() == "identifier")
        && let Some(body) = lambda.child_by_field_name("body")
        && let Some(receiver) = strip_receiver(unparen(body), code)
        && receiver.fkind() == "identifier"
        && receiver.utf8_text(code) == parameter.utf8_text(code)
    {
        return plain_args::<1>(value).is_some_and(|[argument]| is_string(argument));
    }
    request_string_lookup(value, code, bindings)
}

fn request_string_lookup(call: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let Some(collection) = method_receiver(call, "get", code) else {
        return false;
    };
    let Some(request) = collection.child_by_field_name("object") else {
        return false;
    };
    if request.utf8_text(code) != Ok("request") || bindings.parameter(request, code).is_none() {
        return false;
    }
    let Some([key, default]) = plain_args::<2>(call) else {
        return false;
    };
    if literal_text(default, code).is_none() {
        return false;
    }
    let Some(field) = collection
        .child_by_field_name("attribute")
        .and_then(|name| name.utf8_text(code).ok())
    else {
        return false;
    };
    if bindings.attributes_may_be_written(&[field, "get"]) {
        return false;
    }
    match field {
        "GET" | "POST" | "COOKIES" => literal_text(key, code).is_some(),
        "META" => literal_text(key, code).is_some_and(|key| key.starts_with("HTTP_")),
        _ => false,
    }
}

fn strip_receiver<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    plain_args::<0>(call)?;
    method_receiver(call, "strip", code)
}

fn method_receiver<'t>(call: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let method = call.child_by_field_name("function")?;
    (method.child_by_field_name("attribute")?.utf8_text(code) == Ok(name))
        .then(|| method.child_by_field_name("object"))
        .flatten()
}

fn plain_args<const N: usize>(call: Node<'_>) -> Option<[Node<'_>; N]> {
    let args = call.child_by_field_name("arguments")?;
    let values = positional_args(call)?;
    (args
        .named_children(&mut args.walk())
        .filter(|node| !node.is_extra())
        .count()
        == N)
        .then(|| values.try_into().ok())
        .flatten()
}

fn literal_text<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    if node.fkind() != "string" {
        return None;
    }
    let raw = node.utf8_text(code).ok()?;
    ["\"\"\"", "'''", "\"", "'"]
        .into_iter()
        .find_map(|quote| raw.strip_prefix(quote)?.strip_suffix(quote))
        .filter(|text| !text.contains('\\'))
}
