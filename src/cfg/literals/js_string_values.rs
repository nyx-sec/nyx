use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::helpers::unwrap_ts_expression_wrappers;
use crate::cfg::language::nest;
use crate::labels::Kind;
use tree_sitter::Node;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Value {
    String,
    PlainRequestData,
}

/// The receiver is a string whenever a string method on it can complete.
/// A missing header or split element would throw before reaching the sink.
pub(in crate::cfg) fn js_known_string_receiver(value: Node, code: &[u8]) -> bool {
    value_kind(value, code, 12) == Some(Value::String)
}

fn value_kind(node: Node, code: &[u8], depth: u8) -> Option<Value> {
    let depth = depth.checked_sub(1)?;
    let node = unwrap_ts_expression_wrappers(node);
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
                if kind == Value::PlainRequestData {
                    let body = containing_block(node)?;
                    if !binding_used_only_at(node, Some(declaration), body, code) {
                        return None;
                    }
                }
                return Some(kind);
            }
            if nest::is_plain_request_input(node, code) {
                return Some(Value::PlainRequestData);
            }
            nest::is_string_input(node, code).then_some(Value::String)
        }
        "member_expression" | "subscript_expression" => (nest::is_string_input(node, code)
            || super::js_request_headers::is_express_scalar_header(node, code))
        .then_some(Value::String),
        "call_expression" => {
            let callee = node.child_by_field_name("function")?;
            if intrinsic_string_call(node, code) {
                return Some(Value::String);
            }
            if let Some((receiver, "join")) = method_call(node, code) {
                let literal_separator = no_arguments(node)
                    || argument(node).is_some_and(|separator| separator.fkind() == "string");
                return (literal_separator
                    && (split_string_element(receiver, code, depth)
                        || fresh_split_array(receiver, code, depth).is_some()))
                .then_some(Value::String);
            }
            if let Some(receiver) = trim_receiver(node, code) {
                classify(receiver)?;
                return Some(Value::String);
            }
            trim_helper_kind(node, callee, code, depth)
        }
        _ => None,
    }
}

fn combine(left: Value, right: Value) -> Value {
    if left == Value::String && right == Value::String {
        Value::String
    } else {
        Value::PlainRequestData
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

pub(super) fn const_binding<'t>(node: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Node<'t>, bool)> {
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
    binding_uses_are(read, declaration.as_slice(), scope, code)
}

fn binding_uses_are(read: Node, other_uses: &[Node], scope: Node, code: &[u8]) -> bool {
    js_binding_reads_match(read, scope, code, |node| other_uses.contains(&node))
}

pub(in crate::cfg) fn js_binding_reads_match(
    read: Node,
    scope: Node,
    code: &[u8],
    accepts: impl Fn(Node) -> bool,
) -> bool {
    if read.fkind() != "identifier" {
        return false;
    }
    let Ok(name) = read.utf8_text(code) else {
        return false;
    };
    let mut pending = vec![scope];
    while let Some(node) = pending.pop() {
        if node.fkind() == "with_statement" {
            return false;
        }
        if matches!(
            node.fkind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            let Ok(spelling) = node.utf8_text(code) else {
                return false;
            };
            // An escape can spell the same binding or a direct eval.
            if spelling.contains('\\')
                || node.fkind() == "identifier" && spelling == "eval"
                || spelling == name && node != read && !accepts(node)
            {
                return false;
            }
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

/// A same-block copy loop keeps a fresh array local and uses only its direct
/// push and join methods. This is a type proof, independent of taint flow.
fn fresh_split_array(receiver: Node, code: &[u8], depth: u8) -> Option<()> {
    if receiver.fkind() != "identifier" {
        return None;
    }
    let (binding, initializer, false) = const_binding(receiver, code)? else {
        return None;
    };
    if initializer.fkind() != "array"
        || !initializer
            .children(&mut initializer.walk())
            .all(|node| node.is_extra() || matches!(node.fkind(), "[" | "]"))
    {
        return None;
    }
    let declaration = binding.parent()?.parent()?;
    let join_statement = containing_statement(receiver)?;
    let scope = join_statement.parent()?;
    let push_receiver = std::iter::successors(join_statement.prev_named_sibling(), |sibling| {
        sibling.prev_named_sibling()
    })
    .take_while(|statement| *statement != declaration)
    .find_map(|statement| {
        let (push_receiver, split) = split_copy(statement, code)?;
        (same_identifier(receiver, push_receiver, code) && split_string_element(split, code, depth))
            .then_some(push_receiver)
    })?;

    (binding_uses_are(receiver, &[binding, push_receiver], scope, code)
        && array_intrinsics_available(scope, code))
    .then_some(())
}

fn split_copy<'t>(statement: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
    if statement.fkind() != "for_in_statement"
        || statement.child_by_field_name("kind")?.fkind() != "const"
        || statement.child_by_field_name("operator")?.fkind() != "of"
        || statement
            .children(&mut statement.walk())
            .any(|node| node.fkind() == "await")
    {
        return None;
    }
    let token = statement.child_by_field_name("left")?;
    let body = statement.child_by_field_name("body")?;
    let body = if body.fkind() == "statement_block" {
        only_named_child(body)?
    } else {
        body
    };
    if body.fkind() != "expression_statement" {
        return None;
    }
    let push = only_named_child(body)?;
    let (receiver, "push") = method_call(push, code)? else {
        return None;
    };
    let split = unwrap_parens(statement.child_by_field_name("right")?);
    same_identifier(token, argument(push)?, code).then_some((receiver, split))
}

fn only_named_child(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

fn same_identifier(left: Node, right: Node, code: &[u8]) -> bool {
    left.fkind() == "identifier"
        && right.fkind() == "identifier"
        && left.utf8_text(code).ok() == right.utf8_text(code).ok()
}

fn array_intrinsics_available(scope: Node, code: &[u8]) -> bool {
    let root = std::iter::successors(Some(scope), |node| node.parent())
        .last()
        .unwrap_or(scope);
    if root.has_error() {
        return false;
    }
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        match node.fkind() {
            "with_statement" => return false,
            "identifier"
            | "property_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
                if node
                    .utf8_text(code)
                    .is_ok_and(|name| name.contains("\\u") || array_intrinsic_name(name)) =>
            {
                return false;
            }
            "string" | "template_string"
                if node.utf8_text(code).is_ok_and(|text| {
                    text.len() >= 2 && array_intrinsic_name(&text[1..text.len() - 1])
                }) =>
            {
                return false;
            }
            _ => {}
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    true
}

fn array_intrinsic_name(name: &str) -> bool {
    matches!(
        name,
        "Array" | "prototype" | "__proto__" | "getPrototypeOf" | "setPrototypeOf" | "eval"
    )
}

pub(super) fn method_call<'a, 't>(node: Node<'t>, code: &'a [u8]) -> Option<(Node<'t>, &'a str)> {
    if node.fkind() != "call_expression" || node.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let callee = node.child_by_field_name("function").filter(|callee| {
        callee.fkind() == "member_expression"
            && callee.child_by_field_name("optional_chain").is_none()
    })?;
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
        args.fkind() == "arguments"
            && args
                .named_children(&mut args.walk())
                .all(|node| node.is_extra())
    })
}

fn argument(call: Node) -> Option<Node> {
    let args = call
        .child_by_field_name("arguments")
        .filter(|args| args.fkind() == "arguments")?;
    only_named_child(args).filter(|node| node.fkind() != "spread_element")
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

fn trim_helper_kind(call: Node, callee: Node, code: &[u8], depth: u8) -> Option<Value> {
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
    if same_identifier(receiver, parameter, code) {
        return value_kind(input, code, depth).map(|_| Value::String);
    }
    (same_identifier(argument(receiver)?, parameter, code) && intrinsic_string_call(receiver, code))
        .then_some(Value::String)
}

fn intrinsic_string_call(call: Node, code: &[u8]) -> bool {
    call.fkind() == "call_expression"
        && call.child_by_field_name("optional_chain").is_none()
        && call
            .child_by_field_name("arguments")
            .is_some_and(|args| args.fkind() == "arguments")
        && call.child_by_field_name("function").is_some_and(|callee| {
            callee.fkind() == "identifier"
                && callee.utf8_text(code).ok() == Some("String")
                && is_unshadowed_string(callee, code)
        })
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
