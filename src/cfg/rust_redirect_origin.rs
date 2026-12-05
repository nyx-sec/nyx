//! Literal origin prefixes tested against an immutable standard string.
use super::{helpers::node_str, rust_shell_words, rust_std_names};
use tree_sitter::Node;

// Return the sole non-comment child of a statement, block, or argument list.
fn only_child(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let child = children.next()?;
    children.next().is_none().then_some(child)
}

fn expression(statement: Node) -> Option<Node> {
    if statement.kind() == "expression_statement" {
        only_child(statement)
    } else {
        Some(statement)
    }
}

fn previous(node: Node) -> Option<Node> {
    std::iter::successors(node.prev_named_sibling(), |n| n.prev_named_sibling())
        .find(|n| !n.is_extra())
}

/// A direct redirect on the passing arm, or immediately after a rejecting
/// return. Check the argument at the sink: taking a substring of a validated
/// URL can discard its origin.
pub(super) fn checked_destination(call: Node, code: &[u8]) -> Option<()> {
    if call.kind() != "call_expression" || !rust_std_names::redirect_methods_available() {
        return None;
    }
    let callee = node_str(call.child_by_field_name("function")?, code)?;
    if !matches!(
        callee,
        "Redirect::to" | "Redirect::temporary" | "Redirect::permanent"
    ) {
        return None;
    }
    let mut arg = only_child(call.child_by_field_name("arguments")?)?;
    if arg.kind() == "reference_expression" {
        arg = only_child(arg)?;
    }
    if arg.kind() != "identifier" {
        return None;
    }
    let target = node_str(arg, code)?;
    let mut stmt = call;
    while let Some(parent) = stmt.parent() {
        match parent.kind() {
            "return_expression" | "expression_statement" | "parenthesized_expression" => {
                stmt = parent
            }
            "block" => break,
            _ => return None,
        }
    }
    let (guard, passing_true) = if let Some(previous) = previous(stmt) {
        let guard = expression(previous)?;
        let reject = guard.child_by_field_name("consequence")?;
        if expression(only_child(reject)?)?.kind() != "return_expression" {
            return None;
        }
        (guard, false)
    } else {
        let block = stmt.parent()?;
        let parent = block.parent()?;
        if parent.kind() == "else_clause" {
            (parent.parent()?, false)
        } else if parent.child_by_field_name("consequence") == Some(block) {
            (parent, true)
        } else {
            return None;
        }
    };
    if guard.kind() != "if_expression" || guard.has_error() {
        return None;
    }
    let (subject, negated) = origin_guard(guard, code)?;
    (target == subject && passing_true != negated).then_some(())
}

fn origin_guard<'a>(ast: Node, code: &'a [u8]) -> Option<(&'a str, bool)> {
    let mut condition = ast.child_by_field_name("condition")?;
    let mut negated = false;
    for _ in 0..8 {
        match condition.kind() {
            "parenthesized_expression" => condition = condition.named_child(0)?,
            "unary_expression" if condition.child(0)?.kind() == "!" => {
                negated = !negated;
                condition = condition.named_child(0)?;
            }
            _ => break,
        }
    }
    if condition.kind() != "call_expression" {
        return None;
    }
    let method = condition.child_by_field_name("function")?;
    if method.kind() != "field_expression"
        || node_str(method.child_by_field_name("field")?, code)? != "starts_with"
    {
        return None;
    }
    let receiver = method.child_by_field_name("value")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let arg = only_child(condition.child_by_field_name("arguments")?)?;
    if !absolute_origin_prefix(rust_shell_words::literal(arg, code)?) {
        return None;
    }
    let subject = node_str(receiver, code)?;
    let declaration = rust_shell_words::immutable_local(condition, subject, code)?.parent()?;
    let ty = node_str(declaration.child_by_field_name("type")?, code)?;
    matches!(
        ty,
        "String" | "std::string::String" | "::std::string::String" | "&str"
    )
    .then_some((subject, negated))
}

fn absolute_origin_prefix(prefix: &str) -> bool {
    let Some(authority) = prefix
        .strip_prefix("https://")
        .or_else(|| prefix.strip_prefix("http://"))
        .and_then(|rest| rest.strip_suffix('/'))
    else {
        return false;
    };
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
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
}
