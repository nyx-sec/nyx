//! Resolve Python `match` dispatch for locally provable string subjects.

use std::borrow::Cow;

use smallvec::SmallVec;
use tree_sitter::Node;

use super::{FastKind, expressions::conditions::parse_int_literal, node_str, unwrap_parens};

/// Return the first matching case or a proven no-match. Unknown patterns or
/// guards on potentially matching cases keep the ordinary CFG dispatch.
pub(super) fn select_case<'tree>(
    statement: Node<'tree>,
    cases: &[(Node<'tree>, bool)],
    code: &[u8],
) -> Option<Option<Node<'tree>>> {
    if statement.has_error() || has_comma(statement) {
        return None;
    }
    let subject = unwrap_parens(statement.child_by_field_name("subject")?);
    let mut bindings = SmallVec::<[&str; 2]>::new();
    let value = string_subject(statement, subject, code, &mut bindings)?;
    if !scope_supports_resolution(statement, &bindings, code) {
        return None;
    }
    for &(case, is_default) in cases {
        if has_comma(case) {
            return None;
        }
        let guarded = case.child_by_field_name("guard").is_some();
        if is_default && !guarded {
            return Some(Some(case));
        }
        let pattern = case
            .named_children(&mut case.walk())
            .find(|node| node.fkind() == "case_pattern")?;
        if string_pattern_matches(pattern, &value, code)? {
            return (!guarded).then_some(Some(case));
        }
    }
    Some(None)
}

fn string_subject<'tree, 'code>(
    statement: Node<'tree>,
    subject: Node<'tree>,
    code: &'code [u8],
    bindings: &mut SmallVec<[&'code str; 2]>,
) -> Option<Cow<'code, str>> {
    let (expression, context) = if subject.fkind() == "identifier" {
        let name = node_str(subject, code)?;
        let (assignment, value) = preceding_assignment(statement, name, code)?;
        bindings.push(name);
        (unwrap_parens(value), assignment)
    } else {
        (subject, statement)
    };
    if let Some(value) = plain_string(expression, code) {
        return Some(Cow::Borrowed(value));
    }
    if expression.fkind() != "subscript" || has_comma(expression) {
        return None;
    }
    let mut base = unwrap_parens(expression.child_by_field_name("value")?);
    if base.fkind() == "identifier" {
        let name = node_str(base, code)?;
        let (_, value) = preceding_assignment(context, name, code)?;
        bindings.push(name);
        base = unwrap_parens(value);
    }
    let value = plain_string(base, code)?;
    let index = unwrap_parens(expression.child_by_field_name("subscript")?);
    let position = if index.fkind() == "unary_operator"
        && index.child_by_field_name("operator")?.fkind() == "-"
    {
        let magnitude = parse_int_literal(index.child_by_field_name("argument")?, code)?;
        magnitude.checked_neg()?
    } else {
        parse_int_literal(index, code)?
    };
    let ch = if position < 0 {
        value
            .chars()
            .rev()
            .nth(usize::try_from(position.unsigned_abs() - 1).ok()?)?
    } else {
        value.chars().nth(usize::try_from(position).ok()?)?
    };
    Some(Cow::Owned(ch.to_string()))
}

/// Only inspect the previous statement in the same suite. Evaluating other
/// code between assignment and use could invalidate the local value.
fn preceding_assignment<'tree>(
    context: Node<'tree>,
    name: &str,
    code: &[u8],
) -> Option<(Node<'tree>, Node<'tree>)> {
    let mut previous = context.prev_named_sibling()?;
    while previous.fkind() == "comment" {
        previous = previous.prev_named_sibling()?;
    }
    if previous.fkind() != "expression_statement" || previous.has_error() {
        return None;
    }
    let assignment = previous.named_child(0)?;
    if assignment.fkind() != "assignment" || assignment.child_by_field_name("type").is_some() {
        return None;
    }
    let target = assignment.child_by_field_name("left")?;
    if target.fkind() != "identifier" || node_str(target, code)? != name {
        return None;
    }
    Some((previous, assignment.child_by_field_name("right")?))
}

fn scope_supports_resolution(statement: Node<'_>, bindings: &[&str], code: &[u8]) -> bool {
    let scope = std::iter::successors(statement.parent(), |node| node.parent()).find(|node| {
        matches!(
            node.fkind(),
            "function_definition" | "class_definition" | "module"
        )
    });
    let Some(function) = scope.filter(|node| node.fkind() == "function_definition") else {
        // Class bodies and dynamic module execution may use custom local mappings.
        return bindings.is_empty();
    };
    let Some(source) = node_str(function, code) else {
        return false;
    };
    if source.is_ascii()
        && (bindings.is_empty() || !source.contains("global") && !source.contains("nonlocal"))
    {
        return true;
    }
    // Python normalizes identifiers. Restrict the textual binding comparison to
    // functions with ASCII identifiers and names that cannot be rebound from
    // outside the function's local scope, including by a nested function.
    let mut pending = vec![function];
    while let Some(node) = pending.pop() {
        match node.fkind() {
            "identifier" if node_str(node, code).is_none_or(|name| !name.is_ascii()) => {
                return false;
            }
            "global_statement" | "nonlocal_statement"
                if node.named_children(&mut node.walk()).any(|name| {
                    node_str(name, code).is_some_and(|name| bindings.contains(&name))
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

fn has_comma(node: Node<'_>) -> bool {
    node.children(&mut node.walk())
        .any(|child| child.fkind() == ",")
}

/// A plain Python string has no prefix, escaping, or interpolation.
fn plain_string<'code>(node: Node<'_>, code: &'code [u8]) -> Option<&'code str> {
    if node.fkind() != "string" {
        return None;
    }
    let text = node_str(node, code)?;
    let delimiter = text.get(..1)?;
    let quote = match delimiter {
        "\"" => '"',
        "'" => '\'',
        _ => return None,
    };
    let inner = text.strip_prefix(delimiter)?.strip_suffix(delimiter)?;
    (!inner.contains([quote, '\\', '\r', '\n', '\0'])).then_some(inner)
}

fn string_pattern_matches(pattern: Node<'_>, value: &str, code: &[u8]) -> Option<bool> {
    let mut matched = false;
    let mut pending = vec![pattern];
    while let Some(node) = pending.pop() {
        match node.fkind() {
            "case_pattern" | "union_pattern" => {
                pending.extend(
                    node.children(&mut node.walk())
                        .filter(|part| !matches!(part.fkind(), "comment" | "|")),
                );
            }
            "string" => matched |= plain_string(node, code)? == value,
            _ => return None,
        }
    }
    Some(matched)
}
