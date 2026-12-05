//! Response headers and status codes in Go handlers.

use super::fast_kind::FastKind;
use super::go_import_at;
use crate::patterns::go_jwt::{Binding, sole_binding, sole_local_binding};
use tree_sitter::Node;

const MAX_DEPTH: usize = 8;

/// A response header method call on a named receiver with a literal key.
pub(super) fn header_write<'t, 'c>(
    call: Node<'t>,
    code: &'c [u8],
) -> Option<(Node<'t>, &'c str, Node<'t>)> {
    let (header, method) = selector_call(call, code)?;
    let (writer, "Header") = selector_call(header, code)? else {
        return None;
    };
    if !matches!(method, "Set" | "Add")
        || writer.fkind() != "identifier"
        || header.child_by_field_name("arguments")?.named_child_count() != 0
    {
        return None;
    }
    let [key, value] = two_children(call.child_by_field_name("arguments")?)?;
    Some((writer, string_literal(key, code)?, value))
}

/// The next statement commits a redirect on this writer. An earlier use of
/// the writer may already have sent the headers or handed it to another call.
pub(super) fn redirects_response<'t>(call: Node<'t>, code: &'t [u8]) -> Option<()> {
    let (writer, key, payload) = header_write(call, code)?;
    if !key.eq_ignore_ascii_case("Location") {
        return None;
    }
    let statement = call
        .parent()
        .filter(|n| n.fkind() == "expression_statement")?;
    let list = statement
        .parent()
        .filter(|n| n.fkind() == "statement_list")?;
    let func = list.parent()?.parent()?;
    let parameters = func.child_by_field_name("parameters")?;
    let next = std::iter::successors(statement.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())?;
    let commit = only_child(next).filter(|_| next.fkind() == "expression_statement")?;
    let (receiver, "WriteHeader") = selector_call(commit, code)? else {
        return None;
    };
    let status = only_child(commit.child_by_field_name("arguments")?)?;
    if receiver.fkind() != "identifier"
        || !status_matches(
            status,
            code,
            &["301", "302", "303", "307", "308"],
            &[
                "StatusMovedPermanently",
                "StatusFound",
                "StatusSeeOther",
                "StatusTemporaryRedirect",
                "StatusPermanentRedirect",
            ],
        )
    {
        return None;
    }
    let root = writer_parameter(writer, parameters, code)?;
    let mut names = vec![root];
    for prior in list
        .named_children(&mut list.walk())
        .take_while(|n| n.start_byte() < statement.start_byte())
    {
        // A direct writer alias is harmless until it is used. Any other
        // reference includes possible writes, escapes and reassignments.
        if prior.fkind() == "short_var_declaration"
            && let Some(from) = only_child(prior.child_by_field_name("right")?)
            && from.fkind() == "identifier"
            && names.contains(&from.utf8_text(code).ok()?)
            && let Some(to) = only_child(prior.child_by_field_name("left")?)
            && to.fkind() == "identifier"
        {
            names.push(to.utf8_text(code).ok()?);
            continue;
        }
        if may_use_writer(prior, &names, code) {
            return None;
        }
    }
    (names.contains(&writer.utf8_text(code).ok()?)
        && names.contains(&receiver.utf8_text(code).ok()?)
        && !may_use_writer(payload, &names, code))
    .then_some(())
}

fn writer_parameter<'t>(mut name: Node<'t>, parameters: Node, code: &'t [u8]) -> Option<&'t str> {
    for _ in 0..MAX_DEPTH {
        let text = name.utf8_text(code).ok()?;
        match sole_local_binding(name, text, code)? {
            Binding::Param(ty) => {
                return (parameters.start_byte() <= ty.start_byte()
                    && ty.end_byte() <= parameters.end_byte()
                    && ty.fkind() == "qualified_type"
                    && ty.child_by_field_name("name")?.utf8_text(code) == Ok("ResponseWriter")
                    && go_import_at(ty.child_by_field_name("package")?, code)?.path == "net/http")
                    .then_some(text);
            }
            Binding::Value(alias)
                if alias.fkind() == "identifier" && alias.end_byte() < name.start_byte() =>
            {
                name = alias
            }
            _ => return None,
        }
    }
    None
}

fn may_use_writer(root: Node, names: &[&str], code: &[u8]) -> bool {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.fkind() == "identifier" && n.utf8_text(code).is_ok_and(|s| names.contains(&s)) {
            return true;
        }
        // A straight-line if arm ending in return cannot reach the header.
        if n.fkind() == "block"
            && root.fkind() == "if_statement"
            && n.parent() == Some(root)
            && let Some(list) = n.named_child(0).filter(|n| n.fkind() == "statement_list")
        {
            let mut cursor = list.walk();
            let mut stmts = list.named_children(&mut cursor).filter(|c| !c.is_extra());
            if stmts
                .find(|s| s.fkind() != "expression_statement")
                .is_some_and(|s| s.fkind() == "return_statement")
                && stmts.next().is_none()
            {
                continue;
            }
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    false
}

/// Resolve only a local's unique earlier binding. This keeps a status code
/// in another scope, a reassignment or an argument expression from counting.
pub(crate) fn status_matches<'t>(
    mut value: Node<'t>,
    bytes: &'t [u8],
    codes: &[&str],
    names: &[&str],
) -> bool {
    for _ in 0..MAX_DEPTH {
        value = crate::patterns::go_jwt::unparen(value);
        match value.kind() {
            "int_literal" => return value.utf8_text(bytes).is_ok_and(|s| codes.contains(&s)),
            "selector_expression" => {
                return value
                    .child_by_field_name("field")
                    .is_some_and(|field| field.utf8_text(bytes).is_ok_and(|s| names.contains(&s)))
                    && value
                        .child_by_field_name("operand")
                        .and_then(|pkg| go_import_at(pkg, bytes))
                        .is_some_and(|pkg| pkg.path == "net/http");
            }
            "identifier" => {
                let Some(Binding::Value(origin)) = sole_binding(
                    value,
                    value.utf8_text(bytes).unwrap_or_default(),
                    value,
                    bytes,
                ) else {
                    return false;
                };
                value = origin;
            }
            _ => return false,
        }
    }
    false
}

pub(super) fn selector_call<'n, 'c>(call: Node<'n>, code: &'c [u8]) -> Option<(Node<'n>, &'c str)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let sel = call.child_by_field_name("function")?;
    if sel.fkind() != "selector_expression" {
        return None;
    }
    Some((
        sel.child_by_field_name("operand")?,
        sel.child_by_field_name("field")?.utf8_text(code).ok()?,
    ))
}

pub(super) fn string_literal<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let text = node.utf8_text(code).ok()?;
    let quote = match node.fkind() {
        "interpreted_string_literal" if !text.contains('\\') => '"',
        "raw_string_literal" => '`',
        _ => return None,
    };
    text.strip_prefix(quote)?.strip_suffix(quote)
}

pub(super) fn only_child(node: Node) -> Option<Node> {
    (node.named_child_count() == 1)
        .then(|| node.named_child(0))
        .flatten()
}

pub(super) fn two_children(node: Node) -> Option<[Node; 2]> {
    if node.named_child_count() != 2 {
        return None;
    }
    Some([node.named_child(0)?, node.named_child(1)?])
}
