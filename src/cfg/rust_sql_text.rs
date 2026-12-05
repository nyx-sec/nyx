//! SQL text that a function returns with a request string in a value position.
use super::helpers::node_str;
use super::rust_format_dirs::StringAccessor;
use super::rust_shell_words::literal;
use crate::auth_analysis::sql_semantics::{SqlClause, parse_sql_statement};
use tree_sitter::Node;

pub(crate) const RULE: &str = "rs.sql.request_text";

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnedSqlText {
    pub source: usize,
    pub construction: usize,
    pub accessor: Option<StringAccessor>,
}

/// One lexical path from a request read, through a plain Display operand,
/// to the returned text. Any intervening guard or use needs dataflow proof.
pub(super) fn returned_text(function: Node, code: &[u8]) -> Option<Box<ReturnedSqlText>> {
    if function.kind() != "function_item" {
        return None;
    }
    let block = function.child_by_field_name("body")?;
    let mut cursor = block.walk();
    let mut statements = block.named_children(&mut cursor).filter(|n| !n.is_extra());
    let source_binding = statements.next()?;
    let binding = statements.next()?;
    let tail = statements.next()?;
    if statements.next().is_some()
        || source_binding.kind() != "let_declaration"
        || binding.kind() != "let_declaration"
        || function.has_error()
    {
        return None;
    }
    let mac = binding.child_by_field_name("value")?;
    let (template, operand) = format_parts(mac, code)?;
    let result_name = identifier(binding.child_by_field_name("pattern")?, code)?;
    if identifier(source_binding.child_by_field_name("pattern")?, code)? != operand
        || !sql_value_hole(template)
        || !returns_text(tail, function, result_name, code)
    {
        return None;
    }
    let read = source_binding.child_by_field_name("value")?;
    if read.kind() != "call_expression" {
        return None;
    }
    let method = read.child_by_field_name("function")?;
    let receiver = identifier(method.child_by_field_name("value")?, code)?;
    let member = node_str(method.child_by_field_name("field")?, code)?;
    let args = read.child_by_field_name("arguments")?;
    if crate::labels::receiver_alias_prefix(receiver) != Some("Request")
        || !args
            .named_children(&mut args.walk())
            .all(|n| literal(n, code).is_some())
        || !crate::labels::rust_request_text_source(member)
    {
        return None;
    }
    let accessor = if source_binding
        .child_by_field_name("type")
        .and_then(|t| node_str(t, code))
        .is_some_and(super::language::rust_returns::standard_string_type)
    {
        None
    } else {
        Some(super::rust_format_dirs::accessor(read, code)?)
    };
    Some(Box::new(ReturnedSqlText {
        source: read.start_byte(),
        construction: mac.start_byte(),
        accessor,
    }))
}

fn identifier<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    (node.kind() == "identifier")
        .then(|| node_str(node, code))
        .flatten()
}

fn format_parts<'a>(mac: Node, code: &'a [u8]) -> Option<(&'a str, &'a str)> {
    if !super::rust_request::plain_format_macro(mac, code) {
        return None;
    }
    let parts =
        super::expressions::numeric_values::split_format_macro_segments(mac.named_child(1)?);
    let [template, value] = parts.as_slice() else {
        return None;
    };
    let ([template], [value]) = (template.as_slice(), value.as_slice()) else {
        return None;
    };
    Some((literal(*template, code)?, identifier(*value, code)?))
}

fn returns_text(tail: Node, function: Node, name: &str, code: &[u8]) -> bool {
    let Some(ty) = function
        .child_by_field_name("return_type")
        .and_then(|t| node_str(t, code))
    else {
        return false;
    };
    if super::language::rust_returns::standard_string_type(ty) {
        return super::rust_request::has_handler_shape(function, code)
            && identifier(tail, code) == Some(name);
    }
    if !super::rust_request::has_handler_shape(function, code) || tail.kind() != "call_expression" {
        return false;
    }
    let Some(callee) = tail.child_by_field_name("function") else {
        return false;
    };
    if callee.kind() != "scoped_identifier"
        || callee
            .child_by_field_name("path")
            .and_then(|p| node_str(p, code))
            != Some(ty)
        || !matches!(
            callee
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code)),
            Some("ok" | "new" | "from")
        )
    {
        return false;
    }
    let Some(args) = tail
        .child_by_field_name("arguments")
        .filter(|a| a.named_child_count() == 1)
    else {
        return false;
    };
    let Some(mut value) = args.named_child(0) else {
        return false;
    };
    if value.kind() == "reference_expression" {
        let Some(inner) = value.child_by_field_name("value") else {
            return false;
        };
        value = inner;
    }
    identifier(value, code) == Some(name)
        || format_parts(value, code).is_some_and(|(_, v)| v == name)
}

fn sql_value_hole(template: &str) -> bool {
    let Some((left, right)) = template.split_once("{}") else {
        return false;
    };
    // The synthetic bind stands only for this Display operand. Existing
    // bind markers and multi-statement strings have no single attribution.
    if template.contains(['?', '$', ':', '@', ';', '#'])
        || template.contains("--")
        || template.contains("/*")
    {
        return false;
    }
    let (left, right) = match (left.strip_suffix('\''), right.strip_prefix('\'')) {
        (Some(l), Some(r)) => (l, r),
        _ => (left, right),
    };
    parse_sql_statement(&format!("{left}?{right}")).is_some_and(|stmt| {
        matches!(stmt.placeholders.as_slice(), [p]
            if p.column.is_some() && matches!(p.clause, SqlClause::Where | SqlClause::On | SqlClause::Set | SqlClause::Values))
    })
}
