use super::js_string_values::js_has_single_read;
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::helpers::{node_str, unwrap_ts_expression_wrappers};
use crate::labels::Kind;
use tree_sitter::Node;

/// Use the Express request interface's native IncomingMessage header
/// contract for exported request/response handlers. A field assertion
/// such as `value as string` cannot introduce this information.
pub(super) fn is_express_scalar_header(value: Node, code: &[u8]) -> bool {
    let Some((receiver, key)) = header_access(value, code) else {
        return false;
    };
    if key.is_empty()
        || !key
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        || matches!(key, "set-cookie" | "constructor" | "prototype")
    {
        return false;
    }
    let Some(name) = node_str(receiver, code).filter(|_| receiver.fkind() == "identifier") else {
        return false;
    };
    let Some(handler) = std::iter::successors(value.parent(), |node| node.parent())
        .find(|node| lookup_node("typescript", *node) == Kind::Function)
    else {
        return false;
    };
    if handler.child_by_field_name("type_parameters").is_some() {
        return false;
    }

    let owner = match handler.parent() {
        Some(declarator) if declarator.fkind() == "variable_declarator" => declarator
            .parent()
            .and_then(|declaration| declaration.parent()),
        direct => direct,
    };
    let Some(root) = owner
        .filter(|owner| owner.fkind() == "export_statement")
        .and_then(|export| export.parent())
        .filter(|root| root.fkind() == "program")
    else {
        return false;
    };

    let Some(params) = handler.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = params.walk();
    let mut params = params
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let Some(req) = params.next() else {
        return false;
    };
    let Some(res) = params.next() else {
        return false;
    };
    if req
        .child_by_field_name("pattern")
        .and_then(|pattern| node_str(pattern, code))
        != Some(name)
        || !imported_formal_type(req, "express", "Request", root, code)
        || !imported_formal_type(res, "express", "Response", root, code)
    {
        return false;
    }
    // The request cannot be replaced, passed to a mutating helper or
    // modified through another reference before this read.
    handler
        .child_by_field_name("body")
        .is_some_and(|body| js_has_single_read(receiver, body, code))
}

fn header_access<'c, 't>(value: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str)> {
    let headers = unwrap_ts_expression_wrappers(value.child_by_field_name("object")?);
    if headers.fkind() != "member_expression"
        || node_str(headers.child_by_field_name("property")?, code)? != "headers"
    {
        return None;
    }
    let key = match value.fkind() {
        "member_expression" => node_str(value.child_by_field_name("property")?, code)?,
        "subscript_expression" => {
            let index = unwrap_ts_expression_wrappers(value.child_by_field_name("index")?);
            if index.fkind() != "string" {
                return None;
            }
            let text = node_str(index, code)?;
            text.get(1..text.len().checked_sub(1)?)?
        }
        _ => return None,
    };
    Some((headers.child_by_field_name("object")?, key))
}

pub(super) fn imported_formal_type(
    parameter: Node,
    module: &str,
    export: &str,
    root: Node,
    code: &[u8],
) -> bool {
    let Some(annotation) = parameter
        .child_by_field_name("type")
        .and_then(|annotation| annotation.named_child(0))
    else {
        return false;
    };
    let identifier = if annotation.fkind() == "generic_type" {
        annotation.child_by_field_name("name").unwrap_or(annotation)
    } else {
        annotation
    };
    if identifier.fkind() != "type_identifier" {
        return false;
    }
    let local = node_str(identifier, code);
    root.named_children(&mut root.walk()).any(|statement| {
        if statement.fkind() != "import_statement"
            || statement
                .child_by_field_name("source")
                .and_then(|node| crate::cfg::js_host_guard::string_literal(node, code))
                != Some(module)
        {
            return false;
        }
        statement
            .named_children(&mut statement.walk())
            .find(|part| part.fkind() == "import_clause")
            .and_then(|clause| {
                clause
                    .named_children(&mut clause.walk())
                    .find(|part| part.fkind() == "named_imports")
            })
            .is_some_and(|imports| {
                imports.named_children(&mut imports.walk()).any(|binding| {
                    let name = binding.child_by_field_name("name");
                    name.and_then(|node| node_str(node, code)) == Some(export)
                        && binding
                            .child_by_field_name("alias")
                            .or(name)
                            .and_then(|node| node_str(node, code))
                            == local
                })
            })
    })
}
