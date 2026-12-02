//! Secure attribute of a freshly constructed servlet cookie at emission.

use super::conditions::unwrap_parens;
use super::fast_kind::FastKind;
use super::helpers::collect_idents;
use super::{java_local_initialization, java_receiver_declared_type, java_type_refers_to};
use tree_sitter::Node;

/// Track explicit Secure writes on a fresh local cookie in its declaring block.
/// The cookie's allocation, mutations and emission must refer to one object.
pub(crate) fn explicit_secure_state(call: Node, code: &[u8]) -> Option<bool> {
    if call.has_error() {
        return None;
    }
    let emission = call
        .parent()
        .filter(|s| s.fkind() == "expression_statement")?;
    let response_type = java_receiver_declared_type(call, code)?;
    let cookie_type = [
        (
            "javax.servlet.http.HttpServletResponse",
            "javax.servlet.http.HttpServletResponseWrapper",
            "javax.servlet.http.Cookie",
        ),
        (
            "jakarta.servlet.http.HttpServletResponse",
            "jakarta.servlet.http.HttpServletResponseWrapper",
            "jakarta.servlet.http.Cookie",
        ),
    ]
    .into_iter()
    .find_map(|(response, wrapper, cookie)| {
        (java_type_refers_to(call, &response_type, response, code)
            || java_type_refers_to(call, &response_type, wrapper, code))
        .then_some(cookie)
    })?;

    let args = arguments(call)?;
    let [cookie] = args.as_slice() else {
        return None;
    };
    if cookie.fkind() != "identifier" {
        return None;
    }
    let name = cookie.utf8_text(code).ok()?;
    let (initializer, block) = java_local_initialization(*cookie, name, code)?;
    let declaration = initializer.parent()?.parent()?;
    if emission.parent() != Some(block)
        || declaration.fkind() != "local_variable_declaration"
        || declaration.has_error()
        || declaration.end_byte() > emission.start_byte()
        || !is_fresh_cookie(initializer, declaration, cookie_type, code)
    {
        return None;
    }

    let mut secure = None;
    for statement in std::iter::successors(declaration.next_named_sibling(), |statement| {
        statement.next_named_sibling()
    }) {
        if statement == emission {
            return secure;
        }
        if statement.has_error() {
            return None;
        }
        if !mentions_cookie(statement, name, code) {
            continue;
        }
        // A nested mutation, a reassignment or a reference passed elsewhere
        // makes the object's state at addCookie unknown.
        let setter = statement.named_child(0).filter(|c| {
            statement.fkind() == "expression_statement" && c.fkind() == "method_invocation"
        })?;
        let receiver = unwrap_parens(setter.child_by_field_name("object")?);
        let args = arguments(setter)?;
        if receiver.fkind() != "identifier"
            || receiver.utf8_text(code).ok() != Some(name)
            || args.iter().any(|arg| mentions_cookie(*arg, name, code))
        {
            return None;
        }
        match (
            setter.child_by_field_name("name")?.utf8_text(code).ok()?,
            args.as_slice(),
        ) {
            ("setSecure", [flag]) => {
                secure = match flag.fkind() {
                    "false" => Some(false),
                    "true" => Some(true),
                    _ => None,
                };
            }
            ("setAttribute", [attribute, value]) if cookie_type.starts_with("jakarta.") => {
                match plain_string(*attribute, code) {
                    Some(attr) if !attr.eq_ignore_ascii_case("secure") => {}
                    Some(_) if value.fkind() == "null_literal" => secure = Some(false),
                    Some(_) if plain_string(*value, code) == Some("") => secure = Some(true),
                    _ => secure = None,
                }
            }
            (
                "setPath" | "setDomain" | "setMaxAge" | "setHttpOnly" | "setValue" | "setComment"
                | "setVersion",
                [_],
            ) => {}
            _ => return None,
        }
    }
    None
}

fn is_fresh_cookie(initializer: Node, declaration: Node, cookie_type: &str, code: &[u8]) -> bool {
    let initializer = unwrap_parens(initializer);
    if initializer.fkind() != "object_creation_expression"
        || !initializer
            .child_by_field_name("type")
            .and_then(|ty| ty.utf8_text(code).ok())
            .is_some_and(|ty| java_type_refers_to(initializer, ty, cookie_type, code))
    {
        return false;
    }
    let mut init_cursor = initializer.walk();
    let mut decl_cursor = declaration.walk();
    // An anonymous subclass can override the cookie methods. A second
    // declarator could alias the cookie before the statement walk starts.
    !initializer
        .named_children(&mut init_cursor)
        .any(|child| child.fkind() == "class_body")
        && declaration
            .named_children(&mut decl_cursor)
            .filter(|child| child.fkind() == "variable_declarator")
            .count()
            == 1
}

fn arguments(call: Node<'_>) -> Option<Vec<Node<'_>>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    Some(
        args.named_children(&mut cursor)
            .filter(|arg| !arg.is_extra())
            .map(unwrap_parens)
            .collect(),
    )
}

fn mentions_cookie(node: Node, name: &str, code: &[u8]) -> bool {
    let mut identifiers = Vec::new();
    collect_idents(node, code, &mut identifiers);
    identifiers.iter().any(|ident| ident == name)
}

fn plain_string<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    if node.fkind() != "string_literal" {
        return None;
    }
    let text = node.utf8_text(code).ok()?;
    if text.contains('\\') || text.starts_with("\"\"\"") {
        return None;
    }
    text.strip_prefix('"')?.strip_suffix('"')
}
