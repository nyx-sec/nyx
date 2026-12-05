//! HTML output through a Java servlet response's formatter methods.

use super::blocks::java_file_rebinds_type;
use super::conditions::unwrap_parens;
use super::fast_kind::FastKind;
use super::{
    java_local_initialization, java_subtree_assigns, resolve_java_field_declared_type,
    resolve_java_var_declared_type, text_of,
};
use tree_sitter::Node;

const SERVLET_RESPONSE_TYPES: &[&str] = &[
    "ServletResponse",
    "ServletResponseWrapper",
    "HttpServletResponse",
    "HttpServletResponseWrapper",
];

const SERVLET_REQUEST_TYPES: &[&str] = &[
    "ServletRequest",
    "ServletRequestWrapper",
    "HttpServletRequest",
    "HttpServletRequestWrapper",
];

pub(super) fn is_format_method(name: &str) -> bool {
    matches!(name, "format" | "printf")
}

/// The format string and varargs can contribute HTML. The optional Locale
/// selects formatting conventions and never contributes its own text.
pub(super) fn format_payload(call: Node, code: &[u8]) -> Option<Vec<usize>> {
    if call.fkind() != "method_invocation"
        || !method_name(call, code).is_some_and(is_format_method)
        || !is_response_writer(call.child_by_field_name("object")?, code, 8)
    {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .enumerate()
        .filter(|(_, arg)| !arg.is_extra());
    let (first_pos, first) = args.next()?;
    let mut payload = Vec::new();
    if !is_locale(first, code, 8) {
        payload.push(first_pos);
    }
    payload.extend(args.map(|(pos, _)| pos));
    (!payload.is_empty()).then_some(payload)
}

fn method_name<'a>(call: Node, code: &'a [u8]) -> Option<&'a str> {
    call.child_by_field_name("name")?.utf8_text(code).ok()
}

fn declared_type(expr: Node, code: &[u8]) -> Option<String> {
    match expr.fkind() {
        "identifier" => resolve_java_var_declared_type(expr, expr.utf8_text(code).ok()?, code),
        "field_access" if expr.child_by_field_name("object")?.fkind() == "this" => {
            let name = expr.child_by_field_name("field")?.utf8_text(code).ok()?;
            resolve_java_field_declared_type(expr, name, code)
        }
        "cast_expression" | "object_creation_expression" => {
            text_of(expr.child_by_field_name("type")?, code)
        }
        _ => None,
    }
}

fn stable_initializer<'a>(expr: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let name = expr.utf8_text(code).ok()?;
    let (init, scope) = java_local_initialization(expr, name, code)?;
    (init.end_byte() <= expr.start_byte()
        && (scope.fkind() == "try_with_resources_statement"
            || !java_subtree_assigns(scope, name, code)))
    .then_some(init)
}

fn is_response_writer(expr: Node, code: &[u8], depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let expr = unwrap_parens(expr);
    match expr.fkind() {
        "method_invocation" => {
            let Some(object) = expr.child_by_field_name("object") else {
                return false;
            };
            match method_name(expr, code) {
                Some("getWriter") => is_servlet_response(object, code, depth - 1),
                Some(name) if is_format_method(name) => is_response_writer(object, code, depth - 1),
                _ => false,
            }
        }
        "identifier" => stable_initializer(expr, code)
            .is_some_and(|init| is_response_writer(init, code, depth - 1)),
        "cast_expression" => expr
            .child_by_field_name("value")
            .is_some_and(|value| is_response_writer(value, code, depth - 1)),
        _ => false,
    }
}

fn is_servlet_response(expr: Node, code: &[u8], depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let expr = unwrap_parens(expr);
    match declared_type(expr, code).as_deref().map(str::trim) {
        Some("var") => stable_initializer(expr, code)
            .is_some_and(|init| is_servlet_response(init, code, depth - 1)),
        Some(ty) => is_servlet_type(expr, ty, code, SERVLET_RESPONSE_TYPES),
        None => false,
    }
}

fn is_servlet_package(package: &str) -> bool {
    matches!(
        package,
        "javax.servlet" | "javax.servlet.http" | "jakarta.servlet" | "jakarta.servlet.http"
    )
}

fn is_servlet_type(expr: Node, ty: &str, code: &[u8], classes: &[&str]) -> bool {
    let expected = |path: &str| {
        path.rsplit_once('.')
            .is_some_and(|(package, class)| is_servlet_package(package) && classes.contains(&class))
    };
    expected(ty) || (classes.contains(&ty) && !java_file_rebinds_type(expr, ty, code, expected))
}

fn is_locale_type(expr: Node, ty: &str, code: &[u8]) -> bool {
    ty == "java.util.Locale"
        || (ty == "Locale"
            && !java_file_rebinds_type(expr, ty, code, |path| path == "java.util.Locale"))
}

fn is_locale(expr: Node, code: &[u8], depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let expr = unwrap_parens(expr);
    if let Some(ty) = declared_type(expr, code) {
        return match ty.trim() {
            "var" => {
                stable_initializer(expr, code).is_some_and(|init| is_locale(init, code, depth - 1))
            }
            ty => is_locale_type(expr, ty, code),
        };
    }
    let Some(object) = expr.child_by_field_name("object") else {
        return false;
    };
    let locale_class = object
        .utf8_text(code)
        .is_ok_and(|ty| is_locale_type(object, ty, code));
    match expr.fkind() {
        "field_access" => locale_class,
        "method_invocation" => match method_name(expr, code) {
            Some("getDefault" | "forLanguageTag" | "of") => locale_class,
            // Servlet requests and responses both expose getLocale().
            Some("getLocale") => {
                is_servlet_response(object, code, depth - 1)
                    || declared_type(unwrap_parens(object), code)
                        .as_deref()
                        .map(str::trim)
                        .is_some_and(|ty| is_servlet_type(object, ty, code, SERVLET_REQUEST_TYPES))
            }
            _ => false,
        },
        _ => false,
    }
}
