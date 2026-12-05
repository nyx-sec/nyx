//! Origin evidence for serialized Go request URLs in Location headers.

use super::go_http::{only_child, selector_call, string_literal};
use super::go_import_at;
use crate::labels::{
    go_bound_expression, go_local_binding, go_local_writes_visible, go_name_bound_locally,
};
use crate::patterns::go_jwt::{descendants, unparen};
use tree_sitter::Node;

fn prior(stmt: Node) -> Option<Node> {
    std::iter::successors(stmt.prev_named_sibling(), |n| n.prev_named_sibling())
        .find(|n| !n.is_extra())
}

fn field<'t>(n: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    (n.kind() == "selector_expression"
        && n.child_by_field_name("field")?.utf8_text(code).ok()? == name)
        .then(|| n.child_by_field_name("operand"))
        .flatten()
}

fn name<'a>(n: Node, code: &'a [u8]) -> Option<&'a str> {
    (n.kind() == "identifier")
        .then(|| n.utf8_text(code).ok())
        .flatten()
}

fn assignment<'t>(n: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
    if n.kind() != "short_var_declaration"
        && (n.kind() != "assignment_statement"
            || n.child_by_field_name("operator")?.utf8_text(code).ok()? != "=")
    {
        return None;
    }
    Some((
        only_child(n.child_by_field_name("left")?)?,
        only_child(n.child_by_field_name("right")?)?,
    ))
}

fn function(n: Node) -> Option<Node> {
    std::iter::successors(n.parent(), |p| p.parent()).find(|p| {
        matches!(
            p.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    })
}

fn is_path_access(id: Node, code: &[u8]) -> bool {
    let Some(url) = id.parent().filter(|p| field(*p, "URL", code) == Some(id)) else {
        return false;
    };
    url.parent().is_some_and(|p| {
        ["Path", "EscapedPath"]
            .iter()
            .any(|f| field(p, f, code) == Some(url))
    })
}

/// A fresh copy retains the request's authority. Its path must serialize
/// without a network-path prefix even when the incoming URL has no host.
pub(super) fn request_url_copy(call: Node, code: &[u8]) -> Option<()> {
    let payload = call.child_by_field_name("arguments")?.named_child(1)?;
    let mut before = call.parent()?;
    let render = if let Some(var) = name(payload, code) {
        if !go_local_writes_visible(payload, code) {
            return None;
        }
        before = prior(before)?;
        let (lhs, rhs) = assignment(before, code)?;
        (name(lhs, code) == Some(var)).then_some(rhs)?
    } else {
        payload
    };
    let (local, "String") = selector_call(render, code)? else {
        return None;
    };
    let local = name(local, code)?;
    if render.child_by_field_name("arguments")?.named_child_count() != 0 {
        return None;
    }
    let edit = prior(before)?;
    let (lhs, path) = assignment(edit, code)?;
    if name(field(lhs, "Path", code)?, code) != Some(local) {
        return None;
    }
    let copy = prior(edit)?;
    let (lhs, rhs) = assignment(copy, code)?;
    if copy.kind() != "short_var_declaration"
        || name(lhs, code) != Some(local)
        || rhs.kind() != "unary_expression"
        || rhs.child_by_field_name("operator")?.utf8_text(code).ok()? != "*"
    {
        return None;
    }
    let req = field(rhs.child_by_field_name("operand")?, "URL", code)?;
    let request_name = name(req, code)?;
    let func = function(copy)?;
    let parameters = func.child_by_field_name("parameters")?;
    let declaration = go_local_binding(req, request_name, code)?.parent()?;
    // Only the request in the HTTP handler signature supplies the current
    // authority. An additional *http.Request can describe an outgoing call.
    if parameters.named_child_count() != 2
        || parameters.named_child(0)?.named_child_count() != 2
        || declaration.named_child_count() != 2
        || parameters.named_child(1)? != declaration
        || declaration.kind() != "parameter_declaration"
    {
        return None;
    }
    let ty = declaration.child_by_field_name("type")?;
    if ty.kind() != "pointer_type" {
        return None;
    }
    let http = only_child(ty)?;
    if http.kind() != "qualified_type"
        || http.child_by_field_name("name")?.utf8_text(code).ok()? != "Request"
        || go_import_at(http.child_by_field_name("package")?, code)?.path != "net/http"
    {
        return None;
    }
    let body = func.child_by_field_name("body")?;
    if body.byte_range().len() > 64 * 1024 || !go_local_writes_visible(req, code) {
        return None;
    }
    // Reject a previously changed or escaped request, and a path expression
    // that can change the fresh copy while it is being evaluated.
    if descendants(body)
        .take_while(|n| n.start_byte() < copy.start_byte())
        .any(|n| name(n, code) == Some(request_name) && !is_path_access(n, code))
        || descendants(path).any(|n| name(n, code) == Some(local))
    {
        return None;
    }
    clean_path(path, code, &mut 96, 0).then_some(())
}

fn guarded_nonroot(assignment: Node, var: &str, code: &[u8]) -> bool {
    fn check(n: Node, var: &str, code: &[u8]) -> Option<bool> {
        let n = unparen(n);
        let left = n.child_by_field_name("left")?;
        let right = n.child_by_field_name("right")?;
        Some(
            match n.child_by_field_name("operator")?.utf8_text(code).ok()? {
                "&&" => {
                    check(left, var, code) == Some(true) || check(right, var, code) == Some(true)
                }
                "!=" => [(left, right), (right, left)].into_iter().any(|(v, lit)| {
                    name(v, code) == Some(var) && string_literal(lit, code) == Some("/")
                }),
                _ => false,
            },
        )
    }
    let Some(block) = assignment.parent().and_then(|l| l.parent()) else {
        return false;
    };
    block.parent().is_some_and(|p| {
        p.kind() == "if_statement"
            && p.child_by_field_name("consequence") == Some(block)
            && p.child_by_field_name("condition")
                .is_some_and(|c| check(c, var, code) == Some(true))
    })
}

fn unchanged_clean_path(binding: Node, use_at: Node, var: &str, code: &[u8]) -> bool {
    let Some(body) = function(binding).and_then(|f| f.child_by_field_name("body")) else {
        return false;
    };
    for id in descendants(body)
        .take_while(|n| n.start_byte() < use_at.start_byte())
        .filter(|n| n.start_byte() > binding.end_byte() && name(*n, code) == Some(var))
    {
        let Some(parent) = id.parent() else {
            return false;
        };
        if parent.kind() == "binary_expression" {
            continue;
        }
        let Some(stmt) = parent.parent() else {
            return false;
        };
        if stmt.kind() == "assignment_statement"
            && stmt.child_by_field_name("left") == Some(parent)
            && only_child(parent) == Some(id)
            && stmt
                .child_by_field_name("operator")
                .and_then(|o| o.utf8_text(code).ok())
                == Some("+=")
            && stmt
                .child_by_field_name("right")
                .and_then(only_child)
                .and_then(|v| string_literal(v, code))
                == Some("/")
            && guarded_nonroot(stmt, var, code)
        {
            continue;
        }
        return false;
    }
    true
}

/// A value with no double leading slash after net/url escapes the Path.
/// Accept constant paths, path.Clean and local helpers whose every return
/// satisfies the same property. A guarded trailing slash retains it.
fn clean_path(value: Node, code: &[u8], budget: &mut usize, depth: usize) -> bool {
    if depth > 8 || *budget == 0 {
        return false;
    }
    *budget -= 1;
    let value = unparen(value);
    if let Some(lit) = string_literal(value, code) {
        return !lit.starts_with("//");
    }
    if let Some(var) = name(value, code) {
        let Some(binding) = go_local_binding(value, var, code) else {
            return false;
        };
        let Some(stmt) = binding.parent().and_then(|p| p.parent()) else {
            return false;
        };
        return stmt.kind() == "short_var_declaration"
            && stmt.end_byte() < value.start_byte()
            && unchanged_clean_path(binding, value, var, code)
            && go_bound_expression(stmt, var, code).is_some_and(|(rhs, index)| {
                index.is_none() && clean_path(rhs, code, budget, depth + 1)
            });
    }
    if let Some((pkg, "Clean")) = selector_call(value, code) {
        return go_import_at(pkg, code).is_some_and(|i| i.path == "path")
            && value
                .child_by_field_name("arguments")
                .and_then(only_child)
                .is_some();
    }
    if value.kind() != "call_expression" {
        return false;
    }
    let Some(f) = value
        .child_by_field_name("function")
        .and_then(|f| name(f, code))
    else {
        return false;
    };
    if go_name_bound_locally(value, f, code) {
        return false;
    }
    let Some(root) = std::iter::successors(Some(value), |n| n.parent()).last() else {
        return false;
    };
    let Some(helper) = root.named_children(&mut root.walk()).find(|n| {
        n.kind() == "function_declaration"
            && n.child_by_field_name("name").and_then(|n| name(n, code)) == Some(f)
    }) else {
        return false;
    };
    let Some(body) = helper.child_by_field_name("body") else {
        return false;
    };
    if body.byte_range().len() > 8192 {
        return false;
    }
    let mut returns = false;
    for n in descendants(body) {
        match n.kind() {
            "go_statement" | "defer_statement" | "goto_statement" | "func_literal"
            | "for_statement" => return false,
            "return_statement" => {
                returns = true;
                let Some(result) = only_child(n).and_then(only_child) else {
                    return false;
                };
                if !clean_path(result, code, budget, depth + 1) {
                    return false;
                }
            }
            _ => {}
        }
    }
    returns
}
