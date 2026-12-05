//! A session value copied from the token returned by an OAuth provider.

use super::*;

/// Match a successful Exchange call whose token is only read as AccessToken.
/// Other receiver types and unrecognized uses keep their complete taint.
pub(super) fn provider_access_token(stmt: Node, code: &[u8]) -> bool {
    access_token(stmt, code).is_some()
}

fn access_token(stmt: Node, code: &[u8]) -> Option<()> {
    if stmt.fkind() != "short_var_declaration" {
        return None;
    }
    let lhs = stmt.child_by_field_name("left")?;
    let right = stmt.child_by_field_name("right")?;
    if lhs.named_child_count() != 2 || right.named_child_count() != 1 {
        return None;
    }
    let call = right.named_child(0)?;
    let f = call.child_by_field_name("function")?;
    if call.fkind() != "call_expression"
        || f.fkind() != "selector_expression"
        || f.child_by_field_name("field")?.utf8_text(code).ok()? != "Exchange"
        || call.child_by_field_name("arguments")?.named_child_count() != 2
    {
        return None;
    }
    let receiver = f.child_by_field_name("operand")?;
    let list = stmt.parent()?.parent()?;
    let func = list.parent()?;
    if list.fkind() != "block"
        || !matches!(
            func.fkind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
        || receiver.fkind() != "identifier"
    {
        return None;
    }
    let params = func.child_by_field_name("parameters")?;
    let is_config = params.named_children(&mut params.walk()).any(|p| {
        let Some(ty) = p
            .child_by_field_name("type")
            .filter(|t| t.fkind() == "pointer_type")
            .and_then(|t| t.named_child(0))
        else {
            return false;
        };
        ty.fkind() == "qualified_type"
            && ty
                .child_by_field_name("name")
                .is_some_and(|n| n.utf8_text(code) == Ok("Config"))
            && ty
                .child_by_field_name("package")
                .and_then(|n| go_import_binding(n.utf8_text(code).ok()?))
                .is_some_and(|pkg| pkg.path == "golang.org/x/oauth2")
            && p.children_by_field_name("name", &mut p.walk())
                .any(|n| n.utf8_text(code) == receiver.utf8_text(code))
    });
    if !is_config {
        return None;
    }
    let token = lhs.named_child(0)?;
    let err = lhs.named_child(1)?;
    if token.fkind() != "identifier"
        || err.fkind() != "identifier"
        || err.utf8_text(code).ok()? == "_"
    {
        return None;
    }
    let guard = next_statement(stmt)?;
    let cond = guard.child_by_field_name("condition")?;
    if guard.fkind() != "if_statement"
        || guard.child_by_field_name("initializer").is_some()
        || guard.child_by_field_name("alternative").is_some()
        || cond.fkind() != "binary_expression"
        || cond.child_by_field_name("operator")?.utf8_text(code).ok()? != "!="
        || cond.child_by_field_name("left")?.utf8_text(code) != err.utf8_text(code)
        || cond.child_by_field_name("right")?.fkind() != "nil"
    {
        return None;
    }
    let block = guard.child_by_field_name("consequence")?.named_child(0)?;
    let exit = block.named_child(0)?;
    if block.named_child_count() != 1
        || exit.fkind() != "return_statement"
        || exit.named_child_count() != 0
    {
        return None;
    }
    let next = next_statement(guard)?;
    let value = next.child_by_field_name("right")?;
    let field = value.named_child(0)?;
    if next.fkind() != "short_var_declaration"
        || value.named_child_count() != 1
        || field.fkind() != "selector_expression"
        || field.child_by_field_name("field")?.utf8_text(code).ok()? != "AccessToken"
    {
        return None;
    }
    let read = field.child_by_field_name("operand")?;
    if read.fkind() != "identifier" || read.utf8_text(code) != token.utf8_text(code) {
        return None;
    }
    // The config cannot be rebound, mutated, or passed to an unknown call.
    // The new token cannot be overwritten, escape, or have any other use.
    let mut stack = vec![list];
    let mut remaining = 1024usize;
    while let Some(n) = stack.pop() {
        remaining = remaining.checked_sub(1)?;
        if n.fkind() == "identifier"
            && ((n.utf8_text(code) == receiver.utf8_text(code) && n.id() != receiver.id())
                || (n.utf8_text(code) == token.utf8_text(code)
                    && n.id() != token.id()
                    && n.id() != read.id()))
        {
            return None;
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    Some(())
}

fn next_statement(stmt: Node) -> Option<Node> {
    std::iter::successors(stmt.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())
}
