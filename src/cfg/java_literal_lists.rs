//! Prove the value of a literal-index read from a fresh local ArrayList.

use super::{language::java_types::java_type_refers_to, unwrap_parens};
use smallvec::SmallVec;
use tree_sitter::Node;

const MAX_STATEMENTS: usize = 64;
const MAX_INSPECTED_NODES: usize = 1024;
const MAX_SOURCE_BYTES: usize = 16 * 1024;

fn declaration(node: Node) -> Option<(Node, Node)> {
    if node.kind() != "local_variable_declaration" {
        return None;
    }
    let mut cursor = node.walk();
    let mut declarators = node
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "variable_declarator");
    let declarator = declarators.next()?;
    if declarators.next().is_some() {
        return None;
    }
    Some((
        declarator.child_by_field_name("name")?,
        declarator.child_by_field_name("value")?,
    ))
}

fn expression(stmt: Node) -> Option<Node> {
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let mut cursor = stmt.walk();
    stmt.named_children(&mut cursor)
        .find(|child| !child.is_extra())
}

fn assignment(stmt: Node) -> Option<(Node, Node)> {
    if let Some(decl) = declaration(stmt) {
        return Some(decl);
    }
    let expr = expression(stmt)?;
    if expr.kind() != "assignment_expression" || expr.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let target = expr.child_by_field_name("left")?;
    (target.kind() == "identifier").then_some((target, expr.child_by_field_name("right")?))
}

fn one_arg_call<'tree, 'code>(
    expr: Node<'tree>,
    code: &'code [u8],
) -> Option<(&'code str, &'code str, Node<'tree>)> {
    let expr = unwrap_parens(expr);
    if expr.kind() != "method_invocation" {
        return None;
    }
    let receiver = expr.child_by_field_name("object")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let method = expr.child_by_field_name("name")?.utf8_text(code).ok()?;
    let args = expr.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let first = args.next()?;
    (args.next().is_none()).then_some((receiver.utf8_text(code).ok()?, method, first))
}

fn empty_array_list(expr: Node, code: &[u8]) -> Option<()> {
    let expr = unwrap_parens(expr);
    if expr.kind() != "object_creation_expression" {
        return None;
    }
    let mut cursor = expr.walk();
    if expr
        .children(&mut cursor)
        .find(|child| !child.is_extra())?
        .kind()
        != "new"
        || expr
            .named_children(&mut cursor)
            .any(|child| child.kind() == "class_body")
    {
        return None;
    }
    let args = expr.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    if args.named_children(&mut cursor).any(|arg| !arg.is_extra()) {
        return None;
    }
    let mut ty = expr.child_by_field_name("type")?;
    if ty.kind() == "generic_type" {
        ty = ty.named_child(0)?;
    }
    let spelling = ty.utf8_text(code).ok()?;
    // The qualified construction avoids a short name that could be
    // supplied by an inherited or same-package class.
    (ty.kind() == "scoped_type_identifier"
        && java_type_refers_to(ty, spelling, "java.util.ArrayList", code))
    .then_some(())
}

/// Java `remove` also accepts `Object`. Only a direct decimal `int` literal
/// proves the positional overload; retain coarse taint for other spellings.
fn position(expr: Node, code: &[u8]) -> Option<usize> {
    let expr = unwrap_parens(expr);
    let text = expr.utf8_text(code).ok()?;
    if expr.kind() != "decimal_integer_literal"
        || (text.starts_with('0') && text.len() != 1)
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn string_literal<'code>(expr: Node, code: &'code [u8]) -> Option<&'code str> {
    let expr = unwrap_parens(expr);
    let text = expr.utf8_text(code).ok()?;
    let content = text.strip_prefix('"')?.strip_suffix('"')?;
    (expr.kind() == "string_literal" && !content.contains(['"', '\\', '\r', '\n'])).then_some(text)
}

fn references(node: Node, name: &str, code: &[u8], budget: &mut usize) -> Option<bool> {
    *budget = budget.checked_sub(1)?;
    if node.kind() == "identifier" {
        let spelling = node.utf8_text(code).ok()?;
        // Java ignores identifier-ignorable characters during lookup.
        if !spelling.is_ascii() || spelling.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        return Some(spelling == name);
    }
    let mut cursor = node.walk();
    for child in node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        if references(child, name, code, budget)? {
            return Some(true);
        }
    }
    Some(false)
}

fn replay<'code>(
    stmt: Node,
    list: &str,
    code: &'code [u8],
    slots: &mut SmallVec<[Option<&'code str>; 8]>,
    budget: &mut usize,
) -> Option<()> {
    if !references(stmt, list, code, budget)? {
        return Some(());
    }
    // An earlier standalone read yields the element, never the list, which
    // cannot have been inserted without referencing the list in `add`.
    if let Some((target, rhs)) = assignment(stmt)
        && target.utf8_text(code).ok()? != list
        && let Some((receiver, "get", arg)) = one_arg_call(rhs, code)
        && receiver == list
    {
        slots.get(position(arg, code)?)?;
        return Some(());
    }

    let (receiver, method, arg) = one_arg_call(expression(stmt)?, code)?;
    if receiver != list {
        return None;
    }
    match method {
        "add" if !references(arg, list, code, budget)? => slots.push(string_literal(arg, code)),
        "remove" => {
            let index = position(arg, code)?;
            slots.get(index)?;
            slots.remove(index);
        }
        _ => return None,
    }
    Some(())
}

/// A plain assignment gets a fixed string when its receiver was allocated
/// in the same block and has only the supported, replayable operations.
pub(super) fn assignment_reads_literal<'code>(ast: Node, code: &'code [u8]) -> Option<&'code str> {
    let stmt = match ast.kind() {
        "expression_statement" | "local_variable_declaration" => ast,
        "assignment_expression" | "variable_declarator" => ast.parent()?,
        _ => return None,
    };
    if !matches!(stmt.parent()?.kind(), "block" | "constructor_body") || stmt.has_error() {
        return None;
    }
    let (target, rhs) = assignment(stmt)?;
    let (list, "get", arg) = one_arg_call(rhs, code)? else {
        return None;
    };
    let index = position(arg, code)?;
    if !list.is_ascii() || target.utf8_text(code).ok()? == list {
        return None;
    }

    let mut preceding = SmallVec::<[Node; 8]>::new();
    let mut previous = stmt.prev_named_sibling();
    for _ in 0..MAX_STATEMENTS {
        let prior = previous?;
        if prior.has_error() {
            return None;
        }
        if let Some((name, init)) = declaration(prior)
            && name.utf8_text(code).ok()? == list
        {
            // Unicode escapes are processed before Java tokenization, even
            // in comments, so the source AST alone can't prove this range.
            let range = &code[prior.start_byte()..stmt.end_byte()];
            if range.len() > MAX_SOURCE_BYTES || range.windows(2).any(|pair| pair == b"\\u") {
                return None;
            }
            empty_array_list(init, code)?;
            let mut slots = SmallVec::new();
            let mut budget = MAX_INSPECTED_NODES;
            for operation in preceding.into_iter().rev() {
                replay(operation, list, code, &mut slots, &mut budget)?;
            }
            return slots.get(index).copied().flatten();
        }
        previous = prior.prev_named_sibling();
        if !prior.is_extra() {
            preceding.push(prior);
        }
    }
    None
}
