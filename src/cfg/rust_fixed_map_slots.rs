//! Read one literal key from a fresh standard map in a straight-line block.

use super::{fast_kind::FastKind, helpers::node_str, rust_std_names};
use tree_sitter::Node;

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    std::iter::successors(node.named_child(0), |child| child.next_named_sibling())
        .filter(|n| !n.is_extra())
}

fn method<'t, 'c>(call: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str, Node<'t>)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let member = call.child_by_field_name("function")?;
    if member.fkind() != "field_expression" {
        return None;
    }
    Some((
        member.child_by_field_name("value")?,
        node_str(member.child_by_field_name("field")?, code)?,
        call.child_by_field_name("arguments")?,
    ))
}

fn literal<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let text = node_str(node, code)?;
    // Byte and C strings share this node kind. Rust normalizes CRLF before lexing.
    (node.fkind() == "string_literal" && text.starts_with('"') && !text.contains(['\\', '\r']))
        .then_some(text)
}

fn closed_value<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    if let Some(value) = literal(node, code) {
        return Some(value);
    }
    let (recv, name, args) = method(node, code)?;
    if name != "to_string" || children(args).next().is_some() {
        return None;
    }
    literal(recv, code)
}

// Hidden mutations in a macro can refer to an identifier absent at its call.
// Rust normalizes identifiers to NFC. Keep the general data flow for non-ASCII names.
fn mentions_except(
    node: Node,
    target: &str,
    code: &[u8],
    budget: &mut usize,
    allowed: impl Fn(Node) -> bool,
) -> Option<bool> {
    let mut stack = vec![node];
    let mut found = false;
    while let Some(n) = stack.pop() {
        *budget = budget.checked_sub(1)?;
        match n.fkind() {
            "macro_invocation" | "macro_definition" | "attribute_item" | "unsafe_block" => {
                return None;
            }
            "identifier" | "shorthand_field_identifier" => {
                let name = node_str(n, code)?;
                let name = name.strip_prefix("r#").unwrap_or(name);
                let same = if name.is_ascii() {
                    name == target
                } else if n.fkind() == "shorthand_field_identifier" {
                    // The Kelvin sign is the only non-ASCII identifier character
                    // whose canonical decomposition is ASCII. The target is ASCII.
                    name.contains('\u{212a}') && name.replace('\u{212a}', "K") == target
                } else {
                    return None;
                };
                if same && !allowed(n) {
                    found = true;
                }
            }
            _ => {}
        }
        stack.extend(children(n));
    }
    Some(found)
}

fn within(node: Node, scope: Node) -> bool {
    node.start_byte() >= scope.start_byte() && node.end_byte() <= scope.end_byte()
}

fn mentions_map(node: Node, binding: &str, code: &[u8], budget: &mut usize) -> Option<bool> {
    // A shorthand field binds a new local. Only a pattern in the surrounding
    // block can replace the map that the later lookup reads.
    let pattern = node.child_by_field_name("pattern");
    mentions_except(node, binding, code, budget, |id| {
        id.fkind() == "shorthand_field_identifier"
            && !(node.fkind() == "let_declaration" && pattern.is_some_and(|p| within(id, p)))
    })
}

// A copy of the reference can be replaced through a mutable alias. The CFG
// may still see its original definition when a later call reads the copy.
// Refine only calls that consume the bound value and discard their result.
fn discarded_argument(mut value: Node, code: &[u8]) -> Option<bool> {
    for _ in 0..8 {
        let parent = value.parent()?;
        match parent.fkind() {
            "reference_expression" | "parenthesized_expression" => value = parent,
            "field_expression" if parent.child_by_field_name("value") == Some(value) => {
                let call = parent.parent()?;
                let (receiver, _, args) = method(call, code)?;
                if receiver != value || children(args).next().is_some() {
                    return None;
                }
                value = call;
            }
            "arguments" => {
                let call = parent.parent()?;
                let target = call.child_by_field_name("function")?;
                let stmt = call.parent()?;
                if call.fkind() != "call_expression"
                    || !matches!(target.fkind(), "identifier" | "scoped_identifier")
                    || children(parent).nth(1).is_some()
                {
                    return None;
                }
                return Some(match stmt.fkind() {
                    "let_declaration" => {
                        stmt.child_by_field_name("value") == Some(call)
                            && stmt.child_by_field_name("pattern")?.fkind() == "_"
                    }
                    "expression_statement" => true,
                    _ => false,
                });
            }
            _ => return None,
        }
    }
    None
}

// The CFG keys definitions by name. Only refine an if-let binding when all
// its other occurrences are reads in the matching branch. In particular an
// outer binding used by the else branch or after the if keeps its own flow.
fn condition_binding_is_scoped(expr: Node, func: Node, defines: &str, code: &[u8]) -> Option<bool> {
    let pattern = expr
        .child_by_field_name("condition")?
        .child_by_field_name("pattern")?;
    let mut fields = children(pattern);
    let variant = fields.next()?;
    let bound = fields.next()?;
    if pattern.fkind() != "tuple_struct_pattern"
        || pattern.child_by_field_name("type") != Some(variant)
        || node_str(variant, code)? != "Some"
        || bound.fkind() != "identifier"
        || node_str(bound, code)? != defines
        || !defines.is_ascii()
        || defines.starts_with("r#")
        || fields.next().is_some()
    {
        return None;
    }
    let body = expr.child_by_field_name("consequence")?;
    let allowed =
        |n: Node| n == bound || within(n, body) && discarded_argument(n, code) == Some(true);
    Some(!mentions_except(func, defines, code, &mut 1024, allowed)?)
}

pub(super) fn binding_reads_literal<'a>(
    ast: Node,
    defines: &str,
    code: &'a [u8],
) -> Option<&'a str> {
    if !rust_std_names::map_scope_available() {
        return None;
    }
    let (stmt, get) = match ast.fkind() {
        "let_declaration" => {
            let (get, unwrap, args) = method(ast.child_by_field_name("value")?, code)?;
            if unwrap != "unwrap" || children(args).next().is_some() {
                return None;
            }
            (ast, get)
        }
        "if_expression" => {
            let cond = ast.child_by_field_name("condition")?;
            if cond.fkind() != "let_condition" {
                return None;
            }
            let parent = ast.parent()?;
            let stmt = if parent.fkind() == "expression_statement" {
                parent
            } else {
                ast
            };
            (stmt, cond.child_by_field_name("value")?)
        }
        _ => return None,
    };
    let (recv, name, args) = method(get, code)?;
    let mut keys = children(args);
    let key = literal(keys.next()?, code)?;
    if recv.fkind() != "identifier" || name != "get" || keys.next().is_some() {
        return None;
    }
    let binding = node_str(recv, code)?;
    if !binding.is_ascii() || binding.starts_with("r#") {
        return None;
    }
    let block = stmt.parent()?;
    let func = block.parent()?;
    if block.fkind() != "block"
        || func.fkind() != "function_item"
        || func.parent()?.fkind() != "source_file"
    {
        return None;
    }

    // An item from a statement macro is in scope throughout its block, even
    // when the invocation follows this lookup. Bound the extra sibling walk.
    if rust_std_names::map_block_macros()
        && (block.named_child_count() > 64
            || children(block).any(|n| {
                n.fkind() == "macro_invocation"
                    || n.fkind() == "expression_statement"
                        && children(n)
                            .next()
                            .is_some_and(|e| e.fkind() == "macro_invocation")
            }))
    {
        return None;
    }

    let mut previous = stmt.prev_named_sibling();
    let mut slot = None;
    let mut budget = 1024;
    for _ in 0..64 {
        let prior = previous?;
        previous = prior.prev_named_sibling();
        if stmt.end_byte() - prior.start_byte() > 16 * 1024 {
            return None;
        }
        if prior.is_extra() {
            continue;
        }
        if prior.fkind() == "let_declaration"
            && prior
                .child_by_field_name("pattern")
                .and_then(|p| node_str(p, code))
                == Some(binding)
        {
            let init = prior.child_by_field_name("value")?;
            let arg = init.child_by_field_name("arguments")?;
            if init.fkind() != "call_expression"
                || children(arg).next().is_some()
                || !rust_std_names::map_constructor(node_str(
                    init.child_by_field_name("function")?,
                    code,
                )?)
            {
                return None;
            }
            let value = slot?;
            if ast.fkind() == "if_expression"
                && !condition_binding_is_scoped(ast, func, defines, code)?
            {
                return None;
            }
            return Some(value);
        }
        if !mentions_map(prior, binding, code, &mut budget)? {
            continue;
        }
        if prior.fkind() != "expression_statement" {
            return None;
        }
        let (target, insert, args) = method(children(prior).next()?, code)?;
        let mut operands = children(args);
        let entry = literal(operands.next()?, code)?;
        let value = operands.next()?;
        if target.fkind() != "identifier"
            || node_str(target, code)? != binding
            || insert != "insert"
            || operands.next().is_some()
            || mentions_map(value, binding, code, &mut budget)?
        {
            return None;
        }
        if entry == key && slot.is_none() {
            slot = Some(closed_value(value, code)?);
        }
    }
    None
}
