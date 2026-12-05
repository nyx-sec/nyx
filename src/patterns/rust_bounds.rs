//! Local bounds checks on built-in slices and arrays.
use tree_sitter::Node;

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|n| !n.is_extra())
}

fn text<'s>(node: Node<'_>, src: &'s [u8]) -> Option<&'s str> {
    node.utf8_text(src).ok()
}

fn identifier<'s>(node: Node<'_>, src: &'s [u8]) -> Option<&'s str> {
    (node.kind() == "identifier")
        .then(|| text(node, src))
        .flatten()
}

fn previous(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(prev) = node.prev_named_sibling() {
        if !prev.is_extra() {
            return Some(prev);
        }
        node = prev;
    }
    None
}

fn single(node: Node<'_>) -> Option<Node<'_>> {
    let mut items = children(node);
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

fn call_parts<'t, 's>(call: Node<'t>, src: &'s [u8]) -> Option<(Node<'t>, &'s str, Node<'t>)> {
    let fun = call.child_by_field_name("function")?;
    if fun.kind() != "field_expression" {
        return None;
    }
    Some((
        fun.child_by_field_name("value")?,
        text(fun.child_by_field_name("field")?, src)?,
        call.child_by_field_name("arguments")?,
    ))
}

fn comparison(cond: Node<'_>, index: &str, buffer: &str, op: &str, src: &[u8]) -> bool {
    let condition = if cond.kind() == "parenthesized_expression" {
        single(cond).unwrap_or(cond)
    } else {
        cond
    };
    if condition.kind() != "binary_expression"
        || condition
            .child_by_field_name("operator")
            .and_then(|n| text(n, src))
            != Some(op)
        || condition
            .child_by_field_name("left")
            .and_then(|n| identifier(n, src))
            != Some(index)
    {
        return false;
    }
    condition
        .child_by_field_name("right")
        .and_then(|n| call_parts(n, src))
        .is_some_and(|(obj, method, args)| {
            method == "len"
                && identifier(obj, src) == Some(buffer)
                && children(args).next().is_none()
        })
}

fn exits(block: Node<'_>) -> bool {
    single(block).is_some_and(|n| {
        let tail = if n.kind() == "expression_statement" {
            single(n).unwrap_or(n)
        } else {
            n
        };
        tail.kind() == "return_expression"
    })
}

fn has_guard(mut node: Node<'_>, index: &str, buffer: &str, src: &[u8]) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "block" => {
                if let Some(prev) = previous(node) {
                    let stmt = if prev.kind() == "expression_statement" {
                        single(prev).unwrap_or(prev)
                    } else {
                        prev
                    };
                    return stmt.kind() == "if_expression"
                        && !previous(prev).is_some_and(|attr| attr.kind() == "attribute_item")
                        && stmt.child_by_field_name("alternative").is_none()
                        && stmt
                            .child_by_field_name("condition")
                            .is_some_and(|n| comparison(n, index, buffer, ">=", src))
                        && stmt.child_by_field_name("consequence").is_some_and(exits);
                }
                if let Some(branch) = parent.parent().filter(|p| p.kind() == "if_expression") {
                    return branch.child_by_field_name("consequence") == Some(parent)
                        && branch
                            .child_by_field_name("condition")
                            .is_some_and(|n| comparison(n, index, buffer, "<", src));
                }
            }
            "unsafe_block"
            | "expression_statement"
            | "let_declaration"
            | "parenthesized_expression"
            | "unary_expression"
            | "return_expression" => {}
            _ => return false,
        }
        node = parent;
    }
    false
}

fn binding_proves(decl: Node<'_>, slice: bool, src: &[u8]) -> bool {
    if decl
        .child_by_field_name("value")
        .is_some_and(|v| slice && v.kind() == "array_expression")
        && decl.child_by_field_name("type").is_none()
    {
        return true;
    }
    let Some(mut ty) = decl.child_by_field_name("type") else {
        return false;
    };
    if slice && ty.kind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    if slice {
        ty.kind() == "array_type"
    } else {
        ty.kind() == "primitive_type" && text(ty, src) == Some("usize")
    }
}

// Resolve only simple lexical bindings. A destructuring pattern, expanded
// macro or binding in a match arm can introduce a different value.
fn bindings_match(mut node: Node<'_>, index: &str, buffer: &str, src: &[u8]) -> bool {
    let mut seen = [false; 2];
    while let Some(parent) = node.parent() {
        if parent.kind() == "block" {
            let mut prev = previous(node);
            while let Some(stmt) = prev {
                if stmt.kind() == "let_declaration" {
                    let Some(name) = stmt
                        .child_by_field_name("pattern")
                        .and_then(|n| identifier(n, src))
                    else {
                        return false;
                    };
                    for (i, target) in [index, buffer].iter().enumerate() {
                        if !seen[i] && name == *target {
                            if !binding_proves(stmt, i == 1, src) {
                                return false;
                            }
                            seen[i] = true;
                        }
                    }
                } else if matches!(stmt.kind(), "macro_invocation" | "macro_definition")
                    || (stmt.kind() == "expression_statement"
                        && single(stmt).is_some_and(|n| n.kind() == "macro_invocation"))
                {
                    return false;
                }
                prev = previous(stmt);
            }
        }
        if parent.kind() == "function_item" {
            let Some(params) = parent.child_by_field_name("parameters") else {
                return false;
            };
            for param in children(params) {
                let Some(pat) = param.child_by_field_name("pattern") else {
                    continue;
                };
                let Some(name) = identifier(pat, src) else {
                    return false;
                };
                for (i, target) in [index, buffer].iter().enumerate() {
                    if !seen[i] && name == *target {
                        seen[i] = binding_proves(param, i == 1, src);
                    }
                }
            }
            return seen == [true, true] && !parent.has_error();
        }
        // A pattern in an enclosing condition can shadow a parameter.
        if parent.kind() == "if_expression"
            && parent
                .child_by_field_name("condition")
                .is_some_and(|c| matches!(c.kind(), "let_condition" | "let_chain"))
        {
            return false;
        }
        if !matches!(
            parent.kind(),
            "block"
                | "if_expression"
                | "unsafe_block"
                | "expression_statement"
                | "let_declaration"
                | "return_expression"
                | "parenthesized_expression"
                | "unary_expression"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

// An extension trait can override a method on an array before Rust unsizes it.
// Imported or macro-generated items also make method resolution ambiguous.
fn builtin_scope(call: Node<'_>, src: &[u8]) -> bool {
    for scope in std::iter::successors(Some(call), |n| n.parent()) {
        if scope.child_by_field_name("type_parameters").is_some() {
            return false;
        }
        if matches!(scope.kind(), "source_file" | "declaration_list" | "block")
            && children(scope).any(|item| {
                matches!(
                    item.kind(),
                    "trait_item" | "use_declaration" | "macro_invocation"
                ) || item.child_by_field_name("name").and_then(|n| text(n, src)) == Some("usize")
            })
        {
            return false;
        }
    }
    true
}

pub(crate) fn unchecked_index_is_bounded(call: Node<'_>, src: &[u8]) -> bool {
    let Some((receiver, method, args)) = call_parts(call, src) else {
        return false;
    };
    if !matches!(method, "get_unchecked" | "get_unchecked_mut") {
        return false;
    }
    let (Some(buffer), Some(index)) = (
        identifier(receiver, src),
        single(args).and_then(|n| identifier(n, src)),
    ) else {
        return false;
    };
    has_guard(call, index, buffer, src)
        && bindings_match(call, index, buffer, src)
        && builtin_scope(call, src)
}
