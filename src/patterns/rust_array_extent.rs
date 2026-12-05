//! A slice made from a local array cannot contain more nonzero-sized elements
//! than the array. Limit the proof to the array's own pointer and the nearest
//! dominating declaration, where no reassignment or escape can intervene.
use super::{CrateScope, StandardPath, name_field, resolves_to_std_path};
use tree_sitter::Node;

fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|n| !n.is_extra())
}

fn literal(node: Node<'_>, src: &[u8]) -> Option<u128> {
    if node.kind() != "integer_literal" {
        return None;
    }
    crate::patterns::rust_cast::parse_int_literal(node.utf8_text(src).ok()?)
}

fn array_len(array: Node<'_>, src: &[u8]) -> Option<u128> {
    if array.kind() != "array_expression" {
        return None;
    }
    // Numeric literals constrain the element to a nonzero-sized primitive.
    let len = array.child_by_field_name("length");
    let mut count = 0;
    for value in named(array).filter(|n| Some(*n) != len) {
        if !matches!(
            value.kind(),
            "integer_literal" | "boolean_literal" | "char_literal"
        ) {
            return None;
        }
        count += 1;
    }
    if count == 0 {
        return None;
    }
    match len {
        Some(length) => literal(length, src),
        None => Some(count),
    }
}

fn previous(mut node: Node<'_>) -> Option<Node<'_>> {
    loop {
        node = node.prev_named_sibling()?;
        if !node.is_extra() {
            return Some(node);
        }
    }
}

fn local_len(mut site: Node<'_>, name: &str, src: &[u8]) -> Option<u128> {
    while let Some(parent) = site.parent() {
        match parent.kind() {
            "block" => {
                if let Some(decl) = previous(site) {
                    if decl.kind() != "let_declaration"
                        || previous(decl).is_some_and(|p| p.kind() == "attribute_item")
                        || decl.child_by_field_name("pattern")?.kind() != "identifier"
                        || name_field(decl, "pattern", src)? != name
                        || decl
                            .child_by_field_name("type")
                            .is_some_and(|ty| ty.kind() != "array_type")
                    {
                        return None;
                    }
                    return array_len(decl.child_by_field_name("value")?, src);
                }
                if parent.parent()?.kind() != "unsafe_block" {
                    return None;
                }
            }
            "let_declaration" if parent.child_by_field_name("value") == Some(site) => {}
            "unsafe_block"
            | "expression_statement"
            | "parenthesized_expression"
            | "return_expression" => {}
            _ => return None,
        }
        site = parent;
    }
    None
}

fn requested_len(size: Node<'_>, buffer: Node<'_>, bound: u128, src: &[u8]) -> Option<u128> {
    if let Some(value) = literal(size, src) {
        return Some(value);
    }
    if size.kind() != "binary_expression"
        || name_field(size, "operator", src)? != "+"
        || buffer.kind() != "identifier"
    {
        return None;
    }
    let left = size.child_by_field_name("left")?;
    let right = size.child_by_field_name("right")?;
    let (length, extra) = if let Some(extra) = literal(right, src) {
        (left, extra)
    } else {
        (right, literal(left, src)?)
    };
    let method = length.child_by_field_name("function")?;
    let receiver = method.child_by_field_name("value")?;
    if name_field(method, "field", src)? != "len"
        || receiver.kind() != "identifier"
        || receiver.utf8_text(src).ok()?.trim_start_matches("r#")
            != buffer.utf8_text(src).ok()?.trim_start_matches("r#")
        || named(length.child_by_field_name("arguments")?)
            .next()
            .is_some()
    {
        return None;
    }
    // Prove the addition on every supported pointer width, including 16-bit targets.
    bound
        .checked_add(extra)
        .filter(|value| *value <= u128::from(u16::MAX))
}

pub(crate) fn oversized_array_slice<'s>(
    call: Node<'_>,
    src: &'s [u8],
    scope: CrateScope,
    bounds: &crate::patterns::rust_bounds::RustBounds<'s>,
) -> Option<bool> {
    let fun = call.child_by_field_name("function")?;
    if fun.kind() != "scoped_identifier" {
        return None;
    }
    let method = name_field(fun, "name", src)?;
    if !matches!(method, "from_raw_parts" | "from_raw_parts_mut") {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut args = named(args);
    let ptr = args.next()?;
    let size = args.next()?;
    if args.next().is_some() || ptr.kind() != "call_expression" {
        return None;
    }
    let access = ptr.child_by_field_name("function")?;
    let accessor = name_field(access, "field", src)?;
    if !matches!(accessor, "as_ptr" | "as_mut_ptr")
        || (method == "from_raw_parts_mut" && accessor != "as_mut_ptr")
        || named(ptr.child_by_field_name("arguments")?)
            .next()
            .is_some()
    {
        return None;
    }
    let buffer = access.child_by_field_name("value")?;
    let bound = match buffer.kind() {
        "identifier" => local_len(
            call,
            buffer.utf8_text(src).ok()?.trim_start_matches("r#"),
            src,
        )?,
        "array_expression" => array_len(buffer, src)?,
        _ => return None,
    };
    if requested_len(size, buffer, bound, src)? <= bound
        || !bounds.array_methods_unambiguous(call, src)
    {
        return Some(false);
    }
    let path = crate::rust_resolve::lexical_module_path(fun.child_by_field_name("path")?, src)?;
    Some(resolves_to_std_path(
        call,
        src,
        path,
        StandardPath::Slice,
        scope,
    ))
}

fn local_name<'s>(node: Node<'_>, src: &'s [u8]) -> Option<&'s str> {
    (node.kind() == "identifier")
        .then(|| node.utf8_text(src).ok())?
        .map(|name| name.trim_start_matches("r#"))
}

fn receiver<'s>(call: Node<'_>, method: &str, src: &'s [u8]) -> Option<&'s str> {
    let f = call.child_by_field_name("function")?;
    if name_field(f, "field", src)? != method
        || named(call.child_by_field_name("arguments")?)
            .next()
            .is_some()
    {
        return None;
    }
    local_name(f.child_by_field_name("value")?, src)
}

fn preceding_local(node: Node<'_>) -> Option<Node<'_>> {
    let local = previous(node)?;
    (local.kind() == "let_declaration"
        && !previous(local).is_some_and(|p| p.kind() == "attribute_item"))
    .then_some(local)
}

fn array_storage<'s>(decl: Node<'_>, src: &'s [u8]) -> Option<(&'s str, u128)> {
    if decl
        .child_by_field_name("type")
        .is_some_and(|ty| ty.kind() != "array_type")
    {
        return None;
    }
    Some((
        local_name(decl.child_by_field_name("pattern")?, src)?,
        array_len(decl.child_by_field_name("value")?, src)?,
    ))
}

/// Bound a copy only across adjacent declarations of two distinct, initialized
/// arrays. Both pointers must name the start of their own allocation. A
/// mutation, pointer offset, borrowed view or unproven method ends the proof.
pub(crate) fn bounded_array_copy<'s>(
    call: Node<'_>,
    src: &'s [u8],
    scope: CrateScope,
    bounds: &crate::patterns::rust_bounds::RustBounds<'s>,
) -> Option<bool> {
    let f = call.child_by_field_name("function")?;
    let path = crate::rust_resolve::lexical_module_path(f.child_by_field_name("path")?, src)?;
    if name_field(f, "name", src)? != "copy_nonoverlapping"
        || !resolves_to_std_path(call, src, path, StandardPath::Ptr, scope)
        || !bounds.array_methods_unambiguous(call, src)
    {
        return None;
    }
    let mut args = named(call.child_by_field_name("arguments")?);
    let from = receiver(args.next()?, "as_ptr", src)?;
    let to = receiver(args.next()?, "as_mut_ptr", src)?;
    let mut count = args.next()?;
    if from == to || args.next().is_some() {
        return None;
    }
    let mut site = call;
    // The call may be the sole statement in an unsafe block.
    while let Some(parent) = site.parent() {
        match parent.kind() {
            "expression_statement" | "parenthesized_expression" | "unsafe_block" => site = parent,
            "block" if previous(site).is_none() => {
                if parent.parent()?.kind() != "unsafe_block" {
                    return None;
                }
                site = parent;
            }
            "block" => break,
            _ => return None,
        }
    }
    if let Some(name) = local_name(count, src) {
        let decl = preceding_local(site)?;
        if local_name(decl.child_by_field_name("pattern")?, src)? != name
            || decl
                .child_by_field_name("type")
                .is_some_and(|ty| ty.kind() != "primitive_type")
        {
            return None;
        }
        count = decl.child_by_field_name("value")?;
        site = decl;
    }
    let second = preceding_local(site)?;
    let first = preceding_local(second)?;
    let storage = [array_storage(first, src)?, array_storage(second, src)?];
    let len = |name| storage.iter().find(|(s, _)| *s == name).map(|(_, n)| *n);
    let limit = len(from)?.min(len(to)?);
    let mut upper = u128::MAX;
    loop {
        if let Some(value) = literal(count, src) {
            return Some(upper.min(value) <= limit);
        }
        if let Some(array) = receiver(count, "len", src) {
            return Some(upper.min(len(array)?) <= limit);
        }
        if let Some(name) = local_name(count, src) {
            let decl = preceding_local(first)?;
            let ty = decl.child_by_field_name("type")?;
            return Some(
                local_name(decl.child_by_field_name("pattern")?, src)? == name
                    && ty.kind() == "primitive_type"
                    && ty.utf8_text(src).ok()? == "usize"
                    && resolves_to_std_path(
                        call,
                        src,
                        "usize".to_owned(),
                        StandardPath::Primitive,
                        scope,
                    )
                    && upper <= limit,
            );
        }
        let method = count.child_by_field_name("function")?;
        if name_field(method, "field", src)? != "min" {
            return None;
        }
        let mut operands = named(count.child_by_field_name("arguments")?);
        let cap = operands.next()?;
        if operands.next().is_some() {
            return None;
        }
        let value = literal(cap, src).or_else(|| len(receiver(cap, "len", src)?))?;
        upper = upper.min(value);
        count = method.child_by_field_name("value")?;
    }
}
