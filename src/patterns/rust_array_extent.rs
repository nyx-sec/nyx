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
