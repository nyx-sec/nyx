//! Bound a raw slice by the initialized elements of its local storage.
//! Only follow the storage's own pointer from an adjacent declaration.
use super::{CrateScope, StandardPath, name_field, resolves_to_std_path};
use tree_sitter::Node;

fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|n| !n.is_extra())
}

fn unparen(mut node: Node<'_>) -> Node<'_> {
    while node.kind() == "parenthesized_expression" {
        let Some(inner) = named(node).next() else {
            break;
        };
        node = inner;
    }
    node
}

fn module_import(node: Node<'_>, src: &[u8], scope: CrateScope) -> bool {
    let Some(arg) = node.child_by_field_name("argument") else {
        return false;
    };
    let path = if arg.kind() == "use_as_clause" {
        arg.child_by_field_name("path")
    } else {
        Some(arg)
    };
    path.and_then(|n| crate::rust_resolve::lexical_module_path(n, src))
        .is_some_and(|path| resolves_to_std_path(node, src, path, StandardPath::Module, scope))
}

fn literal(node: Node<'_>, src: &[u8]) -> Option<u128> {
    let node = unparen(node);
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
            "integer_literal" | "float_literal" | "boolean_literal" | "char_literal"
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

fn local_storage<'tree>(mut site: Node<'tree>, name: &str, src: &[u8]) -> Option<Node<'tree>> {
    while let Some(parent) = site.parent() {
        match parent.kind() {
            "block" => {
                if let Some(decl) = previous(site) {
                    if decl.kind() != "let_declaration"
                        || previous(decl).is_some_and(|p| p.kind() == "attribute_item")
                    {
                        return None;
                    }
                    return (local_name(decl.child_by_field_name("pattern")?, src)? == name)
                        .then_some(decl);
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

// Integer literals are truncated to usize when overflowing_literals is allowed.
// Require the same conclusion on each supported target pointer width.
const USIZE_MASKS: [u128; 3] = [u16::MAX as u128, u32::MAX as u128, u64::MAX as u128];

fn constant_increment<'tree>(size: Node<'tree>, src: &[u8]) -> Option<(Node<'tree>, Node<'tree>)> {
    let size = unparen(size);
    if size.kind() != "binary_expression" || name_field(size, "operator", src)? != "+" {
        return None;
    }
    let left = size.child_by_field_name("left")?;
    let right = size.child_by_field_name("right")?;
    if unparen(right).kind() == "integer_literal" {
        Some((left, unparen(right)))
    } else {
        let extra = unparen(left);
        (extra.kind() == "integer_literal").then_some((right, extra))
    }
}

fn requested_len(size: Node<'_>, buffer: Node<'_>, bound: u128, src: &[u8]) -> Option<u128> {
    let size = unparen(size);
    if let Some(value) = literal(size, src) {
        return Some(value);
    }
    if buffer.kind() != "identifier" {
        return None;
    }
    let (length, extra) = constant_increment(size, src)?;
    let extra = literal(extra, src)?;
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

pub(crate) fn oversized_raw_slice<'s>(
    call: Node<'_>,
    src: &'s [u8],
    scope: CrateScope,
    bounds: &crate::patterns::rust_bounds::RustBounds<'s>,
) -> Option<bool> {
    let fun = call.child_by_field_name("function")?;
    let fun = fun.child_by_field_name("function").unwrap_or(fun);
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
    let buffer = unparen(access.child_by_field_name("value")?);
    let decl = local_name(buffer, src).and_then(|name| local_storage(call, name, src));
    let bound = match decl {
        Some(decl) => array_storage(decl, src, scope).map(|(_, bound)| bound),
        None => array_len(buffer, src),
    };
    let oversized = bound.and_then(|bound| {
        let requested = requested_len(size, buffer, bound, src)?;
        Some(
            USIZE_MASKS
                .iter()
                .all(|mask| (requested & mask) > (bound & mask)),
        )
    });
    #[cfg(not(feature = "dynamic"))]
    let oversized = oversized.or_else(|| collected_extent(call, decl?, size, src, scope));
    if !oversized?
        || !bounds.array_methods_unambiguous(call, src, |import| module_import(import, src, scope))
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
    let node = unparen(node);
    (node.kind() == "identifier")
        .then(|| node.utf8_text(src).ok())?
        .map(|name| name.trim_start_matches("r#"))
}

fn receiver<'s>(call: Node<'_>, method: &str, src: &'s [u8]) -> Option<&'s str> {
    let call = unparen(call);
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

// The standard map yields one element per input. The count is an immutable
// usize, so a callback cannot change it during collection. The fresh Vec has
// no intervening uses that could initialize additional elements.
#[cfg(not(feature = "dynamic"))]
fn collected_extent(
    call: Node<'_>,
    decl: Node<'_>,
    size: Node<'_>,
    src: &[u8],
    scope: CrateScope,
) -> Option<bool> {
    if scope.is_some_and(|(scopes, file)| !scopes.standard_storage_scope(file)) {
        return None;
    }
    let count = collected_count(decl, src, scope)?;
    let binding = adjacent_count_binding(decl, count, src)?;
    let ty = binding.child_by_field_name("type")?;
    if named(binding).any(|n| n.kind() == "mutable_specifier")
        || ty.kind() != "primitive_type"
        || ty.utf8_text(src).ok()? != "usize"
        || !resolves_to_std_path(ty, src, "usize".to_owned(), StandardPath::Primitive, scope)
    {
        return None;
    }
    // Items declared later in a nested unsafe block could shadow either local.
    let outer = decl.parent()?;
    if std::iter::successors(Some(call), |n| n.parent())
        .take_while(|n| *n != outer)
        .any(|n| n.kind() == "block" && named(n).nth(1).is_some())
    {
        return None;
    }
    let (base, extra) = constant_increment(size, src)?;
    let vector = local_name(decl.child_by_field_name("pattern")?, src)?;
    if local_name(base, src) != Some(count) && receiver(base, "len", src) != Some(vector) {
        return None;
    }
    // A successful byte allocation fits in isize::MAX. This increment cannot
    // wrap on any supported pointer width, even with overflow checks disabled.
    Some((1..=32767).contains(&super::usize_literal(extra, src)?))
}

#[cfg(not(feature = "dynamic"))]
fn collected_count<'s>(decl: Node<'_>, src: &'s [u8], scope: CrateScope) -> Option<&'s str> {
    let collect = unparen(decl.child_by_field_name("value")?);
    let function = collect.child_by_field_name("function")?;
    let method = function.child_by_field_name("function").unwrap_or(function);
    if name_field(method, "field", src)? != "collect"
        || named(collect.child_by_field_name("arguments")?)
            .next()
            .is_some()
    {
        return None;
    }
    let ty = decl.child_by_field_name("type").or_else(|| {
        let mut types = named(function.child_by_field_name("type_arguments")?);
        let ty = types.next()?;
        types.next().is_none().then_some(ty)
    })?;
    let vector = ty.child_by_field_name("type")?;
    let mut args = named(ty.child_by_field_name("type_arguments")?);
    let element = args.next()?;
    if args.next().is_some()
        || element.utf8_text(src).ok()? != "u8"
        || !super::requires_initialized_bytes(element, src, scope)
        || !resolves_to_std_path(
            vector,
            src,
            super::type_path(vector, src)?,
            StandardPath::Vector,
            scope,
        )
    {
        return None;
    }

    let map = unparen(method.child_by_field_name("value")?);
    let method = map.child_by_field_name("function")?;
    if name_field(method, "field", src)? != "map"
        || named(map.child_by_field_name("arguments")?).count() != 1
    {
        return None;
    }
    let range = unparen(method.child_by_field_name("value")?);
    let mut ends = named(range);
    if range.kind() != "range_expression"
        || !range.children(&mut range.walk()).any(|n| n.kind() == "..")
        || super::usize_literal(unparen(ends.next()?), src)? != 0
    {
        return None;
    }
    local_name(ends.next()?, src)
}

fn adjacent_count_binding<'tree>(
    first: Node<'tree>,
    name: &str,
    src: &[u8],
) -> Option<Node<'tree>> {
    if previous(first).is_some() {
        let decl = preceding_local(first)?;
        return (local_name(decl.child_by_field_name("pattern")?, src)? == name).then_some(decl);
    }
    let function = first.parent()?.parent()?;
    if function.kind() != "function_item" {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    if named(params).any(|n| {
        n.kind() == "attribute_item" || named(n).any(|child| child.kind() == "attribute_item")
    }) {
        return None;
    }
    named(params).find(|p| {
        p.child_by_field_name("pattern")
            .and_then(|id| local_name(id, src))
            == Some(name)
    })
}

fn array_storage<'s>(decl: Node<'_>, src: &'s [u8], scope: CrateScope) -> Option<(&'s str, u128)> {
    if decl
        .child_by_field_name("type")
        .is_some_and(|ty| ty.kind() != "array_type")
    {
        return None;
    }
    let name = local_name(decl.child_by_field_name("pattern")?, src)?;
    let value = decl.child_by_field_name("value")?;
    let bound = array_len(value, src).or_else(|| {
        if value.kind() != "array_expression" || named(value).next().is_some() {
            return None;
        }
        let element = decl
            .child_by_field_name("type")?
            .child_by_field_name("element")?;
        super::requires_initialized_bytes(element, src, scope).then_some(0)
    })?;
    Some((name, bound))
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
    let f = f.child_by_field_name("function").unwrap_or(f);
    let path = crate::rust_resolve::lexical_module_path(f.child_by_field_name("path")?, src)?;
    if name_field(f, "name", src)? != "copy_nonoverlapping"
        || !resolves_to_std_path(call, src, path, StandardPath::Pointer, scope)
        || !bounds.array_methods_unambiguous(call, src, |import| module_import(import, src, scope))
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
    let storage = [
        array_storage(first, src, scope)?,
        array_storage(second, src, scope)?,
    ];
    let len = |name| storage.iter().find(|(s, _)| *s == name).map(|(_, n)| *n);
    let (from_len, to_len) = (len(from)?, len(to)?);
    let fits = |n: u128| {
        USIZE_MASKS
            .iter()
            .all(|mask| (n & mask) <= (from_len & mask).min(to_len & mask))
    };
    let mut upper = u128::MAX;
    loop {
        if let Some(value) = literal(count, src) {
            return Some(fits(upper.min(value)));
        }
        if let Some(array) = receiver(count, "len", src) {
            return Some(fits(upper.min(len(array)?)));
        }
        if let Some(name) = local_name(count, src) {
            let ty = adjacent_count_binding(first, name, src)?.child_by_field_name("type")?;
            return Some(
                fits(upper)
                    && ty.kind() == "primitive_type"
                    && ty.utf8_text(src).ok()? == "usize"
                    && resolves_to_std_path(
                        call,
                        src,
                        "usize".to_owned(),
                        StandardPath::Primitive,
                        scope,
                    ),
            );
        }
        let count_expr = unparen(count);
        let method = count_expr.child_by_field_name("function")?;
        if name_field(method, "field", src)? != "min" {
            return None;
        }
        let mut operands = named(count_expr.child_by_field_name("arguments")?);
        let cap = operands.next()?;
        if operands.next().is_some() {
            return None;
        }
        let value = literal(cap, src).or_else(|| len(receiver(cap, "len", src)?))?;
        upper = upper.min(value);
        count = method.child_by_field_name("value")?;
    }
}
