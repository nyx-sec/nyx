use super::{
    CrateScope, StandardPath, name_field, requires_initialized_bytes, resolves_to_std_path,
    type_path,
};
use tree_sitter::Node;

/// A fresh vector has no initialized elements. Recognize a positive length
/// before any expression has had the opportunity to write to its allocation.
pub(super) fn exposes_fresh_storage(call: Node, bytes: &[u8], scope: CrateScope) -> Option<()> {
    let receiver = call
        .child_by_field_name("function")?
        .child_by_field_name("value")?;
    let name = receiver.utf8_text(bytes).ok()?;
    let length = only_child(call.child_by_field_name("arguments")?)?;
    let binding = previous_binding(call)?;
    if binding.kind() != "let_declaration"
        || super::conditional_item(binding, bytes)
        || name_field(binding, "pattern", bytes)? != name.trim_start_matches("r#")
    {
        return None;
    }
    let value = binding.child_by_field_name("value")?;
    let constructor = value.child_by_field_name("function")?;
    if name_field(constructor, "name", bytes)? != "with_capacity" {
        return None;
    }
    let capacity = only_child(value.child_by_field_name("arguments")?)?;
    let path = constructor.child_by_field_name("path")?;
    let generic = path.child_by_field_name("type_arguments").is_some();
    let vector = if generic {
        path.child_by_field_name("type")?
    } else {
        path
    };
    if !resolves_to_std_path(
        vector,
        bytes,
        type_path(vector, bytes)?,
        StandardPath::Vector,
        scope,
    ) {
        return None;
    }
    let declared = if generic {
        path
    } else {
        binding.child_by_field_name("type")?
    };
    if !resolves_to_std_path(
        declared,
        bytes,
        type_path(declared.child_by_field_name("type")?, bytes)?,
        StandardPath::Vector,
        scope,
    ) || !requires_initialized_bytes(
        only_child(declared.child_by_field_name("type_arguments")?)?,
        bytes,
        scope,
    ) || !standard_methods(call, bytes, scope)
    {
        return None;
    }
    if positive_integer(length, bytes) {
        return Some(());
    }
    let capacity_call = |n: Node| -> Option<()> {
        let field = n.child_by_field_name("function")?;
        (name_field(field, "field", bytes)? == "capacity"
            && field.child_by_field_name("value")?.utf8_text(bytes).ok()? == name
            && n.child_by_field_name("arguments")?
                .named_children(&mut n.walk())
                .all(|c| c.is_extra()))
        .then_some(())
    };
    if capacity_call(length).is_some() && positive_integer(capacity, bytes) {
        return Some(());
    }
    // For a nonzero-size element the allocation cannot exceed isize::MAX
    // bytes. A small positive increment is therefore representable in usize.
    (length.kind() == "binary_expression"
        && length.child_by_field_name("operator")?.kind() == "+"
        && capacity_call(length.child_by_field_name("left")?).is_some()
        && integer(length.child_by_field_name("right")?, bytes)
            .is_some_and(|n| (1..=32767).contains(&n)))
    .then_some(())
}

fn only_child(n: Node) -> Option<Node> {
    let mut cursor = n.walk();
    let mut nodes = n.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = nodes.next()?;
    nodes.next().is_none().then_some(first)
}

fn integer(n: Node, bytes: &[u8]) -> Option<u128> {
    if n.kind() != "integer_literal" {
        return None;
    }
    let text = n.utf8_text(bytes).ok()?;
    let value = text.strip_suffix("usize").unwrap_or(text);
    if value.contains(['i', 'u']) {
        return None;
    }
    crate::patterns::rust_cast::parse_int_literal(value)
}
fn positive_integer(n: Node, bytes: &[u8]) -> bool {
    integer(n, bytes).is_some_and(|v| v > 0)
}

/// Walk out of the first statement of an unsafe block. An earlier sibling,
/// a conditional arm or any wrapper with other effects breaks adjacency.
fn previous_binding(mut n: Node) -> Option<Node> {
    loop {
        let parent = n.parent()?;
        match parent.kind() {
            "block" => {
                if let Some(previous) =
                    std::iter::successors(n.prev_named_sibling(), |n| n.prev_named_sibling())
                        .find(|s| !s.is_extra())
                {
                    return Some(previous);
                }
                if parent.parent()?.kind() != "unsafe_block" {
                    return None;
                }
            }
            "unsafe_block" | "expression_statement" => (),
            _ => return None,
        }
        n = parent;
    }
}

/// An extension trait with a by-value receiver can precede the inherent
/// borrowed method in method lookup. Keep unresolved imports conservative.
fn standard_methods(call: Node, bytes: &[u8], scope: CrateScope) -> bool {
    for enclosing in std::iter::successors(Some(call), |n| n.parent())
        .filter(|n| matches!(n.kind(), "source_file" | "block" | "declaration_list"))
    {
        if enclosing
            .named_children(&mut enclosing.walk())
            .any(|n| n.kind() == "trait_item")
        {
            return false;
        }
        let mut conditional = std::collections::BTreeSet::new();
        let imports = crate::rust_resolve::lexical_scope_uses(bytes, enclosing, &mut conditional);
        if !conditional.is_empty()
            || !imports.wildcards.is_empty()
            || !imports.aliases.values().all(|path| {
                resolves_to_std_path(enclosing, bytes, path.clone(), StandardPath::Vector, scope)
            })
        {
            return false;
        }
    }
    true
}
