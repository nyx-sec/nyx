//! Evidence about consumers of exported object literals in selected JS modules.
use std::collections::BTreeSet;
use tree_sitter::Node;

pub(super) fn object_exports(root: Node<'_>, bytes: &[u8]) -> BTreeSet<String> {
    let mut objects = BTreeSet::new();
    for item in root
        .named_children(&mut root.walk())
        .filter(|n| n.kind() == "export_statement")
    {
        let Some(decl) = item
            .child_by_field_name("declaration")
            .filter(|d| d.kind() == "lexical_declaration")
        else {
            continue;
        };
        for binding in decl
            .named_children(&mut decl.walk())
            .filter(|n| n.kind() == "variable_declarator")
        {
            if binding
                .child_by_field_name("value")
                .is_some_and(|v| v.kind() == "object")
                && let Some(name) = binding
                    .child_by_field_name("name")
                    .filter(|n| n.kind() == "identifier")
                    .and_then(|n| n.utf8_text(bytes).ok())
            {
                objects.insert(name.to_string());
            }
        }
    }
    objects
}

/// An untracked module lookup can pass the object to another writer.
pub(super) fn opaque_loader(node: Node<'_>, bytes: &[u8]) -> bool {
    if !matches!(
        node.kind(),
        "identifier" | "property_identifier" | "shorthand_property_identifier"
    ) {
        return false;
    }
    let Some(name) = node.utf8_text(bytes).ok() else {
        return true;
    };
    if name.contains('\\') || matches!(name, "eval" | "Function" | "createRequire" | "module") {
        return true;
    }
    name == "require"
        && !node.parent().is_some_and(|call| {
            call.kind() == "call_expression" && call.child_by_field_name("function") == Some(node)
        })
}
