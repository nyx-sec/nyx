use super::node_str;
use std::collections::HashSet;
use tree_sitter::{Node, Tree};

/// Record direct method calls on a single, unmodified package namespace.
pub(super) fn namespace_calls(
    tree: &Tree,
    code: &[u8],
    package: &str,
    methods: &[&str],
    single: bool,
) -> Option<HashSet<(usize, usize)>> {
    let root = tree.root_node();
    let imports = crate::resolve::walk_js_top_level_imports(tree, code);
    let mut package_bindings = imports.iter().filter(|b| b.source_spec == package);
    let local = if let Some(binding) = package_bindings.next() {
        if !matches!(binding.exported.as_str(), "default" | "*")
            || package_bindings.next().is_some()
        {
            return None;
        }
        binding.local.as_str()
    } else {
        // TypeScript import-assignment syntax keeps the specifier on the require clause.
        let mut cursor = root.walk();
        root.named_children(&mut cursor)
            .filter(|n| n.kind() == "import_statement")
            .filter_map(|n| n.named_child(0))
            .find(|n| {
                n.kind() == "import_require_clause"
                    && n.child_by_field_name("source")
                        .and_then(|s| node_str(s, code))
                        .is_some_and(|s| s.trim_matches(['\'', '"']) == package)
            })
            .and_then(|n| n.named_child(0))
            .filter(|n| n.kind() == "identifier")
            .and_then(|n| node_str(n, code))?
    };
    let mut require_is_bound = false;
    let mut declaration = None;
    let mut package_mentions = 0;
    let mut spans = HashSet::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.kind() == "with_statement" {
            return None;
        }
        if matches!(node.kind(), "string" | "template_string")
            && node_str(node, code)
                .is_some_and(|text| text.trim_matches(['\'', '"', '`']) == package)
        {
            package_mentions += 1;
            if package_mentions > 1 {
                return None;
            }
        }
        if matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            let name = node_str(node, code);
            if name == Some(local) {
                if let Some(call) = namespace_method_call(node, code, methods, single) {
                    spans.insert((call.start_byte(), call.end_byte()));
                } else if namespace_declaration(node, root, code, package) && declaration.is_none()
                {
                    declaration = node.parent();
                } else {
                    // Aliasing, reassignment, shadowing and policy APIs invalidate the proof.
                    return None;
                }
            }
            if name == Some("require")
                && !node.parent().is_some_and(|call| {
                    call.kind() == "call_expression"
                        && call.child_by_field_name("function") == Some(node)
                })
            {
                require_is_bound = true;
            }
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    declaration
        .is_some_and(|node| {
            !matches!(node.kind(), "variable_declarator" | "import_require_clause")
                || !require_is_bound
        })
        .then_some(spans)
}

fn namespace_method_call<'tree>(
    name: Node<'tree>,
    code: &[u8],
    methods: &[&str],
    single: bool,
) -> Option<Node<'tree>> {
    let member = name.parent().filter(|node| {
        node.kind() == "member_expression"
            && node.child_by_field_name("object") == Some(name)
            && node
                .child_by_field_name("property")
                .and_then(|property| node_str(property, code))
                .is_some_and(|name| methods.contains(&name))
    })?;
    let call = member.parent().filter(|node| {
        node.kind() == "call_expression" && node.child_by_field_name("function") == Some(member)
    })?;
    if single {
        single_argument(call)?;
    } else {
        let args = call.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let first = args
            .named_children(&mut cursor)
            .find(|n| n.kind() != "comment")?;
        if first.kind() == "spread_element" {
            return None;
        }
    }
    Some(call)
}

fn single_argument(call: Node<'_>) -> Option<Node<'_>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut values = args
        .named_children(&mut cursor)
        .filter(|node| node.kind() != "comment");
    let first = values.next()?;
    (first.kind() != "spread_element" && values.next().is_none()).then_some(first)
}

fn namespace_declaration(node: Node<'_>, root: Node<'_>, code: &[u8], package: &str) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    let value_import = |import: Node| {
        import.parent() == Some(root)
            && !import
                .children(&mut import.walk())
                .any(|n| n.kind() == "type")
    };
    match parent.kind() {
        "import_require_clause" => parent.parent().is_some_and(value_import),
        "import_clause" => parent.parent().is_some_and(value_import),
        "namespace_import" => parent
            .parent()
            .and_then(|clause| clause.parent())
            .is_some_and(value_import),
        "variable_declarator" => {
            parent.child_by_field_name("name") == Some(node)
                && parent.parent().is_some_and(|declaration| {
                    declaration.parent() == Some(root)
                        && declaration
                            .child(0)
                            .is_some_and(|kind| kind.kind() == "const")
                })
                && parent
                    .child_by_field_name("value")
                    .filter(|call| call.kind() == "call_expression")
                    .and_then(single_argument)
                    .and_then(|arg| node_str(arg, code))
                    .is_some_and(|spec| spec.trim_matches(['\'', '"', '`']) == package)
        }
        _ => false,
    }
}
