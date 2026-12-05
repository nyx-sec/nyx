use super::node_str;
use std::{borrow::Cow, collections::HashSet};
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
        node_str(import_assignment(root, code, package)?, code)?
    };
    let local = js_spelling(local)?;
    let mut require_is_bound = false;
    let mut declaration = None;
    let mut package_mentions = 0;
    let mut spans = HashSet::new();
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        if node.kind() == "with_statement" {
            return None;
        }
        if denotes_package(node, code, package) {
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
        ) || (node.kind() == "type_identifier"
            && node.parent().is_some_and(|p| {
                matches!(
                    p.kind(),
                    "class" | "class_declaration" | "abstract_class_declaration"
                ) && p.child_by_field_name("name") == Some(node)
            }))
        {
            let name = js_spelling(node_str(node, code)?)?;
            if name == local {
                if let Some(call) = namespace_method_call(node, code, methods) {
                    // Reading a compiler for an ordinary call cannot replace the
                    // namespace, even if this particular input is not modeled.
                    if valid_arguments(call, single) {
                        spans.insert((call.start_byte(), call.end_byte()));
                    } else if single {
                        // A custom sanitizer configuration invalidates the default-policy proof.
                        return None;
                    }
                } else if namespace_declaration(node, root, code, package) && declaration.is_none()
                {
                    declaration = node.parent();
                } else {
                    return None;
                }
            }
            if name == "require"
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

/// The TypeScript import-assignment grammar stores the specifier on its require clause.
pub(super) fn import_assignment<'t>(
    root: Node<'t>,
    code: &[u8],
    package: &str,
) -> Option<Node<'t>> {
    let mut cursor = root.walk();
    root.named_children(&mut cursor)
        .filter(|n| n.kind() == "import_statement")
        .filter_map(|n| n.named_child(0))
        .find(|clause| {
            clause.kind() == "import_require_clause"
                && clause
                    .child_by_field_name("source")
                    .is_some_and(|source| denotes_package(source, code, package))
        })
        .and_then(|clause| clause.named_child(0))
        .filter(|name| name.kind() == "identifier")
}

fn namespace_method_call<'tree>(
    name: Node<'tree>,
    code: &[u8],
    methods: &[&str],
) -> Option<Node<'tree>> {
    let member = name.parent().filter(|node| {
        node.kind() == "member_expression"
            && node.child_by_field_name("object") == Some(name)
            && node
                .child_by_field_name("property")
                .and_then(|property| node_str(property, code))
                .is_some_and(|name| methods.contains(&name))
    })?;
    member.parent().filter(|node| {
        node.kind() == "call_expression" && node.child_by_field_name("function") == Some(member)
    })
}

fn valid_arguments(call: Node, single: bool) -> bool {
    if single {
        return single_argument(call).is_some();
    }
    let Some(args) = call
        .child_by_field_name("arguments")
        .filter(|args| args.kind() == "arguments")
    else {
        return false;
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor)
        .find(|n| !n.is_extra())
        .is_some_and(|first| first.kind() != "spread_element")
}

fn single_argument(call: Node<'_>) -> Option<Node<'_>> {
    let args = call
        .child_by_field_name("arguments")
        .filter(|a| a.kind() == "arguments")?;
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
            && import
                .child_by_field_name("source")
                .or_else(|| parent.child_by_field_name("source"))
                .is_some_and(|source| denotes_package(source, code, package))
            && !import
                .children(&mut import.walk())
                .any(|n| n.kind() == "type")
    };
    match parent.kind() {
        "import_require_clause" => parent.parent().is_some_and(value_import),
        "import_specifier" => {
            parent.child_by_field_name("alias") == Some(node)
                && parent
                    .child_by_field_name("name")
                    .and_then(|n| node_str(n, code))
                    == Some("default")
                && !parent
                    .children(&mut parent.walk())
                    .any(|n| n.kind() == "type")
                && parent
                    .parent()
                    .and_then(|n| n.parent())
                    .and_then(|n| n.parent())
                    .is_some_and(value_import)
        }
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
                    .filter(|call| {
                        call.kind() == "call_expression"
                            && call
                                .child_by_field_name("function")
                                .and_then(|n| node_str(n, code))
                                == Some("require")
                    })
                    .and_then(single_argument)
                    .is_some_and(|arg| denotes_package(arg, code, package))
        }
        _ => false,
    }
}

fn denotes_package(node: Node, code: &[u8], package: &str) -> bool {
    if !matches!(node.kind(), "string" | "template_string") {
        return false;
    }
    let Some(raw) = node_str(node, code) else {
        return false;
    };
    let Some(quote @ ('\'' | '"' | '`')) = raw.chars().next() else {
        return false;
    };
    let Some(inner) = raw[1..].strip_suffix(quote) else {
        return false;
    };
    match inner.split_once('\\') {
        Some((prefix, _)) => {
            package.starts_with(prefix) && js_spelling(inner).as_deref() == Some(package)
        }
        None => inner == package,
    }
}

/// Compare cooked identifier and module names. The common unescaped case borrows the source.
fn js_spelling(raw: &str) -> Option<Cow<'_, str>> {
    if !raw.contains('\\') {
        return Some(Cow::Borrowed(raw));
    }
    let mut rest = raw.chars().peekable();
    let mut cooked = String::with_capacity(raw.len());
    while let Some(c) = rest.next() {
        if c != '\\' {
            cooked.push(c);
            continue;
        }
        let escaped = match rest.next()? {
            'u' if rest.next_if_eq(&'{').is_some() => {
                let mut value = 0u32;
                let mut digits = 0;
                loop {
                    let ch = rest.next()?;
                    if ch == '}' {
                        break;
                    }
                    value = value.checked_mul(16)?.checked_add(ch.to_digit(16)?)?;
                    digits += 1;
                }
                if digits == 0 {
                    return None;
                }
                char::from_u32(value)?
            }
            ch @ ('u' | 'x') => {
                let len = if ch == 'u' { 4 } else { 2 };
                let mut value = 0;
                for _ in 0..len {
                    value = value * 16 + rest.next()?.to_digit(16)?;
                }
                char::from_u32(value)?
            }
            ch @ '0'..='7' => {
                let mut value = ch.to_digit(8)?;
                for _ in 0..if value < 4 { 2 } else { 1 } {
                    let Some(next) = rest.next_if(|c| c.is_digit(8)) else {
                        break;
                    };
                    value = value * 8 + next.to_digit(8)?;
                }
                char::from_u32(value)?
            }
            '\r' => {
                rest.next_if_eq(&'\n');
                continue;
            }
            '\n' | '\u{2028}' | '\u{2029}' => continue,
            'b' => '\x08',
            'f' => '\x0c',
            'n' => '\n',
            'r' => '\r',
            't' => '\t',
            'v' => '\x0b',
            ch => ch,
        };
        cooked.push(escaped);
    }
    Some(Cow::Owned(cooked))
}
