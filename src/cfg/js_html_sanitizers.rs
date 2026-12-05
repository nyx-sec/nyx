use super::node_str;
use std::cell::RefCell;
use std::collections::HashSet;
use tree_sitter::{Node, Tree};

type CallSpan = (usize, usize);

thread_local! {
    static DEFAULT_POLICY_CALLS: RefCell<Option<HashSet<CallSpan>>> = const { RefCell::new(None) };
}

pub(super) fn with_default_policy_calls<R>(
    tree: &Tree,
    code: &[u8],
    build: impl FnOnce() -> R,
) -> R {
    let calls = default_policy_call_spans(tree, code);
    let previous = DEFAULT_POLICY_CALLS.with(|current| current.replace(calls));
    struct Restore(Option<HashSet<CallSpan>>);
    impl Drop for Restore {
        fn drop(&mut self) {
            DEFAULT_POLICY_CALLS.with(|current| current.replace(self.0.take()));
        }
    }
    let _guard = Restore(previous);
    build()
}

pub(super) fn is_default_policy_call(span: CallSpan) -> bool {
    DEFAULT_POLICY_CALLS.with(|calls| {
        calls
            .borrow()
            .as_ref()
            .is_some_and(|calls| calls.contains(&span))
    })
}

/// A whole lowered value can take the sanitizer label. Other calls receive a
/// label only in the nested-call tree, so sibling operands keep their taint.
pub(super) fn is_whole_default_policy_value(ast: Node<'_>, span: CallSpan) -> bool {
    if !is_default_policy_call(span) {
        return false;
    }
    let Some(mut node) = ast.descendant_for_byte_range(span.0, span.1) else {
        return false;
    };
    while node != ast {
        let Some(parent) = node.parent() else {
            return false;
        };
        let direct = match parent.kind() {
            "parenthesized_expression"
            | "await_expression"
            | "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "expression_statement"
            | "return_statement" => parent.named_child(0) == Some(node),
            "variable_declarator" => parent.child_by_field_name("value") == Some(node),
            "lexical_declaration" | "variable_declaration" => parent.named_child_count() == 1,
            "assignment_expression" => parent.child_by_field_name("right") == Some(node),
            _ => false,
        };
        if !direct {
            return false;
        }
        node = parent;
    }
    true
}

/// An unmodified default-policy call on a stable package binding.
fn default_policy_call_spans(tree: &Tree, code: &[u8]) -> Option<HashSet<CallSpan>> {
    let root = tree.root_node();
    let imports = crate::resolve::walk_js_top_level_imports(tree, code);
    let mut package_bindings = imports
        .iter()
        .filter(|binding| binding.source_spec == "isomorphic-dompurify");
    let binding = package_bindings.next()?;
    // The package exports one shared instance. A second binding may configure
    // the instance through a different API or hand it to external code.
    if !matches!(binding.exported.as_str(), "default" | "*") || package_bindings.next().is_some() {
        return None;
    }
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
                .is_some_and(|text| text.trim_matches(['\'', '"', '`']) == "isomorphic-dompurify")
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
            if name == Some(binding.local.as_str()) {
                if let Some(call) = namespace_sanitize_call(node, code) {
                    spans.insert((call.start_byte(), call.end_byte()));
                } else if namespace_declaration(node, root, code) && declaration.is_none() {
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
        .is_some_and(|node| node.kind() != "variable_declarator" || !require_is_bound)
        .then_some(spans)
}

fn namespace_sanitize_call<'tree>(name: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    let member = name.parent().filter(|node| {
        node.kind() == "member_expression"
            && node.child_by_field_name("object") == Some(name)
            && node
                .child_by_field_name("property")
                .and_then(|property| node_str(property, code))
                == Some("sanitize")
    })?;
    let call = member.parent().filter(|node| {
        node.kind() == "call_expression" && node.child_by_field_name("function") == Some(member)
    })?;
    single_argument(call).map(|_| call)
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

fn namespace_declaration(node: Node<'_>, root: Node<'_>, code: &[u8]) -> bool {
    let Some(parent) = node.parent() else {
        return false;
    };
    match parent.kind() {
        "import_clause" => parent
            .parent()
            .is_some_and(|import| import.parent() == Some(root)),
        "namespace_import" => parent
            .parent()
            .and_then(|clause| clause.parent())
            .is_some_and(|import| import.parent() == Some(root)),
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
                    .is_some_and(|spec| {
                        spec.trim_matches(['\'', '"', '`']) == "isomorphic-dompurify"
                    })
        }
        _ => false,
    }
}
