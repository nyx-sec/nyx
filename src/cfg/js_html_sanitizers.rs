use super::js_package_calls::namespace_calls;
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
    let calls = namespace_calls(tree, code, "isomorphic-dompurify", &["sanitize"], true);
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
