//! Template compilers consume source text separately from render-time data.
use super::js_package_calls::namespace_calls;
use crate::labels::{Cap, DataLabel, GateMatch};
use std::{cell::RefCell, collections::HashSet};
use tree_sitter::{Node, Tree};

type Spans = HashSet<(usize, usize)>;
thread_local! { static COMPILERS: RefCell<Option<Spans>> = const { RefCell::new(None) }; }
pub(super) struct FileScope(Option<Spans>);

impl FileScope {
    pub(super) fn enter(tree: &Tree, code: &[u8]) -> Self {
        let calls = if code.windows(3).any(|part| part == b"dot") {
            namespace_calls(tree, code, "dot", &["template", "compile"], false)
        } else {
            None
        };
        Self(COMPILERS.with(|current| current.replace(calls)))
    }
}
impl Drop for FileScope {
    fn drop(&mut self) {
        COMPILERS.with(|current| current.replace(self.0.take()));
    }
}
pub(super) fn gate(call: Node) -> Option<GateMatch> {
    COMPILERS.with_borrow(|calls| {
        calls
            .as_ref()?
            .contains(&(call.start_byte(), call.end_byte()))
            .then_some(GateMatch {
                label: DataLabel::Sink(Cap::SSTI),
                payload_args: &[0],
                object_destination_fields: &[],
            })
    })
}

pub(super) fn nested_calls<'t>(ast: Node<'t>, lang: &str) -> Vec<Node<'t>> {
    COMPILERS.with_borrow(|calls| {
        let mut sinks = Vec::new();
        let Some(calls) = calls.as_ref().filter(|s| !s.is_empty()) else {
            return sinks;
        };
        let anchor = super::find_call_node(ast, lang);
        let mut pending = vec![ast];
        while let Some(node) = pending.pop() {
            if matches!(
                node.kind(),
                "statement_block"
                    | "arrow_function"
                    | "function_expression"
                    | "function_declaration"
                    | "method_definition"
                    | "class_body"
            ) {
                continue;
            }
            if Some(node) != anchor && calls.contains(&(node.start_byte(), node.end_byte())) {
                sinks.push(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        sinks.sort_unstable_by_key(|n| n.end_byte());
        sinks
    })
}
