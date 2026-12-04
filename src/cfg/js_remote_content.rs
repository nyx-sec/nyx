//! Origin decision for fetched response bodies.
//!
//! The label tables mark the result of an HTTP client call (`fetch`,
//! axios, ky, superagent, ofetch) as `Source(Cap::REMOTE_CONTENT)`.  A
//! request for a path on the page's own origin (`fetch('/api/page')`,
//! `` axios.get(`/api/pages/${id}`) ``) returns the program's own data,
//! which is not attacker input, so its label is dropped.  A request to an
//! absolute URL, or to a URL the builder cannot read, keeps it: that content
//! was written outside the program, or may have been.
//!
//! The pass also gives an import-gated client call back its identity when
//! the builder named a sanitizer in its URL as the node's callee (see
//! `Reads::restore_response_call`).

use super::BodyCfg;
use super::conditions::unwrap_parens;
use super::expressions::strings::arg_prefix_of_expression;
use super::helpers::call_fn_callee_text;
use super::literals::extract_const_string_arg;
use crate::abstract_interp::string_domain::{
    exact_is_host_preserving_reference, prefix_is_host_preserving_reference,
};
use crate::labels::{Cap, ClassificationContext, DataLabel, RuntimeLabelRule};
use std::collections::HashMap;
use tree_sitter::Node;

/// Upper bound on the AST nodes inspected for one labelled CFG node.  A
/// larger expression keeps its label.
const MAX_WALK: usize = 4096;

const REMOTE_SOURCE: DataLabel = DataLabel::Source(Cap::REMOTE_CONTENT);

/// Drop the response-body source label of every CFG node, and of every call
/// recorded in a node's nested-call tree, whose requests all go to the
/// page's own origin.
pub(super) fn drop_same_origin_response_sources(
    bodies: &mut [BodyCfg],
    root: Node,
    lang: &str,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
    local_imports: &HashMap<String, String>,
) {
    let ctx = ClassificationContext {
        local_imports: Some(local_imports),
    };
    let reads = Reads {
        lang,
        code,
        extra,
        ctx: &ctx,
    };
    for body in bodies.iter_mut() {
        for info in body.graph.node_weights_mut() {
            reads.restore_response_call(info);
            if info.taint.labels.contains(&REMOTE_SOURCE) {
                let (start, end) = info.ast.span;
                if root
                    .descendant_for_byte_range(start, end)
                    .is_some_and(|n| reads.all_requests_stay_on_origin(n))
                {
                    info.taint.labels.retain(|l| *l != REMOTE_SOURCE);
                }
            }
            if let Some(tree) = info.call.nested_calls.as_deref_mut() {
                for call in tree.calls.iter_mut() {
                    if call.label_source == Cap::REMOTE_CONTENT
                        && root
                            .descendant_for_byte_range(call.span.0, call.span.1)
                            .is_some_and(|n| reads.all_requests_stay_on_origin(n))
                    {
                        call.label_source = Cap::empty();
                    }
                }
            }
        }
    }
}

struct Reads<'a> {
    lang: &'a str,
    code: &'a [u8],
    extra: Option<&'a [RuntimeLabelRule]>,
    ctx: &'a ClassificationContext<'a>,
}

impl Reads<'_> {
    /// An HTTP client call whose URL holds a sanitizer call
    /// (`` ky.get(`/a/${encodeURIComponent(id)}`).json() ``) reached the
    /// CFG unlabelled, since the package gate needs the import view, so
    /// the builder named the nested sanitizer as the node's callee.  The
    /// sanitizer cleans only the URL; the node's value is the response.
    /// Give the node back the client call and its source label.
    fn restore_response_call(&self, info: &mut super::NodeInfo) {
        if info.call.callee_span.is_none()
            || info.taint.labels.is_empty()
            || !info
                .taint
                .labels
                .iter()
                .all(|l| matches!(l, DataLabel::Sanitizer(_)))
        {
            return;
        }
        let Some(outer) = info.call.outer_callee.as_deref() else {
            return;
        };
        // A call with type arguments (`ky.get(u).json<T>()`) keeps the
        // `await` it sits under in its text.
        let outer = outer.trim_start();
        let outer = outer
            .strip_prefix("await")
            .filter(|rest| rest.starts_with(char::is_whitespace))
            .unwrap_or(outer);
        let outer: String = outer.chars().filter(|c| !c.is_whitespace()).collect();
        if !crate::labels::classify_gated_matches(self.lang, &outer, Some(self.ctx))
            .iter()
            .any(|m| m.label == REMOTE_SOURCE)
        {
            return;
        }
        info.call.callee = Some(outer);
        info.call.outer_callee = None;
        info.call.callee_span = None;
        info.taint.labels = smallvec::smallvec![REMOTE_SOURCE];
    }

    /// True when `node` holds at least one response-source call and every
    /// one of them requests a reference that keeps the page's origin.
    /// Function bodies under `node` are skipped: a callback's calls are
    /// nodes of their own body.
    fn all_requests_stay_on_origin(&self, node: Node) -> bool {
        let mut stack = vec![node];
        let mut seen = 0usize;
        let mut found = false;
        while let Some(n) = stack.pop() {
            seen += 1;
            if seen > MAX_WALK {
                return false;
            }
            if n.id() != node.id()
                && matches!(
                    n.kind(),
                    "arrow_function"
                        | "function_expression"
                        | "function"
                        | "function_declaration"
                        | "generator_function"
                        | "method_definition"
                        | "class_body"
                )
            {
                continue;
            }
            if n.kind() == "call_expression" && self.is_response_call(n) {
                if !self.requests_own_origin(n) {
                    return false;
                }
                found = true;
            }
            let mut cursor = n.walk();
            stack.extend(n.named_children(&mut cursor));
        }
        found
    }

    /// The call itself, not a link of a chain built on it, is labelled a
    /// response source: `fetch(u)` but not `fetch(u).then(cb)`, whose head
    /// is visited on its own.
    fn is_response_call(&self, call: Node) -> bool {
        let Some(func) = call.child_by_field_name("function") else {
            return false;
        };
        if func.kind() == "member_expression"
            && func
                .child_by_field_name("object")
                .map(unwrap_parens)
                .is_some_and(|o| o.kind() == "call_expression")
        {
            return false;
        }
        let Some(text) = call_fn_callee_text(func, self.lang, self.code) else {
            return false;
        };
        crate::labels::classify_all(self.lang, &text, self.extra).contains(&REMOTE_SOURCE)
            || crate::labels::classify_gated_matches(self.lang, &text, Some(self.ctx))
                .iter()
                .any(|m| !m.chain_head && m.label == REMOTE_SOURCE)
    }

    /// The request URL is a literal reference that resolves against the
    /// page without changing its scheme or host: argument 0, or the `url`
    /// field of a config object passed there (`axios({ url })`).
    fn requests_own_origin(&self, call: Node) -> bool {
        if let Some(url) = extract_const_string_arg(call, 0, self.code) {
            return exact_is_host_preserving_reference(&url);
        }
        let Some(arg) = call
            .child_by_field_name("arguments")
            .and_then(|a| a.named_child(0))
            .map(unwrap_parens)
        else {
            return false;
        };
        let url = if arg.kind() == "object" {
            let mut cursor = arg.walk();
            let pairs: Vec<Node> = arg.named_children(&mut cursor).collect();
            let Some(value) = pairs.into_iter().find_map(|p| {
                (p.kind() == "pair"
                    && p.child_by_field_name("key")
                        .and_then(|k| k.utf8_text(self.code).ok())
                        .is_some_and(|k| k.trim_matches(['\'', '"']) == "url"))
                .then(|| p.child_by_field_name("value"))
                .flatten()
            }) else {
                return false;
            };
            value
        } else {
            arg
        };
        let mut cursor = url.walk();
        let constant = match url.kind() {
            "string" => true,
            "template_string" => !url
                .named_children(&mut cursor)
                .any(|c| c.kind() == "template_substitution"),
            _ => false,
        };
        if constant {
            return url
                .utf8_text(self.code)
                .ok()
                .filter(|t| t.len() >= 2)
                .is_some_and(|t| exact_is_host_preserving_reference(&t[1..t.len() - 1]));
        }
        arg_prefix_of_expression(url, self.lang, self.code)
            .is_some_and(|p| prefix_is_host_preserving_reference(&p))
    }
}
