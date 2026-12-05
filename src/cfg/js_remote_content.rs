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

mod wrappers;

use super::BodyCfg;
use super::conditions::unwrap_parens;
use super::expressions::strings::arg_prefix_of_expression;
use super::helpers::call_fn_callee_text;
use super::helpers::node_str;
use crate::abstract_interp::string_domain::{
    exact_is_host_preserving_reference, prefix_is_host_preserving_reference,
};
use crate::labels::{Cap, ClassificationContext, DataLabel, RuntimeLabelRule};
use std::collections::{HashMap, HashSet};
use std::ops::Range;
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
    tree: &tree_sitter::Tree,
    lang: &str,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
    local_imports: &HashMap<String, String>,
) {
    let root = tree.root_node();
    let private = super::js_detached_dom::private_writes(root, code);
    if !private.is_empty() {
        for body in bodies.iter_mut() {
            for info in body.graph.node_weights_mut() {
                if private.contains(&info.ast.span.0) {
                    info.call.page_markup = false;
                }
            }
        }
    }
    let ctx = ClassificationContext {
        local_imports: Some(local_imports),
    };
    let has_fetch = code.windows(5).any(|w| w == b"fetch");
    if !has_fetch
        && !local_imports
            .values()
            .any(|s| http_package(s) || s.starts_with('.'))
    {
        return;
    }
    let current_urls = super::js_current_url::CurrentUrls::collect(root, code);
    let named_imports: Vec<_> = if local_imports.values().any(|s| s.starts_with('.')) {
        crate::resolve::walk_js_top_level_imports(tree, code)
            .into_iter()
            .filter(|r| {
                (r.source_spec.starts_with("./") || r.source_spec.starts_with("../"))
                    && !matches!(r.exported.as_str(), "" | "default" | "*")
            })
            .collect()
    } else {
        Vec::new()
    };
    let stable_fetch = has_fetch
        && !root.has_error()
        && !local_imports.contains_key("fetch")
        && super::js_host_guard::intrinsic_uses(root, "fetch", "call_expression", "function", code)
        && super::js_host_guard::stable_builtins_except(root, code, |global| {
            super::js_current_url::browser_read(global, code)
        });
    let bindings = Bindings::collect(root, code, local_imports);
    let reads = Reads {
        current_urls: &current_urls,
        bindings: &bindings,
        lang,
        code,
        extra,
        ctx: &ctx,
    };
    let returns = if stable_fetch {
        wrappers::collect(root, code, &bindings)
    } else {
        wrappers::WrapperReturns::default()
    };
    for body in bodies.iter_mut() {
        body.graph[body.entry].call.returned_fetch_parameter =
            returns.exported.get(&body.meta.span).copied();
        for info in body.graph.node_weights_mut() {
            reads.restore_response_call(info);
            if info.call.callee.as_deref() == Some("window.location.origin")
                && current_urls.is_fallback_source(info.ast.span, root)
            {
                info.taint
                    .labels
                    .retain(|label| !matches!(label, DataLabel::Source(_)));
                info.call.callee = None;
            }
            if info.call.callee_nesting == super::CalleeNesting::Own
                && let Some(name) = info.call.callee.as_deref()
                && ((stable_fetch && name == "fetch")
                    || returns.local.contains_key(name)
                    || named_imports.iter().any(|import| import.local == name))
                && !bindings.shadowed(name, info.ast.span.0)
                && let Some(call) = root
                    .descendant_for_byte_range(info.ast.span.0, info.ast.span.1)
                    .and_then(bound_call)
                && call
                    .child_by_field_name("function")
                    .and_then(|f| node_str(f, code))
                    == Some(name)
                && let Some(args) = call.child_by_field_name("arguments")
            {
                let mut own_args = 0u32;
                for (i, arg) in args
                    .named_children(&mut args.walk())
                    .filter(|n| n.kind() != "comment")
                    .take(32)
                    .enumerate()
                {
                    if arg.kind() == "spread_element" {
                        break;
                    }
                    if reads.own_url_expression(unwrap_parens(arg)) {
                        own_args |= 1 << i;
                    }
                }
                let proof_for = |arg_mask: u32| {
                    if stable_fetch && name == "fetch" && arg_mask & 1 != 0 {
                        Some(super::JsResponseCall::Local)
                    } else if let Some(&idx) = returns.local.get(name) {
                        (idx < 32 && arg_mask & (1u32 << idx) != 0)
                            .then_some(super::JsResponseCall::Local)
                    } else {
                        super::js_host_guard::module_function(call, &named_imports, code).and_then(
                            |(module, export, member)| {
                                member.is_none().then(|| super::JsResponseCall::Imported {
                                    module: module.to_owned(),
                                    export: export.to_owned(),
                                    arg_mask,
                                })
                            },
                        )
                    }
                };
                if own_args != 0 && name != "fetch" {
                    info.call.js_response_call = proof_for(own_args).map(Box::new);
                }
                if args.named_child_count() == 1
                    && let Some((prefix, suffix)) = args
                        .named_child(0)
                        .and_then(|url| query_only_names(url, code))
                    && let Some(fetch) = proof_for(1)
                {
                    info.call.js_response_query = Some(Box::new(super::JsResponseQuery {
                        fetch,
                        prefix,
                        suffix,
                    }));
                }
            }
            if info.taint.defines.is_some()
                && let Some(stmt) = root.descendant_for_byte_range(info.ast.span.0, info.ast.span.1)
                && let Some((_, value)) = super::helpers::single_binding_name_value(stmt)
            {
                let value = unwrap_parens(value);
                let value = if value.kind() == "await_expression" {
                    value.named_child(0).map(unwrap_parens)
                } else {
                    Some(value)
                };
                if let Some(value) = value {
                    info.call.raw_fetch_response = value.kind() == "call_expression"
                        && value
                            .child_by_field_name("function")
                            .and_then(|f| node_str(f, code))
                            .is_some_and(|f| {
                                matches!(f, "fetch" | "window.fetch" | "globalThis.fetch")
                            });
                    info.call.fetch_metadata_read = value.kind() == "member_expression"
                        && value
                            .child_by_field_name("object")
                            .is_some_and(|o| o.kind() == "identifier")
                        && value
                            .child_by_field_name("property")
                            .and_then(|p| node_str(p, code))
                            .is_some_and(|p| {
                                matches!(p, "status" | "ok" | "redirected" | "bodyUsed")
                            });
                }
            }
            if let Some(name) = info.call.receiver.as_deref()
                && bindings.local_instances.contains(name)
                && let Some(node) = root.descendant_for_byte_range(info.ast.span.0, info.ast.span.1)
                && let Some(call) = super::literals::find_call_node(node, lang)
            {
                info.call.same_origin_http_instance = reads.requests_own_origin(call, true);
            }
            let replaced_head = info
                .call
                .callee
                .as_deref()
                .filter(|name| crate::callgraph::callee_leaf_name(name) == "then")
                .and_then(|_| root.descendant_for_byte_range(info.ast.span.0, info.ast.span.1))
                .and_then(|node| super::literals::find_call_node(node, lang))
                .and_then(|outer| reads.replaced_head(outer));
            if info.taint.labels.contains(&REMOTE_SOURCE) {
                let (start, end) = info.ast.span;
                if replaced_head.is_some()
                    || root
                        .descendant_for_byte_range(start, end)
                        .is_some_and(|n| reads.has_no_external_response(n))
                {
                    info.taint.labels.retain(|l| *l != REMOTE_SOURCE);
                }
            }
            if let Some(tree) = info.call.nested_calls.as_deref_mut() {
                for call in tree.calls.iter_mut() {
                    if call.label_source == Cap::REMOTE_CONTENT
                        && (replaced_head.is_some_and(|head| call.span.0 == head.start_byte())
                            || root
                                .descendant_for_byte_range(call.span.0, call.span.1)
                                .is_some_and(|n| reads.has_no_external_response(n)))
                    {
                        call.label_source = Cap::empty();
                    }
                }
            }
        }
    }
}

struct Reads<'a> {
    current_urls: &'a super::js_current_url::CurrentUrls,
    lang: &'a str,
    code: &'a [u8],
    extra: Option<&'a [RuntimeLabelRule]>,
    ctx: &'a ClassificationContext<'a>,
    bindings: &'a Bindings<'a>,
}

impl Reads<'_> {
    /// The head of a chain whose resolved response was replaced before the
    /// outer callback. Only walk through earlier expression-only callbacks:
    /// an earlier callback containing statements can have its own sink.
    fn replaced_head<'t>(&self, outer: Node<'t>) -> Option<Node<'t>> {
        fn link(call: Node) -> Option<(Node, Node)> {
            let func = call.child_by_field_name("function")?;
            let recv = func.child_by_field_name("object")?;
            let args = call.child_by_field_name("arguments")?;
            (recv.kind() == "call_expression").then_some((recv, args))
        }
        let (mut cur, _) = link(outer)?;
        let mut replaced = false;
        let mut count = 0;
        while let Some((recv, args)) = link(cur) {
            count += 1;
            if count > 64 {
                return None;
            }
            let method = cur
                .child_by_field_name("function")?
                .child_by_field_name("property")?;
            if node_str(method, self.code) != Some("then") {
                return None;
            }
            let body = args.named_child(0)?.child_by_field_name("body")?;
            let body = if body.kind() == "statement_block" {
                if body.named_child_count() != 1 {
                    return None;
                }
                let ret = body.named_child(0)?;
                if ret.kind() != "return_statement" {
                    return None;
                }
                ret.named_child(0)?
            } else {
                body
            };
            match body.kind() {
                "string" | "number" | "null" | "true" | "false" => replaced = true,
                "identifier" | "member_expression" => {}
                "call_expression" => {
                    let name = body
                        .child_by_field_name("function")
                        .and_then(|f| node_str(f, self.code))?;
                    let (object, method) = name.split_once('.')?;
                    if method == "sanitize"
                        && self
                            .ctx
                            .local_imports
                            .and_then(|m| m.get(object))
                            .is_some_and(|m| m == "dompurify")
                        && !self.bindings.shadowed(object, body.start_byte())
                    {
                        replaced = true
                    } else if !matches!(method, "text" | "json") {
                        return None;
                    }
                }
                _ => return None,
            }
            cur = recv;
        }
        (replaced && self.is_response_call(cur)).then_some(cur)
    }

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

    /// True when every candidate call resolves locally or stays on origin.
    /// Function bodies under `node` are skipped: a callback's calls are
    /// nodes of their own body.
    fn has_no_external_response(&self, node: Node) -> bool {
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
                let func = n.child_by_field_name("function").unwrap();
                let root = node_str(func, self.code)
                    .unwrap_or("")
                    .split('.')
                    .next()
                    .unwrap_or("");
                let hidden = self.bindings.shadowed(root, n.start_byte());
                let imported = self.ctx.local_imports.and_then(|m| m.get(root));
                let package = imported.is_some_and(|p| http_package(p));
                let foreign = imported.is_some() && !package;
                if !hidden
                    && !foreign
                    && (self.bindings.changed_defaults.contains(root)
                        || !self.requests_own_origin(n, package))
                {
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
    fn requests_own_origin(&self, call: Node, package: bool) -> bool {
        let Some(args) = call.child_by_field_name("arguments") else {
            return false;
        };
        let mut cursor = args.walk();
        let mut values = args
            .named_children(&mut cursor)
            .filter(|n| n.kind() != "comment");
        let Some(first) = values.next().map(unwrap_parens) else {
            return false;
        };
        let url = if package && first.kind() == "object" {
            let Some(Some(url)) = safe_config(first, self.code, true) else {
                return false;
            };
            url
        } else {
            first
        };
        if package {
            let func = call
                .child_by_field_name("function")
                .and_then(|n| node_str(n, self.code))
                .unwrap_or("");
            if matches!(
                func.rsplit('.').next(),
                Some("post" | "put" | "patch" | "postForm" | "patchForm" | "putForm")
            ) {
                values.next();
            }
            if values.any(|arg| safe_config(arg, self.code, false).is_none()) {
                return false;
            }
        }
        self.own_url_expression(url)
    }

    fn own_url_expression(&self, url: Node) -> bool {
        if self.current_urls.contains(url) {
            return true;
        }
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

/// A literal `?` or `#` ends the URL authority even when its prefix is unknown.
/// Reject an interpolation we cannot map back to an SSA identifier, and retain
/// names that appear on both sides as possible destination inputs.
fn query_only_names(template: Node, code: &[u8]) -> Option<(Vec<String>, Vec<String>)> {
    if template.kind() != "template_string" {
        return None;
    }
    let mut suffix = false;
    let mut prefix_names = HashSet::new();
    let mut names = Vec::new();
    for part in template.named_children(&mut template.walk()) {
        match part.kind() {
            "string_fragment" => suffix |= node_str(part, code)?.contains(['?', '#']),
            "template_substitution" => {
                let value = part.named_child(0)?;
                let name = if value.kind() == "identifier" {
                    node_str(value, code)?
                } else if suffix && value.kind() == "call_expression" {
                    let member = value.child_by_field_name("function")?;
                    let obj = member.child_by_field_name("object")?;
                    if obj.kind() != "identifier"
                        || node_str(member.child_by_field_name("property")?, code)? != "toString"
                        || value.child_by_field_name("arguments")?.named_child_count() != 0
                    {
                        return None;
                    }
                    node_str(obj, code)?
                } else {
                    return None;
                };
                if suffix {
                    if !prefix_names.contains(name) && !names.iter().any(|s| s == name) {
                        names.push(name.to_owned());
                    }
                } else {
                    prefix_names.insert(name);
                }
            }
            _ => return None,
        }
    }
    let mut prefix: Vec<_> = prefix_names.into_iter().map(str::to_owned).collect();
    prefix.sort_unstable();
    (!names.is_empty()).then_some((prefix, names))
}

fn bound_call(node: Node) -> Option<Node> {
    let (_, value) = super::helpers::single_binding_name_value(node)?;
    let value = super::helpers::unwrap_ts_expression_wrappers(value);
    let value = if value.kind() == "await_expression" {
        super::helpers::unwrap_ts_expression_wrappers(value.named_child(0)?)
    } else {
        value
    };
    (value.kind() == "call_expression").then_some(value)
}

fn http_package(module: &str) -> bool {
    matches!(module, "axios" | "ky" | "superagent" | "ofetch")
}

/// A static option object can establish a same-origin base only when its
/// destination fields are known. An unknown spread or computed key may
/// replace either the URL or the client's base.
fn safe_config<'t>(object: Node<'t>, code: &[u8], allow_url: bool) -> Option<Option<Node<'t>>> {
    if object.kind() != "object" {
        return None;
    }
    let mut url = None;
    let mut cursor = object.walk();
    for pair in object
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
    {
        if pair.kind() != "pair" {
            return None;
        }
        let key = pair.child_by_field_name("key")?;
        if !matches!(key.kind(), "property_identifier" | "string") {
            return None;
        }
        let value = pair.child_by_field_name("value")?;
        match node_str(key, code)?.trim_matches(['\'', '"']) {
            "url" if allow_url && url.is_none() => url = Some(value),
            "baseURL" | "baseUrl" | "prefixUrl" => {
                let raw = node_str(value, code)?;
                if value.kind() != "string"
                    || raw.len() < 2
                    || raw.contains('\\')
                    || !exact_is_host_preserving_reference(&raw[1..raw.len() - 1])
                {
                    return None;
                }
            }
            "headers" | "timeout" | "method" | "params" | "data" | "signal" | "responseType"
            | "withCredentials" | "credentials" | "retry" => {}
            _ => return None,
        }
    }
    Some(url)
}

#[derive(Default)]
struct Bindings<'a> {
    shadows: HashMap<&'a str, Vec<Range<usize>>>,
    changed_defaults: HashSet<&'a str>,
    local_instances: HashSet<&'a str>,
}

impl<'a> Bindings<'a> {
    fn shadowed(&self, name: &str, at: usize) -> bool {
        self.shadows.get(name).is_some_and(|ranges| {
            let end = ranges.partition_point(|range| range.start <= at);
            end > 0 && ranges[end - 1].contains(&at)
        })
    }

    fn collect(root: Node, code: &'a [u8], imports: &HashMap<String, String>) -> Self {
        let mut out = Self::default();
        let mut instances = HashMap::<&str, Option<&str>>::new();
        // A configured client and its defaults retain identity across copies.
        // Propagate a witnessed mutation backwards through every possible alias.
        let mut aliases = HashMap::<(usize, &str), Vec<(&str, usize)>>::new();
        let mut parents = HashMap::new();
        let mut assignments = Vec::new();
        let mut factory_bindings = HashSet::new();
        let mut writes = Vec::new();
        let alias_of = |value: Node<'_>| {
            let value = super::helpers::unwrap_ts_expression_wrappers(value);
            match value.kind() {
                "identifier" => node_str(value, code),
                "member_expression"
                    if value
                        .child_by_field_name("property")
                        .and_then(|n| node_str(n, code))
                        == Some("defaults") =>
                {
                    value
                        .child_by_field_name("object")
                        .filter(|n| n.kind() == "identifier")
                        .and_then(|n| node_str(n, code))
                }
                _ => None,
            }
        };
        let interesting =
            |s: &str| matches!(s, "fetch" | "window" | "globalThis") || imports.contains_key(s);
        let mut stack = vec![(root, root, root)];
        while let Some((node, block, function)) = stack.pop() {
            let mut scope = block;
            let mut fn_scope = function;
            match node.kind() {
                "function_declaration"
                | "generator_function_declaration"
                | "function_expression"
                | "function"
                | "arrow_function"
                | "generator_function"
                | "method_definition" => {
                    if let Some(name) = node
                        .child_by_field_name("name")
                        .and_then(|n| node_str(n, code))
                        .filter(|s| interesting(s))
                    {
                        let at = if node.kind().ends_with("declaration") {
                            block
                        } else {
                            node
                        };
                        out.shadows.entry(name).or_default().push(at.byte_range());
                    }
                    if let Some(params) = node
                        .child_by_field_name("parameters")
                        .or_else(|| node.child_by_field_name("parameter"))
                    {
                        let mut pending = vec![params];
                        while let Some(p) = pending.pop() {
                            match p.kind() {
                                "identifier" | "shorthand_property_identifier_pattern" => {
                                    if let Some(name) = node_str(p, code) {
                                        aliases.entry((node.id(), name)).or_default();
                                    }
                                    if let Some(name) = node_str(p, code).filter(|s| interesting(s))
                                    {
                                        out.shadows
                                            .entry(name)
                                            .or_default()
                                            .push(node.byte_range());
                                    }
                                }
                                "formal_parameters" | "required_parameter"
                                | "optional_parameter" | "rest_pattern" | "array_pattern"
                                | "object_pattern" => {
                                    let mut cursor = p.walk();
                                    pending.extend(p.named_children(&mut cursor));
                                }
                                "pair_pattern"
                                | "assignment_pattern"
                                | "object_assignment_pattern" => {
                                    if let Some(p) = p
                                        .child_by_field_name("value")
                                        .or_else(|| p.child_by_field_name("left"))
                                    {
                                        pending.push(p);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    scope = node;
                    fn_scope = node;
                }
                "statement_block" | "for_statement" | "for_in_statement" | "switch_body"
                | "catch_clause" => scope = node,
                "variable_declarator" => {
                    if let Some(name) = node
                        .child_by_field_name("name")
                        .filter(|n| n.kind() == "identifier")
                        .and_then(|n| node_str(n, code))
                    {
                        let init = node.child_by_field_name("value");
                        let scope = if node
                            .parent()
                            .is_some_and(|p| p.kind() == "variable_declaration")
                        {
                            function
                        } else {
                            block
                        };
                        let sources = aliases.entry((scope.id(), name)).or_default();
                        if let Some(source) = init.and_then(alias_of) {
                            sources.push((source, block.id()));
                        }
                        let called = init
                            .and_then(|n| n.child_by_field_name("function"))
                            .and_then(|n| node_str(n, code));
                        // Top-level CommonJS bindings come from this very declaration.
                        if interesting(name)
                            && !(block == root
                                && imports.contains_key(name)
                                && called == Some("require"))
                        {
                            let at = if node
                                .parent()
                                .is_some_and(|n| n.kind() == "variable_declaration")
                            {
                                function
                            } else {
                                block
                            };
                            out.shadows.entry(name).or_default().push(at.byte_range());
                        }
                        let factory =
                            called
                                .and_then(|s| s.split_once('.'))
                                .filter(|(p, method)| {
                                    matches!(*method, "create" | "extend")
                                        && imports.get(*p).is_some_and(|m| http_package(m))
                                });
                        let local_base = factory.and_then(|(p, _)| {
                            let args = init?.child_by_field_name("arguments")?;
                            (args.named_child_count() == 0
                                || (args.named_child_count() == 1
                                    && safe_config(args.named_child(0)?, code, false).is_some()))
                            .then_some(p)
                        });
                        if local_base.is_some() {
                            factory_bindings.insert((scope.id(), name));
                        }
                        instances
                            .entry(name)
                            .and_modify(|old| *old = None)
                            .or_insert(local_base);
                    }
                }
                "assignment_expression" | "augmented_assignment_expression" => {
                    if let Some(target) = node.child_by_field_name("left") {
                        if target.kind() == "identifier"
                            && let Some(name) = node_str(target, code)
                        {
                            instances.insert(name, None);
                            if let Some(source) =
                                node.child_by_field_name("right").and_then(alias_of)
                            {
                                assignments.push((name, block.id(), source));
                            }
                        }
                        let mut base = target;
                        while matches!(base.kind(), "member_expression" | "subscript_expression") {
                            let Some(object) = base.child_by_field_name("object") else {
                                break;
                            };
                            if let Some(name) =
                                node_str(object, code).filter(|_| object.kind() == "identifier")
                            {
                                // A write through a client can install defaults or interceptors.
                                writes.push((name, block.id()));
                            }
                            base = object;
                        }
                    }
                }
                _ => {}
            }
            if scope.id() != block.id() {
                parents.insert(scope.id(), block.id());
            }
            let mut cursor = node.walk();
            stack.extend(
                node.named_children(&mut cursor)
                    .map(|n| (n, scope, fn_scope)),
            );
        }
        // Resolve each distinct use along its own lexical parents. Repeated
        // names in sibling functions never share mutation evidence.
        let mut resolved = HashMap::new();
        let mut visited = Vec::new();
        let mut resolve = |name: &'a str, mut at: usize, bindings: &HashMap<_, _>| {
            visited.clear();
            let target = loop {
                if let Some(&known) = resolved.get(&(at, name)) {
                    break known;
                }
                if bindings.contains_key(&(at, name)) || at == root.id() {
                    break at;
                }
                visited.push(at);
                let Some(&parent) = parents.get(&at) else {
                    break root.id();
                };
                at = parent;
            };
            for &scope in &visited {
                resolved.insert((scope, name), target);
            }
            target
        };
        for (name, at, source) in assignments {
            let scope = resolve(name, at, &aliases);
            aliases.entry((scope, name)).or_default().push((source, at));
        }
        let mut seen = HashSet::new();
        while let Some((name, at)) = writes.pop() {
            let scope = resolve(name, at, &aliases);
            if !seen.insert((scope, name)) {
                continue;
            }
            if (scope == root.id() && imports.contains_key(name))
                || factory_bindings.contains(&(scope, name))
            {
                out.changed_defaults.insert(name);
            }
            if let Some(sources) = aliases.get(&(scope, name)) {
                writes.extend(sources.iter().copied());
            }
        }
        out.local_instances
            .extend(instances.into_iter().filter_map(|(name, module)| {
                module
                    .filter(|p| {
                        !out.changed_defaults.contains(p) && !out.changed_defaults.contains(name)
                    })
                    .map(|_| name)
            }));
        for ranges in out.shadows.values_mut() {
            ranges.sort_unstable_by_key(|r| (r.start, std::cmp::Reverse(r.end)));
            let mut end = 0;
            ranges.retain(|r| {
                if r.end <= end {
                    return false;
                }
                end = r.end;
                true
            });
        }
        out
    }
}

/// Check the syntactic operation so a markup property read or mention in a
/// string cannot turn a callback's forwarded data into a page write.
pub(super) fn writes_page_markup(mut node: Node, code: &[u8]) -> bool {
    loop {
        match node.kind() {
            "lexical_declaration"
            | "variable_declaration"
            | "expression_statement"
            | "return_statement"
            | "await_expression"
            | "parenthesized_expression" => {
                let Some(child) = node.named_child(0) else {
                    return false;
                };
                node = child;
            }
            "variable_declarator" => {
                let Some(child) = node.child_by_field_name("value") else {
                    return false;
                };
                node = child;
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                return node
                    .child_by_field_name("left")
                    .filter(|l| l.kind() == "member_expression")
                    .and_then(|l| l.child_by_field_name("property"))
                    .and_then(|p| node_str(p, code))
                    .is_some_and(|p| matches!(p, "innerHTML" | "outerHTML" | "srcdoc"));
            }
            "call_expression" => {
                let Some(f) = node.child_by_field_name("function") else {
                    return false;
                };
                let property = f
                    .child_by_field_name("property")
                    .and_then(|p| node_str(p, code));
                return matches!(
                    property,
                    Some("insertAdjacentHTML" | "createContextualFragment")
                ) || (matches!(property, Some("write" | "writeln"))
                    && f.child_by_field_name("object")
                        .and_then(|obj| {
                            if obj.kind() == "identifier" {
                                Some(obj)
                            } else {
                                obj.child_by_field_name("property")
                            }
                        })
                        .and_then(|p| node_str(p, code))
                        .is_some_and(|p| matches!(p, "document" | "contentDocument")));
            }
            "jsx_attribute" => {
                return node.named_child(0).and_then(|p| node_str(p, code))
                    == Some("dangerouslySetInnerHTML");
            }
            _ => return false,
        }
    }
}
