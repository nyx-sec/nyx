use crate::cfg::*;

/// React JSX `dangerouslySetInnerHTML={{ __html: x }}` recogniser.  Walks
/// `stmt_ast` for every `jsx_attribute` named `dangerouslySetInnerHTML` whose
/// value is a `jsx_expression → object → pair[key="__html"]` shape, and
/// synthesises a CFG call node `dangerouslySetInnerHTML(__html_value)` with
/// `Sink(HTML_ESCAPE)` and `sink_payload_args = [0]`.  The synthetic node's
/// span is the `__html` value subtree so finding-line attribution lands on
/// the payload, not the attribute name.
///
/// Returns the new frontier (synthetic exits) when one or more sinks were
/// emitted; otherwise returns `preds` unchanged.
///
/// Sanitizer-aware: when the `__html` value is a single call expression
/// whose callee classifies as a `Sanitizer`, the synthetic sink is still
/// emitted but its argument list is empty so no taint flows into it.
/// JS/TS only — JSX has no counterpart in the other supported languages.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn try_lower_jsx_dangerous_html(
    stmt_ast: Node,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
) -> Vec<NodeIndex> {
    if !matches!(lang, "javascript" | "js" | "typescript" | "ts" | "tsx") {
        return preds.to_vec();
    }
    let mut attrs: Vec<Node> = Vec::new();
    collect_jsx_dangerous_html_attrs(stmt_ast, code, &mut attrs);
    if attrs.is_empty() {
        return preds.to_vec();
    }
    let extra = analysis_rules.map(|r| r.extra_labels.as_slice());
    let mut frontier: Vec<NodeIndex> = preds.to_vec();
    for attr in attrs {
        let Some(html_value) = jsx_extract_html_value(attr, code) else {
            continue;
        };
        let span = (html_value.start_byte(), html_value.end_byte());
        let ord = *call_ordinal;
        *call_ordinal += 1;

        // Sanitizer-aware: if the value subtree is a call to a known
        // sanitizer, emit the sink with no argument-side taint flow so the
        // synthetic site stays silent on already-sanitized payloads.
        let arg_uses_idents: Vec<String> = if jsx_value_is_sanitized(html_value, lang, code, extra)
        {
            Vec::new()
        } else {
            let mut idents: Vec<String> = Vec::new();
            collect_idents(html_value, code, &mut idents);
            idents
        };

        let mut labels: smallvec::SmallVec<[DataLabel; 2]> = smallvec::SmallVec::new();
        labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));

        let n = g.add_node(NodeInfo {
            kind: StmtKind::Call,
            call: CallMeta {
                callee: Some("dangerouslySetInnerHTML".to_string()),
                page_markup: true,
                arg_uses: vec![arg_uses_idents.clone()],
                call_ordinal: ord,
                sink_payload_args: Some(vec![0]),
                ..Default::default()
            },
            taint: TaintMeta {
                labels,
                uses: arg_uses_idents,
                ..Default::default()
            },
            ast: AstMeta {
                span,
                enclosing_func: enclosing_func.map(|s| s.to_string()),
            },
            ..Default::default()
        });
        connect_all(g, &frontier, n, EdgeKind::Seq);
        frontier = vec![n];
    }
    frontier
}

/// Walk `root` collecting every `jsx_attribute` descendant whose name (via
/// the source bytes in `code`) equals `dangerouslySetInnerHTML`.
fn collect_jsx_dangerous_html_attrs<'a>(root: Node<'a>, code: &[u8], out: &mut Vec<Node<'a>>) {
    let mut stack: Vec<Node<'a>> = vec![root];
    while let Some(node) = stack.pop() {
        if node.fkind() == "jsx_attribute"
            && jsx_attr_name_is(node, "dangerouslySetInnerHTML", code)
        {
            out.push(node);
            // Don't recurse into the attribute's own subtree; nested JSX
            // attributes inside the value are vanishingly rare and would
            // double-emit if the value contained another React element.
            continue;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
}

/// True when `root`'s subtree contains a `jsx_expression` whose direct
/// parent is a `jsx_element` or `jsx_fragment` (i.e. a `{expr}` text-content
/// interpolation between JSX tags).  React renders text content with HTML
/// metachar escaping, so any taint flowing through such an interpolation
/// has its `HTML_ESCAPE` cap cleared by the time the JSX value is rendered.
///
/// Bails at nested function-literal boundaries so JSX inside a closure body
/// (`const fn = () => <div>{bio}</div>`) does not falsely tag the outer
/// assignment — the closure's result only escapes when the closure is called
/// and rendered, which the outer assignment does not perform.
///
/// Excludes attribute interpolations (`<a href={url}/>`); React does
/// auto-escape attribute values as well, but the deferred-plan scope is
/// text-content only.  Widen if a fixture surfaces a pure-attribute FP.
pub(in crate::cfg) fn jsx_text_content_interp_present(root: Node, lang: &str) -> bool {
    let mut stack: Vec<Node> = vec![root];
    while let Some(node) = stack.pop() {
        // Closure boundary: nested function bodies do not flow their JSX
        // result out through this assignment's value.
        if matches!(lookup_node(lang, node), Kind::Function) && node.id() != root.id() {
            continue;
        }
        if node.fkind() == "jsx_expression"
            && let Some(parent) = node.parent()
            && matches!(parent.fkind(), "jsx_element" | "jsx_fragment")
        {
            return true;
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            stack.push(child);
        }
    }
    false
}

/// Read the attribute name off a `jsx_attribute` node and compare against
/// `expected`.  Looks at the `name` field (or first named child) and reads
/// its UTF-8 text from `code`.
fn jsx_attr_name_is(attr: Node, expected: &str, code: &[u8]) -> bool {
    let name_node = match attr
        .child_by_field_name("name")
        .or_else(|| attr.named_child(0))
    {
        Some(n) => n,
        None => return false,
    };
    text_of(name_node, code)
        .map(|t| t == expected)
        .unwrap_or(false)
}

/// Resolve the `__html` value subtree of a JSX
/// `dangerouslySetInnerHTML={{ __html: <value> }}` attribute.  Returns the
/// AST node for `<value>` or `None` if the shape doesn't match.
fn jsx_extract_html_value<'a>(attr: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let value = attr
        .child_by_field_name("value")
        .or_else(|| attr.named_child(1))?;
    // Strip the `{...}` wrapper.  tree-sitter exposes this as
    // `jsx_expression`; defensive against grammar variants by also
    // accepting the inner expression directly.
    let inner = if value.fkind() == "jsx_expression" {
        let mut cur = value.walk();
        value
            .named_children(&mut cur)
            .find(|c| c.fkind() != "comment")?
    } else {
        value
    };
    let object_kind = inner.fkind();
    if !matches!(
        object_kind,
        "object" | "object_expression" | "object_literal"
    ) {
        return None;
    }
    let mut cur = inner.walk();
    for pair in inner.named_children(&mut cur) {
        if !matches!(
            pair.fkind(),
            "pair" | "property" | "shorthand_property_identifier"
        ) {
            continue;
        }
        let key_node = pair
            .child_by_field_name("key")
            .or_else(|| pair.named_child(0));
        let val_node = pair
            .child_by_field_name("value")
            .or_else(|| pair.named_child(1));
        let (Some(k), Some(v)) = (key_node, val_node) else {
            continue;
        };
        let key_text = text_of(k, code).unwrap_or_default();
        // Strip surrounding quotes for `"__html"` / `'__html'` literal keys.
        let key_trim = key_text.trim_matches(|c| c == '"' || c == '\'' || c == '`');
        if key_trim == "__html" {
            return Some(v);
        }
    }
    None
}

/// Returns true when `value_ast` is a call expression whose payload is
/// already routed through a `Sanitizer`.  Used to suppress argument-side
/// taint flow on the synthetic `dangerouslySetInnerHTML` sink.
///
/// Recognised shapes (JS/TS):
///
/// 1. Direct call: outer callee classifies as `Sanitizer` under the
///    rule set, e.g. `__html: DOMPurify.sanitize(input)`.
/// 2. Function-composition helpers — `pipe(input, sanitizeHtml, ...)`,
///    `compose(DOMPurify.sanitize, escapeHtml)(input)`, etc.  When the
///    outer callee leaf is one of `pipe` / `flow` / `compose` /
///    `flowRight` / `pipeWith` (covers fp-ts, Ramda, Lodash/fp,
///    Effect-TS), any argument whose text classifies as `Sanitizer`
///    is treated as the sanitization step.
///
/// Variable-bound sanitization (`const clean = sanitize(x); __html: clean`)
/// is handled by SSA value tracking on the bound identifier and does not
/// pass through this recogniser.
fn jsx_value_is_sanitized(
    value_ast: Node,
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    let mut cur = value_ast;
    while cur.fkind() == "parenthesized_expression" {
        let Some(inner) = cur.named_child(0) else {
            return false;
        };
        cur = inner;
    }
    if !matches!(cur.fkind(), "call_expression" | "call") {
        return false;
    }
    let callee = match cur
        .child_by_field_name("function")
        .or_else(|| cur.child_by_field_name("name"))
    {
        Some(c) => c,
        None => return false,
    };
    let callee_text = match text_of(callee, code) {
        Some(t) => t,
        None => return false,
    };

    // 1. Direct sanitizer call.
    let labels = classify_all(lang, &callee_text, extra);
    if labels.iter().any(|l| matches!(l, DataLabel::Sanitizer(_))) {
        return true;
    }

    // 2. Function-composition helper.  Strip namespace qualifiers from the
    //    callee so `_.flow` / `R.pipe` / `fp.compose` all reduce to the
    //    leaf helper name.
    let leaf_callee = callee_text
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(callee_text.as_str());
    let is_compose_helper = matches!(
        leaf_callee,
        "pipe" | "flow" | "compose" | "flowRight" | "pipeWith"
    );
    if is_compose_helper {
        if let Some(args) = cur.child_by_field_name("arguments") {
            let mut walker = args.walk();
            for arg in args.named_children(&mut walker) {
                if matches!(arg.fkind(), "comment") {
                    continue;
                }
                let Some(arg_text) = text_of(arg, code) else {
                    continue;
                };
                let arg_labels = classify_all(lang, &arg_text, extra);
                if arg_labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sanitizer(_)))
                {
                    return true;
                }
            }
        }
    }

    false
}
