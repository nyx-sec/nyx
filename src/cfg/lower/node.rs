use super::node_text::{NodeText, initial_node_text};
use crate::cfg::expressions::assignments::{
    assignment_rhs_or_self, collect_ctor_owned_args, cpp_decl_is_smart_pointer,
    detect_member_field_assignment, detect_numeric_length_access, extract_decl_type,
    php_assigns_number, rhs_is_function_literal, rhs_shape_of, rust_let_decodes_into_dyn,
    strip_parens_and_casts,
};
use crate::cfg::expressions::conditions::{ConditionFacts, condition_facts};
use crate::cfg::expressions::conditions::{
    extract_bin_op, extract_bin_op_const, rmw_bin_op, rmw_bin_op_const,
};
use crate::cfg::expressions::go_collections::{
    extract_go_membership_lookup, go_elem_read_scope, go_literal_plus_operand, go_map_stores,
    plain_index_read_key,
};
use crate::cfg::expressions::numeric_values::{
    collect_format_macro_method_idents, collect_numeric_confined_value_idents,
};
use crate::cfg::expressions::strings::{lead_ident_of, template_prefix_of, url_operand_nodes};
use crate::cfg::language::go::go_writer_arg_is_non_response;
use crate::cfg::language::java_types::{
    html_escape_only_sink_or_non_sink, java_empty_generic_map_constructor,
    java_statement_add_batch, java_veto_non_reflective_lookup,
};
#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::java_types::{
    java_dispatch_class_name, java_receiver_kind_from_declared,
};
use crate::cfg::language::js_properties::{
    fastify_send_uses_default_json, is_koa_json_body_assignment, is_koa_json_body_node,
};
use crate::cfg::language::jsx::jsx_text_content_interp_present;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::php_filters::php_filter_arg_codes;
use crate::cfg::lower::calls::{
    arg_source_placeholder, compute_hoisted_sink, peel_rust_result_unwrap,
};
use crate::cfg::lower::emit::classify_assignment_lhs;
use crate::cfg::lower::sink_labels::{
    SinkSlots, apply_js_sql_template_params, call_arg_nesting, enclosing_arg_position,
    inner_payload_idents, js_shell_option_payload, runs_unconditionally,
};
use crate::cfg::lower::stores::assignment_target_is_indirect;
use crate::cfg::*;

/// Create a node in one short borrow and optionally attach a taint label.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn push_node<'a>(
    g: &mut Cfg,
    kind: StmtKind,
    ast: Node<'a>,
    lang: &str,
    code: &'a [u8],
    enclosing_func: Option<&str>,
    call_ordinal: u32,
    analysis_rules: Option<&LangAnalysisRules>,
) -> NodeIndex {
    /* ── 1.  IDENTIFIER EXTRACTION ─────────────────────────────────────── */

    // Branch and loop headers (`if`, elif, `while`, `for`, `loop`, the switch
    // fallback header) are pushed over the whole statement but stand for
    // their condition or iterable only.  `scope` is the subtree every label
    // and call probe below may look at, so a call in the branch or loop body,
    // which is lowered as a node of its own, never labels the header.
    let header = if matches!(kind, StmtKind::If | StmtKind::Loop) {
        control_header_expr(ast, lang)
    } else {
        None
    };
    let scope: Option<Node<'a>> = match header {
        Some(h) => h.node(),
        None => Some(ast),
    };

    let NodeText {
        mut text,
        mut inner_text_span,
        php_test_in_output,
    } = initial_node_text(ast, header, lang, code);

    // The path call owns the sink span. Its inline request accessor gets a
    // separate source node, so it must not take over the filesystem callee.
    let rust_path_call = if lang == "rust" {
        scope.and_then(|s| rust_fs::statement_sink(s, code))
    } else {
        None
    };
    if let Some((callee, span)) =
        rust_path_call.and_then(|c| call_node_ident_with_span(c, lang, code))
    {
        text = callee;
        inner_text_span = Some(span);
    }
    let extra = analysis_rules.map(|r| r.extra_labels.as_slice());
    let mut labels = classify_all(lang, &text, extra);
    if rust_path_call.is_some() {
        labels.push(DataLabel::Sink(Cap::FILE_IO));
    }
    let express_end_html_sink = matches!(lang, "javascript" | "typescript" | "tsx")
        && text == "res.end"
        && analysis_rules.is_some_and(|rules| {
            rules
                .frameworks
                .contains(&crate::utils::project::DetectedFramework::Express)
        })
        && scope
            .and_then(|node| find_call_node(node, lang))
            .is_some_and(|call| language::js_properties::express_end_sends_html(call, code));
    if express_end_html_sink && !labels.contains(&DataLabel::Sink(Cap::HTML_ESCAPE)) {
        labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
    }
    if matches!(lang, "javascript" | "typescript" | "tsx")
        && js_html_sanitizers::is_whole_default_policy_value(
            ast,
            inner_text_span.unwrap_or((ast.start_byte(), ast.end_byte())),
        )
        && !labels.contains(&DataLabel::Sanitizer(Cap::HTML_ESCAPE))
    {
        labels.push(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
    }
    if lang == "python"
        && labels.is_empty()
        && let Some(source) = scope
            .and_then(|node| find_call_node(node, lang))
            .and_then(|call| python_request::typed_accessor_source(call, code))
        && let Some(label @ DataLabel::Source(_)) = classify(lang, source, extra)
    {
        labels.push(label);
        text = format!("{source}.get");
    }

    let django_html_write_payload = if lang == "python"
        && !labels
            .iter()
            .any(|label| matches!(label, DataLabel::Sink(_)))
    {
        scope
            .and_then(|node| find_call_node(node, lang))
            .and_then(|call| python_shapes::django_html_write_payload(call, code))
    } else {
        None
    };
    if django_html_write_payload.is_some() {
        labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
    }

    // Resolve Java sinks that depend on receiver and overload before looking
    // for nested labels, so an inline source or sanitizer keeps its own call.
    let java_method = (lang == "java").then(|| text.rsplit('.').next().unwrap_or(&text));
    let java_response_format_payload = if java_method.is_some_and(java_response::is_format_method) {
        scope
            .and_then(|s| find_call_node(s, lang))
            .and_then(|c| java_response::format_payload(c, code))
    } else {
        None
    };
    let java_response_format_sink = java_response_format_payload.is_some();
    if java_response_format_sink && !labels.contains(&DataLabel::Sink(Cap::HTML_ESCAPE)) {
        labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
    }
    let java_batch_sink = java_method == Some("addBatch")
        && scope
            .and_then(|s| find_call_node(s, lang))
            .is_some_and(|call| java_statement_add_batch(call, code));
    if java_batch_sink && !labels.contains(&DataLabel::Sink(Cap::SQL_QUERY)) {
        labels.push(DataLabel::Sink(Cap::SQL_QUERY));
    }
    let java_xpath_call = if lang == "java" {
        scope
            .and_then(|root| java_xpath::primary_call(root, code))
            .filter(|call| java_xpath::expression_sink(*call, code))
    } else {
        None
    };
    if let Some(call) = java_xpath_call
        && let Some((callee, span)) = call_node_ident_with_span(call, lang, code)
    {
        text = callee;
        inner_text_span = Some(span);
        if !labels.contains(&DataLabel::Sink(Cap::XPATH_INJECTION)) {
            labels.push(DataLabel::Sink(Cap::XPATH_INJECTION));
        }
    }

    // `let v: Box<dyn Plugin> = toml::from_str(&s)?;` picks the concrete type
    // from the document exactly like the turbofish form, but the dyn target
    // sits on the declaration, not in the callee text.
    if lang == "rust"
        && crate::labels::is_polymorphic_decode_head(text.split('(').next().unwrap_or("").trim())
        && !labels.contains(&crate::labels::POLYMORPHIC_DECODE)
        && rust_let_decodes_into_dyn(ast, code)
    {
        labels.push(crate::labels::POLYMORPHIC_DECODE);
    }

    // Java stream accessors are sources only when the stream can carry
    // attacker bytes.  The label belongs to the call `text` came from.
    if lang == "java" && labels.iter().any(|l| matches!(l, DataLabel::Source(_))) {
        let source_call = match inner_text_span {
            Some((start, end)) => ast.descendant_for_byte_range(start, end).filter(|c| {
                c.start_byte() == start && c.end_byte() == end && c.fkind() == "method_invocation"
            }),
            None => find_call_node(ast, lang),
        };
        if source_call.is_some_and(|call| java_stream_source_is_local(call, code)) {
            labels.retain(|l| !matches!(l, DataLabel::Source(_)));
        }
    }

    #[cfg(not(feature = "dynamic"))]
    // PHP `filter_input` / `filter_var`: the filter constant decides.
    if lang == "php" && !labels.is_empty() {
        let filter_call = match inner_text_span {
            Some((start, end)) => ast.descendant_for_byte_range(start, end).filter(|c| {
                c.start_byte() == start
                    && c.end_byte() == end
                    && c.fkind() == "function_call_expression"
            }),
            None => find_call_node(ast, lang),
        };
        if let Some(adjusted) = filter_call.and_then(|call| php_filter_call_labels(call, code)) {
            labels = adjusted;
        }
    }

    // A loop over a member read whose prefix is the Source
    // (`for (const id of req.body.ids)`, Python `for x in request.json['a']`):
    // the iterator text ends in a field name that no suffix matcher knows,
    // so classify it by its member path, as a declaration's right-hand side
    // would be.
    if labels.is_empty()
        && ((matches!(lang, "javascript" | "typescript" | "tsx")
            && ast.fkind() == "for_in_statement")
            || (lang == "python" && ast.fkind() == "for_statement"))
        && let Some(right) = ast.child_by_field_name("right")
        && matches!(
            right.fkind(),
            "member_expression" | "subscript_expression" | "attribute" | "subscript"
        )
        && let Some(src @ DataLabel::Source(_)) = first_member_label(right, lang, code, extra)
    {
        labels.push(src);
    }

    if lang == "python"
        && labels.is_empty()
        && let Some(HeaderExpr::Iterable(iterable)) = header
        && let Some(source) = python_shapes::flask_request_key_source(iterable, code)
        && let Some(label @ DataLabel::Source(_)) = classify(lang, source, extra)
    {
        labels.push(label);
        text = format!("{source}.keys");
    }

    // Rust chain-text classification.  The default `text` for a Rust
    // CallMethod is `{root_receiver}.{method}`, where `root_receiver`
    // is the leftmost identifier after walking through every nested
    // call/method receiver.  That convention loses the intermediate
    // chain methods, so a body-binding chain like
    // `Client::post(url).body(payload).send()` reduces to
    // `Client::post.send` and rules keyed on `body.send` /
    // `RequestBuilder.body` cannot fire.
    //
    // Reclassify against the call-AST's source text (with paren groups
    // stripped) so suffix matchers covering chain shapes
    // (`body.send`, `body_string`, `Request::builder.body`, ...) attach.
    // Strictly additive: we union new labels with the existing ones,
    // never override.  Limited to Rust to avoid disturbing the other
    // languages' chain conventions.
    if lang == "rust" {
        if let Some(cn) = scope.and_then(|s| find_call_node(s, lang)) {
            if let Some(chain_raw) = text_of(cn, code) {
                // Multi-line Rust chains (`Client::new()\n  .post(url)\n
                // .body(p)\n  .send()`) preserve interior whitespace in
                // the source slice, which would prevent suffix matchers
                // like `body.send` from firing.  Strip whitespace before
                // normalizing paren groups, mirroring the same trick
                // used by `find_chained_inner_call` for JS/TS chains.
                let chain_compact: String =
                    chain_raw.chars().filter(|c| !c.is_whitespace()).collect();
                let chain_text = crate::labels::normalize_chained_call_for_classify(&chain_compact);
                if chain_text != text {
                    let chain_labels = classify_all(lang, &chain_text, extra);
                    for l in chain_labels {
                        if !labels.contains(&l) {
                            labels.push(l);
                        }
                    }
                }
                // Also try classification against the chain with
                // trailing identity methods peeled.  Rust chains often
                // end in `.unwrap()` / `.expect("...")` / `.await` /
                // `.clone()` etc., which obscure the body-bind verb
                // for suffix matchers.  E.g. hyper's
                // `Request::builder().method(..).uri(..).body(p).unwrap()`
                // peels to `...body`, allowing a simpler `body` /
                // `Request::builder.body` matcher to fire.
                let peeled = crate::ssa::type_facts::peel_identity_suffix(&chain_text);
                if peeled != chain_text && peeled != text {
                    let peeled_labels = classify_all(lang, &peeled, extra);
                    for l in peeled_labels {
                        if !labels.contains(&l) {
                            labels.push(l);
                        }
                    }
                }
                // Pattern synthesis: the hyper request-builder chain
                // (`hyper::Request::builder().method(..).uri(..).body(p)`)
                // can interleave `.method`, `.uri`, `.header`, `.version`
                // etc. between `Request::builder` and the body-bind step.
                // Suffix matchers can't span those, so synthesise a
                // DATA_EXFIL sink whenever the chain begins with
                // `Request::builder` and ends in a body-binding verb.
                // Strictly additive: no labels are removed, only added,
                // and the synthesis only fires when an explicit Sink
                // hasn't already attached.
                let chain_for_synth = if peeled != chain_text {
                    &peeled
                } else {
                    &chain_text
                };
                if !labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(crate::labels::Cap::DATA_EXFIL)))
                    && (chain_for_synth.contains("Request::builder.")
                        || chain_for_synth.contains("hyper::Request::builder."))
                {
                    let last_seg =
                        chain_for_synth.rsplit('.').next().unwrap_or(chain_for_synth);
                    if matches!(
                        last_seg,
                        "body" | "body_mut" | "body_string" | "body_json" | "body_bytes"
                    ) {
                        labels.push(DataLabel::Sink(crate::labels::Cap::DATA_EXFIL));
                    }
                }
                // A header has no text of its own; name it after the
                // condition call that labelled it.
                if header.is_some() && text.is_empty() && !labels.is_empty() {
                    text = chain_text;
                }
            }
        }
    }

    // If the outermost call didn't classify, try inner/nested calls.
    // E.g. `str(eval(expr))`, `str` is not a sink, but `eval` is.
    // When the callee is overridden, save the original for container ops
    // (e.g. `parts.add(req.getParameter(...))`, callee becomes
    // "req.getParameter" but outer_callee preserves "parts.add").
    //
    // Statement-level calls in languages without a separate
    // `expression_statement` wrapper (Ruby, where `body_statement` directly
    // contains the call AST node) reach `push_node` with `ast.fkind() ==
    // "call"` (`Kind::CallMethod`) rather than `Kind::CallWrapper`.  Without
    // including the call kinds in the gate, an unclassified outer wrapper
    // around a sink (e.g. `YAML.safe_load(File.read(filename))` or
    // `String.new(File.read(x))`) loses the inner sink's classification
    // entirely — the outer call becomes a non-sink node, and the inner call
    // is not emitted as a standalone CFG node because it sits inside the
    // outer's `argument_list`.  Cross-function summary extraction then
    // misses the `param_to_sink` for the wrapper helper, breaking detection
    // of every chain-style sink wrapper used in real Ruby CVEs (rswag
    // CVE-2023-38337, the Marshal/JSON/YAML-of-File.read pattern, etc.).
    let mut outer_callee: Option<String> = None;
    let mut inner_callee_span: Option<(usize, usize)> = None;
    // Identifiers syntactically contained in a nested inner sink call when
    // `find_classifiable_inner_call` / `find_inner_sink_call` overrides the
    // outer callee.  Restricts the taint sink scan to the inner sink's own
    // sub-expression, excluding sibling positions of the enclosing aggregate.
    let mut sink_reaching_uses: Option<Vec<String>> = None;
    // JS/TS Promise callback methods (`.then`/`.catch`/`.finally`) on chained
    // receivers (`Promise.resolve(req.body).then(cb)`).  Without this guard,
    // `find_classifiable_inner_call` walks into the chain receiver and
    // rewrites `text` from `.then` to `Promise.resolve` (which classifies as
    // a Source), erasing the outer call's identity.  The SSA layer then
    // never sees a `then` callee, so `try_apply_promise_callback` never
    // fires and taint on the resolved value is dropped.  Detect the outer
    // promise-callback method here and skip the rewrite — the outer call's
    // identity is preserved, and the inner Promise.resolve's argument
    // taint flows through `info.taint.uses` (implicit args) as the
    // promise-callback handler already expects.
    let outer_is_promise_callback = matches!(lang, "javascript" | "typescript" | "tsx")
        && scope
            .and_then(|s| find_call_node(s, lang))
            .and_then(|cn| {
                cn.child_by_field_name("function")
                    .or_else(|| cn.child_by_field_name("method"))
            })
            .and_then(|fc| {
                if matches!(fc.fkind(), "member_expression" | "attribute") {
                    fc.child_by_field_name("property")
                        .or_else(|| fc.child_by_field_name("name"))
                        .and_then(|p| text_of(p, code))
                } else {
                    None
                }
            })
            .is_some_and(|leaf| crate::labels::is_promise_callback_method(lang, &leaf));
    // Surface a classifiable nested call when the outer call carries no
    // SINK label of its own.  Two cases:
    //   (a) the outer call is unclassified (`labels.is_empty()`) — surface
    //       any classifiable inner call (`str(eval(expr))` → `eval`).
    //   (b) the outer call is a non-Sink (Sanitizer / Source) label — surface
    //       the inner call ONLY when it is itself a SINK, so an outer
    //       Sanitizer / Source cannot shadow a dangerous nested sink.
    //       e.g. `JSON.parse(await fsp.readFile(tainted))` (FILE_IO sink
    //       hidden under the JSON_PARSE sanitizer, vite CVE-2026-39365),
    //       `escapeHtml(db.query(tainted))`, `String(execSync(tainted))`.
    //       Additive: the existing Sanitizer / Source label is retained
    //       (a JSON_PARSE / HTML_ESCAPE cap on the parsed *result* is
    //       unrelated to the inner sink's path/query/command argument),
    //       and only fires when no Sink label is present yet.
    // Provenance for a Sink label that came from a call nested inside this
    // node (a wrapper's callback body, or an argument position) rather than
    // the node's own callee.  Consumed by the CFG node's
    // `CallMeta.hoisted_sink`.
    let mut hoisted_sink: Option<Box<HoistedSink>> = None;
    // Go sink call nested in an argument of an unclassified call
    // (`check(os.MkdirAll(dir, mode))`, `conn.Del(ldap.NewDelRequest(dn,
    // nil))`).  The gate below matches the inner callee, but its payload
    // positions index the inner call's arguments, not the outer call's.
    let mut go_nested_sink: Option<Node> = None;
    // Go `for _, c := range strings.Split(r.URL.Query().Get("k"), ",")`: the
    // iterable's own text names no source, but a source call nested in it
    // taints the loop binding exactly as it would when bound to a variable
    // first.  Only the iterable is searched, never the loop body.
    if lang == "go"
        && labels.is_empty()
        && matches!(lookup_node(lang, ast), Kind::For)
        && let Some(HeaderExpr::Iterable(iter)) = header
        && let Some((inner_text, label @ DataLabel::Source(_), inner_node)) =
            find_classifiable_inner_call(iter, lang, code, extra)
    {
        labels.push(label);
        text = inner_text;
        inner_callee_span = Some((inner_node.start_byte(), inner_node.end_byte()));
    }
    // Go template chains (`template.New(n).Funcs(fm).Parse(src)`,
    // `template.Must(template.ParseFiles(p))`): the callee text cannot say
    // which package the chain starts at or which links take template text,
    // so the chain is read from the AST and only those arguments reach the
    // sink.  It replaces the flat `template.New.Parse` label, which sees one
    // chain only, so a second chain in the statement is checked too.  The
    // spans of the inputs go on the call nesting record below, so a source
    // call counts only inside them.
    let mut separate_go_templates = false;
    let mut go_template_inputs: Option<Vec<(usize, usize)>> = None;
    if lang == "go"
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if *c != Cap::SSTI))
        && let Some(sink) = scope.and_then(|s| language::go::go_template_sink_uses(s, code, extra))
    {
        labels.retain(|l| !matches!(l, DataLabel::Sink(_)));
        if sink.separate_calls {
            separate_go_templates = true;
        } else {
            labels.push(DataLabel::Sink(sink.caps));
            sink_reaching_uses = Some(sink.uses);
            go_template_inputs = Some(sink.input_spans);
        }
    }
    let outer_has_sink_label =
        separate_go_templates || labels.iter().any(|l| matches!(l, DataLabel::Sink(_)));
    if !outer_has_sink_label
        && matches!(
            lookup_node(lang, ast),
            Kind::CallWrapper
                | Kind::Assignment
                | Kind::Return
                | Kind::CallFn
                | Kind::CallMethod
                | Kind::CallMacro
        )
    {
        // `labels.is_empty()`: outer call is unclassified — surface ANY
        // classifiable nested call (`str(eval(x))` → `eval`).
        //
        // outer is a non-Sink label (Sanitizer / Source): surface only a
        // nested SINK, recursing PAST the non-sink outer call.  An outer
        // Sanitizer / Source sanitizes the parsed *result* (an unrelated cap
        // on a downstream value), it cannot neutralise the inner sink's
        // path / query / command argument, so the inner sink must still fire.
        // e.g. `JSON.parse(await fsp.readFile(tainted))` (vite CVE-2026-39365
        // FILE_IO path traversal hidden under the JSON_PARSE sanitizer),
        // `escapeHtml(db.query(tainted))`.  `find_inner_sink_call` skips the
        // non-sink outer match and keeps walking into its arguments.
        //
        // A gated sink (`subprocess.Popen`, `requests.get`) carries no flat
        // label, so it reaches here unclassified.  A sanitizer nested in its
        // arguments cleans only its own result, so it must not take over the
        // callee (the gate below would no longer match, and the sink with
        // it); a nested source or sink still does.  The sink check applies
        // the sanitizer to the operands it wraps through the nested-call
        // tree.
        //
        // The gate lookup only matters when the first inner call found is a
        // sanitizer: when it is a source or sink, the search that skips
        // sanitizers finds the same call first, so the common case pays for
        // one walk and no gate lookup.
        let inner = if labels.is_empty() {
            match find_classifiable_inner_call(ast, lang, code, extra) {
                #[cfg(not(feature = "dynamic"))]
                // C / C++ string and buffer builders (`snprintf`, `strncat`)
                // write their inputs into an output argument through the
                // arg-to-arg propagation table, which is keyed on the
                // builder's own name.  A sanitizer nested in one argument
                // (`snprintf(url, n, "%s?q=%s", host, curl_easy_escape(c, q, 0))`)
                // cleans only that argument: taking over the callee would
                // drop the propagation and clean every other input with it.
                // The propagation applies the nested sanitizer to the
                // operands it wraps through the nested-call tree.
                Some((_, DataLabel::Sanitizer(_), _))
                    if matches!(lang, "c" | "cpp")
                        && !text.is_empty()
                        && crate::labels::arg_propagation(lang, &text).is_some() =>
                {
                    find_inner_sink_call(ast, lang, code, extra)
                }

                Some((_, DataLabel::Sanitizer(_), _))
                    if !text.is_empty()
                        && (!crate::labels::classify_gated_sink(
                            lang,
                            &text,
                            |_| None,
                            |_| None,
                            |_| false,
                        )
                        .is_empty()
                            || find_call_node(ast, lang).is_some_and(|cn| {
                                // The call's own arguments select the gate
                                // (`shell=True`), or it is an inline shell
                                // array (`Popen(["sh", "-c", x])`).
                                literals::chain_level_is_gated(lang, &text, cn, code)
                                    || (matches!(
                                        lang,
                                        "javascript" | "js" | "typescript" | "ts" | "python" | "py"
                                    ) && !extract_shell_array_payload_idents(cn, code)
                                        .is_empty())
                            })) =>
                {
                    find_inner_source_or_sink_call(ast, lang, code, extra)
                }
                found => found,
            }
        } else {
            find_inner_sink_call(ast, lang, code, extra)
        };
        // A nested `p.getInputStream()` on a child process is not a source.
        let inner = inner.filter(|(_, label, node)| {
            !(lang == "java"
                && matches!(label, DataLabel::Source(_))
                && java_stream_source_is_local(*node, code))
        });
        #[cfg(not(feature = "dynamic"))]
        // A nested PHP filter call takes the label of its filter constant.
        let inner = inner.and_then(|(t, label, node)| {
            if lang != "php" {
                return Some((t, label, node));
            }
            match php_filter_call_labels(node, code) {
                Some(adjusted) => adjusted.first().map(|l| (t, *l, node)),
                None => Some((t, label, node)),
            }
        });

        if let Some((inner_text, inner_label, inner_node)) = inner {
            let inner_is_sink = matches!(inner_label, DataLabel::Sink(_));
            labels.push(inner_label);
            if !outer_is_promise_callback {
                outer_callee = Some(text.clone());
                text = inner_text;
                inner_callee_span = Some((inner_node.start_byte(), inner_node.end_byte()));
                // JS/TS: a sink call nested in an argument position
                // (`User.findAll({ where: Sequelize.literal(`const`) })`)
                // has payload positions of its own, which the outer call's
                // `sink_payload_args` / `arg_string_literals` do not describe.
                // Record the nested sink calls so the unguarded-sink check can
                // tell a constant payload from a tainted one.  Every sink call
                // the statement names as a member expression is a candidate;
                // all must be constant, so a constant sink cannot vouch for a
                // tainted one beside it.
                if inner_is_sink
                    && matches!(lang, "javascript" | "typescript" | "tsx")
                    && matches!(
                        lookup_node(lang, inner_node),
                        Kind::CallFn | Kind::CallMethod
                    )
                {
                    let mut calls = nested_member_sink_calls(ast, lang, code, extra);
                    if let Some(calls) = calls.as_mut()
                        && !calls.iter().any(|c| c.id() == inner_node.id())
                    {
                        calls.push(inner_node);
                    }
                    // A sink member expression that is not a call callee has no
                    // call provenance; leave the node unproven then.
                    if let Some(mut calls) = calls {
                        calls.sort_by_key(|c| c.start_byte());
                        let mut all: Vec<HoistedSink> = calls
                            .into_iter()
                            .map(|c| compute_hoisted_sink(c, lang, code))
                            .collect();
                        // Recorded only when every one is constant: a node with
                        // a non-constant sink keeps the checks it had before.
                        if all.iter().all(HoistedSink::is_constant) {
                            hoisted_sink = Some(Box::new(all.swap_remove(0)));
                        }
                    }
                }
                // Inner-nested-sink argument attribution.  The Sink label was
                // contributed by a call nested inside a larger, non-sink outer
                // expression (`Ok(Reader { meta: <tainted>, h:
                // File::open(const) })`, `str(eval(x))`).  Record the
                // identifiers that syntactically appear *inside* that inner
                // sink call so the taint sink scan can exclude values that
                // occupy a DIFFERENT sub-position of the enclosing aggregate
                // (a sibling struct field / tuple element), which are NOT the
                // sink's payload.  Only meaningful for sink overrides — a
                // Source/Sanitizer override taints the wrapper's *result*, a
                // separate channel handled elsewhere.
                if inner_is_sink {
                    let mut idents = Vec::new();
                    let mut paths = Vec::new();
                    collect_idents_with_paths(inner_node, code, &mut idents, &mut paths);
                    paths.extend(idents);
                    if !paths.is_empty() {
                        sink_reaching_uses = Some(paths);
                    }
                    if lang == "go"
                        && matches!(
                            lookup_node(lang, inner_node),
                            Kind::CallFn | Kind::CallMethod
                        )
                    {
                        go_nested_sink = Some(inner_node);
                    }
                }
            }
        }
    }

    // For assignments like `element.innerHTML = value`, the inner-call heuristic
    // above may have overridden `text` with a call on the RHS (e.g. getElementById).
    // If that didn't produce a label, check the LHS property name, it may be a
    // sink like `innerHTML`.
    //
    // This covers both direct `Kind::Assignment` nodes and `Kind::CallWrapper`
    // nodes (expression_statement) that wrap an assignment.
    //
    // JS/TS: a Source label the RHS call contributed
    // (`location.href = location.hash.substring(1)`, where the string method
    // on a source classifies as one) gives way to a sink target.  The node's
    // sink check reads the pre-emitted RHS member source
    // (`pre_emit_sink_assignment_sources`) instead; a node that kept the
    // Source label would lower to a source definition with no sink check.
    // A Sanitizer or Sink from the RHS still wins.
    let rhs_source_only = matches!(lang, "javascript" | "typescript" | "tsx")
        && !labels.is_empty()
        && labels.iter().all(|l| matches!(l, DataLabel::Source(_)));
    let unlabelled_before_target_check = labels.is_empty() || rhs_source_only;
    if labels.is_empty() || rhs_source_only {
        let assign_node = if matches!(lookup_node(lang, ast), Kind::Assignment) {
            Some(ast)
        } else if matches!(lookup_node(lang, ast), Kind::CallWrapper) {
            // Walk children to find a nested assignment_expression
            let mut cursor = ast.walk();
            ast.children(&mut cursor)
                .find(|c| matches!(lookup_node(lang, c), Kind::Assignment))
        } else {
            None
        };

        if let Some(assign) = assign_node
            && let Some(lhs) = assign.child_by_field_name("left")
            && let Some(l) = classify_assignment_lhs(lhs, lang, code, extra)
            // An assignment target is written, not read: only a Sink label
            // (`el.innerHTML = x`) is meaningful.  A Source or Sanitizer
            // label on the target (`req.path = '/x'`, `req.headers[k] = v`)
            // would turn a write into a read of attacker data.
            && matches!(l, DataLabel::Sink(_))
            && !is_koa_json_body_assignment(assign, lhs, lang, code, &l)
        {
            if rhs_source_only {
                labels.clear();
            }
            labels.push(l);
        }
    }
    // The label now belongs to the assignment target, not to the call `text`
    // names, so that call cannot anchor the node's call nesting.
    let labelled_by_assign_target = unlabelled_before_target_check && !labels.is_empty();

    // Set when the hoist block below rewrites `text` to a member expression
    // found inside the node rather than the node's own callee.
    let mut text_from_member_label = false;
    let mut member_sink_in_callback = false;

    // For declarations/assignments whose RHS is a member expression (not a call),
    // try to classify the member expression text as a source.
    // This handles `var x = process.env.CMD` (JS), `os.environ["KEY"]` (Python),
    // and similar property-access-based source patterns.
    // Skip when the assignment's RHS is itself a function/lambda literal ,
    // labels found by `first_member_label` would come from inside the
    // closure body and shouldn't tag the outer wrapper (e.g. Go's
    // `run := func() { exec.Command(...) }` would otherwise inherit
    // `exec.Command`'s Sink label).  The function literal is handled as
    // its own scope by `collect_nested_function_nodes`.
    //
    // A bare `return <member source>` (`return req.query.q`,
    // `return os.environ["X"]`, `return $_GET['id']`) is a read of that
    // source too, so a one-line getter helper carries source caps in its
    // summary.  Only a Source label attaches to a return, since a return is
    // never a sink assignment.  A return with a call is already split into a
    // Call node plus a Return node (whose argument sources are pre-emitted),
    // and a returned closure returns the closure, not what its body reads.
    //
    // Go names a package function by a selector (`filepath.Base(name)`), so
    // this walk also finds a sanitizer called inside a gated sink's
    // arguments (`http.ServeFile(w, r, dir+filepath.Base(name))`).  As in the
    // nested-call search above, such a sanitizer cleans only its own result.
    // On the node it would clear its caps from every operand, `dir`
    // included; the node's call nesting applies it to `name` alone.
    let is_bare_return = lookup_node(lang, ast) == Kind::Return
        && !has_call_descendant(ast, lang)
        && !has_function_descendant(ast, lang);
    if labels.is_empty()
        && (is_bare_return
            || (matches!(lookup_node(lang, ast), Kind::CallWrapper | Kind::Assignment)
                && !rhs_is_function_literal(ast, lang)))
        && let Some((found, member)) = helpers::first_member_label_with_node(ast, lang, code, extra)
        && (!is_bare_return || matches!(found, DataLabel::Source(_)))
        && !(lang == "go"
            && matches!(found, DataLabel::Sanitizer(_))
            && !text.is_empty()
            && !classify_gated_sink(lang, &text, |_| None, |_| None, |_| false).is_empty())
        && !is_koa_json_body_node(ast, lang, code, &found)
    {
        let hoisted_is_sink = matches!(found, DataLabel::Sink(_));
        let hoisted_is_source = matches!(found, DataLabel::Source(_));
        labels.push(found);
        // When the hoisted label is a Sink contributed from inside a
        // callback-argument function literal (the `sequelize.transaction(async
        // (t) => { sequelize.query(`…`, opts) })` idiom), record the INNER sink
        // call's own payload-arg positions + argument string literals.  The
        // wrapper's own arguments are the callback, not the payload, so
        // `sink_payload_args_syntactic_const` must check the inner call to
        // decide whether the phantom `cfg-unguarded-sink` on the wrapper is a
        // false positive (constant inner payload) or a real flow (tainted).
        //
        // `first_callback_sink_call` descends argument positions only, never a
        // call's callee/receiver side, so provenance can only come from a
        // callback this node actually passes.  Without that restriction a
        // chained call picked up a sink nested in the RECEIVER's callback:
        // `http.get(target, cb).on('error', cb2)` recorded `res.send('ok')`
        // from inside `http.get`'s callback as provenance for the `.on` node,
        // and that unrelated `'ok'` literal then masqueraded as a constant
        // payload and suppressed a real SSRF finding.
        if hoisted_is_sink {
            member_sink_in_callback = matches!(lang, "javascript" | "typescript" | "tsx")
                && std::iter::successors(member.parent(), |node| node.parent())
                    .take_while(|node| node.id() != ast.id())
                    .any(|node| lookup_node(lang, node) == Kind::Function);
            if let Some(inner) = first_callback_sink_call(ast, lang, code, extra) {
                hoisted_sink = Some(Box::new(compute_hoisted_sink(inner, lang, code)));
            }
        }
        // Update text so the callee name reflects the source.
        // Preserve the original callee in outer_callee so inter-procedural
        // summary resolution can still find the wrapping function
        // (e.g. `storeInto(req.query.input, items)` → callee="req.query.input"
        // but outer_callee="storeInto").
        //
        // Skip the text rewrite when the outer call is a JS/TS promise
        // callback method (`.then`/`.catch`/`.finally`).  The `.then` call
        // node must keep its `then` callee text so `try_apply_promise_callback`
        // and the synthetic `source_to_callback` emission recognise it.
        // The Source label still attaches, so the resolved-value taint
        // flows from the inner `Promise.resolve(req.body)`.
        if !outer_is_promise_callback {
            if let Some(member_text) = first_member_text(ast, code, hoisted_is_source) {
                if outer_callee.is_none() && text != member_text {
                    outer_callee = Some(text.clone());
                }
                text = member_text;
                text_from_member_label = true;
            }
        }
    }

    // JS/TS: a sink call nested in the value an assignment or declaration
    // binds (`where = { [Op.and]: [Sequelize.literal(`const`)] }`) names the
    // node's callee but is not the statement's own call, so no payload
    // positions describe it.  Record every nested sink call; the unguarded-sink
    // check then proves the node constant only when all of them are.
    if hoisted_sink.is_none()
        && matches!(lang, "javascript" | "typescript" | "tsx")
        && matches!(lookup_node(lang, ast), Kind::Assignment | Kind::CallWrapper)
        && labels.iter().any(|l| matches!(l, DataLabel::Sink(_)))
        && scope.and_then(|s| find_call_node(s, lang)).is_none()
        && let Some(calls) = nested_member_sink_calls(ast, lang, code, extra)
        && !calls.is_empty()
    {
        let mut all: Vec<HoistedSink> = calls
            .into_iter()
            .map(|c| compute_hoisted_sink(c, lang, code))
            .collect();
        if all.iter().all(HoistedSink::is_constant) {
            hoisted_sink = Some(Box::new(all.swap_remove(0)));
        }
    }

    // Set when `text` below is the callee of a call in a condition header.
    let mut cond_call_text = false;
    // Conditions can contain source/sink calls whose argument side effects are
    // load-bearing for taint, e.g. C `if (!fgets(buf, n, stdin)) return;`.
    // Classify the condition call so output-parameter sources still lower as
    // SSA calls while the CFG node keeps its branch shape.  Covers every
    // condition header (`if`, elif, `while`, `do`, a C-style `for`); the
    // header takes the condition call's callee as its text either way, so
    // the gated-sink pass below matches against that call.
    if labels.is_empty()
        && let Some(HeaderExpr::Condition(cond)) = header
        && let Some((ident, ident_span)) = call_ident_at_or_under(cond, lang, code)
    {
        if let Some(l) = classify(lang, &ident, extra) {
            labels.push(l);
        }
        text = ident;
        cond_call_text = true;
        if inner_text_span.is_none() {
            inner_text_span = Some(ident_span);
        }
    }

    // For `if let` / `while let` patterns: try to classify the value expression
    // in the let-condition as a source/sink.  E.g. `if let Ok(cmd) = env::var("CMD")`
    // should recognise `env::var` as a taint source and label this node accordingly.
    if labels.is_empty()
        && matches!(lookup_node(lang, ast), Kind::If | Kind::While)
        && let Some(cond) = ast.child_by_field_name("condition")
        && cond.fkind() == "let_condition"
        && let Some(val) = cond.child_by_field_name("value")
    {
        if let Some((ident, ident_span)) = first_call_ident_with_span(val, lang, code)
            && let Some(l) = classify(lang, &ident, extra)
        {
            labels.push(l);
            text = ident;
            if inner_text_span.is_none() {
                inner_text_span = Some(ident_span);
            }
        }
        if labels.is_empty()
            && let Some(ident_text) = text_of(val, code)
            && let Some(l) = classify(lang, &ident_text, extra)
        {
            labels.push(l);
            text = ident_text;
        }
    }

    // Hoist call-node lookup: reused for gated sinks and arg_uses.
    let mut call_ast = java_xpath_call.or_else(|| scope.and_then(|s| find_call_node(s, lang)));
    if lang == "python"
        && let Some((start, end)) = inner_callee_span
        && let Some(inner) = ast.descendant_for_byte_range(start, end)
        && inner.byte_range() == (start..end)
        && (python_shapes::xpath_expression_keyword(inner, code).is_some()
            || python_pathlib::sink_receiver(inner, code).is_some())
    {
        call_ast = Some(inner);
    }
    if call_ast.is_none()
        && lang == "java"
        && let Some(root) = scope
        && let Some(span) = inner_text_span
    {
        // In `value = (String) map.get("key")`, the cast puts the call
        // beyond the shallow lookup. Recover the receiver and arguments
        // when the call supplies the entire assigned value.
        let expr = if root.fkind() == "expression_statement" {
            root.named_child(0).unwrap_or(root)
        } else {
            root
        };
        let value = strip_parens_and_casts(assignment_rhs_or_self(expr));
        if value.fkind() == "method_invocation" && (value.start_byte(), value.end_byte()) == span {
            call_ast = Some(value);
        }
    }
    // C / C++ `if ((x = getenv("V")) == NULL)`: the assigned call sits deeper
    // than the generic probe looks, and it is the call the header evaluates.
    if call_ast.is_none()
        && matches!(lang, "c" | "cpp")
        && header.is_some()
        && let Some(cond) = scope
    {
        call_ast = literals::condition_assigned_call(cond, lang);
    }

    // Go `p = "/" + strings.Trim(q, "/")`: the call is the right operand of a
    // concatenation, one level deeper than `find_call_node` looks.  It is
    // still the node's only call, so its arguments and literals describe the
    // node the way they do for `p = strings.Trim(q, "/")`.
    let go_concat_operand = if lang == "go" && call_ast.is_none() {
        scope.and_then(|s| go_literal_plus_operand(s, code))
    } else {
        None
    };
    if let Some((_, operand)) = go_concat_operand
        && operand.fkind() == "call_expression"
    {
        call_ast = Some(operand);
    }

    // Rust `conn.execute(sql, params![v]).unwrap()`: `.unwrap()` / `.expect(..)`
    // only unwrap the result, so the arguments that matter for gate payload
    // positions belong to the call underneath.  Without this the outermost
    // call carries no arguments and a typed-receiver SQL sink scans every use,
    // including the bound parameters.
    //
    // The receiver of the peeled call is not examined by the literal-argument
    // check, so a rebind never counts as "all arguments literal".
    let mut rust_call_rebound = false;
    if lang == "rust"
        && let Some(outer) = call_ast
        && let Some(inner) = peel_rust_result_unwrap(outer, code)
    {
        call_ast = Some(inner);
        rust_call_rebound = true;
    }
    // Rust collection shape of the call whose arguments the node records.
    // It is dropped below if a later rule rebinds `call_ast`.  A branch or
    // loop header instead records the locals its condition may change.
    let rust_collection_site = if lang == "rust" {
        call_ast.and_then(|c| {
            crate::cfg::rust_collections::statement_collection_call(ast, c, code)
                .map(|s| (c.id(), s))
        })
    } else {
        None
    };
    // A condition operand or match guard is pushed as an `If` node over the
    // operand itself.
    let rust_header_writes = match header {
        _ if lang != "rust" => None,
        Some(HeaderExpr::Condition(expr) | HeaderExpr::Iterable(expr)) => Some(expr),
        None if kind == StmtKind::If => Some(ast),
        _ => None,
    }
    .map(|expr| crate::cfg::rust_collections::header_writes(expr, code));

    // Rust `sqlx::query(sql).bind(v).fetch_all(pool)` takes the same route: the
    // head classifies as the SQL sink and the outermost call is `.fetch_all`.
    //
    // Python `conn.execute(sql, params).fetchall()` classifies on its head
    // (`conn.execute`, the text before the first `(`), so the node already has
    // its Sink label while the outermost call is the zero-arg `.fetchall()`.
    // The gate's payload positions and the literal-SQL check refer to the sink
    // call's arguments, so rebind to that call the way the block below does
    // for an unclassified outer call.
    //
    // Go `db.QueryRow(sql, v).Scan(&x)` classifies on its head the same way.
    if matches!(lang, "python" | "rust" | "go")
        && text.contains('(')
        && labels.iter().any(|l| matches!(l, DataLabel::Sink(_)))
        && let Some(outer) = call_ast
        && let Some((inner, inner_callee_text)) = find_chained_gated_sink_call(outer, lang, code)
        && inner.id() != outer.id()
        && {
            let inner_gates =
                classify_gated_sink(lang, &inner_callee_text, |_| None, |_| None, |_| false);
            let outer_caps = labels.iter().fold(Cap::empty(), |acc, l| match l {
                DataLabel::Sink(c) => acc | *c,
                _ => acc,
            });
            // Rust and Go: the outer sink keeps its own arguments unless the
            // inner gate is the same sink class (`sqlx::query(sql).bind(v)`).
            // A different-cap inner gate (`File::create(p).unwrap().write_all(..)`)
            // must not displace the outer sink's argument scan.  Go also keeps
            // the scan unless the inner gate can judge the whole statement.
            !inner_gates.is_empty()
                && (lang == "python"
                    || inner_gates
                        .iter()
                        .any(|g| matches!(g.label, DataLabel::Sink(c) if c.intersects(outer_caps))))
                && (lang != "go"
                    || literals::go_chain_gate_covers_statement(
                        scope.unwrap_or(ast),
                        outer,
                        inner,
                        code,
                        extra,
                    ))
        }
    {
        call_ast = Some(inner);
        rust_call_rebound |= lang == "rust";
        outer_callee = Some(text.clone());
        text = inner_callee_text;
        inner_callee_span = Some((inner.start_byte(), inner.end_byte()));
    }

    // Chained-call inner-gate rebinding.  When the outer call is a method-
    // chain wrapper whose receiver is itself a call to a known gated sink
    // (e.g. `http.get(uri, cb).on('error', e => ...)` or
    // `axios.get(url).then(handler).catch(handler)`), the outer callee
    // (`.on`, `.catch`) doesn't classify and the inner sink is invisible to
    // gate classification + arg-use extraction.  Rebind to the inner call
    // so its sink fires and its args are checked.
    //
    // A Source the node picked up only from a member read inside the call
    // (`.where(req.query.name).getMany()`, hoisted by the block above) does
    // not make the outer call a classified callee: the chain is rebound and
    // the hoisted Source stays on the node.
    // A Sink lifted from a JS/TS callback belongs to that callback's own CFG.
    // Prefer a gated receiver call and bind its arguments to its own sink.
    let only_hoisted_source = text_from_member_label
        && !labels.is_empty()
        && labels.iter().all(|l| matches!(l, DataLabel::Source(_)));
    let mut resolved_value_callbacks: Vec<String> = Vec::new();
    if (labels.is_empty() || only_hoisted_source || member_sink_in_callback)
        && let Some(outer) = call_ast
        && let Some((inner, inner_callee_text)) = find_chained_gated_sink_call(outer, lang, code)
            .or_else(|| find_chained_inner_call(outer, lang, code))
        && (!member_sink_in_callback || inner.id() != outer.id())
        && literals::chain_level_is_gated(lang, &inner_callee_text, inner, code)
    {
        if matches!(lang, "javascript" | "typescript" | "tsx") && inner.id() != outer.id() {
            resolved_value_callbacks = promise_chain_callbacks(inner, outer, lang, code);
        }
        call_ast = Some(inner);
        if member_sink_in_callback {
            labels.clear();
            hoisted_sink = None;
            text_from_member_label = false;
            outer_callee.get_or_insert(text);
        } else if !only_hoisted_source {
            outer_callee = Some(text.clone());
        }
        text = inner_callee_text;
        inner_callee_span = Some((inner.start_byte(), inner.end_byte()));
    }

    // The typed prepare call owns the SQL operand even when the statement
    // subsequently binds values through .all(), .get(), or .run().
    let sqlite_prepare_sink =
        call_ast.and_then(|outer| js_destination_sinks::sqlite_sink_call(outer, lang, code));
    if let Some(inner) = sqlite_prepare_sink
        && let Some((name, _)) = call_node_ident_with_span(inner, lang, code)
    {
        if call_ast != Some(inner) {
            outer_callee.get_or_insert(text);
        }
        text = name;
        call_ast = Some(inner);
        inner_callee_span = Some((inner.start_byte(), inner.end_byte()));
        labels.push(DataLabel::Sink(Cap::SQL_QUERY));
    }

    // Go `json.Unmarshal(body, &v)` with `var v interface{}`, or a decode into
    // `reflect.New(types[name]).Interface()`: the target type does not fix
    // what the document may hold, so the decode is a deserialization sink.
    let go_decode_sink = if lang == "go" {
        call_ast.and_then(|call| crate::cfg::go_decode_target::node_decode_sink(call, code))
    } else {
        None
    };
    // The decode's operands are the names in its document only; the target
    // is written, not read.  A decode nested in a call that is a sink of its
    // own would narrow that sink's operands to the decode's, so it is left
    // out, and a decode call with another sink label keeps its operands.
    // A source emitted for the argument that holds a nested decode is named
    // through its placeholder (see `apply_arg_source_bindings`).
    let go_decode_sink = go_decode_sink.and_then(|mut d| {
        if labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) {
            if d.nested_arg.is_some() {
                return None;
            }
        } else if d.nested_arg.is_some() || sink_reaching_uses.is_none() {
            if let (Some(pos), Some(reaching)) = (d.nested_arg, d.reaching.as_mut()) {
                reaching.push(arg_source_placeholder(pos));
            }
            sink_reaching_uses = d.reaching;
        }
        Some(d.sink)
    });
    if go_decode_sink.is_some() && !labels.contains(&DataLabel::Sink(Cap::DESERIALIZE)) {
        labels.push(DataLabel::Sink(Cap::DESERIALIZE));
    }

    // Gated sinks: argument-sensitive classification (e.g., setAttribute).
    // Runs for any node containing a classifiable call, regardless of StmtKind.
    //
    // Prefer the shallow `call_ast` from `find_call_node` when available, but
    // fall back to a deeper walk (up to 4 levels) so wrapped calls still reach
    // the gate. This is necessary for forms like `var r = await fetch(url)`
    // (variable_declaration > variable_declarator > await_expression >
    // call_expression) where the call sits at depth 3. When using the deeper
    // walker we must also derive the callee text from the inner call node, not
    // the outer statement `text`, so gate matcher names like `"fetch"` hit.
    let mut sink_payload_args = java_response_format_payload.or_else(|| {
        (java_batch_sink
            || java_xpath_call.is_some()
            || express_end_html_sink
            || sqlite_prepare_sink.is_some())
        .then(|| vec![0])
        .or_else(|| go_decode_sink.and_then(|d| d.payload_arg).map(|p| vec![p]))
    });
    let mut destination_uses: Option<Vec<String>> = None;
    let mut c_va_format = None;
    let mut gate_filters: Vec<GateFilter> = Vec::new();
    let mut xpath_keyword_arg = None;
    let mut xpath_gate_labelled = false;
    // Gates run when no flat `Sink` label is already present, OR when a
    // matching gate restricts the payload-arg set on top of an existing flat
    // sink.  Source / Sanitizer labels are orthogonal — a callee like
    // Python's `requests.post` is a `Source` for its response object AND a
    // gated `Sink` for its URL/body argument positions; both should attach.
    //
    // Payload-arg refinement: when a flat sink matches a callee that ALSO
    // has a gate entry restricting `payload_args`, the gate's `payload_args`
    // are propagated to `sink_payload_args` so only those positions are
    // taint-checked.  Example: `execSync(cmd, { env: process.env })` matches
    // the bare `execSync` flat `Sink(SHELL_ESCAPE)` AND the gate `=execSync`
    // with `payload_args: &[0]`; without the refinement, the flat rule's
    // implicit "all args" would flag `process.env` flowing into the options
    // object's `env` field.  The gate's labels themselves are deduped so a
    // single capability never double-attributes.
    let page_markup = matches!(lang, "javascript" | "typescript" | "tsx")
        && js_remote_content::writes_page_markup(ast, code);
    // A browser Document's write also appears behind an optional chain on
    // an iframe's contentDocument. The structural recognizer checks both
    // the operation and receiver before supplying the ordinary HTML sink.
    if page_markup
        && call_ast.is_some()
        && !labels
            .iter()
            .any(|l| matches!(l,DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE)))
    {
        labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
    }
    let has_sink_label = labels.iter().any(|l| matches!(l, DataLabel::Sink(_)));
    {
        let gate_call = call_ast.or_else(|| scope.and_then(|s| find_call_node_deep(s, lang, 4)));
        if let Some(cn) = gate_call {
            // Derive the gate's callee text from the call's
            // `function`/`method`/`name` field, falling back to `text`.
            //
            // The default is `text`, which by this point reflects the
            // qualified callee for method calls (`Velocity.evaluate`,
            // `$smarty->fetch`) reconstructed in the `Kind::CallMethod`
            // arm.  When `first_member_label` rewrites `text` to a member
            // Source like `req.body` (because the wrapper carries one as
            // an argument), the rewrite is correct for source attribution
            // but defeats gate matching against a bare callee
            // (`setValue(target, req.body, …)` would gate-match
            // `req.body` instead of `setValue`).
            //
            // Detect that case structurally: a Source label is present AND
            // the call's function-field text differs from `text`.  The
            // function field carries the actual callee identifier; when it
            // disagrees with `text`, `text` was clobbered by a member-source
            // override and the function field is the right gate target.
            // The same holds for a Sink that `first_member_label` found on a
            // function *reference* passed as an argument
            // (`apply(child_process.exec, cmd)`): the gate of the referenced
            // function describes its own parameters, not this call's.
            // Whitespace is stripped to mirror `find_chained_inner_call`
            // so multi-line chains (`http\n  .get(...)`) still match flat
            // gate matchers like `http.get`.
            let function_field_text: Option<String> = cn
                .child_by_field_name("function")
                .or_else(|| cn.child_by_field_name("method"))
                .or_else(|| cn.child_by_field_name("name"))
                .and_then(|f| call_fn_callee_text(f, lang, code))
                .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>());
            // PHP `$obj->method()` keeps its receiver in the `object` field,
            // so the `name` field alone is the bare method name, which would
            // match an exact-name gate (`=unlink`) meant for the builtin.
            let function_field_text = if lang == "php"
                && lookup_node(lang, cn) == Kind::CallMethod
                && let Some((qualified, _)) = call_node_ident_with_span(cn, lang, code)
            {
                Some(
                    qualified
                        .chars()
                        .filter(|c| !c.is_whitespace())
                        .collect::<String>(),
                )
            } else {
                function_field_text
            };
            let has_source_label = labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Source(_)));
            let member_ref_sink = text_from_member_label && hoisted_sink.is_none();
            // Clippy flags one branch's clone as redundant because it cannot
            // see that `text` is read after this `let` (further down in this
            // function); silence the false positive without restructuring.
            #[allow(clippy::redundant_clone)]
            let gate_callee_text = if let Some(ff) = function_field_text.as_deref()
                && (has_source_label || member_ref_sink)
                && ff != text.as_str()
            {
                ff.to_string()
            } else if call_ast.is_some() && !text.is_empty() {
                text.clone()
            } else {
                function_field_text.unwrap_or_else(|| text.clone())
            };
            let mut matches = classify_gated_sink_with_presence(
                lang,
                &gate_callee_text,
                |idx| {
                    extract_const_string_arg(cn, idx, code).or_else(|| {
                        // C/C++ preprocessor macros and PHP `define`d constants
                        // surface as identifier nodes, not string literals.
                        // Ruby option constants (e.g.
                        // `Nokogiri::XML::ParseOptions::NOENT`) surface as
                        // `scope_resolution` / `constant` nodes.  Falling back
                        // to the macro-arg extractor for those languages lets
                        // gates like `curl_easy_setopt` / `curl_setopt` /
                        // `Nokogiri::XML` activate on a bare-leaf identifier
                        // match instead of firing conservatively on every
                        // positional arg.
                        if matches!(lang, "c" | "cpp" | "c++" | "php" | "ruby" | "rb") {
                            extract_const_macro_arg(cn, idx, code)
                        } else {
                            None
                        }
                    })
                },
                |kw| {
                    // For JS/TS, options-bearing args are passed as inline
                    // object literals (`fn(x, { evaluate: false })`) rather
                    // than language-level keyword arguments.  When the
                    // standard `keyword_argument`-walking extractor returns
                    // None, fall back to inspecting arg 1's object literal
                    // for a property named `kw`.  This lets gates like
                    // `_.template` consult `{ evaluate: false }` literally.
                    extract_const_keyword_arg(cn, kw, code).or_else(|| {
                        if matches!(lang, "javascript" | "typescript") {
                            extract_object_arg_property(cn, 1, kw, code)
                        } else {
                            None
                        }
                    })
                },
                |kw| {
                    has_keyword_arg(cn, kw, code)
                        || (matches!(lang, "javascript" | "typescript")
                            && has_object_arg_property(cn, 1, kw, code))
                },
                |idx| call_has_arg_at(cn, idx),
            );
            if rust_path_call == Some(cn) {
                matches.push(crate::labels::GateMatch {
                    label: DataLabel::Sink(Cap::FILE_IO),
                    payload_args: &[0],
                    object_destination_fields: &[],
                });
            }
            if matches!(lang, "javascript" | "typescript" | "tsx")
                && gate_callee_text.ends_with(".redirect")
                && call_ast == Some(cn)
                && !matches.iter().any(|gate| {
                    matches!(gate.label, DataLabel::Sink(caps) if caps.contains(Cap::OPEN_REDIRECT))
                })
                && js_http_route_proof::session_fields::is_session_redirect(cn, code)
            {
                matches.push(crate::labels::GateMatch {
                    label: DataLabel::Sink(Cap::OPEN_REDIRECT),
                    payload_args: &[0],
                    object_destination_fields: &[],
                });
            }
            if lang == "go"
                && matches!(gate_callee_text.rsplit('.').next(), Some("Set" | "Add"))
                && go_http::redirects_response(cn, code).is_some()
            {
                // A proven header map alias has the same value argument as
                // w.Header().Set and w.Header().Add.
                for cap in [Cap::HEADER_INJECTION, Cap::OPEN_REDIRECT] {
                    if cap == Cap::OPEN_REDIRECT
                        && go_redirect_origin::request_url_copy(cn, code).is_some()
                    {
                        continue;
                    }
                    let gate = crate::labels::GateMatch {
                        label: DataLabel::Sink(cap),
                        payload_args: &[1],
                        object_destination_fields: &[],
                    };
                    if !matches.contains(&gate) {
                        matches.push(gate);
                    }
                }
            }
            if lang == "python" {
                matches.extend(python_shapes::elementpath_selector_gate(cn, code));
                if gate_callee_text.rsplit('.').next() == Some("xpath")
                    && python_shapes::lxml_xpath_uses_quoted_value(cn, code)
                {
                    labels.retain_mut(|label| match label {
                        DataLabel::Sink(caps) => {
                            *caps &= !Cap::XPATH_INJECTION;
                            !caps.is_empty()
                        }
                        _ => true,
                    });
                    matches.retain_mut(|gate| match &mut gate.label {
                        DataLabel::Sink(caps) => {
                            *caps &= !Cap::XPATH_INJECTION;
                            !caps.is_empty()
                        }
                        _ => true,
                    });
                }
            }

            if lang == "java" && !matches.is_empty() {
                java_veto_non_reflective_lookup(ast, &gate_callee_text, code, &mut matches);
            }

            if !matches.is_empty() {
                // Per-gate filter accumulation.  Each match contributes:
                //   * its label (added to `labels` so `resolve_sink_caps`
                //     downstream sees the union),
                //   * a `GateFilter` carrying that gate's specific
                //     `(label_caps, payload_args, destination_uses)` so
                //     the SSA sink scan can attribute taint per-cap.
                //
                // When a flat sink already matches, gate labels are deduped
                // so the same capability isn't attributed twice (once flat,
                // once gated).  Their `payload_args` still flow into
                // `sink_payload_args` so the gate's arg-position restriction
                // applies on top of the flat sink.
                let mut union_payload: Vec<usize> = Vec::new();
                for gm in &matches {
                    // A printf-family format gate describes the library call
                    // only, its format moves with the call's layout, and a
                    // constant format leaves the call without one.
                    let printf_format = match gm.payload_args {
                        [format]
                            if matches!(lang, "c" | "cpp" | "c++")
                                && gm.label == DataLabel::Sink(Cap::FMT_STRING) =>
                        {
                            match crate::cfg::language::c_printf::printf_format_arg(
                                cn,
                                &gate_callee_text,
                                *format,
                                code,
                            ) {
                                Some(layout) => {
                                    if layout.propagates_va_args && call_ast == Some(cn) {
                                        c_va_format = Some(layout.position as u8);
                                    }
                                    if layout.constant {
                                        continue;
                                    }
                                    Some(layout.position)
                                }
                                None => continue,
                            }
                        }
                        _ => None,
                    };
                    // A string-evaluating timer (`setTimeout(code, ms)`) is a
                    // sink only when arg 0 is a string by construction.  Its
                    // usual argument is a callback (a function literal, a
                    // named function, a Promise `resolve`), which compiles
                    // nothing; the callback body is analysed on its own.
                    if matches!(lang, "javascript" | "typescript" | "tsx")
                        && matches!(gm.label, DataLabel::Sink(c) if c.contains(Cap::CODE_EXEC))
                        && crate::labels::javascript::STRING_EVALUATING_TIMERS
                            .contains(&gate_callee_text.rsplit('.').next().unwrap_or(""))
                        && !js_arg_is_string_valued(cn, 0, lang, code, extra)
                    {
                        continue;
                    }
                    // A query-builder condition given as an object, a
                    // `Brackets` group or a callback is built from bound
                    // parameters, not spliced in as SQL text.
                    if matches!(lang, "javascript" | "typescript" | "tsx")
                        && matches!(gm.label, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY))
                        && gate_callee_text
                            .strip_prefix("QueryBuilder.")
                            .is_some_and(|m| {
                                crate::labels::javascript::QUERY_BUILDER_SQL_TEXT_METHODS
                                    .contains(&m)
                                    && js_arg_is_structured_condition(cn, 0, m, code)
                            })
                    {
                        continue;
                    }
                    // A shallow `Object.assign(target, src)` pollutes a shared
                    // prototype only when `target` is one.
                    if matches!(lang, "javascript" | "typescript" | "tsx")
                        && matches!(gm.label, DataLabel::Sink(c) if c.contains(Cap::PROTOTYPE_POLLUTION))
                        && crate::labels::javascript::SHALLOW_ASSIGN_MERGES
                            .contains(&gate_callee_text.as_str())
                        && !js_arg_is_prototype_object(cn, 0, code)
                    {
                        continue;
                    }
                    // Python lowers keyword arguments into the use group that
                    // follows the positional ones, so a payload position the
                    // call does not pass would read the keywords instead.  A
                    // gate that names its keyword destinations (`url=`) has
                    // its payload in those or in a passed position; with
                    // neither, the call gives this gate no payload.
                    let py_arity = if lang == "python" && !gm.object_destination_fields.is_empty() {
                        python_positional_arity(cn)
                    } else {
                        None
                    };
                    let xpath_keyword = (lang == "python"
                        && gm.label == DataLabel::Sink(Cap::XPATH_INJECTION))
                    .then(|| python_shapes::xpath_expression_keyword(cn, code))
                    .flatten();
                    let xpath_argument =
                        xpath_keyword.map(|kw| python_shapes::xpath_keyword_argument(cn, kw, code));
                    let xpath_value = match xpath_argument {
                        Some(python_shapes::XPathKeywordArgument::Value(value)) => Some(value),
                        _ => None,
                    };
                    let positional_payload =
                        py_arity.is_some_and(|arity| gm.payload_args.iter().any(|&p| p < arity));
                    let xpath_splat_payload = xpath_keyword.is_some()
                        && xpath_value.is_none()
                        && (py_arity.is_none()
                            || (!positional_payload
                                && matches!(
                                    xpath_argument,
                                    Some(python_shapes::XPathKeywordArgument::Unresolved)
                                )));
                    if let Some(arity) = py_arity
                        && gm.payload_args != crate::labels::ALL_ARGS_PAYLOAD
                        && gm.payload_args.iter().all(|&p| p >= arity)
                        && xpath_value.is_none()
                        && !xpath_splat_payload
                        && extract_destination_kwarg_pairs(cn, gm.object_destination_fields, code)
                            .is_empty()
                    {
                        continue;
                    }
                    if has_sink_label {
                        if !labels.contains(&gm.label) {
                            labels.push(gm.label);
                        }
                    } else {
                        labels.push(gm.label);
                    }

                    let mut payload_vec: Vec<usize> =
                        if gm.payload_args == crate::labels::ALL_ARGS_PAYLOAD {
                            // Dynamic-activation sentinel: every positional arg is
                            // conservatively a payload.  Expand using the actual
                            // call arity so `collect_tainted_sink_values` checks
                            // each one.
                            let arity = extract_arg_uses(cn, code).len();
                            (0..arity).collect()
                        } else {
                            gm.payload_args.to_vec()
                        };

                    // Go database calls that lead with a `context.Context`
                    // (`db.Exec(ctx, query, args...)`) carry the SQL one
                    // position later than the context-free forms the gate
                    // describes.
                    if lang == "go"
                        && payload_vec.as_slice() == [0]
                        && matches!(gm.label, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY))
                        && gm.object_destination_fields.is_empty()
                        && go_leading_arg_is_context(cn, code)
                    {
                        payload_vec = vec![1];
                    }
                    if let Some(format) = printf_format {
                        payload_vec = vec![format];
                    }

                    // Destination-aware gates: when the gate declares
                    // destination-bearing object fields and a payload-position
                    // arg is an object literal at call time, narrow sink-taint
                    // checks to identifiers under those fields.  Non-object
                    // arg forms return `None` from the extractor and the gate
                    // falls back to whole-arg positional filtering.
                    //
                    // The pair form preserves which object-literal field each
                    // ident was bound to (e.g. `body` vs `headers` vs `json`)
                    // so diag rendering can attribute `DATA_EXFIL` findings to
                    // a specific destination field.
                    let mut dest_uses: Option<Vec<String>> = None;
                    let mut dest_fields: Vec<String> = Vec::new();
                    if xpath_keyword.is_some() {
                        if let Some(value) = xpath_value {
                            // The dedicated group holds just the expression,
                            // including sources with no named SSA definition.
                            let pos = py_arity.unwrap_or(0);
                            xpath_keyword_arg = Some((value, pos));
                            payload_vec.clear();
                            payload_vec.push(pos);
                        } else if xpath_splat_payload {
                            payload_vec.clear();
                        }
                        xpath_gate_labelled = true;
                        sink_reaching_uses = None;
                    } else if !gm.object_destination_fields.is_empty() {
                        let mut all_pairs: Vec<(String, String)> = Vec::new();
                        let mut had_object_match = false;
                        for &pos in gm.payload_args {
                            if let Some(pairs) = extract_destination_field_pairs(
                                cn,
                                pos,
                                gm.object_destination_fields,
                                code,
                            ) {
                                all_pairs.extend(pairs);
                                // An inline member Source in a destination
                                // field is bound to the argument's synthetic
                                // source; keep a placeholder that
                                // `apply_arg_source_bindings` resolves.
                                if let Some(field) = destination_field_reading_source(
                                    cn,
                                    pos,
                                    gm.object_destination_fields,
                                    lang,
                                    code,
                                    extra,
                                ) {
                                    all_pairs.push((field, arg_source_placeholder(pos)));
                                }
                                had_object_match = true;
                                break;
                            }
                        }

                        // Direct kwargs: languages where destination-bearing
                        // fields are passed as `keyword_argument` siblings of
                        // the positional args (Python `data=`, Ruby kwargs).
                        // SSA lowering folds kwarg idents into the implicit
                        // args group at index `arity`, so we expand
                        // `payload_vec` to include that position; the
                        // `destination_filter` then narrows to the kwarg
                        // ident's `var_name`.
                        if let Some(arity) = py_arity {
                            payload_vec.retain(|&p| p < arity);
                        }
                        let kwarg_pairs =
                            extract_destination_kwarg_pairs(cn, gm.object_destination_fields, code);
                        if !kwarg_pairs.is_empty() {
                            let arity = extract_arg_uses(cn, code).len();
                            if !payload_vec.contains(&arity) {
                                payload_vec.push(arity);
                            }
                            for pair in kwarg_pairs {
                                if !all_pairs.iter().any(|(_, v)| v == &pair.1) {
                                    all_pairs.push(pair);
                                }
                            }
                        }

                        if had_object_match || !all_pairs.is_empty() {
                            let (fields, vars): (Vec<String>, Vec<String>) =
                                all_pairs.into_iter().unzip();
                            dest_uses = Some(vars);
                            dest_fields = fields;
                        }
                    }

                    let label_caps = match gm.label {
                        crate::labels::DataLabel::Sink(c) => c,
                        _ => crate::labels::Cap::empty(),
                    };
                    for &p in &payload_vec {
                        if !union_payload.contains(&p) {
                            union_payload.push(p);
                        }
                    }
                    gate_filters.push(GateFilter {
                        label_caps,
                        payload_args: payload_vec,
                        destination_uses: dest_uses,
                        destination_fields: dest_fields,
                    });
                }
                if !union_payload.is_empty() {
                    sink_payload_args = Some(union_payload);
                }
                // Legacy single-gate path keeps `destination_uses` populated so
                // the SSA fast-path (one filter) continues to work without
                // consulting `gate_filters`.  When multiple gates match,
                // per-position filters live in `gate_filters` and the legacy
                // field is intentionally left `None`.
                if gate_filters.len() == 1 {
                    destination_uses = gate_filters[0].destination_uses.clone();
                }
            }
        }
    }

    // A Go sink nested in an argument reads only its own payload arguments:
    // `check(os.MkdirAll(dir, os.FileMode(m)))` writes `dir`, and
    // `conn.PasswordModify(ldap.NewPasswordModifyRequest(dn, old, new))`
    // names the entry `dn`.  The node's operands are grouped by the outer
    // call's arguments, so scan the identifiers inside the inner payload
    // arguments, in the outer argument that holds the call.  The inner
    // call's own payload positions and literals go on `hoisted_sink`, for
    // the structural check and for a source call nested in the sink call.
    if let Some(inner) = go_nested_sink
        && let Some(outer) = call_ast
        && outer.id() != inner.id()
        && labels.iter().any(|l| matches!(l, DataLabel::Sink(_)))
    {
        let nested = compute_hoisted_sink(inner, lang, code);
        sink_reaching_uses = Some(inner_payload_idents(
            inner,
            nested.payload_args.as_deref().unwrap_or(&[]),
            code,
        ));
        match enclosing_arg_position(outer, (inner.start_byte(), inner.end_byte())) {
            Some(position) => {
                sink_payload_args = Some(vec![position]);
                for f in &mut gate_filters {
                    f.payload_args = vec![position];
                }
            }
            None => {
                sink_payload_args = None;
                gate_filters.clear();
                destination_uses = None;
            }
        }
        hoisted_sink = Some(Box::new(nested));
    }

    // `child_process.spawn(bin, argv, { shell: true })` and the other
    // argv-taking forms: the gate above restricted the sink to the binary,
    // but an enabled `shell` option makes the argv array part of the shell
    // command.
    if let Some(cn) = call_ast {
        let extra_payload = js_shell_option_payload(lang, &text, &labels, cn, code);
        if !extra_payload.is_empty()
            && let Some(payload) = sink_payload_args.as_mut()
        {
            for p in extra_payload {
                if !payload.contains(&p) {
                    payload.push(p);
                }
                for f in gate_filters
                    .iter_mut()
                    .filter(|f| f.label_caps.contains(Cap::SHELL_ESCAPE))
                {
                    if !f.payload_args.contains(&p) {
                        f.payload_args.push(p);
                    }
                }
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    // libarchive (C / C++).  An entry reader the function points at the local
    // file system (`archive_read_disk_new`) reads no archive input.  An
    // extraction call writes its entry argument to disk, and is a FILE_IO
    // sink on that argument only when the disk writer's options are proven
    // to leave absolute and `..` entry paths unchecked (see `libarchive`).
    if matches!(lang, "c" | "cpp")
        && let Some(cn) = call_ast
        && let Some(name) = libarchive::plain_callee(cn, code)
    {
        if libarchive::is_entry_reader_callee(name) {
            if libarchive::reader_is_local_disk_walk(cn, code) {
                labels.retain(|l| !matches!(l, DataLabel::Source(_)));
            }
        } else if libarchive::is_extraction_callee(name)
            && !has_sink_label
            && let Some(entry) = libarchive::unprotected_extraction_entry_arg(cn, code)
        {
            labels.push(DataLabel::Sink(Cap::FILE_IO));
            sink_payload_args = Some(vec![entry]);
        }
    }

    // A JS/TS payload position the call does not pass carries no payload.
    // Without this trim, a zero-arg `res.json()` / `res.status(code).json()`
    // is checked against the SSA lowering's fallback argument group, which
    // lumps the receiver and the chain links' own arguments together, and
    // the structural pass reports the call as an unguarded sink.
    // Only applies when the classified callee is the call's own function:
    // not when `text` holds a nested call (`http.request(url, cb).end()`,
    // where the gate matched the chain head, whose arguments live in that
    // fallback group), and not when an inner call's callee replaced the
    // node's own (`require('child_process').execSync(cmd).toString()`, where
    // `call_ast` is still the outer zero-arg call).  Also skipped when a
    // spread argument hides the real arity.
    if matches!(lang, "javascript" | "typescript" | "tsx")
        && !text.contains('(')
        && outer_callee.is_none()
        && let Some(cn) = call_ast.or_else(|| find_call_node_deep(ast, lang, 4))
        && let Some(arity) = js_positional_arity(cn)
        && let Some(payload) = sink_payload_args.as_mut()
    {
        payload.retain(|&p| p < arity);
        if payload.is_empty() {
            // Every payload position is absent, so the call writes nothing
            // a sink could receive and is not a sink at this site.
            labels.retain(|l| !matches!(l, DataLabel::Sink(_)));
            sink_payload_args = None;
            destination_uses = None;
            gate_filters.clear();
        } else {
            for f in &mut gate_filters {
                f.payload_args.retain(|&p| p < arity);
            }
        }
    }

    let go_database_receiver = if lang == "go" {
        call_ast.and_then(|call| params::go_database_receiver(call, code))
    } else {
        None
    };
    if matches!(
        go_database_receiver,
        Some(params::GoDatabaseHandle::Prepared)
    ) && labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY)))
        && let (Some(stmt), Some(call)) = (scope, call_ast)
        && literals::go_prepared_call_covers_statement(stmt, call, code, extra)
    {
        // A name such as db.Query also matches when db is a prepared statement.
        SinkSlots {
            labels: &mut labels,
            payload_args: &mut sink_payload_args,
            destination_uses: &mut destination_uses,
            gate_filters: &mut gate_filters,
            reaching_uses: &mut sink_reaching_uses,
        }
        .strip_sink_cap(Cap::SQL_QUERY);
    }
    let go_query_receiver = match go_database_receiver {
        Some(params::GoDatabaseHandle::Queries(kind)) => Some(kind),
        _ => None,
    };

    // Tagged SQL templates bind their substitutions as parameters; see
    // `apply_js_sql_template_params`.
    if matches!(lang, "javascript" | "typescript" | "tsx")
        && let Some(cn) = call_ast.or_else(|| find_call_node_deep(ast, lang, 4))
    {
        apply_js_sql_template_params(
            cn,
            code,
            &mut SinkSlots {
                labels: &mut labels,
                payload_args: &mut sink_payload_args,
                gate_filters: &mut gate_filters,
                destination_uses: &mut destination_uses,
                reaching_uses: &mut sink_reaching_uses,
            },
        );
    }

    // ── Inline shell-array sink synthesis ────────────────────────────────
    //
    // Recognise `[<shell>, "-c", <payload>]` (and `cmd /c <payload>`)
    // appearing as an argument to *any* call.  The shell-array shape itself
    // is the gate, regardless of callee, so this fires through user-defined
    // wrappers like `execInContainer(id, ["bash", "-c", `echo ${tainted}`])`
    // without needing per-wrapper summary annotations.  Only fires for JS/TS
    // because the array-literal grammar (`array` node) and shell-form usage
    // are JS/TS conventions; other languages use different shapes for
    // shell-exec wrappers.
    //
    // The inner array also covers Dockerode's
    // `container.exec({Cmd: [shell, "-c", payload]})`: the helper looks
    // inside object-literal args for shell-array values under any field.
    //
    // Existing FP carve-outs are preserved.  `["ls", "-la"]` doesn't match
    // (element 0 is not a known shell).  `untaintedArrayVariable` doesn't
    // match (variable, not literal).  `execSync(cmd, { env: process.env })`
    // doesn't match (string + object args, no shell-array literal).  When
    // the payload elements are constant strings the helper returns no
    // match, so a literal `["bash", "-c", "ls -la"]` doesn't fire either.
    //
    // Python reaches the same shape through `from subprocess import Popen` /
    // `Popen(["bash", "-c", f"... {x}"])` (a `list` literal, f-string payload).
    // When the call is the receiver of a method chain whose outer call is not
    // itself classified (`Popen([...]).wait()`), the chain's inner call is
    // the one that holds the array, so it takes over like in the gated-sink
    // chain rebinding above.
    if matches!(lang, "python" | "py")
        && labels.is_empty()
        && let Some(outer) = call_ast
        && let Some(inner) = literals::chain_receiver_calls(outer, lang)
            .into_iter()
            .find(|c| !extract_shell_array_payload_idents(*c, code).is_empty())
        && let Some(callee_text) = inner
            .child_by_field_name("function")
            .and_then(|f| call_fn_callee_text(f, lang, code))
    {
        call_ast = Some(inner);
        outer_callee = Some(text.clone());
        text = callee_text.chars().filter(|c| !c.is_whitespace()).collect();
        inner_callee_span = Some((inner.start_byte(), inner.end_byte()));
    }
    if matches!(
        lang,
        "javascript" | "js" | "typescript" | "ts" | "python" | "py"
    ) {
        if let Some(cn) = call_ast.or_else(|| scope.and_then(|s| find_call_node_deep(s, lang, 4))) {
            let shell_matches = extract_shell_array_payload_idents(cn, code);
            if !shell_matches.is_empty() {
                let shell_label = DataLabel::Sink(Cap::SHELL_ESCAPE);
                let already_has_shell_sink = labels.iter().any(|l| match l {
                    DataLabel::Sink(c) => c.contains(Cap::SHELL_ESCAPE),
                    _ => false,
                });
                if !already_has_shell_sink {
                    labels.push(shell_label);
                }

                let mut union_payload: Vec<usize> = sink_payload_args.clone().unwrap_or_default();
                for sm in shell_matches {
                    if !union_payload.contains(&sm.arg_position) {
                        union_payload.push(sm.arg_position);
                    }
                    gate_filters.push(GateFilter {
                        label_caps: Cap::SHELL_ESCAPE,
                        payload_args: vec![sm.arg_position],
                        destination_uses: Some(sm.payload_idents),
                        destination_fields: Vec::new(),
                    });
                }
                if !union_payload.is_empty() {
                    sink_payload_args = Some(union_payload);
                }
                // Legacy single-gate path: when this is the only gate filter,
                // populate the top-level destination_uses too so the SSA
                // fast-path stays consistent with the multi-gate behaviour.
                if gate_filters.len() == 1 {
                    destination_uses = gate_filters[0].destination_uses.clone();
                }
            }
        }
    }

    if matches!(lang, "javascript" | "typescript" | "tsx")
        && call_ast.is_some_and(|call| literals::js_html_entity_encoding(call, code))
        && !labels.contains(&DataLabel::Sanitizer(Cap::HTML_ESCAPE))
    {
        labels.push(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
    }

    // Pattern-based sanitizer synthesis: recognise a Rust
    // `param.replace(LIT, LIT)[.replace(LIT, LIT)]*` chain that provably strips
    // path-traversal or HTML metacharacters.  The CFG collapses the whole
    // chain into a single call node, so detection must inspect the AST of
    // that node directly.  Only fires when no Sanitizer label already
    // classifies this node, existing label rules win.
    if lang == "rust" && !labels.iter().any(|l| matches!(l, DataLabel::Sanitizer(_))) {
        if let Some(cn) = call_ast {
            if cn.fkind() == "call_expression" || cn.fkind() == "method_call_expression" {
                if let Some(caps) = detect_rust_replace_chain_sanitizer(cn, code) {
                    labels.push(DataLabel::Sanitizer(caps));
                }
            }
        }
    }

    // Rust `x.chars().filter(PRED).collect()` keeps only the characters
    // PRED admits: a sanitizer for the sink classes that set is safe for.
    if lang == "rust"
        && !labels.iter().any(|l| matches!(l, DataLabel::Sanitizer(_)))
        && let Some(caps) = call_ast.and_then(|cn| detect_rust_charset_filter_sanitizer(cn, code))
    {
        labels.push(DataLabel::Sanitizer(caps));
    }

    // Pattern-based sanitizer synthesis for Go's `strings.Replace` /
    // `strings.ReplaceAll`.  When the call's OLD literal contains a known
    // dangerous payload (shell metachars, path-traversal, HTML, SQL) and
    // the NEW literal does not reintroduce one, treat the call as a
    // Sanitizer over the matching caps.  Same precedence as the Rust
    // chain synthesis: explicit Sanitizer labels win, but otherwise the
    // synthesised label feeds the standard sanitizer pathway in the
    // taint engine.  Motivated by helpers like
    //   `func validate(s string) string { return strings.ReplaceAll(s, ";", "") }`
    // whose return is appended to a slice that later flows into
    // `exec.Command(slice[i])`.
    if lang == "go" && !labels.iter().any(|l| matches!(l, DataLabel::Sanitizer(_))) {
        if let Some(cn) = call_ast {
            if cn.fkind() == "call_expression" {
                if let Some(caps) = detect_go_replace_call_sanitizer(cn, code) {
                    labels.push(DataLabel::Sanitizer(caps));
                }
            }
        }
    }

    // Go `fmt.Fprint*` / `io.WriteString` into `os.Stderr` / `os.Stdout`
    // or into a formal declared as a byte writer that is not a response
    // (`out io.Writer`, `buf *bytes.Buffer`) is a log, stream or buffer
    // write, not response rendering, so the call is not an XSS sink for any
    // consumer (taint, `cfg-unguarded-sink`, `cfg-error-fallthrough`).  The
    // SSA writer gate sees locals through type facts, but a top-level body
    // is lowered without its formals, so a formal writer has no SSA value
    // there.
    if lang == "go"
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE)))
        && crate::ssa::type_facts::is_go_writer_sink_callee(&text)
        && call_ast.is_some_and(|cn| go_writer_arg_is_non_response(cn, code))
    {
        for label in labels.iter_mut() {
            if let DataLabel::Sink(c) = label {
                *c &= !Cap::HTML_ESCAPE;
            }
        }
        labels.retain(|l| !matches!(l, DataLabel::Sink(c) if c.is_empty()));
    }

    // Go `exec.Command("ping", "-c", "1", host)` and the other process
    // spawns exec their program directly, without a shell.  When the program
    // is a literal that cannot run commands through its arguments, the only
    // command position holds a constant, so the call is not a command sink.
    // Nor is a call that only looks like a spawn because a field, local or
    // parameter is named like the package (`var os runner;
    // os.StartProcess(q, nil)`, see `go_spawn_call_is_benign`).  The spawn
    // may be the receiver of the node's call (`exec.Command(..).Output()`).
    // Every other spawn in the statement must be benign too, since the label
    // covers them all (`a, b := exec.Command("ls", d), exec.Command(prog)`).
    if lang == "go"
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)))
        && let Some(root) = scope
        && let Some(cn) = call_ast.or_else(|| find_call_node_deep(root, lang, 4))
        && std::iter::once(cn)
            .chain(literals::chain_receiver_calls(cn, lang))
            .any(|c| crate::labels::go_spawn_call_is_benign(c, code))
        && crate::labels::go_spawn_calls_all(root, code, extra, |c| {
            crate::labels::go_spawn_call_is_benign(c, code)
        })
    {
        for label in labels.iter_mut() {
            if let DataLabel::Sink(c) = label {
                *c &= !Cap::SHELL_ESCAPE;
            }
        }
        labels.retain(|l| !matches!(l, DataLabel::Sink(c) if c.is_empty()));
        for f in gate_filters.iter_mut() {
            f.label_caps &= !Cap::SHELL_ESCAPE;
        }
        gate_filters.retain(|f| !f.label_caps.is_empty());
        if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) {
            sink_payload_args = None;
            destination_uses = None;
            gate_filters.clear();
        }
    }

    let rust_shell_sink = lang == "rust"
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)));
    let argv_use = if rust_shell_sink {
        scope.and_then(|n| crate::cfg::rust_spawn::spawn_argv_use(n, code, extra))
    } else {
        None
    };
    let argv_only_spawn = argv_use == Some(crate::cfg::rust_spawn::ArgvUse::CheckOptions);
    // Direct echo only writes its operands. A POSIX shell is safe here only
    // when all interpolated words are proven at the consuming template.
    if rust_shell_sink
        && (argv_use == Some(crate::cfg::rust_spawn::ArgvUse::OutputOnly)
            || scope.is_some_and(|n| crate::cfg::rust_shell_words::safe_shell_spawn(n, code)))
    {
        for label in labels.iter_mut() {
            if let DataLabel::Sink(c) = label {
                *c &= !Cap::SHELL_ESCAPE;
            }
        }
        labels.retain(|l| !matches!(l, DataLabel::Sink(c) if c.is_empty()));
        for filter in gate_filters.iter_mut() {
            filter.label_caps &= !Cap::SHELL_ESCAPE;
        }
        gate_filters.retain(|f| !f.label_caps.is_empty());
        if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) {
            sink_payload_args = None;
            destination_uses = None;
        }
    }

    // `let sql = format!("LIMIT {}", n)`, `let offset = (page - 1) * size`:
    // the node's value is composed of its uses and literals only.
    let rust_composes_uses =
        lang == "rust" && literals::rust_binding_composes_uses(ast, call_ast, code);
    // `.arg((n as u8 as char).to_string())`: a sink whose own expression
    // turns a declared number into other text.
    let rust_reshapes_scalars = lang == "rust"
        && labels.iter().any(|l| {
            matches!(l, DataLabel::Sink(c)
                if c.intersects(crate::ssa::type_facts::RUST_DECLARED_SCALAR_SAFE_CAPS))
        })
        && scope.is_some_and(|root| literals::rust_reshapes_scalars(root, code));

    if matches!(lang, "javascript" | "typescript" | "tsx")
        && text == "reply.send"
        && labels
            .iter()
            .any(|label| matches!(label, DataLabel::Sink(caps) if caps.contains(Cap::HTML_ESCAPE)))
        && call_ast.is_some_and(|call| fastify_send_uses_default_json(call, code))
    {
        labels.retain_mut(|label| match label {
            DataLabel::Sink(caps) => {
                *caps &= !Cap::HTML_ESCAPE;
                !caps.is_empty()
            }
            _ => true,
        });
    }

    // Express `res.sendFile(p, { root })` / `res.download(p, { root })`: the
    // `send` module resolves `p` under `root` and rejects any path that
    // climbs out of it, so the call is confined to the root directory and is
    // not a file-read sink for `p`.
    if matches!(lang, "javascript" | "typescript" | "tsx")
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::FILE_IO)))
        && (text.ends_with("res.sendFile")
            || text.ends_with("res.download")
            || text.ends_with("res.sendfile"))
        && let Some(cn) = call_ast
        && literals::object_arg_sets_property_without_spread(cn, 1, "root", code)
        && literals::extract_object_arg_property(cn, 1, "root", code).is_some_and(|v| {
            let t = v.trim_matches(|c| c == '"' || c == '\'' || c == '`');
            v.starts_with(['"', '\'', '`'])
                && v.len() >= 2
                && !t.is_empty()
                && !t.contains("${")
                && !t.trim_matches('/').trim_matches('.').is_empty()
        })
    {
        for label in labels.iter_mut() {
            if let DataLabel::Sink(c) = label {
                *c &= !Cap::FILE_IO;
            }
        }
        labels.retain(|l| !matches!(l, DataLabel::Sink(c) if c.is_empty()));
        if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) {
            sink_payload_args = None;
            destination_uses = None;
            gate_filters.clear();
        }
    }

    // React JSX text-content auto-escape sanitizer synthesis.  When the
    // assignment / wrapper / return AST contains a `{expr}` interpolation as
    // a direct child of a `jsx_element` or `jsx_fragment` (NOT inside a
    // `jsx_attribute`), React's renderer escapes HTML metacharacters in the
    // interpolated value.  Tag the wrapping node `Sanitizer(HTML_ESCAPE)` so
    // SSA-level Assign / Call processing clears `HTML_ESCAPE` from the
    // resulting JSX value's caps.  Strictly additive — Source / Sink labels
    // already attached are preserved.  Already-present `Sanitizer(HTML_ESCAPE)`
    // is left untouched to avoid duplicate entries.
    if matches!(lang, "javascript" | "typescript" | "tsx")
        && matches!(
            lookup_node(lang, ast),
            Kind::CallWrapper | Kind::Assignment | Kind::Return
        )
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::HTML_ESCAPE)))
        && jsx_text_content_interp_present(ast, lang)
    {
        labels.push(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
    }

    #[cfg(not(feature = "dynamic"))]
    // A Java builder filled only with literals and characters compared
    // unequal to every HTML metacharacter (a project's own `escape(text)`
    // loop) holds no input-controlled markup: its `toString()` clears
    // `HTML_ESCAPE`, the same as a library encoder.  Other caps stay.
    if lang == "java"
        && text.ends_with("toString")
        && let Some(cn) = call_ast
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::HTML_ESCAPE)))
        && java_escaper::to_string_is_html_encoded(cn, code)
    {
        labels.push(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
    }

    // Python call shapes the flat sink labels cannot tell apart from the
    // dangerous ones: `make_response(render_template(..))`, a JSON
    // `HttpResponse`, `yaml.load(f, Loader=yaml.SafeLoader)`.
    let flask_html_body_uses = if lang == "python"
        && inner_callee_span.is_none()
        && !extra.is_some_and(|rules| {
            rules.iter().any(|rule| {
                matches!(rule.label, DataLabel::Sink(caps) if caps.contains(Cap::HTML_ESCAPE))
            })
        }) {
        call_ast.and_then(|call| python_flask_html::make_response_tuple_body_uses(call, code))
    } else {
        None
    };
    if flask_html_body_uses.is_some() && !labels.contains(&DataLabel::Sink(Cap::HTML_ESCAPE)) {
        labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
    }
    if django_html_write_payload.is_some() {
        sink_payload_args = Some(vec![0]);
    }
    if lang == "python"
        && let Some(cn) = call_ast
        && let Some(san) =
            python_shapes::safe_shape_sanitizer(&text, cn, code, extra, labels.as_slice())
        && (flask_html_body_uses.is_none() || san != DataLabel::Sanitizer(Cap::HTML_ESCAPE))
    {
        labels.push(san);
    }

    if lang == "python" && python_flask_html::assignment_reads_constant_element(ast, code) {
        labels.push(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
    }

    if matches!(lang, "python" | "rust")
        && labels.iter().any(
            |label| matches!(label, DataLabel::Sink(caps) if caps.contains(Cap::OPEN_REDIRECT)),
        )
        && call_ast.is_some_and(|call| match lang {
            "rust" => rust_redirect_origin::checked_destination(call, code).is_some(),
            _ => python_redirect::forwards_checked_https_origin(call, code),
        })
    {
        for label in &mut labels {
            if let DataLabel::Sink(caps) = label {
                caps.remove(Cap::OPEN_REDIRECT);
            }
        }
        labels.retain(|label| !matches!(label, DataLabel::Sink(caps) if caps.is_empty()));
    }

    // Shape-based sanitizer synthesis for Ruby ActiveRecord query methods.
    // The static label table marks `where` / `order` / `pluck` / `group` /
    // `having` / `joins` as `Sink(SQL_QUERY)` because their string-interpolation
    // form (`Model.where("id = #{x}")`) is a real SQLi vector.  But the same
    // methods are intrinsically parameterised when arg 0 is a hash, symbol,
    // array, or non-interpolated string, Rails escapes the values.  Rather
    // than dropping the sink (which would lose the genuine TPs), synthesise
    // a same-node `Sanitizer(SQL_QUERY)` for the safe shapes; this clears
    // SQL taint at the call and reflexively dominates the sink, suppressing
    // both `taint-unsanitised-flow` and `cfg-unguarded-sink` for the safe
    // forms while leaving the dangerous ones to fire.
    //
    // Chained calls (`Model.where(...).preload(...).to_a`) collapse into a
    // single CFG node whose outer `call_ast` may be `to_a` (no args). The
    // shape inspection has to walk the receiver chain to reach the AR query
    // call itself, `ruby_chain_arg0_for_method` does that walk.
    if (lang == "ruby" || lang == "rb")
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY)))
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::SQL_QUERY)))
    {
        if scope.is_some_and(|s| ruby_statement_ar_queries_safe(s, code, extra)) {
            labels.push(DataLabel::Sanitizer(Cap::SQL_QUERY));
        }
    }

    #[cfg(feature = "dynamic")]
    // Ruby `system(prog, arg, ...)` / `exec(prog, arg, ...)` with two or more
    // command words and a fixed non-shell program is the argv form: Ruby
    // execs the program directly and never starts a shell, so metacharacters
    // in any word are inert.  The single-string form goes through `/bin/sh`,
    // and a dynamic or shell/interpreter program still runs tainted text as
    // code (see `kernel_exec_is_argv_form`).  The same-node
    // `Sanitizer` follows the AR-query precedent above.
    if (lang == "ruby" || lang == "rb")
        && matches!(text.as_str(), "system" | "exec")
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)))
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::SHELL_ESCAPE)))
        && call_ast.is_some_and(|cn| crate::labels::ruby::kernel_exec_is_argv_form(cn, code))
    {
        labels.push(DataLabel::Sanitizer(Cap::SHELL_ESCAPE));
    }

    #[cfg(not(feature = "dynamic"))]
    // Ruby `system(prog, arg, ...)` / `exec(prog, arg, ...)` with two or more
    // command words and a fixed non-shell program is the argv form: Ruby
    // execs the program directly and never starts a shell, so metacharacters
    // in any word are inert.  The single-string form goes through `/bin/sh`,
    // and a dynamic or shell/interpreter program still runs tainted text as
    // code (see `kernel_exec_is_argv_form`).  `spawn`, `IO.popen`, `Open3.*`
    // and the rest follow the same rules plus the array command form (see
    // `spawn_call_is_argv_form`).  The same-node `Sanitizer` follows the
    // AR-query precedent above.
    if (lang == "ruby" || lang == "rb")
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)))
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::SHELL_ESCAPE)))
        && call_ast.is_some_and(|cn| crate::labels::ruby::spawn_call_is_argv_form(&text, cn, code))
    {
        labels.push(DataLabel::Sanitizer(Cap::SHELL_ESCAPE));
    }

    // Shape-based sanitizer synthesis for Java JPA / JDBC parameterised
    // execute calls.  `executeUpdate` and `executeQuery` are labelled
    // `Sink(SQL_QUERY)` because the JDBC `Statement.executeUpdate(String)`
    // and `Statement.executeQuery(String)` overloads are real injection
    // sinks when given a concatenated SQL string.  But the same method
    // names on JPA `javax.persistence.Query` and JDBC `PreparedStatement`
    // are zero-arg, they execute SQL that was bound upstream by
    // `entityManager.createQuery(LITERAL)` / `connection.prepareStatement(LITERAL)`,
    // and any bind values went through `setParameter` / `setString`
    // (which the JDBC/JPA driver escapes).  Walk the receiver chain to
    // find the SQL-binding call and verify its arg 0 is a string literal;
    // if so, synthesise a same-node `Sanitizer(SQL_QUERY)` which
    // reflexively dominates the sink, suppressing both
    // `cfg-unguarded-sink` and `taint-unsanitised-flow` for the safe
    // chain shape while leaving `Statement.executeUpdate(concat)` and
    // `createQuery(concat)` to fire as real findings.
    if lang == "java"
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY)))
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::SQL_QUERY)))
    {
        let leaf = text.rsplit('.').next().unwrap_or(&text);
        if matches!(leaf, "executeUpdate" | "executeQuery") {
            // Outer call must be zero-arg (the prepared/parameterised
            // execute shape).  The N-arg overload `Statement.executeUpdate(SQL)`
            // is a real sink and must continue to fire.
            let outer_zero_arg = call_ast
                .and_then(|cn| cn.child_by_field_name("arguments"))
                .map(|args| {
                    let mut c = args.walk();
                    args.named_children(&mut c).count() == 0
                })
                .unwrap_or(false);
            if outer_zero_arg {
                // Walk the receiver chain to find a SQL-binding call
                // (`createQuery` / `createNativeQuery` / `prepareStatement`)
                // and require its arg 0 to be a string literal.  Anything
                // else (binary concat, identifier, method call) leaves
                // the sink in place, we cannot prove the SQL is
                // parameterised, so the structural finding stands.
                const JPA_BIND_METHODS: &[&str] = &[
                    "createQuery",
                    "createNativeQuery",
                    "createNamedQuery",
                    "prepareStatement",
                    "prepareCall",
                ];
                if let Some(call_node) = call_ast
                    && let Some(arg0_kind) =
                        java_chain_arg0_kind_for_method(call_node, JPA_BIND_METHODS, code)
                    && arg0_kind == "string_literal"
                {
                    labels.push(DataLabel::Sanitizer(Cap::SQL_QUERY));
                }
            }
        }
    }

    // Shape-based sanitizer synthesis for JS/TS ORM-accessor chains.
    // The static label table marks `db.query` / `connection.query` /
    // `pool.query` / `client.query` / `db.execute` as `Sink(SQL_QUERY)`
    // because the bare `connection.query("SELECT ..." + name)` form is a
    // real SQLi sink.  But the same `db.query` method on Strapi-style ORMs
    // takes a model UID literal and returns a chainable model accessor:
    // `strapi.db.query('admin::api-token').findOne({ where: whereParams })`.
    // The trailing `.findOne({...})` / `.findMany({...})` / `.create(...)`
    // calls are intrinsically parameterised, the actual SQL is generated
    // by the ORM, and the per-call values arrive through field-keyed object
    // literals that the ORM driver escapes.
    //
    // Recognition rule: when the CFG node's classified text reaches a sink
    // with `SQL_QUERY` cap, walk the receiver chain looking for an inner
    // `*.query(...)` / `*.execute(...)` whose result has at least one chained
    // method call appended whose name is in the ORM-accessor whitelist AND
    // whose arg 0 is a model-UID *reference* (string literal, const / variable
    // identifier, or member access — see `js_orm_query_arg0_is_uid_ref`).  The
    // trailing ORM method (`findMany` / `findOne` / …) is the discriminator: a
    // raw driver's `query(sql)` returns a Promise that cannot chain those
    // methods, so the chain shape only arises on ORM query builders.  If both
    // hold, synthesise a same-node `Sanitizer(SQL_QUERY)` mirroring the Java
    // JPA fix.  Because `dominates()` is reflexive, the same-node sanitizer
    // also suppresses the parallel structural `cfg-unguarded-sink` finding.
    // Bare `connection.query("SELECT ...")` (no chained ORM method) and
    // `db.query(`UPDATE ... ${name}`)` (interpolated arg 0) leave the sink in
    // place, both are genuine SQLi shapes.
    if (lang == "javascript"
        || lang == "js"
        || lang == "typescript"
        || lang == "ts"
        || lang == "tsx")
        && labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY)))
        && !labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::SQL_QUERY)))
    {
        const QUERY_TARGETS: &[&str] = &["query", "execute"];
        // ORM-accessor methods that take object-literal args and return
        // promises of rows / row counts.  Promise methods (`then`, `catch`,
        // `finally`) deliberately excluded, they don't prove ORM shape.
        const ORM_CHAIN_METHODS: &[&str] = &[
            "findOne",
            "findMany",
            "findFirst",
            "findUnique",
            "findById",
            "find",
            "create",
            "createMany",
            "update",
            "updateMany",
            "upsert",
            "delete",
            "deleteMany",
            "count",
            "aggregate",
            "distinct",
            "save",
            // Strapi Query Engine relation loader: `db.query(uid).load(entity,
            // populate)` returns the populated relation, parameterised like the
            // other accessors.
            "load",
        ];
        // Fall back to a deeper walk (up to 4 levels) for await/return-
        // wrapped calls (e.g. `const x = await db.query(...).findOne(...)` ,
        // call sits at depth 3 inside lexical_declaration > variable_declarator
        // > await_expression > call_expression).
        // Locate the ORM-accessor call `<recv>.query(UID).<orm_method>(...)`
        // robustly.  Real strapi code wraps the chain in forms that defeat the
        // shallow `call_ast` / fixed-depth `find_call_node_deep` lookup:
        //   * `const x = (await db.query(uid).findMany(...))` — the
        //     `(await ...)` wrapper pushes the call past the depth budget, so
        //     both lookups return `None`.
        //   * `return (await db.query(uid).count(...)) > 0` — a binary wrapper.
        //   * `Promise.all([ db.query(model).findOne(...) ])` — `find_call_node`
        //     returns the *outer* `Promise.all` call, whose spine has no
        //     `.query`, so the ORM chain is invisible.
        // A bounded subtree DFS for the specific call whose receiver spine holds
        // an inner `query`/`execute` (via `js_chain_outer_method_for_inner`)
        // finds the right node regardless of wrapping; fall back to the prior
        // lookups only if the DFS finds nothing.
        let mut orm_dfs_budget: u32 = 96;
        let chain_call = scope
            .and_then(|s| find_orm_query_chain_call(s, QUERY_TARGETS, code, &mut orm_dfs_budget))
            .or(call_ast)
            .or_else(|| scope.and_then(|s| find_call_node_deep(s, lang, 4)));
        if let Some(call_node) = chain_call {
            // Outer method must be in the ORM whitelist *and* the chain must
            // have a deeper inner call to a `query`/`execute` whose arg 0 is
            // a model-UID reference.  Both checks gate the synthesis.
            let outer_method = js_chain_outer_method_for_inner(call_node, QUERY_TARGETS, code);
            let outer_is_orm = outer_method
                .as_deref()
                .is_some_and(|m| ORM_CHAIN_METHODS.contains(&m));
            if outer_is_orm
                && let Some((arg0_kind, has_interp)) =
                    js_chain_arg0_kind_for_method(call_node, QUERY_TARGETS, code)
                && !has_interp
                && js_orm_query_arg0_is_uid_ref(arg0_kind.as_str())
            {
                labels.push(DataLabel::Sanitizer(Cap::SQL_QUERY));
            }
        }
    }

    let span = (ast.start_byte(), ast.end_byte());

    /* ── 3.  GRAPH INSERTION + DEBUG ──────────────────────────────────── */

    let (defines, mut uses, extra_defines, array_pattern_indices, rhs_array_elements) =
        def_use(ast, lang, code, extra);
    // `echo isset($a) ? $b : ''`: the `isset` test is not output, so its
    // operands are not uses of the echo.
    if php_test_in_output && let Some(construct) = php_output_construct(ast, code) {
        uses.clear();
        php_output_value_uses(construct.operand, code, &mut uses);
    }
    // `return p.has('debug') ? 'on' : 'off'` returns one of the literals.
    // The condition only picks which, as in the split ternary assignment,
    // so its reads are not the returned value.
    if kind == StmtKind::Return
        && crate::cfg::file::ternary_split_lang(lang)
        && returns_literal_choice(ast, code)
    {
        uses.clear();
        labels.retain(|l| !matches!(l, DataLabel::Source(_)));
    }
    let rhs_object_literal = match defines.as_deref() {
        Some(name) if extra_defines.is_empty() => collect_rhs_object_literal(ast, lang, code, name),
        _ => None,
    };

    // `x += y` / `x ||= y`: the right-hand side is an operand, not the
    // value of the target, so facts derived from the RHS alone (literal
    // text, template prefix, member-field type, `.length` Int) do not
    // describe the result.
    let rmw = rmw_statement(ast, lang);

    // `$n = (int) $_GET['n']`: the stored value is a number, so a source read
    // on the right-hand side does not label the node as a source.
    let yields_number = lang == "php" && rmw.is_none() && php_assigns_number(ast, code);
    if yields_number {
        labels.retain(|l| !matches!(l, DataLabel::Source(_)));
    }

    let java_list_literal = if lang == "java"
        && labels.is_empty()
        && defines.is_some()
        && extra_defines.is_empty()
        && rmw.is_none()
    {
        java_literal_lists::assignment_reads_literal(ast, code)
    } else {
        None
    };
    // Preserve literal text for constant assignments and returns. The SSA
    // constant operation also exposes the literal to collection analysis.
    let const_text = if let Some(literal) = java_list_literal {
        // This definition observes one literal slot. The list and all its
        // writes retain their existing data flow.
        uses.clear();
        Some(literal.to_owned())
    } else if rmw.is_some() {
        None
    } else if (defines.is_some() && uses.is_empty())
        || (kind == StmtKind::Return && uses.is_empty())
    {
        extract_literal_rhs(ast, lang, code)
    } else {
        None
    };

    let const_collection = rmw.is_none()
        && defines.is_some()
        && uses.is_empty()
        && literal_scalar_collection_rhs(ast, lang, code);

    // C / C++ `if (!realpath(dir, out))`: an unlabelled call in a branch or
    // loop condition still writes its output arguments.  Keep it as the
    // node's callee when it has an arg-to-arg propagation rule so the buffer
    // it fills carries the input's taint, as the same call in statement
    // position does.
    let mut header_call_propagates = false;
    if labels.is_empty()
        && header.is_some()
        && matches!(lang, "c" | "cpp")
        && let Some(cn) = call_ast
        && let Some((ident, ident_span)) = call_ident_at_or_under(cn, lang, code)
        && crate::labels::arg_propagation(lang, &ident).is_some()
    {
        text = ident;
        inner_text_span = Some(ident_span);
        header_call_propagates = true;
    }

    // A receiver-qualified File.exists() in a condition or return receives
    // its sink label after SSA resolves the receiver type.
    let java_exists_call =
        lang == "java" && call_ast.is_some_and(|call| java_is_exists_call(call, code));
    let pathlib_operand = call_ast.filter(|_| lang == "python").and_then(|call| {
        let receiver = python_pathlib::sink_receiver(call, code)?;
        Some((receiver, python_positional_arity(call).unwrap_or(0)))
    });
    if pathlib_operand.is_some() {
        // The receiver-only sink is emitted after SSA computes its taint.
        // A flat FILE_IO label would also treat ordinary method args as paths.
        labels.retain_mut(|label| match label {
            DataLabel::Sink(caps) => {
                *caps &= !crate::labels::Cap::FILE_IO;
                !caps.is_empty()
            }
            _ => true,
        });
    }
    let ldap_value = (lang == "python")
        .then(|| python_shapes::ldap_value_shape(ast, code))
        .flatten();
    let ldap_keyword_operand = match ldap_value {
        Some(PythonValue::LdapSearch(_)) => call_ast.and_then(|call| {
            let (_, value) = python_shapes::ldap_filter_keyword(call, code)?;
            Some((value, python_positional_arity(call).unwrap_or(0)))
        }),
        _ => None,
    };
    let python_config_access = if lang == "python" {
        call_ast
            .and_then(|call| python_configparser::access(ast, call, code))
            .map(Box::new)
    } else {
        None
    };
    let python_imported_method = if lang == "python" && inner_callee_span.is_none() {
        call_ast
            .and_then(|call| python_request::imported_method(call, code))
            .map(Box::new)
    } else {
        None
    };
    let mut callee = (java_list_literal.is_none()
        && (kind == StmtKind::Call
            || !labels.is_empty()
            || header_call_propagates
            || java_exists_call
            || pathlib_operand.is_some()
            || python_imported_method.is_some()
            || python_config_access.is_some()))
    .then(|| text.clone());
    // C / C++ `cmp(a, b)` where `cmp` is a function-pointer variable or
    // parameter of the enclosing function.  The name stands for whatever the
    // pointer holds, so it must not resolve to an unrelated function that
    // happens to share the name in this or another file.
    if labels.is_empty()
        && matches!(lang, "c" | "cpp")
        && let Some(c) = callee.as_deref()
        && let Some(cn) = call_ast
        && helpers::c_callee_is_local_pointer(cn, c, code)
    {
        callee = Some(format!("(*{c})"));
    }
    // A Go call the label rules know only through an import alias
    // (`nethttp.Redirect` with `nethttp "net/http"`) takes the package's
    // default name as its callee, so checks that read the callee later (the
    // same-request redirect, resource pairs) see it as the plain call.
    if lang == "go"
        && !labels.is_empty()
        && let Some(c) = callee.as_deref()
        && let [plain] = crate::labels::go_import_qualified(c).as_slice()
    {
        callee = Some(plain.clone());
    }

    // Call nesting for statement-level nodes that lower to an SSA `Call`.
    // The anchor is the call `text` was taken from: the classified inner
    // call, the first call of a wrapper statement, or the node's own call.
    // It must still name that call (a member-source rewrite of `text` or a
    // label taken from the assignment target leaves no anchor).
    let mut nested_calls = if callee.is_some()
        && matches!(
            lookup_node(lang, ast),
            Kind::CallWrapper
                | Kind::Assignment
                | Kind::Return
                | Kind::Throw
                | Kind::CallFn
                | Kind::CallMethod
        ) {
        let anchor_span = inner_callee_span.or(inner_text_span).or_else(|| {
            if matches!(lookup_node(lang, ast), Kind::CallFn | Kind::CallMethod) {
                Some((ast.start_byte(), ast.end_byte()))
            } else {
                call_ast.map(|c| (c.start_byte(), c.end_byte()))
            }
        });
        let anchor = if labelled_by_assign_target {
            None
        } else {
            anchor_span.map(|s| (s, text.as_str()))
        };
        nested_calls::build_nested_call_tree(
            ast,
            lang,
            code,
            anchor,
            xpath_keyword_arg
                .or(pathlib_operand)
                .or(ldap_keyword_operand),
            extra,
        )
    } else {
        None
    };
    // A C declaration can bury sibling calls below the shallow call lookup.
    // Use the exact call already chosen for the SSA op so its fixed slots
    // cannot absorb identifiers from another operand of the expression.
    if call_ast.is_none()
        && kind == StmtKind::Call
        && matches!(lang, "c" | "cpp")
        && let Some(tree) = nested_calls.as_deref()
        && let Some(anchor) = tree.anchor
        && tree
            .calls
            .iter()
            .filter(|c| c.parent.is_none())
            .nth(1)
            .is_some()
    {
        let (start, end) = tree.calls[usize::from(anchor)].span;
        call_ast = ast
            .descendant_for_byte_range(start, end)
            .filter(|c| c.byte_range() == (start..end) && c.fkind() == "call_expression");
    }
    // Carry verified sink labels onto the anchor for per-argument analysis.
    if (express_end_html_sink
        || java_response_format_sink
        || java_batch_sink
        || sqlite_prepare_sink.is_some()
        || django_html_write_payload.is_some()
        || java_xpath_call.is_some()
        || xpath_gate_labelled
        || pathlib_operand.is_some()
        || go_template_inputs.is_some())
        && let Some(tree) = nested_calls.as_mut()
        && let Some(anchor) = tree.anchor
    {
        let call = &mut tree.calls[usize::from(anchor)];
        call.label_sink = true;
        call.labelled = true;
    }
    if let Some(spans) = go_template_inputs.as_deref()
        && let Some(tree) = nested_calls.as_mut()
    {
        tree.sink_inputs = spans.to_vec();
    }

    let ConditionFacts {
        text: condition_text,
        vars: condition_vars,
        negated: condition_negated,
        html_token_guard,
        arithmetic: cond_arith,
        null_check,
        #[cfg(not(feature = "dynamic"))]
            tested_vars: condition_tested_vars,
        #[cfg(not(feature = "dynamic"))]
        ptr_equality,
    } = condition_facts(ast, lang, code);

    // Detect parameterized SQL queries: arg 0 is a string literal with
    // placeholder patterns ($1, ?, %s, :name) and >= 2 args present.
    // Uses a deeper recursive search than `call_ast` (which only goes 2
    // levels) to handle await-wrapped calls inside declarations.
    let param_query_call = if labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SQL_QUERY)))
    {
        call_ast.or_else(|| scope.and_then(|s| find_call_node_deep(s, lang, 5)))
    } else {
        None
    };
    let mut param_query_call = param_query_call;
    let mut param_query_shape = param_query_call
        .map(|cn| parameterized_query_shape(cn, code))
        .unwrap_or(ParamQueryShape::NotParameterized);
    // A SQL sink in the middle of a call chain (`scope.where("a = ?", x).
    // order(:id)`): the node's outer call is the chain's last call, but the
    // sink is the inner call that supplied the callee.  Read the query shape
    // off that call.
    if param_query_shape == ParamQueryShape::NotParameterized
        && param_query_call.is_some()
        && let Some((s, e)) = inner_callee_span
        && let Some(mut inner) = ast.descendant_for_byte_range(s, e)
    {
        while (inner.start_byte(), inner.end_byte()) != (s, e) {
            match inner.parent() {
                Some(p) => inner = p,
                None => break,
            }
        }
        if (inner.start_byte(), inner.end_byte()) == (s, e) {
            let shape = parameterized_query_shape(inner, code);
            if shape != ParamQueryShape::NotParameterized {
                param_query_shape = shape;
                param_query_call = Some(inner);
            }
        }
    }
    let parameterized_query = param_query_shape == ParamQueryShape::ConstantQuery;
    let parameterized_query_interpolated = param_query_shape == ParamQueryShape::InterpolatedQuery;

    // An interpolated query with a params argument
    // (`cur.execute(f"... ORDER BY {sort} LIMIT ?", (n,))`) keeps its sink,
    // but only the query text is the payload.  The bound values are
    // parameters, the same way a gated `cursor.execute` / `pool.query` only
    // checks arg 0.  Do not override a gate that already chose its positions.
    let narrowed_query_call = if parameterized_query_interpolated
        && sink_payload_args.is_none()
        && gate_filters.is_empty()
    {
        sink_payload_args = Some(vec![0]);
        param_query_call
    } else {
        None
    };

    #[cfg(feature = "dynamic")]
    // Extract per-argument identifiers for Call nodes.
    // Also extract for gated-sink nodes so payload-arg filtering works.
    // A C / C++ branch or loop header whose condition calls something
    // (`if (!realpath(a, b))`, `while ((n = read(fd, buf, len)) > 0)`) needs
    // the per-argument groups too, so output-argument positions resolve.
    let c_header_call = header.is_some() && callee.is_some() && matches!(lang, "c" | "cpp");

    #[cfg(not(feature = "dynamic"))]
    // Extract per-argument identifiers for Call nodes.
    // Also extract for gated-sink nodes so payload-arg filtering works.
    // A C / C++ branch or loop header whose condition calls something
    // (`if (!realpath(a, b))`, `while ((n = read(fd, buf, len)) > 0)`) needs
    // the per-argument groups too, so output-argument positions resolve.  So
    // does one operand of a short-circuit condition, which
    // `push_condition_node` lowers as an `If` node over the operand alone
    // (`while (!stop && archive_read_next_header(a, &entry) == ARCHIVE_OK)`).
    let c_header_call = (header.is_some() || kind == StmtKind::If)
        && callee.is_some()
        && matches!(lang, "c" | "cpp");

    let python_value = if lang == "python" {
        if let Some((_, position)) = pathlib_operand {
            Some(PythonValue::PathlibSink(position))
        } else if python_literal_collections::assignment_reads_constant_key(ast, code) {
            Some(PythonValue::ConstantDictRead)
        } else {
            ldap_value
        }
    } else {
        None
    };
    let mut arg_uses = if php_test_in_output {
        // The `isset` call is not the callee, so its arguments are not the
        // echo's arguments.
        Vec::new()
    } else if kind == StmtKind::Call
        || sink_payload_args.is_some()
        || c_header_call
        || python_config_access.is_some()
        || python_imported_method.is_some()
        || flask_html_body_uses.is_some()
        || pathlib_operand.is_some()
        || ldap_keyword_operand.is_some()
    {
        call_ast
            .or(narrowed_query_call)
            .map(|cn| extract_arg_uses(cn, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if arg_uses.is_empty()
        && let Some(value) = django_html_write_payload
    {
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(value, code, &mut idents, &mut paths);
        paths.extend(idents);
        arg_uses.push(paths);
    }
    // The argument keeps its own group even if the same identifier
    // appears in another role, as in `select(value, path=value)`.
    if let Some((value, _)) = xpath_keyword_arg
        .or(pathlib_operand)
        .or(ldap_keyword_operand)
    {
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(value, code, &mut idents, &mut paths);
        paths.extend(idents);
        arg_uses.push(paths);
    }
    if lang == "rust"
        && let Some(call) = call_ast.filter(|c| rust_fs::is_path_sink(*c))
        && let Some(path_uses) = arg_uses.first_mut()
    {
        if let Some(values) = rust_fs::path_value_uses(call, code) {
            *path_uses = values;
        }
        if let Some(read) = rust_fs::inline_path_read(call, code) {
            let binding = format!("__nyx_fs_path_{}", read.start_byte());
            path_uses.push(binding.clone());
            uses.push(binding);
        }
    }
    // String-literal values at each positional argument, parallel to
    // `arg_uses`.  Populated whenever there is a call AST so downstream
    // passes (static-map, symex, sink suppression) can consume literals
    // without re-accessing source bytes.
    let arg_string_literals = call_ast
        .map(|cn| extract_arg_string_literals(cn, code))
        .unwrap_or_default();
    // Constant head of each argument built from a literal prefix, for sinks
    // and URL builders whose URL is not the first argument.  Only SSRF /
    // open-redirect reasoning reads it, and only the call-site languages the
    // prefix extractor covers produce one.
    let arg_string_prefixes = if matches!(
        lang,
        "javascript" | "typescript" | "java" | "go" | "php" | "ruby" | "python" | "rust"
    ) {
        call_ast
            .map(|cn| extract_arg_string_prefixes(cn, lang, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    #[cfg(not(feature = "dynamic"))]
    let arg_const_names = if lang == "php" {
        call_ast
            .map(|cn| extract_php_arg_const_names(cn, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let arg_bare_names = call_ast.map(extract_arg_bare_name_mask).unwrap_or(0);
    let (arg_projection_mask, out_param_names) = if matches!(lang, "c" | "cpp") {
        call_ast
            .map(|c| literals::extract_c_arg_shapes(c, code))
            .unwrap_or_default()
    } else {
        (0, Vec::new())
    };
    let unevaluated_names = if matches!(lang, "c" | "cpp") {
        call_ast
            .map(|c| literals::extract_c_unevaluated_names(c, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let arg_raw_string_mask = if lang == "go" {
        call_ast.map(extract_arg_raw_string_mask).unwrap_or(0)
    } else {
        0
    };
    #[cfg(not(feature = "dynamic"))]
    let php_filter_args = if lang == "php" {
        call_ast
            .map(|cn| php_filter_arg_codes(cn, code))
            .unwrap_or(0)
    } else {
        0
    };

    #[cfg(not(feature = "dynamic"))]
    let arg_zero_literal_mask = if matches!(lang, "c" | "cpp") {
        call_ast
            .map(|cn| literals::extract_arg_zero_literal_mask(cn, code))
            .unwrap_or(0)
    } else {
        0
    };

    let cond_call = if cond_call_text && kind == StmtKind::If {
        call_ast
            .filter(|cn| scope.is_none_or(|root| runs_unconditionally(root, *cn)))
            .map(|cn| {
                Box::new(CondCall {
                    callee: text.clone(),
                    arg_uses: extract_arg_uses(cn, code),
                })
            })
    } else {
        None
    };

    // Extract keyword / named arguments for Call and gated-sink nodes.
    // Languages whose grammar doesn't produce `keyword_argument` / `named_argument`
    // children return an empty Vec, so this costs nothing for C/Java/Go/etc.
    let kwargs = if kind == StmtKind::Call || sink_payload_args.is_some() {
        call_ast
            .map(|cn| extract_kwargs(cn, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    let kw_arg_positions = if lang == "ruby" && kind == StmtKind::Call {
        call_ast
            .map(|cn| literals::extract_ruby_kw_arg_positions(cn, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };

    // Check whether all arguments are syntactic literals (for taint sink suppression).
    // A Go template sink has a non-literal input somewhere in the statement,
    // not necessarily in the outer call.
    let all_args_literal = if kind == StmtKind::Call
        && !rust_call_rebound
        && pathlib_operand.is_none()
        && go_template_inputs.is_none()
    {
        call_ast
            .map(|cn| has_only_literal_args(cn, code))
            .unwrap_or(false)
    } else {
        false
    };

    // Extract per-argument inner call callees for interprocedural sanitizer resolution.
    // Also extracted for non-Call kinds (e.g. Assign whose RHS is a call like
    // `errs = append(errs, f.Close())`) so the inner-call-release-in-arg branch
    // in src/state/transfer.rs sees the closing call.
    let mut arg_callees = call_ast
        .map(|cn| extract_arg_callees(cn, lang, code))
        .unwrap_or_default();

    // For assignment sinks (including CallWrapper-wrapped assignments like
    // `element.innerHTML = clean(name)`), also extract the RHS callee.
    // This runs regardless of kind because a CallWrapper node may have
    // kind=Call (for the contained getElementById call) yet the actual
    // sink is the assignment to innerHTML.
    if !labels.is_empty() {
        let assign_node = if matches!(lookup_node(lang, ast), Kind::Assignment) {
            Some(ast)
        } else if matches!(lookup_node(lang, ast), Kind::CallWrapper) {
            let mut cursor = ast.walk();
            ast.children(&mut cursor)
                .find(|c| matches!(lookup_node(lang, c), Kind::Assignment))
        } else {
            None
        };
        if let Some(asgn) = assign_node
            && let Some(rhs) = asgn.child_by_field_name("right")
            && let Some(callee_name) = call_ident_of(rhs, lang, code)
        {
            arg_callees.push(Some(callee_name));
        }
    }

    // For method-style calls, extract the receiver identifier as a separate
    // channel on `CallMeta.receiver`.  The receiver is **not** prepended to
    // `arg_uses`: `arg_uses` contains positional-argument identifiers only,
    // and the receiver is carried as its own typed channel end-to-end
    // (SSA `SsaOp::Call.receiver`, summary `receiver_to_return`/`receiver_to_sink`).
    //
    // Two cases:
    // 1. Kind::CallMethod, native method call AST (Java method_invocation,
    //    Rust method_call_expression, Ruby call, PHP member_call_expression).
    //    Receiver is exposed via "object"/"receiver"/"scope" field on the call.
    // 2. Kind::CallFn whose function child is a member_expression (JS/TS) or
    //    attribute (Python).  These grammars model `obj.method(x)` as a plain
    //    call_expression/call with a dotted-name function child.  Without this
    //    branch the structured `receiver` stays `None` and type-qualified
    //    resolution loses its anchor.
    let receiver = if let Some(cn) = call_ast {
        match lookup_node(lang, cn) {
            Kind::CallMethod => {
                let recv_node = cn
                    .child_by_field_name("object")
                    .or_else(|| cn.child_by_field_name("receiver"))
                    .or_else(|| cn.child_by_field_name("scope"))
                    // Rust `method_call_expression` names the receiver "value".
                    .or_else(|| cn.child_by_field_name("value"));
                if let Some(rn) = recv_node
                    && matches!(rn.fkind(), "identifier" | "variable_name")
                    && let Some(recv_text) = text_of(rn, code)
                {
                    Some(recv_text)
                } else if let Some(rn) = recv_node {
                    // Complex receiver (chain / field access / nested call).
                    // Drill through member/field/call nodes to the leftmost
                    // plain identifier so var_stacks lookup resolves the SSA
                    // value, which is what type-qualified resolution
                    // anchors on.  Falls back to `root_receiver_text` (which
                    // returns raw text like "conn.execute") only if drilling
                    // fails, preserving prior behavior for types we can't
                    // structurally reduce.
                    root_member_receiver(rn, code).or_else(|| root_receiver_text(cn, lang, code))
                } else {
                    None
                }
            }
            Kind::CallFn => {
                // JS/TS `obj.method(x)`: call_expression.function = member_expression.
                // Python `obj.method(x)`: call.function = attribute.
                // Rust `obj.method(x)`: call_expression.function = field_expression
                //    (field on `value`, not `object`, value can be another call
                //    for chained forms like `Connection::open(p).unwrap().execute(...)`).
                // Go `obj.method(x)`: call_expression.function = selector_expression
                //    (operand=receiver, field=method name).  Without this branch,
                //    `userDb.Raw(sql)` where `userDb` was bound from `gorm.Open(...)`
                //    loses its receiver channel, so type-qualified resolution can't
                //    rewrite `userDb.Raw` → `GormDb.Raw`.
                // Pull the receiver from the object/attribute-owner field.
                let func_child = cn.child_by_field_name("function");
                let recv_node = match func_child {
                    Some(fc) if fc.fkind() == "member_expression" || fc.fkind() == "attribute" => {
                        fc.child_by_field_name("object")
                    }
                    Some(fc) if fc.fkind() == "field_expression" => fc.child_by_field_name("value"),
                    Some(fc) if fc.fkind() == "selector_expression" => {
                        fc.child_by_field_name("operand")
                    }
                    _ => None,
                };
                if let Some(rn) = recv_node {
                    if matches!(rn.fkind(), "identifier" | "variable_name" | "this" | "self") {
                        text_of(rn, code)
                    } else {
                        // Complex receiver (nested attribute, chained call, subscript).
                        // Drill to the leftmost plain identifier; when the chain is
                        // purely member_expression/attribute nodes, we want the base
                        // identifier (e.g. `request` for `request.args.get`).
                        root_member_receiver(rn, code)
                            .or_else(|| root_receiver_text(rn, lang, code))
                    }
                } else {
                    None
                }
            }
            _ => None,
        }
    } else {
        None
    };

    // Extract cast/type-assertion target type from AST node.
    let cast_target_type = match ast.fkind() {
        // Java: (Type) expr
        "cast_expression" => ast
            .child_by_field_name("type")
            .filter(|n| matches!(n.fkind(), "type_identifier" | "scoped_type_identifier"))
            .and_then(|n| text_of(n, code)),
        // TypeScript: expr as Type
        "as_expression" => ast
            .child_by_field_name("type")
            .filter(|n| matches!(n.fkind(), "type_identifier" | "predefined_type"))
            .and_then(|n| text_of(n, code)),
        // TypeScript: <Type>expr (angle-bracket syntax)
        "type_assertion" => ast
            .child(0)
            .filter(|n| matches!(n.fkind(), "type_identifier" | "predefined_type"))
            .and_then(|n| text_of(n, code)),
        // Go: expr.(Type)
        "type_assertion_expression" => ast
            .child_by_field_name("type")
            .filter(|n| matches!(n.fkind(), "type_identifier" | "qualified_type"))
            .and_then(|n| text_of(n, code)),
        _ => None,
    };

    // RAII-managed resource detection: tag acquire nodes whose resources
    // are automatically cleaned up by language semantics (ownership/drop,
    // smart pointers).  Follows the same pattern as `managed_resource` for
    // Python `with` and Java try-with-resources.
    let is_raii_managed = is_raii_factory(lang, &text);

    #[cfg(feature = "dynamic")]
    // Ruby block form auto-close: `File.open(path) { |f| f.read }` ,
    // the block parameter receives the resource and Ruby guarantees close
    // at block exit.  If assigned (`f = File.open(p) { ... }`), the
    // variable holds the block's return value, not an open resource.
    let is_ruby_block_managed = lang == "ruby"
        && call_ast.is_some_and(|cn| {
            let mut c = cn.walk();
            cn.children(&mut c)
                .any(|ch| ch.fkind() == "do_block" || ch.fkind() == "block")
        });

    #[cfg(not(feature = "dynamic"))]
    // Ruby block form auto-close: `File.open(path) { |f| f.read }` ,
    // the block parameter receives the resource and Ruby guarantees close
    // at block exit.  If assigned (`f = File.open(p) { ... }`), the
    // variable holds the block's return value, not an open resource.
    // The same holds when the block-form call sits inside another call's
    // arguments (`assert_equal t, file.open { |f| type_of(f) }`) and supplied
    // the callee: that inner call is the one that carries the block.
    let is_ruby_block_managed = lang == "ruby" && {
        let has_block = |cn: Node| {
            let mut c = cn.walk();
            cn.children(&mut c)
                .any(|ch| ch.fkind() == "do_block" || ch.fkind() == "block")
        };
        call_ast.is_some_and(has_block)
            || inner_callee_span.is_some_and(|(s, e)| {
                ast.descendant_for_byte_range(s, e).is_some_and(|mut n| {
                    while (n.start_byte(), n.end_byte()) != (s, e) {
                        match n.parent() {
                            Some(p) => n = p,
                            None => return false,
                        }
                    }
                    n.fkind() == "call"
                        && has_block(n)
                        && !ruby_other_call_outside(scope.unwrap_or(ast), n)
                })
            })
    };

    // The URL-bearing argument is the sink's lowest payload position
    // (`http.NewRequest(method, url, body)` pins arg 1), else the first.
    let url_arg = sink_payload_args
        .as_deref()
        .and_then(|p| p.iter().copied().filter(|&i| i != usize::MAX).min())
        .unwrap_or(0);
    // A read-modify-write keeps the target's own prefix (`url += "/x"`), so
    // only a call argument's prefix is recorded for it.
    let own_scope = if rmw.is_some() { None } else { scope };
    // The operands are found once per side and read for both the literal
    // prefix and, failing that, the leading module-constant identifier.  The
    // call side is only needed when the statement side has no prefix.
    let scope_ops = own_scope
        .map(|s| url_operand_nodes(s, lang, url_arg))
        .unwrap_or_default();
    let scope_prefix = template_prefix_of(&scope_ops, lang, code);
    let call_ops = match (&scope_prefix, call_ast) {
        (None, Some(cn)) => url_operand_nodes(cn, lang, url_arg),
        _ => SmallVec::new(),
    };
    let string_prefix = scope_prefix.or_else(|| template_prefix_of(&call_ops, lang, code));
    let string_concat_tail = rmw.is_none()
        && go_concat_operand
            .as_ref()
            .zip(string_prefix.as_deref())
            .is_some_and(|((lit, _), prefix)| lit == prefix);
    let url_sink = labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(Cap::SSRF | Cap::OPEN_REDIRECT)));
    let string_prefix_ident = if string_prefix.is_none() {
        lead_ident_of(&scope_ops, lang, code, url_sink)
            .or_else(|| lead_ident_of(&call_ops, lang, code, url_sink))
    } else {
        None
    };

    let (bin_op, bin_op_const) = match &rmw {
        Some(r) => {
            let op = rmw_bin_op(r.op, lang);
            (op, op.and_then(|_| rmw_bin_op_const(r, code)))
        }
        None => (
            extract_bin_op(ast, lang),
            extract_bin_op_const(ast, lang, code),
        ),
    };

    // Prefer the span of the call found by `find_classifiable_inner_call`
    // (deeper, classification-driven) over the one from `first_call_ident`
    // (shallower, text-override-driven).  Only record `callee_span` when it
    // actually narrows against `ast.span`, storing a redundant copy would
    // just bloat every labeled Call node.
    let callee_span = inner_callee_span.or(inner_text_span).filter(|s| *s != span);
    let callee_nesting = if inner_callee_span.is_none()
        && (text_from_member_label
            && (outer_callee.is_some()
                || (matches!(lang, "javascript" | "typescript" | "tsx")
                    && call_ast
                        .and_then(|call| call.child_by_field_name("function"))
                        .and_then(|func| func.utf8_text(code).ok())
                        .is_none_or(|name| name != text)))
            || matches!(lang, "javascript" | "typescript" | "tsx")
                && super::super::helpers::single_binding_name_value(ast).is_some_and(
                    |(_, value)| {
                        value.kind() == "member_expression"
                            && value.utf8_text(code).ok() == Some(text.as_str())
                    },
                )) {
        CalleeNesting::Hoisted
    } else {
        callee_span.map_or(CalleeNesting::Own, |cs| call_arg_nesting(ast, cs))
    };

    // Constructor detection: a `new X(...)` call carries different cap
    // semantics than a plain function call. The SSA Call transfer uses
    // this flag to narrow the constructed value's caps so out-of-process
    // side-effect bits (FILE_IO, FMT_STRING, URL_ENCODE, JSON_PARSE) on
    // the arguments don't survive into a wrapper-object instance.
    // Recognised forms:
    //   * JS/TS `new_expression`
    //   * Java/C++ `object_creation_expression`
    //   * PHP `object_creation_expression`
    let is_constructor = ast.fkind() == "new_expression"
        || ast.fkind() == "object_creation_expression"
        || call_ast.is_some_and(|cn| {
            matches!(cn.fkind(), "new_expression" | "object_creation_expression")
        });
    let java_empty_generic_map = lang == "java"
        && is_constructor
        && call_ast.is_some_and(|cn| java_empty_generic_map_constructor(cn, code));

    let ctor_owned_args = collect_ctor_owned_args(ast, call_ast, lang, code, is_constructor);
    let new_into_smart_pointer =
        lang == "cpp" && text == "new" && cpp_decl_is_smart_pointer(ast, code);

    // Detect `Object.create(null)` so TypeFacts can tag the returned
    // SsaValue with `NullPrototypeObject` for flow-sensitive
    // prototype-pollution suppression.  Restricted to JS/TS where
    // `Object.create` is the idiomatic null-prototype constructor.
    let produces_null_proto = matches!(lang, "javascript" | "typescript")
        && call_ast.is_some_and(|cn| is_object_create_null_call(cn, code));

    #[cfg(feature = "dynamic")]
    // Java receivers typed only by a declaration (injected fields, formals,
    // locals bound to an untyped call).  Skipped when the node already has a
    // sink: type-qualified resolution only runs on calls with none. XPath
    // and Java response-write sinks also retain their declared receiver type.
    let receiver_decl_type = match lang {
        "java"
            if java_xpath_call.is_some()
                || labels.iter().all(html_escape_only_sink_or_non_sink) =>
        {
            call_ast.and_then(|cn| java_call_receiver_decl_type(cn, code))
        }
        "python" if pathlib_operand.is_some() => {
            Some(crate::ssa::type_facts::TypeKind::PathlibPath)
        }
        "go" if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) => go_query_receiver,
        "rust" if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) => {
            call_ast.and_then(|cn| rust_receivers::call_receiver_decl_type(cn, code))
        }
        _ => None,
    };

    #[cfg(not(feature = "dynamic"))]
    // Java receivers typed only by a declaration (injected fields, formals,
    // locals bound to an untyped call).  Skipped when the node already has a
    // sink: type-qualified resolution only runs on calls with none. XPath
    // and Java response-write sinks also retain their declared receiver type.
    let mut receiver_decl_class = None;

    #[cfg(not(feature = "dynamic"))]
    let receiver_decl_type = match lang {
        "java"
            if java_xpath_call.is_some()
                || labels.iter().all(html_escape_only_sink_or_non_sink) =>
        {
            call_ast.and_then(|cn| {
                let ty = java_receiver_declared_type(cn, code)?;
                receiver_decl_class = java_dispatch_class_name(&ty);
                java_receiver_kind_from_declared(cn, &ty, code)
            })
        }
        "python" if pathlib_operand.is_some() => {
            Some(crate::ssa::type_facts::TypeKind::PathlibPath)
        }
        "go" if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) => go_query_receiver,
        "rust" if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) => {
            call_ast.and_then(|cn| rust_receivers::call_receiver_decl_type(cn, code))
        }
        _ => None,
    };

    let path_binding_type = if lang == "python" && defines.is_some() && rmw.is_none() {
        python_pathlib::expression_type(assignment_rhs_or_self(ast), code)
    } else {
        None
    };
    let decl_type = path_binding_type.or_else(|| extract_decl_type(ast, lang, code));
    // `let p = format!("/srv/{}", name);`, `let q = &p;`: the argv-word
    // facts of an immutable Rust binding (see `rust_spawn`).
    let (rust_dash_free_binding, rust_copy_binding) = if lang == "rust" {
        crate::cfg::rust_spawn::let_binding_facts(ast, code, defines.as_deref())
    } else {
        (false, false)
    };

    let return_escapes = if kind == StmtKind::Return {
        helpers::collect_return_escapes(ast, lang, code)
    } else {
        helpers::ReturnEscapes::default()
    };

    let numeric_confined_uses = scope
        .map(|s| collect_numeric_confined_value_idents(s, lang, code, &labels))
        .unwrap_or_default();
    // Only Rust format-macro confined sinks need the phantom-ident skip list
    // (see [`NodeInfo::format_macro_method_idents`]); skip the walk otherwise.
    let format_macro_method_idents = if lang == "rust" && !numeric_confined_uses.is_empty() {
        scope.map_or_else(Vec::new, |s| collect_format_macro_method_idents(s, code))
    } else {
        Vec::new()
    };

    let plain_rust_format_macro = lang == "rust"
        && crate::cfg::rust_request::plain_format_macro(assignment_rhs_or_self(ast), code);
    let elem_reads = if lang == "go" {
        go_elem_read_scope(ast, matches!(lookup_node(lang, ast), Kind::If))
            .map(|n| go_const_index_reads(n, code))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    let map_stores = if lang == "go" {
        go_map_stores(ast, code)
    } else {
        Vec::new()
    };
    let rust_collection = rust_header_writes.or_else(|| {
        rust_collection_site
            .filter(|(id, _)| call_ast.is_some_and(|c| c.id() == *id))
            .map(|(_, shape)| shape)
    });
    let mut condition_vars = condition_vars;
    if matches!(lookup_node(lang, ast), Kind::If) {
        condition_vars.extend(elem_reads.iter().map(|e| e.to_string()));
    }
    let pointer_reads = if matches!(lang, "c" | "cpp")
        && matches!(
            kind,
            StmtKind::Seq | StmtKind::Call | StmtKind::If | StmtKind::Loop | StmtKind::Return
        ) {
        scope.and_then(|s| {
            literals::extract_c_pointer_reads(s, kind == StmtKind::Return, lang, code)
        })
    } else {
        None
    };
    #[cfg(feature = "dynamic")]
    let idx = g.add_node(NodeInfo {
        kind,
        call: CallMeta {
            callee,
            callee_text: None,
            c_va_format,
            outer_callee,
            callee_span,
            call_ordinal,
            arg_uses,
            receiver,
            python_config_access,
            python_imported_method,
            python_returned_closure: None,
            flask_html_body_uses,
            sink_payload_args,
            sink_reaching_uses,
            kwargs,
            kw_arg_positions,
            arg_string_literals,
            arg_string_prefixes,
            arg_bare_names,
            arg_raw_string_mask,
            arg_projection_mask,
            out_param_names,
            unevaluated_names,
            destination_uses,
            gate_filters,
            is_constructor,
            java_empty_generic_map,
            callee_nesting,
            ctor_owned_args,
            produces_null_proto,
            argv_only_spawn,
            rust_composes_uses,
            rust_dash_free_binding,
            rust_copy_binding,
            rust_reshapes_scalars,
            hoisted_sink,
            nested_calls,
            constant_call_uses: Vec::new(),
            rust_collection,
            receiver_decl_type,
            resolved_value_callbacks,
            same_origin_http_instance: false,
            raw_fetch_response: false,
            returned_fetch_parameter: None,
            js_response_call: None,
            js_response_query: None,
            page_markup,
            fetch_metadata_read: false,
            go_receiver_type: None,
            go_decode_target: go_decode_sink.map(|d| d.target),
        },
        taint: TaintMeta {
            labels,
            const_text,
            const_collection,
            defines,
            uses,
            extra_defines,
            array_pattern_indices,
            rhs_array_elements,
            rhs_object_literal,
        },
        ast: AstMeta {
            span,
            enclosing_func: enclosing_func.map(|s| s.to_string()),
        },
        js_record_read: None,
        js_record_operand: false,
        bson_structure: None,
        bson_decode_destination: None,
        python_value,
        condition_text,
        condition_vars,
        condition_negated,
        html_token_guard,
        null_check,
        cond_call,
        returned_idents: return_escapes.idents,
        returned_call_callees: return_escapes.call_callees,
        implicit_return: false,
        escaping_store: assignment_target_is_indirect(ast, lang),
        rhs_shape: if matches!(lang, "c" | "cpp") {
            rhs_shape_of(ast)
        } else {
            RhsShape::Whole
        },
        pointer_reads,
        aliased_def: false,
        value_arm: false,
        literal_arm_value: None,
        cond_arith,
        all_args_literal,
        catch_param: false,
        arg_callees,
        cast_target_type,
        bin_op,
        bin_op_const,
        rmw_assign: rmw.is_some(),
        rmw_rhs_from_pred: false,
        rust_unknown_tail_return: false,
        finally_return: false,
        finally_tail: false,
        managed_resource: is_raii_managed || is_ruby_block_managed || new_into_smart_pointer,
        borrowed_resource: lang == "java"
            && code
                .get(span.0..span.1)
                .is_some_and(|s| s.windows(13).any(|w| w == b"getConnection"))
            && java_getconnection_receiver_is_borrowed(ast, code),
        in_defer: false,
        parameterized_query,
        parameterized_query_interpolated,
        string_prefix,
        string_concat_tail,
        format_path_root: None,
        directory_format: if rust_composes_uses {
            call_ast.and_then(|n| crate::cfg::rust_format_dirs::directory_format(n, code))
        } else {
            None
        },
        declares_string_return: false,
        rust_forwards_text: false,
        rust_stores_response_body: false,
        path_leaf_value: false,
        string_prefix_ident,
        root_unterminated: false,
        is_eq_with_const: rmw.is_none() && detect_eq_with_const(ast, lang),
        yields_number,
        is_numeric_length_access: rmw.is_none() && detect_numeric_length_access(ast, lang, code),
        member_field: if rmw.is_none() {
            detect_member_field_assignment(ast, code)
        } else {
            None
        },
        rhs_is_function_literal: rhs_is_function_literal(ast, lang),
        is_await_forward: lookup_node(lang, ast) == Kind::AwaitForward,
        decl_type,
        numeric_confined_uses,
        format_macro_method_idents,
        plain_rust_format_macro,
        membership_lookup: if lang == "go" {
            extract_go_membership_lookup(ast, code)
        } else {
            None
        },
        charset_binding: if lang == "rust" {
            rust_charset_binding(ast, code)
        } else {
            None
        },
        match_guard_alias: None,
        if_arms: None,
        is_ternary_condition: false,
        index_read_key: if rmw.is_none() {
            plain_index_read_key(ast, code)
        } else {
            None
        },
        elem_reads,
        elem_base_unstable: false,
        map_stores,
    });

    #[cfg(not(feature = "dynamic"))]
    let idx = g.add_node(NodeInfo {
        kind,
        call: CallMeta {
            callee,
            callee_text: None,
            c_va_format,
            outer_callee,
            callee_span,
            call_ordinal,
            arg_uses,
            receiver,
            python_config_access,
            python_imported_method,
            python_returned_closure: None,
            flask_html_body_uses,
            sink_payload_args,
            sink_reaching_uses,
            kwargs,
            kw_arg_positions,
            arg_string_literals,
            arg_string_prefixes,
            arg_const_names,
            arg_bare_names,
            arg_raw_string_mask,
            php_filter_args,
            arg_projection_mask,
            out_param_names,
            unevaluated_names,
            arg_zero_literal_mask,
            destination_uses,
            gate_filters,
            is_constructor,
            java_empty_generic_map,
            callee_nesting,
            ctor_owned_args,
            produces_null_proto,
            argv_only_spawn,
            rust_composes_uses,
            rust_dash_free_binding,
            rust_copy_binding,
            rust_reshapes_scalars,
            hoisted_sink,
            nested_calls,
            constant_call_uses: Vec::new(),
            rust_collection,
            receiver_decl_type,
            resolved_value_callbacks,
            same_origin_http_instance: false,
            raw_fetch_response: false,
            returned_fetch_parameter: None,
            js_response_call: None,
            js_response_query: None,
            page_markup,
            fetch_metadata_read: false,
            go_receiver_type: None,
            go_decode_target: go_decode_sink.map(|d| d.target),
            receiver_decl_class,
        },
        taint: TaintMeta {
            labels,
            const_text,
            const_collection,
            defines,
            uses,
            extra_defines,
            array_pattern_indices,
            rhs_array_elements,
            rhs_object_literal,
        },
        ast: AstMeta {
            span,
            enclosing_func: enclosing_func.map(|s| s.to_string()),
        },
        js_record_read: None,
        js_record_operand: false,
        bson_structure: None,
        bson_decode_destination: None,
        python_value,
        condition_text,
        condition_vars,
        condition_negated,
        html_token_guard,
        condition_tested_vars,
        null_check,
        ptr_equality,
        cond_call,
        returned_idents: return_escapes.idents,
        returned_call_callees: return_escapes.call_callees,
        implicit_return: false,
        escaping_store: assignment_target_is_indirect(ast, lang),
        rhs_shape: if matches!(lang, "c" | "cpp") {
            rhs_shape_of(ast)
        } else {
            RhsShape::Whole
        },
        pointer_reads,
        aliased_def: false,
        value_arm: false,
        literal_arm_value: None,
        cond_arith,
        all_args_literal,
        catch_param: false,
        arg_callees,
        cast_target_type,
        bin_op,
        bin_op_const,
        rmw_assign: rmw.is_some(),
        rmw_rhs_from_pred: false,
        rust_unknown_tail_return: false,
        finally_return: false,
        finally_tail: false,
        finally_exc_entry: false,
        managed_resource: is_raii_managed || is_ruby_block_managed || new_into_smart_pointer,
        borrowed_resource: lang == "java"
            && code
                .get(span.0..span.1)
                .is_some_and(|s| s.windows(13).any(|w| w == b"getConnection"))
            && java_getconnection_receiver_is_borrowed(ast, code),
        in_defer: false,
        parameterized_query,
        parameterized_query_interpolated,
        string_prefix,
        string_concat_tail,
        format_path_root: None,
        directory_format: if rust_composes_uses {
            call_ast.and_then(|n| crate::cfg::rust_format_dirs::directory_format(n, code))
        } else {
            None
        },
        declares_string_return: false,
        rust_forwards_text: false,
        rust_stores_response_body: false,
        path_leaf_value: false,
        string_prefix_ident,
        root_unterminated: false,
        is_eq_with_const: rmw.is_none() && detect_eq_with_const(ast, lang),
        yields_number,
        is_numeric_length_access: rmw.is_none() && detect_numeric_length_access(ast, lang, code),
        member_field: if rmw.is_none() {
            detect_member_field_assignment(ast, code)
        } else {
            None
        },
        rhs_is_function_literal: rhs_is_function_literal(ast, lang),
        is_await_forward: lookup_node(lang, ast) == Kind::AwaitForward,
        decl_type,
        numeric_confined_uses,
        format_macro_method_idents,
        plain_rust_format_macro,
        membership_lookup: if lang == "go" {
            extract_go_membership_lookup(ast, code)
        } else {
            None
        },
        charset_binding: if lang == "rust" {
            rust_charset_binding(ast, code)
        } else {
            None
        },
        match_guard_alias: None,
        if_arms: None,
        is_ternary_condition: false,
        index_read_key: if rmw.is_none() {
            plain_index_read_key(ast, code)
        } else {
            None
        },
        elem_reads,
        elem_base_unstable: false,
        map_stores,
    });

    if lang == "rust" {
        rust_string_mutation::resolve_names(&mut g[idx], ast);
    }
    debug!(
        target: "cfg",
        "node {} ← {:?} txt=`{}` span={:?} labels={:?}",
        idx.index(),
        kind,
        text,
        span,
        g[idx].taint.labels
    );
    idx
}

#[cfg(not(feature = "dynamic"))]
/// Ruby: whether `stmt` holds a call other than `block_call`, the calls that
/// enclose it, and the calls inside its block (`f(File.open(a) { .. }, g(b))`).
/// Any such call may hand back a handle no block closes (`File.new(b)`,
/// `Tempfile.new`, `open(b)`), so the statement is block-managed only when
/// the block-form call is the one call it makes.
fn ruby_other_call_outside(stmt: Node, block_call: Node) -> bool {
    let (start, end) = (block_call.start_byte(), block_call.end_byte());
    let block_body = {
        let mut c = block_call.walk();
        block_call
            .children(&mut c)
            .find(|ch| matches!(ch.fkind(), "do_block" | "block"))
    };
    let mut stack = vec![stmt];
    while let Some(n) = stack.pop() {
        if block_body.is_some_and(|b| b.id() == n.id()) {
            continue;
        }
        let encloses = n.start_byte() <= start && end <= n.end_byte();
        if n.fkind() == "call" && !encloses {
            return true;
        }
        let mut c = n.walk();
        stack.extend(n.named_children(&mut c));
    }
    false
}

/// Callbacks of the `.then(cb)` links between the chain head `head` and the
/// outermost call `outer` of a JS/TS promise chain, in chain order
/// (`fetch(u).then(a).catch(e).then(b)` gives `a` and `b`).  The head's
/// resolved value reaches their first parameter.  A link whose callback is
/// neither an inline function nor a plain name is skipped.
fn promise_chain_callbacks(head: Node, outer: Node, lang: &str, code: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = head;
    while cur.id() != outer.id() {
        let Some(member) = cur
            .parent()
            .filter(|p| p.fkind() == "member_expression")
            .filter(|p| {
                p.child_by_field_name("object")
                    .is_some_and(|o| o.id() == cur.id())
            })
        else {
            break;
        };
        let Some(call) = member.parent().filter(|p| {
            p.fkind() == "call_expression"
                && p.child_by_field_name("function")
                    .is_some_and(|f| f.id() == member.id())
        }) else {
            break;
        };
        if member
            .child_by_field_name("property")
            .and_then(|p| p.utf8_text(code).ok())
            == Some("then")
        {
            // An inline function has the name `extract_arg_callees` gives
            // it; a named callback (`.then(render)`) is its identifier.
            let named = || {
                call.child_by_field_name("arguments")
                    .and_then(|a| a.named_child(0))
                    .filter(|a| a.fkind() == "identifier")
                    .and_then(|a| a.utf8_text(code).ok())
                    .map(str::to_string)
            };
            if let Some(cb) = extract_arg_callees(call, lang, code)
                .into_iter()
                .next()
                .flatten()
                .or_else(named)
            {
                out.push(cb);
            }
            // A fulfillment callback returning a literal replaces the resolved
            // value passed to the next link. It still receives the head value.
            if call
                .child_by_field_name("arguments")
                .and_then(|args| args.named_child(0))
                .and_then(|cb| cb.child_by_field_name("body"))
                .is_some_and(|body| {
                    let value = if body.kind() == "statement_block" {
                        (body.named_child_count() == 1)
                            .then(|| body.named_child(0))
                            .flatten()
                            .filter(|s| s.kind() == "return_statement")
                            .and_then(|s| s.named_child(0))
                    } else {
                        Some(body)
                    };
                    value.is_some_and(|v| {
                        matches!(v.kind(), "string" | "number" | "true" | "false" | "null")
                    })
                })
            {
                break;
            }
        }
        cur = call;
    }
    out
}

/// `let ok = name.chars().all(|c| ...);` with a plain identifier pattern and
/// a set that is safe for at least one cap.  See [`NodeInfo::charset_binding`].
fn rust_charset_binding(ast: Node, code: &[u8]) -> Option<Box<CharsetBinding>> {
    if ast.fkind() != "let_declaration" {
        return None;
    }
    let pattern = ast.child_by_field_name("pattern")?;
    if pattern.fkind() != "identifier" {
        return None;
    }
    let value = ast.child_by_field_name("value")?;
    // Read the text only when it can hold a scan: every Rust `let` passes
    // through here.
    if !code
        .get(value.start_byte()..value.end_byte())?
        .windows(5)
        .any(|w| w == b".all(")
    {
        return None;
    }
    let check = crate::taint::charset_allowlist::rust_chars_all_check(&text_of(value, code)?)?;
    if check.guard_caps.is_empty() {
        return None;
    }
    Some(Box::new(CharsetBinding {
        result_var: text_of(pattern, code)?,
        subject: check.subject,
        caps: check.caps,
        guard_caps: check.guard_caps,
        negated: check.negated,
    }))
}
