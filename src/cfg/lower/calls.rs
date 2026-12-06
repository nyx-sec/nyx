use crate::cfg::expressions::go_collections::const_index_name;
use crate::cfg::language::js_properties::js_rebound_chain_sink_call;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::ruby::ruby_sanitized_source_caps;
use crate::cfg::*;

/// Build [`HoistedSink`] provenance for `inner_call`, the callback-nested sink
/// whose `Sink` label [`first_callback_sink_call`] found being hoisted onto an
/// outer wrapper node.  Mirrors the gate-classification path used for a node's
/// own `sink_payload_args`: run the gated-sink registry against the inner
/// callee to recover its payload-arg positions (expanding the dynamic
/// `ALL_ARGS_PAYLOAD` sentinel to the inner call's arity) and capture the inner
/// call's per-argument string literals.
pub(in crate::cfg) fn compute_hoisted_sink(
    inner_call: Node,
    lang: &str,
    code: &[u8],
) -> HoistedSink {
    let arg_string_literals = extract_arg_string_literals(inner_call, code);

    let callee_text = inner_call
        .child_by_field_name("function")
        .or_else(|| inner_call.child_by_field_name("method"))
        .or_else(|| inner_call.child_by_field_name("name"))
        .and_then(|f| member_expr_text(f, code).or_else(|| text_of(f, code)))
        .map(|t| t.chars().filter(|c| !c.is_whitespace()).collect::<String>())
        .unwrap_or_default();

    let matches = literals::classify_gates_at_call(lang, &callee_text, inner_call, code);

    let mut payload: Vec<usize> = Vec::new();
    for gm in &matches {
        if gm.payload_args == crate::labels::ALL_ARGS_PAYLOAD {
            let arity = extract_arg_uses(inner_call, code).len();
            for p in 0..arity {
                if !payload.contains(&p) {
                    payload.push(p);
                }
            }
        } else {
            for &p in gm.payload_args {
                if !payload.contains(&p) {
                    payload.push(p);
                }
            }
        }
    }

    HoistedSink {
        payload_args: (!payload.is_empty()).then_some(payload),
        arg_string_literals,
    }
}

/// Nearest ancestor of `n` that is a call/method-call expression, or `None`
/// when `n` is not nested inside any call.  Used to find the call that
/// *consumes* a value-use identifier (its receiver or argument).
pub(in crate::cfg) fn nearest_enclosing_call<'a>(n: Node<'a>, lang: &str) -> Option<Node<'a>> {
    let mut cur = n.parent()?;
    loop {
        if matches!(lookup_node(lang, cur), Kind::CallFn | Kind::CallMethod) {
            return Some(cur);
        }
        cur = cur.parent()?;
    }
}

/// Emit recognized nested sinks, keeping the edge into the enclosing expression.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn pre_emit_nested_sinks(
    g: &mut Cfg,
    ast: Node,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    analysis_rules: Option<&LangAnalysisRules>,
    preds: &[NodeIndex],
    pred_edge: EdgeKind,
) -> Option<NodeIndex> {
    let nested_sinks = match lang {
        "javascript" | "typescript" | "tsx" => {
            crate::cfg::js_template_compilers::nested_calls(ast, lang)
        }
        #[cfg(feature = "dynamic")]
        "python" => python_pathlib::nested_path_sinks(ast, code),
        #[cfg(not(feature = "dynamic"))]
        "python" => {
            let mut sinks = python_pathlib::nested_path_sinks(ast, code);
            if let Some(call) = python_predicate::boolean_operand_sink(ast, code)
                && !sinks.contains(&call)
            {
                sinks.push(call);
            }
            sinks
        }

        "rust" => rust_fs::nested_sinks(ast, code),
        "java" => java_xpath::nested_sinks(ast, code),
        "go" => {
            let mut sinks = language::go::mixed_go_template_sinks(
                ast,
                code,
                analysis_rules.map(|r| r.extra_labels.as_slice()),
            );
            let prior = sinks.len();
            imports::nested_websocket_calls(ast, &mut sinks);
            if sinks.len() > prior {
                sinks.sort_unstable_by_key(|call| (call.end_byte(), call.start_byte()));
                sinks.dedup();
            }
            sinks
        }
        _ => Vec::new(),
    };
    let mut last = None;
    for call in nested_sinks {
        if lang == "rust"
            && let Some(read) = rust_fs::inline_path_read(call, code)
        {
            let node = push_node(
                g,
                StmtKind::Call,
                read,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            g[node].taint.defines = Some(format!("__nyx_fs_path_{}", read.start_byte()));
            if let Some(previous) = last {
                g.add_edge(previous, node, EdgeKind::Seq);
            } else {
                connect_all(g, preds, node, pred_edge);
            }
            last = Some(node);
            if rust_collections::statement_value(ast, code) == Some(call) {
                continue;
            }
        }
        let nested_sources = ((lang == "go" && imports::go_websocket_gate(call).is_some())
            || (matches!(lang, "javascript" | "typescript" | "tsx")
                && crate::cfg::js_template_compilers::gate(call).is_some()))
        .then(|| {
            emit_call_arg_sources(
                g,
                call,
                lang,
                code,
                enclosing_func,
                analysis_rules,
                last.as_ref().map_or(preds, std::slice::from_ref),
            )
        });
        let node = push_node(
            g,
            StmtKind::Call,
            call,
            lang,
            code,
            enclosing_func,
            0,
            analysis_rules,
        );
        if let Some((sources, bindings, uses_only)) = nested_sources {
            apply_arg_source_bindings(g, node, &bindings, &uses_only);
            connect_all(g, &sources, node, EdgeKind::Seq);
        } else if let Some(previous) = last {
            g.add_edge(previous, node, EdgeKind::Seq);
        } else {
            connect_all(g, preds, node, pred_edge);
        }
        last = Some(node);
    }
    last
}

/// Step 1 (`pre_emit_arg_source_nodes`): scan the AST, create Source nodes,
/// wire them to `preds`, and return (effective_preds, synth_bindings,
/// uses_only_synth_names).
///
/// `synth_bindings` carry `(arg_pos, synth_name)` pairs that should be
/// appended to both the call's `arg_uses[arg_pos]` and its `taint.uses`.
/// `uses_only_synth_names` carry synth names that should *only* be
/// appended to `taint.uses`, used for chain-inner-arg sources where the
/// synth value is not a positional argument of the OUTER call but still
/// participates in the call's implicit dependency chain (e.g. `r.Body`
/// inside `json.NewDecoder(r.Body).Decode(emoji)`'s receiver).
///
/// Step 2 (`apply_arg_source_bindings`): after `push_node` creates the Call
/// node, add the synthetic variable names to its `arg_uses` and `uses`.
type PreEmitArgSourceResult = (SmallVec<[NodeIndex; 4]>, Vec<(usize, String)>, Vec<String>);

pub(in crate::cfg) fn pre_emit_arg_source_nodes(
    g: &mut Cfg,
    ast: Node,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    analysis_rules: Option<&LangAnalysisRules>,
    preds: &[NodeIndex],
) -> PreEmitArgSourceResult {
    let last = pre_emit_nested_sinks(
        g,
        ast,
        lang,
        code,
        enclosing_func,
        analysis_rules,
        preds,
        EdgeKind::Seq,
    );
    let effective = last.as_ref().map_or(preds, std::slice::from_ref);
    emit_call_arg_sources(
        g,
        ast,
        lang,
        code,
        enclosing_func,
        analysis_rules,
        effective,
    )
}

fn emit_call_arg_sources(
    g: &mut Cfg,
    ast: Node,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    analysis_rules: Option<&LangAnalysisRules>,
    preds: &[NodeIndex],
) -> PreEmitArgSourceResult {
    let mut effective_preds: SmallVec<[NodeIndex; 4]> = SmallVec::from_slice(preds);
    let mut bindings: Vec<(usize, String)> = Vec::new();
    let mut uses_only: Vec<String> = Vec::new();

    let extra = analysis_rules.and_then(|r| {
        if r.extra_labels.is_empty() {
            None
        } else {
            Some(r.extra_labels.as_slice())
        }
    });

    // PHP `echo` / `print` / `<?=` take bare operands instead of an argument
    // list, so a source read straight into them (`echo $_GET['a']`) needs its
    // synthetic Source node here. The names feed the node's `uses` only: the
    // node may also be a call (`echo f($x), $_GET['a']`) whose own argument
    // positions must stay untouched.
    if lang == "php"
        && let Some(construct) = php_output_construct(ast, code)
    {
        let mut found = Vec::new();
        php_direct_operand_sources(construct.operand, code, extra, &mut found);
        for (label, member_text, span) in found {
            let synth_name = format!("__nyx_src_{}_{}", g.node_count(), uses_only.len());
            let mut src_labels: SmallVec<[DataLabel; 2]> = SmallVec::new();
            src_labels.push(label);
            let src_idx = g.add_node(NodeInfo {
                kind: StmtKind::Seq,
                call: CallMeta {
                    callee: member_text,
                    ..Default::default()
                },
                taint: TaintMeta {
                    labels: src_labels,
                    defines: Some(synth_name.clone()),
                    ..Default::default()
                },
                ast: AstMeta {
                    span,
                    enclosing_func: enclosing_func.map(|s| s.to_string()),
                },
                ..Default::default()
            });
            connect_all(g, &effective_preds, src_idx, EdgeKind::Seq);
            effective_preds.clear();
            effective_preds.push(src_idx);
            uses_only.push(synth_name);
        }
    }

    let outer_call = find_call_node(ast, lang).or_else(|| {
        if lang == "java" {
            java_xpath::primary_call(ast, code)
                .filter(|call| java_xpath::expression_sink(*call, code))
        } else {
            None
        }
    });
    let Some(outer_call) = outer_call else {
        return (effective_preds, bindings, uses_only);
    };
    // `echo isset($_GET['c']) ? .. : ..`: `isset` / `empty` are not the node's
    // callee (see the callee choice in `push_node`), so their arguments are
    // not sink inputs.
    if lang == "php"
        && php_output_construct(ast, code).is_some()
        && call_node_ident_with_span(outer_call, lang, code)
            .is_some_and(|(name, _)| matches!(name.as_str(), "isset" | "empty"))
    {
        return (effective_preds, bindings, uses_only);
    }
    // A JS/TS method chain whose sink sits in the middle
    // (`repo.createQueryBuilder('u').where(<cond>).getMany()`): `push_node`
    // reads the argument positions from that inner call, so the sources are
    // bound there too.
    let call_ast = if lang == "python" {
        python_shapes::xpath_source_call(ast, outer_call, code, extra).unwrap_or(outer_call)
    } else {
        js_destination_sinks::sqlite_sink_call(outer_call, lang, code)
            .or_else(|| js_rebound_chain_sink_call(outer_call, lang, code, extra))
            .unwrap_or(outer_call)
    };
    let Some(args_node) = call_ast.child_by_field_name("arguments") else {
        return (effective_preds, bindings, uses_only);
    };

    // Collect children first (can't borrow cursor across mutable graph ops).
    let children: Vec<_> = {
        let mut cursor = args_node.walk();
        args_node
            .named_children(&mut cursor)
            .filter(|child| !child.is_extra())
            .collect()
    };

    let xpath_keyword_value = if lang == "python"
        && let Some(keyword) = python_shapes::xpath_expression_keyword(call_ast, code)
        && let python_shapes::XPathKeywordArgument::Value(value) =
            python_shapes::xpath_keyword_argument(call_ast, keyword, code)
    {
        Some(value)
    } else {
        None
    };
    let pathlib_receiver = (lang == "python")
        .then(|| python_pathlib::sink_receiver(call_ast, code))
        .flatten();
    let ldap_filter = if lang == "python"
        && let Some((_, value)) = python_shapes::ldap_filter_keyword(call_ast, code)
        && matches!(
            python_shapes::ldap_value_shape(ast, code),
            Some(PythonValue::LdapSearch(_))
        ) {
        Some(value)
    } else {
        None
    };
    let django_content = if lang == "python"
        && let Some(body) = python_shapes::django_html_write_payload(call_ast, code)
        && body
            .parent()
            .is_some_and(|arg| arg.fkind() == "keyword_argument")
    {
        Some(body)
    } else {
        None
    };
    let synthetic_arg = xpath_keyword_value
        .or(pathlib_receiver)
        .or(ldap_filter)
        .or(django_content);

    // Synthetic operands retain their slots even when a splat hides positional arguments.
    let positional_splat = children.iter().any(|child| {
        matches!(
            child.fkind(),
            "spread_element" | "list_splat" | "splat_argument" | "hash_splat_argument"
        )
    });
    if positional_splat && synthetic_arg.is_none() {
        return (effective_preds, bindings, uses_only);
    }
    let mut children: Vec<_> = children
        .into_iter()
        .filter(|c| {
            !positional_splat
                && !matches!(
                    c.fkind(),
                    "keyword_argument" | "dictionary_splat" | "named_argument"
                )
        })
        .collect();
    if let Some(value) = synthetic_arg {
        children.push(value);
    }

    let pointer_on = crate::pointer::is_enabled();
    let reader = lang == "go" && go_http::is_read_all(call_ast, code);

    for (pos, child) in children.iter().enumerate() {
        let js = matches!(lang, "javascript" | "typescript" | "tsx");
        let h3_query = js
            .then(|| js_http_route_proof::h3::source_for(*child))
            .flatten();
        let request_source = h3_query.or_else(|| {
            js.then(|| js_http_route_proof::session_fields::source_for(*child))
                .flatten()
        });
        let log_source = (lang == "go")
            .then(|| crate::cfg::imports::go_log_source(call_ast, pos))
            .flatten();
        let member_label = request_source
            .is_none()
            .then(|| helpers::first_member_label_with_node(*child, lang, code, extra))
            .flatten();
        let src_label = request_source
            .map(|_| DataLabel::Source(Cap::all()))
            .or_else(|| member_label.map(|(label, _)| label))
            .or_else(|| log_source.map(|_| DataLabel::Source(Cap::LOG_INJECTION)));
        #[cfg(not(feature = "dynamic"))]
        // Ruby `File.open(File.join(DIR, File.basename(params[:p])))`: the
        // source reaches the argument through a sanitizer call, which no
        // node of its own models, so its caps come off the synthetic source.
        let src_label = match src_label {
            Some(DataLabel::Source(caps)) if lang == "ruby" => {
                let cleared = ruby_sanitized_source_caps(*child, code, extra).unwrap_or_default();
                let left = caps & !cleared;
                if left.is_empty() {
                    continue;
                }
                Some(DataLabel::Source(left))
            }
            other => other,
        };

        if let Some(DataLabel::Source(caps)) = src_label {
            // Use the *current* node count as a unique token, it equals the
            // index the new Source node will receive.
            let synth_name = format!("__nyx_src_{}_{}", g.node_count(), pos);
            let source_member = member_label
                .filter(|(_, member)| {
                    reader || js && helpers::js_callback_returned_member(*child) == Some(*member)
                })
                .map(|(_, member)| member);
            let member_span = source_member.map(|n| (n.start_byte(), n.end_byte()));
            let span = log_source
                .or(member_span.filter(|_| reader))
                .unwrap_or_else(|| (child.start_byte(), child.end_byte()));
            let member_text = if h3_query.is_some() {
                Some(js_http_route_proof::h3::SOURCE.to_owned())
            } else if let Some((start, end)) = request_source.or(log_source) {
                std::str::from_utf8(&code[start..end])
                    .ok()
                    .map(str::to_owned)
            } else {
                first_member_text(source_member.unwrap_or(*child), code, true)
            };

            let mut src_labels: SmallVec<[DataLabel; 2]> = SmallVec::new();
            src_labels.push(DataLabel::Source(caps));

            let src_idx = g.add_node(NodeInfo {
                kind: StmtKind::Seq,
                call: CallMeta {
                    callee: member_text,
                    callee_span: request_source.or(member_span).or(log_source),
                    ..Default::default()
                },
                taint: TaintMeta {
                    labels: src_labels,
                    defines: Some(synth_name.clone()),
                    ..Default::default()
                },
                ast: AstMeta {
                    span,
                    enclosing_func: enclosing_func.map(|s| s.to_string()),
                },
                ..Default::default()
            });

            connect_all(g, &effective_preds, src_idx, EdgeKind::Seq);
            effective_preds.clear();
            effective_preds.push(src_idx);

            bindings.push((pos, synth_name));
            continue;
        }

        //pre-emit `__index_get__` Call nodes for
        // subscript / index-expression args when pointer analysis is
        // enabled.  This lets the W2/W4 container ELEM read hook fire
        // on the synth call, propagating must/may/caps from the cell
        // to the consuming sink call's argument.
        //
        // Gated on `pointer::is_enabled()` so the env-var=0 path keeps
        // CFG shapes bit-identical to today's output.  Only fires when
        // the array operand resolves to a plain identifier, see
        // `subscript_components` for the bail conditions.
        if pointer_on
            && is_subscript_kind(child.fkind())
            && let Some((arr_text, idx_text)) = subscript_components(*child, code)
        {
            let synth_name = format!("__nyx_idxget_{}_{}", g.node_count(), pos);
            let span = (child.start_byte(), child.end_byte());

            // A constant-index Go read is also the element value lowering
            // names `arr[idx]`; the synthetic read takes it as its receiver
            // so a check on the element carries to the read's result.
            let elem_reads: Vec<Box<str>> = if lang == "go" {
                const_index_name(&arr_text, &idx_text)
                    .map(|n| vec![n.into_boxed_str()])
                    .unwrap_or_default()
            } else {
                Vec::new()
            };
            let idx_node = g.add_node(NodeInfo {
                elem_reads,
                kind: StmtKind::Call,
                call: CallMeta {
                    callee: Some("__index_get__".to_string()),
                    receiver: Some(arr_text.clone()),
                    arg_uses: vec![vec![idx_text.clone()]],
                    ..Default::default()
                },
                taint: TaintMeta {
                    defines: Some(synth_name.clone()),
                    uses: vec![arr_text, idx_text],
                    ..Default::default()
                },
                ast: AstMeta {
                    span,
                    enclosing_func: enclosing_func.map(|s| s.to_string()),
                },
                ..Default::default()
            });

            connect_all(g, &effective_preds, idx_node, EdgeKind::Seq);
            effective_preds.clear();
            effective_preds.push(idx_node);

            bindings.push((pos, synth_name));
        }
    }

    // Chain-shape source pre-emission: walk the receiver chain of `call_ast`
    // and emit synth Source nodes for any source-labeled inner-call ARGs.
    //
    // This is what carries `r.Body` into the OUTER call's implicit-uses
    // group for shapes like `json.NewDecoder(r.Body).Decode(emoji)`, where
    // the outer callee text (`json.NewDecoder.Decode` after chain
    // normalisation) doesn't classify as a Source on its own.  Without
    // this, the writeback receiver-resolution path has nothing to read
    // from and the CVE-2024-31450 chain stays clean.
    //
    // Gated to Go and to writeback-shaped outer callees (`Decode` /
    // `Unmarshal`) because the synth-source emission is only useful when
    // a downstream writeback consumer reads from the chain's tainted
    // receiver, broader gating risks emitting synth sources whose taint
    // never propagates and whose presence trips Layer B AST-pattern
    // suppression on unrelated sinks (see
    // `tests/fixtures/real_world/go/taint/func_literal_capture.go`).
    // Synth names land in `uses_only` (not `bindings`) because they
    // don't correspond to a positional outer-call argument; they surface
    // only via `info.taint.uses`.
    let outer_method_is_writeback = call_ast
        .child_by_field_name("function")
        .or_else(|| call_ast.child_by_field_name("method"))
        .and_then(|f| {
            f.child_by_field_name("field")
                .or_else(|| f.child_by_field_name("property"))
                .or_else(|| f.child_by_field_name("name"))
        })
        .and_then(|n| text_of(n, code))
        .is_some_and(|name| name == "Decode" || name == "Unmarshal");
    if lang == "go" && outer_method_is_writeback {
        let mut inner_args: Vec<Node> = Vec::new();
        walk_chain_inner_call_args(call_ast, lang, &mut inner_args);
        for arg in inner_args {
            let k = arg.fkind();
            // Mirror the splat/keyword bail from the outer-args pass.
            if k == "spread_element"
                || k == "dictionary_splat"
                || k == "list_splat"
                || k == "keyword_argument"
                || k == "splat_argument"
                || k == "hash_splat_argument"
                || k == "named_argument"
            {
                continue;
            }
            let src_label = first_member_label(arg, lang, code, extra);
            if let Some(DataLabel::Source(caps)) = src_label {
                let synth_name = format!("__nyx_chainsrc_{}_{}", g.node_count(), uses_only.len());
                let member_text = first_member_text(arg, code, true);
                let span = (arg.start_byte(), arg.end_byte());

                let mut src_labels: SmallVec<[DataLabel; 2]> = SmallVec::new();
                src_labels.push(DataLabel::Source(caps));

                let src_idx = g.add_node(NodeInfo {
                    kind: StmtKind::Seq,
                    call: CallMeta {
                        callee: member_text,
                        ..Default::default()
                    },
                    taint: TaintMeta {
                        labels: src_labels,
                        defines: Some(synth_name.clone()),
                        ..Default::default()
                    },
                    ast: AstMeta {
                        span,
                        enclosing_func: enclosing_func.map(|s| s.to_string()),
                    },
                    ..Default::default()
                });

                connect_all(g, &effective_preds, src_idx, EdgeKind::Seq);
                effective_preds.clear();
                effective_preds.push(src_idx);

                uses_only.push(synth_name);
            }
        }
    }

    (effective_preds, bindings, uses_only)
}

/// Step 2: wire synthetic variable names from pre-emitted Source nodes into
/// the Call node's `arg_uses` and `uses`.  `uses_only` synth names are
/// appended only to `taint.uses`, used for chain-inner-arg sources whose
/// synth value is not a positional outer-call argument.
/// Destination-filter placeholder for the synthetic source bound to
/// positional argument `pos`; see [`apply_arg_source_bindings`].
pub(in crate::cfg) fn arg_source_placeholder(pos: usize) -> String {
    format!("__nyx_argsrc_{pos}")
}

pub(in crate::cfg) fn apply_arg_source_bindings(
    g: &mut Cfg,
    call_node: NodeIndex,
    bindings: &[(usize, String)],
    uses_only: &[String],
) {
    // Destination filters name the synthetic source of an argument whose
    // destination field reads a member Source through a placeholder: swap in
    // the real binding, and drop placeholders no binding resolved.
    let call = &mut g[call_node].call;
    let resolve = |uses: &mut Option<Vec<String>>, fields: &mut Vec<String>| {
        let Some(list) = uses.as_mut() else {
            return;
        };
        let parallel = fields.len() == list.len();
        let mut i = 0;
        while i < list.len() {
            if !list[i].starts_with("__nyx_argsrc_") {
                i += 1;
                continue;
            }
            match bindings
                .iter()
                .find(|(pos, _)| list[i] == arg_source_placeholder(*pos))
            {
                Some((_, synth)) => {
                    list[i] = synth.clone();
                    i += 1;
                }
                None => {
                    list.remove(i);
                    if parallel {
                        fields.remove(i);
                    }
                }
            }
        }
    };
    resolve(&mut call.destination_uses, &mut Vec::new());
    resolve(&mut call.sink_reaching_uses, &mut Vec::new());
    for f in call.gate_filters.iter_mut() {
        resolve(&mut f.destination_uses, &mut f.destination_fields);
    }
    // A synthetic source feeds the node, so its payload is not all literal
    // even when the node's own call only passes literals
    // (`location.href = location.hash.substring(1)`).
    if !bindings.is_empty() || !uses_only.is_empty() {
        g[call_node].all_args_literal = false;
    }
    for (pos, synth_name) in bindings {
        let arg_uses = &mut g[call_node].call.arg_uses;
        if *pos < arg_uses.len() {
            arg_uses[*pos].push(synth_name.clone());
        } else {
            while arg_uses.len() < *pos {
                arg_uses.push(vec![]);
            }
            arg_uses.push(vec![synth_name.clone()]);
        }
        g[call_node].taint.uses.push(synth_name.clone());
    }
    for synth_name in uses_only {
        g[call_node].taint.uses.push(synth_name.clone());
    }
    // A Go decode reads its document through the decoder chain
    // (`json.NewDecoder(r.Body).Decode(&v)`), whose sources are the
    // `uses_only` names, so they stay among the decode's operands.
    let call = &mut g[call_node].call;
    if call.go_decode_target.is_some()
        && let Some(reaching) = call.sink_reaching_uses.as_mut()
    {
        reaching.extend(uses_only.iter().cloned());
    }
}

#[cfg(not(feature = "dynamic"))]
/// The call a JS/TS `await` expression waits on, looking through nested
/// `await` and parentheses (`await (await f(x))`).  `None` when the awaited
/// expression is not a call.
pub(in crate::cfg) fn awaited_call<'a>(ast: Node<'a>, lang: &str) -> Option<Node<'a>> {
    let mut cur = ast;
    while lookup_node(lang, cur) == Kind::AwaitForward {
        cur = unwrap_parens(cur.named_child(0)?);
    }
    matches!(lookup_node(lang, cur), Kind::CallFn | Kind::CallMethod).then_some(cur)
}

/// Walk every CFG node in every body; for Call nodes whose callee matches a
/// promisify alias, classify the wrapped callee and union the resulting labels
/// into `info.taint.labels` (dedup by variant+caps).  The displayed callee
/// text is left unchanged so diagnostics still surface the alias name.
pub(in crate::cfg) fn apply_promisify_labels(
    bodies: &mut [BodyCfg],
    aliases: &PromisifyAliases,
    lang: &str,
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) {
    for body in bodies.iter_mut() {
        let indices: Vec<NodeIndex> = body.graph.node_indices().collect();
        for idx in indices {
            let Some(callee) = body.graph[idx].call.callee.clone() else {
                continue;
            };
            let Some(alias) = aliases.get(&callee) else {
                continue;
            };
            // Inherit both flat and gated labels from the wrapped callee.
            // Gated sinks (e.g. `child_process.exec`) carry the same
            // capability semantics as flat sinks, just with arg-position
            // filtering at the call site; the promisify alias should
            // surface the wrapped function's sink class regardless of
            // which arm originally classified it.
            let mut wrapped_labels: Vec<crate::labels::DataLabel> =
                classify_all(lang, &alias.wrapped, extra)
                    .into_iter()
                    .collect();
            // A promisify alias must inherit not just the wrapped callee's
            // sink *label* but also its arg-position restriction.
            // `promisify(execFile)` is a `SHELL_ESCAPE` sink whose only
            // injectable payload is arg 0 (the binary), exactly like the bare
            // `=execFile` gate (`payload_args: &[0]`).  Without carrying the
            // gate's `payload_args`, the alias call was treated as an
            // unrestricted flat sink, so taint reaching the args array /
            // options object at arg 1+ spuriously fired — e.g. OneUptime
            // CVE-2026-27728's patched form `execFileAsync(cmd, [.., dest])`,
            // where `execFile` no longer spawns a shell and the destination is
            // a non-injectable argv element.  Union the wrapped gate's
            // concrete payload positions; bail (leave unrestricted) if any
            // matching gate declares `ALL_ARGS_PAYLOAD`.
            let mut wrapped_payload: Vec<usize> = Vec::new();
            let mut wrapped_has_restricted_sink = false;
            let mut wrapped_all_args_sink = false;
            // Gate-match the wrapped callee AND its bare leaf name.  The
            // exec-family gates use the `=` exact-only sigil (to avoid
            // `container.exec` collisions at classification time), so
            // `promisify(child_process.execFile)` — whose wrapped callee is the
            // qualified `child_process.execFile` — would otherwise miss the
            // `=execFile` gate.  A payload restriction only ever narrows which
            // args are taint-checked (it never adds findings), so applying the
            // leaf's gate is strictly safe-directional.
            let leaf = alias
                .wrapped
                .rsplit(['.', ':'])
                .next()
                .unwrap_or(alias.wrapped.as_str());
            let mut gate_targets: Vec<&str> = vec![alias.wrapped.as_str()];
            if leaf != alias.wrapped.as_str() {
                gate_targets.push(leaf);
            }
            for target in gate_targets {
                for gm in classify_gated_sink(lang, target, |_| None, |_| None, |_| false).iter() {
                    if !wrapped_labels.contains(&gm.label) {
                        wrapped_labels.push(gm.label);
                    }
                    if matches!(gm.label, crate::labels::DataLabel::Sink(_)) {
                        if gm.payload_args == crate::labels::ALL_ARGS_PAYLOAD {
                            wrapped_all_args_sink = true;
                        } else {
                            wrapped_has_restricted_sink = true;
                            for &p in gm.payload_args {
                                if !wrapped_payload.contains(&p) {
                                    wrapped_payload.push(p);
                                }
                            }
                        }
                    }
                }
            }
            if wrapped_labels.is_empty() {
                continue;
            }
            let info = &mut body.graph[idx];
            for lbl in wrapped_labels {
                if !info.taint.labels.contains(&lbl) {
                    info.taint.labels.push(lbl);
                }
            }
            if wrapped_has_restricted_sink && !wrapped_all_args_sink && !wrapped_payload.is_empty()
            {
                match &mut info.call.sink_payload_args {
                    Some(existing) => {
                        for p in wrapped_payload {
                            if !existing.contains(&p) {
                                existing.push(p);
                            }
                        }
                    }
                    None => info.call.sink_payload_args = Some(wrapped_payload),
                }
            }
        }
    }
}

/// For a Rust `recv_call(..).unwrap()` / `.expect(..)`, the receiver call.
///
/// Peels repeated unwraps (`f(..).unwrap().expect(..)` is unusual but legal)
/// and returns `None` when `call` is not an unwrap or its receiver is not
/// itself a call.
pub(in crate::cfg) fn peel_rust_result_unwrap<'a>(call: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let mut cur = call;
    let mut peeled = false;
    loop {
        if cur.fkind() != "call_expression" {
            break;
        }
        let function = cur.child_by_field_name("function")?;
        if function.fkind() != "field_expression" {
            break;
        }
        let method = function.child_by_field_name("field")?;
        let name = method.utf8_text(code).ok()?;
        if !matches!(name, "unwrap" | "expect") {
            break;
        }
        let recv = function.child_by_field_name("value")?;
        if recv.fkind() != "call_expression" {
            break;
        }
        cur = recv;
        peeled = true;
    }
    peeled.then_some(cur)
}
