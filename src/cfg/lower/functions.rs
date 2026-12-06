#[cfg(not(feature = "dynamic"))]
use crate::cfg::context::fn_dfs_index;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::ruby::mark_implicit_return;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::rust_returns::mark_tail_returns;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::calls::awaited_call;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::emit::create_body_graph;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::stores::{is_js_ts_lang, mark_aliased_defines, mark_nonlocal_defines};
#[cfg(not(feature = "dynamic"))]
use crate::cfg::summaries::build_callee_site;
use crate::cfg::*;

/// Whether `func` is a callback whose return value the caller throws away:
/// an argument of `forEach` / `for_each`, or of a Python `map(..)` used as a
/// statement.  A handle such a callback opens never reaches anyone.
pub(in crate::cfg) fn callback_result_is_discarded(func: Node, code: &[u8]) -> bool {
    let Some(args) = func.parent() else {
        return false;
    };
    if !matches!(args.fkind(), "arguments" | "argument_list") {
        return false;
    }
    let Some(call) = args.parent() else {
        return false;
    };
    let Some(callee) = call
        .child_by_field_name("function")
        .or_else(|| call.child_by_field_name("name"))
    else {
        return false;
    };
    let Ok(text) = callee.utf8_text(code) else {
        return false;
    };
    let leaf = text.rsplit(['.', ':']).next().unwrap_or(text);
    match leaf {
        "forEach" | "for_each" => true,
        "map" if text == "map" => call
            .parent()
            .is_some_and(|p| p.fkind() == "expression_statement"),
        _ => false,
    }
}

#[cfg(not(feature = "dynamic"))]
/// A function item: a header node and its body as a separate body CFG. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_function_arm<'a>(
    ast: Node<'a>,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &'a [u8],
    summaries: &mut FuncSummaries,
    file_path: &str,
    enclosing_func: Option<&str>,
    analysis_rules: Option<&LangAnalysisRules>,
    bodies: &mut Vec<BodyCfg>,
    next_body_id: &mut u32,
    current_body_id: BodyId,
) -> Vec<NodeIndex> {
    // A function declared in a `finally` clause lowered a second time
    // for the early-exit paths: the first copy registered its body.
    if in_duplicate_finally_copy() {
        let placeholder = g.add_node(make_empty_node_info(
            StmtKind::Seq,
            (ast.start_byte(), ast.end_byte()),
            enclosing_func,
        ));
        connect_all(g, preds, placeholder, EdgeKind::Seq);
        return vec![placeholder];
    }

    // ── 1) Extract function name ──────────────────────────────────────
    // Lambda expressions don't have meaningful names; force the
    // synthetic anon name to avoid C++ lambdas picking up parameter
    // names via "declarator".
    let fn_name = if ast.fkind() == "lambda_expression" {
        anon_fn_name(ast.start_byte())
    } else {
        ast.child_by_field_name("name")
            .or_else(|| {
                params::c_function_declarator(ast).and_then(|d| d.child_by_field_name("declarator"))
            })
            .or_else(|| ast.child_by_field_name("declarator"))
            .and_then(|n| {
                let mut tmp = Vec::new();
                collect_idents(n, code, &mut tmp);
                tmp.into_iter().next()
            })
            .unwrap_or_else(|| anon_fn_name(ast.start_byte()))
    };

    // When the grammar-level name is anonymous, try to derive a binding
    // name from the surrounding declaration or assignment. This lets
    // `var h = function(x){...}` / `this.run = () => {...}` participate
    // in callback resolution, callers referencing `h` or `run` can
    // find the body via `resolve_local_func_key` and intra-file calls
    // like `h()` can resolve to the anonymous body's summary. Without
    // this, the body is keyed with the synthetic anon name and there
    // is no path from the variable identifier to the body.
    let fn_name = if is_anon_fn_name(&fn_name) {
        derive_anon_fn_name_from_context(ast, lang, code).unwrap_or(fn_name)
    } else {
        fn_name
    };

    let is_anon = is_anon_fn_name(&fn_name);
    let (param_meta, variadic_min_arity) = params::function_signature(ast, lang, code);
    let param_count = param_meta.len();
    let param_names: Vec<String> = param_meta.iter().map(|(n, _, _)| n.clone()).collect();
    let param_types: Vec<Option<crate::ssa::type_facts::TypeKind>> =
        param_meta.iter().map(|(_, t, _)| t.clone()).collect();
    let param_destructured_fields: Vec<Vec<String>> = param_meta
        .iter()
        .map(|(_, _, siblings)| siblings.clone())
        .collect();

    // ── 1b) Compute identity discriminators ───────────────────────────
    let (fn_container, fn_kind) = compute_container_and_kind(ast, ast.fkind(), &fn_name, code);
    // Disambiguator: depth-first preorder index of this function node
    // within the file.  Always populated so two same-name, same-
    // container definitions never collide (e.g. duplicate defs in a
    // file, overload-like patterns, nested defs with identical names
    // in sibling scopes).  Stable against unrelated edits above the
    // function.  Falls back to the start byte when the DFS-index
    // map is absent (tests bypassing build_cfg).
    let fn_disambig: Option<u32> =
        Some(fn_dfs_index(ast.start_byte()).unwrap_or(ast.start_byte() as u32));

    // ── 2) Create a separate body graph for this function ─────────────
    let (mut fn_graph, fn_entry, fn_exit) =
        create_body_graph(ast.start_byte(), ast.end_byte(), Some(&fn_name));

    let body_ast = match ast.child_by_field_name("body").or_else(|| {
        let mut c = ast.walk();
        ast.children(&mut c)
            .find(|n| matches!(lookup_node(lang, n), Kind::Block | Kind::SourceFile))
    }) {
        Some(b) => b,
        None => {
            warn!(
                "fn without body (forward decl / abstract / error recovery): kind={} name=’{}’",
                ast.fkind(),
                fn_name
            );
            // Insert placeholder in parent graph and skip body processing
            let placeholder = g.add_node(make_empty_node_info(
                StmtKind::Seq,
                (ast.start_byte(), ast.end_byte()),
                enclosing_func,
            ));
            connect_all(g, preds, placeholder, EdgeKind::Seq);
            return vec![placeholder];
        }
    };

    // Allocate a BodyId for this function
    let fn_body_id = BodyId(*next_body_id);
    *next_body_id += 1;

    let entry_preds = inject_framework_param_sources(
        ast,
        code,
        analysis_rules,
        &mut fn_graph,
        fn_entry,
        Some(&fn_name),
    );

    // Go typed formals (`req *http.Request`, `ctx *gin.Context`,
    // `w http.ResponseWriter`, `c *http.Client`) classify under their
    // canonical receiver prefix while this body (and any closure
    // nested in it) is built.
    //
    // Rust `conn: &Connection` formals take the `DatabaseConnection`
    // prefix the same way.
    let receiver_aliases = match lang {
        "go" => Some(crate::labels::push_receiver_aliases(
            params::go_receiver_alias_frame(ast, code),
        )),
        "rust" => Some(crate::labels::push_receiver_aliases(
            params::rust_receiver_alias_frame(ast, code),
        )),
        "typescript" | "tsx" => Some(crate::labels::push_receiver_aliases(
            params::hono_receiver_alias_frame(ast, code),
        )),
        _ => None,
    };
    // Import names a local rebinds in this function do not resolve to
    // the package while it is built.
    if lang == "go" {
        crate::cfg::enter_go_function(ast, code);
    }

    let mut fn_call_ordinal: u32 = 0;
    let mut fn_breaks = Vec::new();
    let mut fn_continues = Vec::new();
    let mut fn_throws = Vec::new();
    let catching_scope = blocks::CatchingTryScope::function_body();
    let params_scope = blocks::FunctionParamsScope::enter(&param_names);
    let body_exits = build_sub(
        body_ast,
        &entry_preds,
        &mut fn_graph,
        lang,
        code,
        summaries,
        file_path,
        Some(&fn_name),
        &mut fn_call_ordinal,
        analysis_rules,
        &mut fn_breaks,
        &mut fn_continues,
        &mut fn_throws,
        bodies,
        next_body_id,
        fn_body_id,
    );
    drop(params_scope);
    drop(catching_scope);
    let returned_request_text = (lang == "rust")
        .then(|| crate::cfg::rust_returned_text::returned_text(ast, code))
        .flatten();
    drop(receiver_aliases);

    // An expression body (`() => fs.createReadStream(p)`,
    // `lambda: open(p)`) is the function's return value.
    if matches!(
        lang,
        "javascript" | "typescript" | "tsx" | "python" | "rust"
    ) && lookup_node(lang, body_ast) != Kind::Block
        && !callback_result_is_discarded(ast, code)
    {
        // `async (s) => await s.read(x)` returns the awaited call,
        // which build_sub lowered as the body's node.
        let returned = if matches!(lang, "javascript" | "typescript" | "tsx") {
            awaited_call(body_ast, lang).unwrap_or(body_ast)
        } else {
            body_ast
        };
        mark_implicit_return(&mut fn_graph, returned, &body_exits, lang, code);
    }
    if lang == "rust" {
        mark_tail_returns(
            &mut fn_graph,
            fn_exit,
            body_ast,
            &body_exits,
            &param_names,
            code,
        );
    }

    // ── 3) Wire exits to Exit node ────────────────────────────────────
    for &b in &body_exits {
        connect_all(&mut fn_graph, &[b], fn_exit, EdgeKind::Seq);
    }
    // Wire internal Return/Throw nodes to Exit (both terminate this
    // body).  A return that runs a `finally` clause first reaches
    // Exit through that clause's tail instead.  A throw that a handler
    // or `finally` clause of this body receives (it has an `Exception`
    // edge) leaves through that handler, unless it may also leave the
    // body: a try whose catch clauses are not known to receive it hands
    // it outward, so it ends among the body's own throws (`fn_throws`).
    let leaving_throws: HashSet<NodeIndex> = fn_throws.iter().copied().collect();
    for idx in fn_graph.node_indices().collect::<Vec<_>>() {
        if matches!(fn_graph[idx].kind, StmtKind::Return | StmtKind::Throw)
            && idx != fn_exit
            && !fn_graph[idx].finally_return
            && !(fn_graph[idx].kind == StmtKind::Throw
                && !leaving_throws.contains(&idx)
                && fn_graph
                    .edges(idx)
                    .any(|e| *e.weight() == EdgeKind::Exception))
            && !fn_graph.contains_edge(idx, fn_exit)
        {
            connect_all(&mut fn_graph, &[idx], fn_exit, EdgeKind::Seq);
        }
    }

    if matches!(lang, "c" | "cpp") {
        c_labels::connect_detached_labels(body_ast, code, &mut fn_graph, fn_entry);
    }

    // ── 4) Light-weight dataflow on the body graph ────────────────────
    let mut var_taint = HashMap::<String, Cap>::new();
    let mut node_bits = HashMap::<NodeIndex, Cap>::new();
    let mut fn_src_bits = Cap::empty();
    let mut fn_sani_bits = Cap::empty();
    let mut fn_sink_bits = Cap::empty();
    let mut callees = Vec::<crate::summary::CalleeSite>::new();
    let mut tainted_sink_params: Vec<usize> = Vec::new();

    for idx in fn_graph.node_indices() {
        let info = &fn_graph[idx];
        if let Some(callee) = &info.call.callee {
            let site = build_callee_site(callee, info, lang, code);
            // Dedup by (name, arity, receiver, qualifier, ordinal).  A
            // single function may legitimately contain multiple distinct
            // calls to the same callee (e.g. different ordinals or
            // different receivers); all of those are kept.
            if !callees.iter().any(|c| {
                c.name == site.name
                    && c.arity == site.arity
                    && c.receiver == site.receiver
                    && c.qualifier == site.qualifier
                    && c.ordinal == site.ordinal
            }) {
                callees.push(site);
            }
        }
        for lbl in &info.taint.labels {
            match *lbl {
                DataLabel::Source(bits) => fn_src_bits |= bits,
                DataLabel::Sanitizer(bits) => fn_sani_bits |= bits,
                DataLabel::Sink(bits) => {
                    fn_sink_bits |= bits;
                    for u in &info.taint.uses {
                        if crate::cfg::summaries::reads_sink_operand(info, lang, bits, u)
                            && let Some(pos) = param_names.iter().position(|p| p == u)
                            && !tainted_sink_params.contains(&pos)
                        {
                            tainted_sink_params.push(pos);
                        }
                    }
                }
            }
        }
        let mut in_bits = Cap::empty();
        for u in &info.taint.uses {
            if let Some(b) = var_taint.get(u) {
                in_bits |= *b;
            }
        }
        let mut out_bits = in_bits;
        for lab in &info.taint.labels {
            match *lab {
                DataLabel::Source(bits) => out_bits |= bits,
                DataLabel::Sanitizer(bits) => out_bits &= !bits,
                DataLabel::Sink(_) => {}
            }
        }
        if let Some(def) = &info.taint.defines {
            if out_bits.is_empty() {
                var_taint.remove(def);
            } else {
                var_taint.insert(def.clone(), out_bits);
            }
        }
        node_bits.insert(idx, out_bits);
    }
    for (&idx, &bits) in &node_bits {
        if fn_graph[idx].kind == StmtKind::Return {
            fn_src_bits |= bits;
        }
    }
    for &pred in &body_exits {
        if let Some(&bits) = node_bits.get(&pred) {
            fn_src_bits |= bits;
        }
    }

    // ── propagating_params ────────────────────────────────────────────
    let propagating_params = {
        let mut params = Vec::new();
        for (i, pname) in param_names.iter().enumerate() {
            let mut flows = false;
            for &idx in node_bits.keys() {
                if fn_graph[idx].kind == StmtKind::Return {
                    for u in &fn_graph[idx].taint.uses {
                        if u == pname {
                            flows = true;
                        }
                        if let Some(bits) = var_taint.get(u)
                            && !bits.is_empty()
                            && var_taint.contains_key(pname)
                        {
                            flows = true;
                        }
                    }
                }
            }
            if !flows {
                for &exit_pred in &body_exits {
                    let info = &fn_graph[exit_pred];
                    for u in &info.taint.uses {
                        if u == pname {
                            flows = true;
                        }
                    }
                    if let Some(def) = &info.taint.defines
                        && def == pname
                    {
                        flows = true;
                    }
                }
            }
            if flows {
                params.push(i);
            }
        }
        params
    };

    tainted_sink_params.sort_unstable();
    tainted_sink_params.dedup();

    // ── 5) Store summary (entry/exit are body-local) ──────────────────
    let key = FuncKey::from_parts(
        Lang::from_slug(lang).unwrap_or(Lang::Rust),
        file_path.to_owned(),
        fn_container.clone(),
        fn_name.clone(),
        Some(param_count),
        fn_disambig,
        fn_kind,
    )
    .with_variadic_min_arity(variadic_min_arity);
    let body_func_key = key.clone();
    summaries.insert(
        key,
        LocalFuncSummary {
            entry: fn_entry,
            source_caps: fn_src_bits,
            sanitizer_caps: fn_sani_bits,
            sink_caps: fn_sink_bits,
            param_count,
            param_names: param_names.clone(),
            python_predicate_signature: if lang == "python"
                && param_count > 0
                && (!fn_sink_bits.is_empty() || !callees.is_empty())
            {
                crate::cfg::python_predicate::exported_signature(ast, code)
            } else {
                None
            },
            propagating_params,
            tainted_sink_params,
            callees,
            container: fn_container,
            disambig: fn_disambig,
            kind: fn_kind,
        },
    );

    // ── 5b) Flag assignments to names this body never declares ───────
    mark_nonlocal_defines(&mut fn_graph, ast, lang, code, &param_names);
    mark_aliased_defines(&mut fn_graph, ast, lang, code);

    // ── 6) Push BodyCfg ───────────────────────────────────────────────
    let declared_names = if is_js_ts_lang(lang) {
        let mut names = param_names.clone();
        for fields in &param_destructured_fields {
            names.extend(fields.iter().cloned());
        }
        collect_js_declared_names(ast, code, true, &mut names);
        names.sort_unstable();
        names.dedup();
        names
    } else {
        Vec::new()
    };
    let auth_decorators = extract_auth_decorators(ast, lang, code);
    let field_accessor = if lang == "php" && !is_anon {
        accessors::php_accessor(ast, code, &param_names)
    } else {
        None
    };
    let param_classes = if lang == "php" {
        accessors::php_param_classes(ast, code)
    } else {
        Vec::new()
    };
    let route_captures = extract_route_path_captures(ast, lang, code);
    let mut param_route_capture: Vec<bool> = if lang == "java" {
        params::java_request_bound_flags(ast, code, param_names.len())
    } else if route_captures.is_empty() {
        vec![false; param_names.len()]
    } else {
        param_names
            .iter()
            .map(|n| {
                let lc = n.to_ascii_lowercase();
                route_captures.iter().any(|c| c == &lc)
            })
            .collect()
    };
    if lang == "python" {
        python_flask_fields::mark_bound_formals(ast, code, &param_names, &mut param_route_capture);
    }
    bodies.push(BodyCfg {
        meta: BodyMeta {
            returned_request_text,
            id: fn_body_id,
            kind: if is_anon {
                BodyKind::AnonymousFunction
            } else {
                BodyKind::NamedFunction
            },
            name: if is_anon { None } else { Some(fn_name.clone()) },
            params: param_names,
            param_types,
            param_destructured_fields,
            param_count,
            span: (ast.start_byte(), ast.end_byte()),
            parent_body_id: Some(current_body_id),
            func_key: Some(body_func_key),
            auth_decorators,
            param_route_capture,
            declared_names,
            field_accessor,
            param_classes,
        },
        graph: fn_graph,
        entry: fn_entry,
    });

    // ── 7) Insert placeholder in parent graph ─────────────────────────
    // Declaration-marker only: no defines, uses, callee, or labels.
    let placeholder = g.add_node(make_empty_node_info(
        StmtKind::Seq,
        (ast.start_byte(), ast.end_byte()),
        enclosing_func,
    ));
    connect_all(g, preds, placeholder, EdgeKind::Seq);

    vec![placeholder]
}
