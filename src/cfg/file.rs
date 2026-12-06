use crate::cfg::context::{clear_fn_dfs_indices, populate_fn_dfs_indices};
use crate::cfg::expressions::go_collections::{mark_shared_map_lookups, mark_unstable_elem_bases};
use crate::cfg::lower::calls::apply_promisify_labels;
use crate::cfg::lower::emit::create_body_graph;
use crate::cfg::lower::stores::is_js_ts_lang;
use crate::cfg::*;

/// Languages whose `x = cond ? a : b` assignments lower to a CFG diamond
/// (see `conditions::build_ternary_diamond`).
pub(in crate::cfg) fn ternary_split_lang(lang: &str) -> bool {
    matches!(
        lang,
        "javascript" | "typescript" | "tsx" | "java" | "python" | "ruby" | "php"
    )
}

pub(crate) struct RustProjectScope {
    pub(crate) standard_maps: bool,
    pub(crate) standard_vectors: bool,
}

/// Build an intraprocedural CFG and return (graph, entry_node).
///
/// * Walks the Tree‑Sitter AST.
/// * Creates `StmtKind::*` nodes only for *statement‑level* constructs to keep
///   the graph compact.
/// * Wires a synthetic `Entry` node in front and a synthetic `Exit` node after
///   all real sinks.
#[cfg(test)]
pub(crate) fn build_cfg<'a>(
    tree: &'a Tree,
    code: &'a [u8],
    lang: &str,
    file_path: &str,
    analysis_rules: Option<&LangAnalysisRules>,
) -> FileCfg {
    build_cfg_with_project_scope(
        tree,
        code,
        lang,
        file_path,
        analysis_rules,
        None,
        RustProjectScope {
            standard_maps: true,
            standard_vectors: false,
        },
    )
}
pub(crate) fn build_cfg_with_project_scope<'a>(
    tree: &'a Tree,
    code: &'a [u8],
    lang: &str,
    file_path: &str,
    analysis_rules: Option<&LangAnalysisRules>,
    packages: Option<&MongoPackages>,
    project: RustProjectScope,
) -> FileCfg {
    debug!(target: "cfg", "Building CFG for {:?}", tree.root_node());
    // Node kinds and their classes for this file's grammar, read by
    // `fkind()` / `lookup_node()` until the scope drops at the end.
    let _kind_table = fast_kind::install(&tree.language(), lang);
    let _macro_operands = matches!(lang, "c" | "cpp")
        .then(|| c_identifier_macros::FileScope::enter(tree.root_node(), code));
    let _object_projections = is_js_ts_lang(lang).then(js_object_projection::FileScope::enter);
    let _template_compilers =
        is_js_ts_lang(lang).then(|| js_template_compilers::FileScope::enter(tree, code));
    let _session_fields = is_js_ts_lang(lang)
        .then(|| js_http_route_proof::session_fields::FileScope::enter(tree.root_node(), code));
    let _h3 = is_js_ts_lang(lang)
        .then(|| js_http_route_proof::h3::FileScope::enter(tree.root_node(), code));
    let _rust_fs = (lang == "rust").then(|| rust_fs::Scope::enter(tree.root_node(), code));
    let _java_switch_scope = (lang == "java").then(java_switch::SourceScope::enter);
    #[cfg(not(feature = "dynamic"))]
    let _macro_scope = matches!(lang, "c" | "cpp").then(c_labels::MacroScope::enter);

    // Populate the per-file structural DFS-index map before any build_sub
    // call reads from it.  Cleared unconditionally at the end of this
    // function so thread-local state never leaks between files.
    populate_fn_dfs_indices(tree, lang);

    // harvest DTO class definitions before any param classifier
    // runs.  Empty for languages without a collector.  Cleared
    // alongside the DFS map at end-of-build_cfg.
    DTO_CLASSES.with(|cell| {
        *cell.borrow_mut() = dto::collect_dto_classes(tree.root_node(), lang, code);
    });
    // harvest same-file `type X = Map<...>` / `Set<...>` / `T[]`
    // aliases so JS/TS param classifiers resolve `m: ElementsMap`
    // to `LocalCollection`.  Empty for non-JS/TS languages.
    TYPE_ALIAS_LC.with(|cell| {
        *cell.borrow_mut() =
            dto::collect_type_alias_local_collections(tree.root_node(), lang, code);
    });
    // harvest per-function local-receiver type bindings, so a chained
    // inner call (`sess.createNativeQuery(sql).getResultList()`) can
    // rewrite the receiver `sess` to its type prefix
    // (`HibernateSession`) when the legacy literal-receiver classify
    // misses.  Java-only today; the helper is lang-agnostic, gated on
    // `constructor_type` recognising the RHS callee.
    populate_local_receiver_types(tree, lang, code);
    // bind the local names of `from flask import abort` (and friends) so
    // the builder dead-ends those calls like `sys.exit`.
    if lang == "python" {
        PYTHON_NORETURN_IMPORTS.with(|cell| {
            *cell.borrow_mut() = collect_python_noreturn_imports(tree.root_node(), code);
        });
    }
    literals::clear_ruby_scope_bindings();
    if lang == "rust" {
        rust_receivers::populate(tree, code);
        language::rust_returns::collect_standard_names(tree.root_node(), code);
        rust_request::populate(tree, code, analysis_rules.map(|r| r.frameworks.as_slice()));
    }
    // Receiver-alias frames are scoped to function bodies by guards in
    // `build_sub`; start from an empty stack regardless.
    crate::labels::clear_receiver_aliases();
    params::clear_go_struct_typed_fields();

    // Create the top-level body graph (BodyId(0)).
    let (mut g, entry, exit) = create_body_graph(0, code.len(), None);

    let mut summaries = FuncSummaries::new();
    let mut bodies: Vec<BodyCfg> = Vec::new();
    // BodyId(0) is reserved for top-level; function bodies start at 1.
    let mut next_body_id: u32 = 1;

    // Build the body below the synthetic ENTRY.
    let mut top_ordinal: u32 = 0;
    let mut top_breaks = Vec::new();
    let mut top_continues = Vec::new();
    let mut top_throws = Vec::new();
    // Python: the file's `from M import n` bindings, consulted by label
    // classification while the nodes are built and kept on the `FileCfg` for
    // the taint passes (see `extract_python_import_paths`).
    let python_imports = if lang == "python" {
        extract_python_import_paths(tree, code)
    } else {
        HashMap::new()
    };
    let mut build_top_level = || {
        build_sub(
            tree.root_node(),
            &[entry],
            &mut g,
            lang,
            code,
            &mut summaries,
            file_path,
            None,
            &mut top_ordinal,
            analysis_rules,
            &mut top_breaks,
            &mut top_continues,
            &mut top_throws,
            &mut bodies,
            &mut next_body_id,
            BodyId(0),
        )
    };
    // JS/TS call-shape rules (tagged SQL templates) read the import view
    // while the CFG is built, the same way Python's do.
    let js_imports = if matches!(lang, "javascript" | "typescript" | "tsx") {
        extract_local_import_view(tree, code)
    } else {
        HashMap::new()
    };
    let ts_purifier = matches!(lang, "typescript" | "tsx")
        && js_package_calls::import_assignment(tree.root_node(), code, "isomorphic-dompurify")
            .is_some();
    let exits = if lang == "python" {
        python_bindings::with_bindings(tree.root_node(), code, || {
            if python_imports.is_empty() {
                build_top_level()
            } else {
                crate::ssa::type_facts::with_file_imports(Some(&python_imports), build_top_level)
            }
        })
    } else if lang == "rust" {
        super::rust_std_names::with_file_scope(tree.root_node(), code, project, build_top_level)
    } else if lang == "java" {
        java_literal_lists::with_file_scope(tree.root_node(), code, build_top_level)
    } else if lang == "go" {
        // Go label rules read import aliases while the nodes are built.
        let package = packages
            .and_then(|p| p.import_path(std::path::Path::new(file_path)))
            .or_else(|| go_mongo::pkg(tree.root_node(), code))
            .unwrap_or_default();
        let imports = go_imports(tree.root_node(), code);
        let websocket_destinations = go_mongo::websocket::destinations(
            tree.root_node(),
            code,
            &imports,
            packages,
            std::path::Path::new(file_path),
        );
        let response_bodies = go_mongo::response_body::reads(
            tree.root_node(),
            code,
            &imports,
            packages,
            std::path::Path::new(file_path),
        );
        let logs = super::go_append_log::sites(tree.root_node(), code, &imports);
        super::imports::with_go_file_imports(
            imports,
            package,
            websocket_destinations,
            logs,
            response_bodies,
            build_top_level,
        )
    } else if !js_imports.is_empty() || ts_purifier {
        crate::ssa::type_facts::with_file_imports(Some(&js_imports), || {
            if ts_purifier
                || js_imports
                    .values()
                    .any(|module| module == "isomorphic-dompurify")
            {
                js_html_sanitizers::with_default_policy_calls(tree, code, build_top_level)
            } else {
                build_top_level()
            }
        })
    } else {
        build_top_level()
    };
    debug!(target: "cfg", "exits: {:?}", exits);
    // Wire every real exit to our synthetic EXIT node.
    for e in exits {
        connect_all(&mut g, &[e], exit, EdgeKind::Seq);
    }

    debug!(target: "cfg", "CFG DONE, top-level nodes: {}, bodies: {}", g.node_count(), bodies.len() + 1);

    if cfg!(debug_assertions) {
        for idx in g.node_indices() {
            debug!(target: "cfg", "  node {:>3}: {:?}", idx.index(), g[idx]);
        }
        for e in g.edge_references() {
            debug!(
                target: "cfg",
                "  edge {:>3} → {:<3} ({:?})",
                e.source().index(),
                e.target().index(),
                e.weight()
            );
        }
        let mut reachable: HashSet<NodeIndex> = Default::default();
        let mut bfs = Bfs::new(&g, entry);
        while let Some(nx) = bfs.next(&g) {
            reachable.insert(nx);
        }
        debug!(
            target: "cfg",
            "reachable nodes: {}/{}",
            reachable.len(),
            g.node_count()
        );
        if reachable.len() != g.node_count() {
            let unreachable: Vec<_> = g
                .node_indices()
                .filter(|i| !reachable.contains(i))
                .collect();
            debug!(target: "cfg", "‼︎ unreachable nodes: {:?}", unreachable);
        }
        let doms: Dominators<_> = simple_fast(&g, entry);
        debug!(target: "cfg", "dominator tree computed (len = {:?})", doms);
    }

    // Insert top-level body at position 0.
    let top_declared_names = if is_js_ts_lang(lang) {
        let mut names = Vec::new();
        collect_js_declared_names(tree.root_node(), code, false, &mut names);
        names.sort_unstable();
        names.dedup();
        names
    } else {
        Vec::new()
    };
    #[cfg(feature = "dynamic")]
    let toplevel = BodyCfg {
        meta: BodyMeta {
            id: BodyId(0),
            kind: BodyKind::TopLevel,
            returned_request_text: None,
            name: None,
            params: Vec::new(),
            param_types: Vec::new(),
            param_destructured_fields: Vec::new(),
            param_count: 0,
            span: (0, code.len()),
            parent_body_id: None,
            func_key: None,
            auth_decorators: Vec::new(),
            param_route_capture: Vec::new(),
            declared_names: top_declared_names,
        },
        graph: g,
        entry,
    };

    #[cfg(not(feature = "dynamic"))]
    let toplevel = BodyCfg {
        meta: BodyMeta {
            id: BodyId(0),
            kind: BodyKind::TopLevel,
            returned_request_text: None,
            name: None,
            params: Vec::new(),
            param_types: Vec::new(),
            param_destructured_fields: Vec::new(),
            param_count: 0,
            span: (0, code.len()),
            parent_body_id: None,
            func_key: None,
            auth_decorators: Vec::new(),
            param_route_capture: Vec::new(),
            declared_names: top_declared_names,
            field_accessor: None,
            param_classes: Vec::new(),
        },
        graph: g,
        entry,
    };

    bodies.insert(0, toplevel);
    // Sort by BodyId so that bodies[i].meta.id == BodyId(i).
    // Nested functions are pushed before their parents during build_sub,
    // so the Vec may be out of order before this sort.
    bodies.sort_by_key(|b| b.meta.id);
    if lang == "python" {
        python_returned_closure::resolve_calls(&mut bodies, tree.root_node(), code);
    }

    drop_written_file_scope_literals(&mut bodies, lang);
    literals::drop_address_taken_pointer_reads(&mut bodies, lang, tree.root_node(), code);

    // Leading identifiers of URL-building strings (`API + id`) resolve against
    // the file's module-level string constants, now that every body exists.
    module_consts::resolve_prefix_idents(&mut bodies);
    module_consts::resolve_root_idents(&mut bodies, lang, code);
    if lang == "rust" {
        literals::mark_rust_path_shapes(&mut bodies, tree.root_node(), code);
    }

    // Extract import alias bindings for JS/TS files.
    let import_bindings = if matches!(
        lang,
        "javascript" | "typescript" | "tsx" | "python" | "php" | "rust"
    ) {
        extract_import_bindings(tree, code)
    } else {
        HashMap::new()
    };

    // Extract promisify-alias bindings (JS/TS only).  Applies a post-pass
    // over every call node whose callee is a recorded alias so the wrapped
    // function's labels (source/sanitizer/sink) carry through to the alias.
    let promisify_aliases = if matches!(lang, "javascript" | "typescript" | "tsx") {
        extract_promisify_aliases(tree, code)
    } else {
        HashMap::new()
    };

    if lang == "ruby" {
        keyword_args::reorder_keyword_args(&mut bodies, &summaries);
    }

    let extra = analysis_rules.map(|r| r.extra_labels.as_slice());
    if !promisify_aliases.is_empty() {
        apply_promisify_labels(&mut bodies, &promisify_aliases, lang, extra);
    }

    // Phase 05 — JS/TS gated FILE_IO sinks (`readFile`, `writeFile`, ...)
    // for `node:fs/promises` callees. Runs after CFG construction so the
    // per-file local-import view is available; classify_all_ctx looks up
    // each call's leading identifier in the view to decide whether the
    // ImportedFromModule gate fires.
    let local_imports = if matches!(lang, "javascript" | "typescript" | "tsx") {
        js_returned_records::mark(&mut bodies, tree.root_node(), code, |node| {
            helpers::first_member_label(node, lang, code, extra)
                .filter(|label| matches!(label, DataLabel::Source(_)))
        });
        let local_imports = extract_local_import_view(tree, code);
        if !local_imports.is_empty() {
            apply_gated_label_rules(&mut bodies, lang, extra, &local_imports, tree, code);
            #[cfg(not(feature = "dynamic"))]
            if local_imports
                .values()
                .any(|m| matches!(m.as_str(), "child_process" | "node:child_process"))
            {
                js_command_output::label_captured_reads(&mut bodies, tree, code);
            }
        }
        if local_imports
            .values()
            .any(|module| matches!(module.as_str(), "net" | "node:net"))
        {
            js_destination_sinks::label_calls(&mut bodies, tree, lang, code);
        }
        js_host_guard::suppress_checked_destinations(&mut bodies, tree, lang, code, |node| {
            js_http_context::request_data(node, code)
        });
        if local_imports
            .values()
            .any(|module| matches!(module.as_str(), "fs" | "node:fs"))
        {
            js_destination_sinks::suppress_confined_unlinks(&mut bodies, tree, lang, code);
        }
        local_imports
    } else {
        // Empty for every language but Python, whose view holds dotted paths.
        python_imports
    };

    retain_sound_const_collections(&mut bodies, tree.root_node(), lang, code);
    // Only the operator policy labels environment reads as operator config
    // and needs each read's name checked.
    if crate::utils::analysis_options::env_reads_are_operator_input() {
        env_reads::decide_env_read_sources(
            &mut bodies,
            &mut summaries,
            tree.root_node(),
            lang,
            code,
            extra,
        );
    }

    if lang == "go" {
        language::go::mark_fixed_return_calls(&mut bodies, tree.root_node(), code);
        go_text_template::mark(&mut bodies, tree.root_node(), code);
        go_mongo::annotate(
            &mut bodies,
            &mut summaries,
            tree.root_node(),
            code,
            std::path::Path::new(file_path),
            packages,
        );
        mark_shared_map_lookups(&mut bodies);
        mark_unstable_elem_bases(&mut bodies, tree.root_node(), code);
        language::go::tuple_slots::mark(&mut bodies, tree.root_node(), code);
    }
    #[cfg(not(feature = "dynamic"))]
    let rust_credential_comparisons = if lang == "rust" {
        rust_credential::collect(tree.root_node(), code)
    } else {
        Vec::new()
    };
    if lang == "rust" {
        language::rust_returns::mark_constant_call_uses(&mut bodies, tree.root_node(), code);
        language::rust_returns::clear_standard_names();
    }

    // Clear the per-file DFS-index map so it does not leak to the next
    // file built on this thread.
    clear_fn_dfs_indices();
    // same hygiene for the DTO map.
    DTO_CLASSES.with(|cell| cell.borrow_mut().clear());
    TYPE_ALIAS_LC.with(|cell| cell.borrow_mut().clear());
    LOCAL_RECEIVER_TYPES.with(|cell| cell.borrow_mut().clear());
    PYTHON_NORETURN_IMPORTS.with(|cell| cell.borrow_mut().clear());
    literals::clear_ruby_scope_bindings();
    rust_receivers::clear();
    rust_request::clear();
    crate::labels::clear_receiver_aliases();
    params::clear_go_struct_typed_fields();

    // collect every
    // declared inheritance / impl / implements relationship in the
    // file.  Per-language extractor in `cfg::hierarchy`; empty for
    // Go and C.  Each `(sub, super)` pair gets duplicated onto every
    // FuncSummary produced for the file by
    // `crate::cfg::export_summaries` so the information persists
    // through SQLite round-trips and re-merges into
    // `crate::callgraph::TypeHierarchyIndex` at call-graph build time.
    let hierarchy_edges = hierarchy::collect_hierarchy_edges(tree.root_node(), lang, code);

    // Phase 10 — Next.js entry-point detection.  Empty for non-JS/TS
    // languages; for JS/TS, keys each detected entry function by its
    // tree-sitter byte span so the SSA pass can match against
    // [`BodyMeta::span`] when seeding params.
    let entry_kinds = crate::entry_points::detect_entries_in_file(
        tree,
        code,
        std::path::Path::new(file_path),
        lang,
    );

    // Java safe-lookup field map: `final ... = Map.of(literal, literal, ...)`
    // declarations whose `.get(...)` results are bounded to the literal
    // set.  Empty for other languages.
    let safe_lookup_fields = safe_fields::collect_safe_lookup_fields(tree.root_node(), lang, code);

    // Java class-level constant scalars: `static final TYPE NAME = LITERAL;`
    // declarations whose name surfaces at a sink as a compile-time-bounded
    // value.  Empty for other languages.
    let class_constant_scalars =
        safe_fields::collect_class_constant_scalars(tree.root_node(), lang, code);
    let c_literal_returns = if lang == "c" {
        bodies
            .iter()
            .filter_map(|b| {
                b.meta.func_key.as_ref()?;
                let (start, end) = b.meta.span;
                let function = tree.root_node().descendant_for_byte_range(start, end)?;
                language::c_strings::returns_literal_text(function).then_some(b.meta.id)
            })
            .collect()
    } else {
        HashSet::new()
    };
    let java_constant_return_owners = if lang == "java" {
        let raw_lexing = std::cell::OnceCell::new();
        bodies
            .iter()
            .filter_map(|body| {
                if raw_lexing.get() == Some(&false) {
                    return None;
                }
                body.meta.func_key.as_ref()?;
                let (start, end) = body.meta.span;
                let method = tree.root_node().descendant_for_byte_range(start, end)?;
                let owner = crate::cfg_analysis::java_sql::constant_return_owner(method, code)?;
                raw_lexing
                    .get_or_init(|| java_source_matches_raw_lexing(code))
                    .then_some((body.meta.id, owner))
            })
            .collect()
    } else {
        HashMap::new()
    };

    FileCfg {
        #[cfg(not(feature = "dynamic"))]
        rust_credential_comparisons,
        bodies,
        summaries,
        import_bindings,
        promisify_aliases,
        hierarchy_edges,
        resolved_imports: Vec::new(),
        local_imports,
        isolated_module_record_fields: if is_js_ts_lang(lang) {
            language::js_properties::isolated_module_record_fields(tree.root_node(), code, lang)
        } else {
            HashMap::new()
        },
        entry_kinds,
        safe_lookup_fields,
        class_constant_scalars,
        c_literal_returns,
        java_constant_return_owners,
    }
}

/// C / C++: forget the literal of a file-scope name (`static char cmd[] =
/// "ls"`) that a call anywhere in the file writes through a modelled output
/// argument: the destination of `strcpy`, `strcat` or `snprintf`
/// ([`crate::labels::arg_propagation`]) or the buffer `fgets`, `recv` or
/// `scanf` fills ([`crate::labels::output_param_source_positions`]).  Such a
/// write is not a definition of the name, so the single-definition rule of
/// the file-scope constant checks would miss it.
fn drop_written_file_scope_literals(bodies: &mut [BodyCfg], lang: &str) {
    if !matches!(lang, "c" | "cpp") {
        return;
    }
    let Some(top) = bodies
        .iter()
        .position(|b| b.meta.kind == BodyKind::TopLevel)
    else {
        return;
    };
    let literals: HashSet<&str> = bodies[top]
        .graph
        .node_weights()
        .filter(|info| info.taint.const_text.is_some())
        .filter_map(|info| info.taint.defines.as_deref())
        .collect();
    if literals.is_empty() {
        return;
    }
    let mut written: HashSet<String> = HashSet::new();
    for info in bodies.iter().flat_map(|b| b.graph.node_weights()) {
        let Some(callee) = info.call.callee.as_deref() else {
            continue;
        };
        let to_args = info.arg_propagation(lang, callee).map(|p| p.to_args);
        let filled = crate::labels::output_param_source_positions(lang, callee);
        for pos in to_args.into_iter().chain(filled).flatten() {
            for name in info.call.arg_uses.get(*pos).into_iter().flatten() {
                if literals.contains(name.as_str()) {
                    written.insert(name.clone());
                }
            }
        }
    }
    if written.is_empty() {
        return;
    }
    for info in bodies[top].graph.node_weights_mut() {
        if info
            .taint
            .defines
            .as_deref()
            .is_some_and(|d| written.contains(d))
        {
            info.taint.const_text = None;
        }
    }
}

/// Keep `TaintMeta::const_collection` only on file-scope collections that
/// nothing else in the file can reach.
///
/// A literal collection is constant for a loop over it only while it is never
/// mutated, aliased or handed to other code.  Every identifier in the file
/// spelled like the collection must be its own declaration or the iterable of
/// a `for ... of/in` loop; any other mention (a `.push` call, an argument, an
/// export, a shadowing declaration) clears the flag.  The scan runs once per
/// file and only when a flagged collection exists.
fn retain_sound_const_collections(bodies: &mut [BodyCfg], root: Node, lang: &str, code: &[u8]) {
    if !matches!(lang, "javascript" | "typescript" | "tsx" | "python") {
        for body in bodies.iter_mut() {
            for info in body.graph.node_weights_mut() {
                info.taint.const_collection = false;
            }
        }
        return;
    }
    let mut names: HashSet<String> = HashSet::new();
    for body in bodies.iter() {
        for info in body.graph.node_weights() {
            if info.taint.const_collection
                && let Some(d) = info.taint.defines.as_deref()
            {
                names.insert(d.to_string());
            }
        }
    }
    if names.is_empty() {
        return;
    }
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        let mut cursor = n.walk();
        for child in n.children(&mut cursor) {
            stack.push(child);
        }
        if n.child_count() != 0 || !(n.fkind().ends_with("identifier") || n.fkind() == "constant") {
            continue;
        }
        let Some(text) = text_of(n, code) else {
            continue;
        };
        if !names.contains(&text) {
            continue;
        }
        let allowed = n.parent().is_some_and(|p| {
            let field_is = |f: &str| p.child_by_field_name(f).map(|c| c.id()) == Some(n.id());
            match p.fkind() {
                // `const NAMES = [..]`.  An exported declaration is
                // importable, and another module may mutate it.
                "variable_declarator" => {
                    field_is("name")
                        && !p
                            .parent()
                            .and_then(|d| d.parent())
                            .is_some_and(|e| e.fkind() == "export_statement")
                }
                // `NAMES = [..]` (Python).  A public module-level list can be
                // mutated by any importer; only private names and immutable
                // tuples are provably constant.
                "assignment" => {
                    field_is("left")
                        && (text.starts_with('_')
                            || p.child_by_field_name("right")
                                .is_some_and(|r| r.fkind() == "tuple"))
                }
                // `for (const x of NAMES)` / `for x in NAMES:`
                "for_in_statement" | "for_statement" => field_is("right"),
                _ => false,
            }
        });
        if !allowed {
            names.remove(&text);
            if names.is_empty() {
                break;
            }
        }
    }
    for body in bodies.iter_mut() {
        for info in body.graph.node_weights_mut() {
            if info.taint.const_collection
                && !info
                    .taint
                    .defines
                    .as_deref()
                    .is_some_and(|d| names.contains(d))
            {
                info.taint.const_collection = false;
            }
        }
    }
}
