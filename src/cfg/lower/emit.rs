use crate::cfg::expressions::go_collections::go_map_stores;
use crate::cfg::language::js_properties::{
    LOCATION_ORIGIN_PARTS, is_koa_json_body_assignment, is_location_origin_plus_pathname,
    pp_should_suppress_index_set,
};
use crate::cfg::lower::calls::apply_arg_source_bindings;
use crate::cfg::*;

/// Create a `NodeInfo` with only kind, span, and enclosing_func set.
/// All other fields are empty/default.
pub(in crate::cfg) fn make_empty_node_info(
    kind: StmtKind,
    span: (usize, usize),
    enclosing_func: Option<&str>,
) -> NodeInfo {
    NodeInfo {
        kind,
        ast: AstMeta {
            span,
            enclosing_func: enclosing_func.map(|s| s.to_owned()),
        },
        ..Default::default()
    }
}

/// Create a fresh body-level `Cfg` with synthetic Entry and Exit nodes.
pub(in crate::cfg) fn create_body_graph(
    span_start: usize,
    span_end: usize,
    enclosing_func: Option<&str>,
) -> (Cfg, NodeIndex, NodeIndex) {
    let mut g: Cfg = Graph::with_capacity(32, 64);
    let entry = g.add_node(make_empty_node_info(
        StmtKind::Entry,
        (span_start, span_start),
        enclosing_func,
    ));
    let exit = g.add_node(make_empty_node_info(
        StmtKind::Exit,
        (span_end, span_end),
        enclosing_func,
    ));
    (g, entry, exit)
}

/// Add the same edge (of the same kind) from every node in `froms` to `to`.
#[inline]
pub(in crate::cfg) fn connect_all(g: &mut Cfg, froms: &[NodeIndex], to: NodeIndex, kind: EdgeKind) {
    for &f in froms {
        debug!(target: "cfg", "edge {} → {} ({:?})", f.index(), to.index(), kind);
        g.add_edge(f, to, kind);
    }
}

/// Split a read-modify-write assignment whose right-hand side contains a
/// call (`q += fmt(x)`, `$h .= htmlspecialchars($y)`) into two nodes.
/// `call_node` keeps every label the statement classified with and
/// evaluates the right-hand side, but no longer defines or reads the
/// target.  A new unlabelled combine node then computes
/// `q = q <op> <call result>`; SSA lowering takes the call result from the
/// combine node's single predecessor (see [`NodeInfo::rmw_rhs_from_pred`]).
///
/// Kept as one node, the old `q` would sit in the call's implicit argument
/// group: a sink callee would report it as if it were passed in, and a
/// sanitizer callee would clear taint on `q` that the call never touched.
///
/// Logical forms (`x ||= f()`, `x ??= f()`) stay one node: the result is
/// either the old value or the call result, never a combination, and the
/// memoised-acquire idiom (`conn ||= PG::Connection.new(..)`) relies on the
/// call node defining the target for type and resource tracking.
///
/// Returns the node later statements continue from: the combine node when
/// the statement was split, otherwise `call_node`.
pub(in crate::cfg) fn split_rmw_call(
    g: &mut Cfg,
    call_node: NodeIndex,
    ast: Node,
    lang: &str,
    code: &[u8],
    analysis_rules: Option<&LangAnalysisRules>,
) -> NodeIndex {
    let Some(rmw) = rmw_statement(ast, lang) else {
        if lang == "rust" {
            let mut next = call_node;
            for write in rust_string_mutation::define_fields(ast) {
                let node = g.add_node(NodeInfo {
                    ast: g[call_node].ast.clone(),
                    ..write
                });
                connect_all(g, &[next], node, EdgeKind::Seq);
                next = node;
            }
            if let Some((mut write, arg)) = rust_string_mutation::writeback(ast) {
                let destination = g[call_node].taint.defines.take();
                if let Some(arg) = arg {
                    let function = g[call_node].ast.enclosing_func.clone();
                    let ordinal = g[call_node].call.call_ordinal;
                    let eval = push_node(
                        g,
                        StmtKind::Call,
                        arg,
                        lang,
                        code,
                        function.as_deref(),
                        ordinal,
                        analysis_rules,
                    );
                    connect_all(g, &[next], eval, EdgeKind::Seq);
                    next = eval;
                    write.rmw_rhs_from_pred = true;
                }
                let node = g.add_node(NodeInfo {
                    ast: g[call_node].ast.clone(),
                    ..write
                });
                connect_all(g, &[next], node, EdgeKind::Seq);
                next = node;
                if let Some(name) = destination {
                    let unit = g.add_node(NodeInfo {
                        kind: StmtKind::Seq,
                        ast: g[call_node].ast.clone(),
                        taint: TaintMeta {
                            defines: Some(name),
                            const_text: Some("()".to_owned()),
                            ..Default::default()
                        },
                        ..Default::default()
                    });
                    connect_all(g, &[next], unit, EdgeKind::Seq);
                    next = unit;
                }
            }
            return next;
        }
        return call_node;
    };
    if rmw.is_logical()
        || g[call_node].kind != StmtKind::Call
        || g[call_node].taint.defines.is_none()
        || !rmw.value.is_some_and(|v| subtree_has_call(v, lang))
    {
        return call_node;
    }
    let reads = rmw_target_reads(rmw.target, code);
    if !g[call_node].taint.uses.starts_with(&reads) {
        return call_node;
    }

    let info = &mut g[call_node];
    let target = info.taint.defines.take();
    info.taint.uses.drain(..reads.len());
    info.rmw_assign = false;
    let bin_op = info.bin_op.take();
    info.bin_op_const = None;
    let ast_meta = info.ast.clone();

    let combine = g.add_node(NodeInfo {
        kind: StmtKind::Seq,
        taint: TaintMeta {
            defines: target,
            uses: reads,
            ..Default::default()
        },
        ast: ast_meta,
        bin_op,
        rmw_assign: true,
        rmw_rhs_from_pred: true,
        ..Default::default()
    });
    connect_all(g, &[call_node], combine, EdgeKind::Seq);
    combine
}

/// when `ast` is (or wraps) an assignment whose
/// LHS is a single subscript / index expression with a plain-identifier
/// receiver, emit a synthetic `__index_set__` Call node and return its
/// `NodeIndex`.  Returns `None` for non-subscript LHSs, multi-target
/// assignments, complex receivers, or when the RHS contains a call
/// (those still flow through the existing has_call_descendant path).
///
/// Gated on `pointer::is_enabled()` by the caller.
pub(in crate::cfg) fn try_lower_subscript_write(
    ast: Node,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
) -> Option<NodeIndex> {
    // Locate the assignment node, `ast` may be the assignment itself
    // (Go `assignment_statement`) or a wrapper (`expression_statement`
    // containing JS `assignment_expression` / Python `assignment`).
    let assign_ast = if matches!(lookup_node(lang, ast), Kind::Assignment) {
        ast
    } else {
        let mut cursor = ast.walk();
        ast.children(&mut cursor)
            .find(|c| matches!(lookup_node(lang, c), Kind::Assignment))?
    };
    let lhs = assign_ast.child_by_field_name("left")?;
    if has_call_descendant(assign_ast, lang) {
        return None;
    }
    let subscript_node = subscript_lhs_node(lhs, lang)?;
    let (arr_text, idx_text) = subscript_components(subscript_node, code)?;
    let rhs = assign_ast.child_by_field_name("right")?;

    let mut rhs_uses: Vec<String> = Vec::new();
    collect_idents(rhs, code, &mut rhs_uses);
    let span = (ast.start_byte(), ast.end_byte());
    let ord = *call_ordinal;
    *call_ordinal += 1;
    let mut uses_all: Vec<String> = vec![arr_text.clone(), idx_text.clone()];
    uses_all.extend(rhs_uses.iter().cloned());

    // Prototype pollution sink classification on the synthetic
    // `__index_set__` node for JS/TS.  Tainted *key* in `obj[key] = val`
    // is the pollution channel (a `__proto__` / `constructor` literal flowing
    // through `key` mutates `Object.prototype` globally), so the gate's
    // payload arg list is `[0]` (the key only — the value at index 1 is
    // benign on its own).  Sanitizer recognition is structural (no taint
    // engine plumbing) and runs before label attachment, so suppressed
    // shapes never enter the SSA sink scan:
    //   * constant string key whose literal value is not in the dangerous
    //     set (`__proto__` / `constructor` / `prototype`),
    //   * receiver was assigned `Object.create(null)` in this function
    //     (no prototype chain to pollute),
    //   * the assignment is dominated by an `if` whose condition rejects
    //     dangerous keys with an early `return` / `throw` / `break`, or
    //     that allowlists the key against safe constants on its true arm.
    //
    // A read-modify-write store (`counts[k] += 1`, `cache[k] ??= {}`) is not a
    // pollution channel: with `k == "__proto__"` it reads the existing
    // prototype object and writes back either that object or a primitive
    // (`"[object Object]1"`), and assigning a primitive to `__proto__` is a
    // no-op.  It still lowers to `__index_set__` for the container write.
    let mut pp_labels: smallvec::SmallVec<[DataLabel; 2]> = smallvec::SmallVec::new();
    let mut pp_payload_args: Option<Vec<usize>> = None;
    if matches!(lang, "javascript" | "typescript" | "js" | "ts")
        && rmw_assignment(assign_ast).is_none()
        && !pp_should_suppress_index_set(assign_ast, subscript_node, &arr_text, &idx_text, code)
    {
        pp_labels.push(DataLabel::Sink(Cap::PROTOTYPE_POLLUTION));
        pp_payload_args = Some(vec![0]);
    }

    let map_stores = if lang == "go" {
        go_map_stores(assign_ast, code)
    } else {
        Vec::new()
    };
    // `buf[i] = v` writes through `buf`, like a store via `*p` or `p->f`.
    let pointer_reads = if matches!(lang, "c" | "cpp") {
        literals::extract_c_pointer_reads(ast, false, lang, code)
    } else {
        None
    };
    let n = g.add_node(NodeInfo {
        map_stores,
        pointer_reads,
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("__index_set__".to_string()),
            receiver: Some(arr_text),
            arg_uses: vec![vec![idx_text], rhs_uses],
            call_ordinal: ord,
            sink_payload_args: pp_payload_args,
            ..Default::default()
        },
        taint: TaintMeta {
            labels: pp_labels,
            uses: uses_all,
            ..Default::default()
        },
        ast: AstMeta {
            span,
            enclosing_func: enclosing_func.map(|s| s.to_string()),
        },
        ..Default::default()
    });
    connect_all(g, preds, n, EdgeKind::Seq);
    Some(n)
}

/// Label of an assignment target (`el.innerHTML`, `location.href`,
/// `res.headers['X']`).  The full member path is tried first (`location.href`,
/// more specific and avoids false positives on `a.href`), then the property
/// alone (`innerHTML`) for sinks that need no object context, then, for the
/// subscript-set form (`response.headers["X-Foo"] = bar`: Ruby
/// `element_reference`, JS/TS `subscript_expression`, Python `subscript`),
/// the subscript's object path (`response.headers`), so header-injection
/// sinks fire on the bracket form alongside the `set_header` method shapes.
pub(in crate::cfg) fn classify_assignment_lhs(
    lhs: Node,
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<DataLabel> {
    if let Some(full) = member_expr_text(lhs, code)
        && let Some(l) = classify(lang, &full, extra)
    {
        return Some(l);
    }
    if let Some(prop) = lhs.child_by_field_name("property")
        && let Some(prop_text) = text_of(prop, code)
        && let Some(l) = classify(lang, &prop_text, extra)
    {
        return Some(l);
    }
    if matches!(
        lhs.fkind(),
        "subscript_expression" | "subscript" | "element_reference"
    ) {
        let obj = lhs
            .child_by_field_name("object")
            .or_else(|| lhs.child_by_field_name("value"))
            .or_else(|| lhs.child(0));
        if let Some(obj_node) = obj
            && let Some(obj_text) = member_expr_text(obj_node, code)
            && let Some(l) = classify(lang, &obj_text, extra)
        {
            return Some(l);
        }
    }
    None
}

/// JS/TS: pre-emit Source nodes for member-expression sources read on the
/// right-hand side of an assignment whose target is a sink
/// (`el.innerHTML = location.hash`, `location.href = '/' + req.query.next`,
/// `window.location.href = location.hash.substring(1)`).  `push_node` labels
/// such a node with the target's Sink, which leaves no room for a Source on
/// the same node, so without these nodes the sink only saw the untainted
/// `location` / `req` roots.  Returns the effective predecessors and the
/// synthetic names to append to the assignment's uses.
///
/// Arguments of calls on the right-hand side are not searched: a call's own
/// arguments are pre-emitted by [`pre_emit_arg_source_nodes`] when the call
/// is the node's call, and a nested call may be a sanitizer
/// (`DOMPurify.sanitize(location.hash)`).  A call's receiver chain is
/// searched, so `location.hash.substring(1)` counts.
pub(in crate::cfg) fn pre_emit_sink_assignment_sources(
    g: &mut Cfg,
    ast: Node,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    analysis_rules: Option<&LangAnalysisRules>,
    preds: &[NodeIndex],
) -> (SmallVec<[NodeIndex; 4]>, Vec<String>) {
    let mut effective_preds: SmallVec<[NodeIndex; 4]> = SmallVec::from_slice(preds);
    let mut names: Vec<String> = Vec::new();
    if !matches!(lang, "javascript" | "typescript" | "tsx") {
        return (effective_preds, names);
    }
    let assign = if matches!(lookup_node(lang, ast), Kind::Assignment) {
        Some(ast)
    } else {
        let mut cursor = ast.walk();
        ast.children(&mut cursor)
            .find(|c| matches!(lookup_node(lang, c), Kind::Assignment))
    };
    let Some(assign) = assign else {
        return (effective_preds, names);
    };
    let (Some(lhs), Some(rhs)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return (effective_preds, names);
    };
    #[cfg(not(feature = "dynamic"))]
    if crate::pointer::is_enabled()
        && let Some(key) =
            crate::cfg::language::js_properties::selected_record::selection_key(assign, code)
    {
        let node = g.add_node(NodeInfo {
            kind: StmtKind::Call,
            call: CallMeta {
                callee: Some("__selected_property_write__".into()),
                arg_uses: vec![vec![key.to_owned()]],
                sink_payload_args: Some(vec![0]),
                ..Default::default()
            },
            taint: TaintMeta {
                uses: vec![key.to_owned()],
                labels: smallvec::smallvec![DataLabel::Sink(Cap::PROTOTYPE_POLLUTION)],
                ..Default::default()
            },
            ast: AstMeta {
                span: (lhs.start_byte(), lhs.end_byte()),
                enclosing_func: enclosing_func.map(str::to_owned),
            },
            ..Default::default()
        });
        connect_all(g, &effective_preds, node, EdgeKind::Seq);
        effective_preds.clear();
        effective_preds.push(node);
    }
    let extra = analysis_rules.and_then(|r| {
        if r.extra_labels.is_empty() {
            None
        } else {
            Some(r.extra_labels.as_slice())
        }
    });
    let Some(target_label @ DataLabel::Sink(_)) = classify_assignment_lhs(lhs, lang, code, extra)
    else {
        return (effective_preds, names);
    };
    if is_koa_json_body_assignment(assign, lhs, lang, code, &target_label) {
        return (effective_preds, names);
    }
    let mut found: Vec<(Node, Cap, String)> = Vec::new();
    collect_rhs_member_sources(rhs, lang, code, extra, &mut found);
    for (i, (node, caps, source_text)) in found.into_iter().enumerate() {
        let synth_name = format!("__nyx_src_{}_rhs{}", g.node_count(), i);
        let src_idx = g.add_node(NodeInfo {
            kind: StmtKind::Seq,
            call: CallMeta {
                callee: Some(source_text),
                ..Default::default()
            },
            taint: TaintMeta {
                labels: smallvec::smallvec![DataLabel::Source(caps)],
                defines: Some(synth_name.clone()),
                ..Default::default()
            },
            ast: AstMeta {
                span: (node.start_byte(), node.end_byte()),
                enclosing_func: enclosing_func.map(|s| s.to_string()),
            },
            ..Default::default()
        });
        connect_all(g, &effective_preds, src_idx, EdgeKind::Seq);
        effective_preds.clear();
        effective_preds.push(src_idx);
        names.push(synth_name);
    }
    (effective_preds, names)
}

/// Member reads under `n` that classify as a taint Source by their own
/// path (`location.hash`, `req.body.next` via its `req.body` prefix), with
/// the matched source path.  Does not enter call arguments or function
/// literals; see [`pre_emit_sink_assignment_sources`].
fn collect_rhs_member_sources<'a>(
    n: Node<'a>,
    lang: &str,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
    out: &mut Vec<(Node<'a>, Cap, String)>,
) {
    match n.fkind() {
        "member_expression" => {
            // `location.origin + location.pathname`: the site's own origin
            // components are not attacker input, and treating the whole
            // `location` object as the Source would flag same-origin
            // navigation.
            if let (Some(obj), Some(prop)) = (
                n.child_by_field_name("object"),
                n.child_by_field_name("property"),
            ) && matches!(
                member_expr_text(obj, code).as_deref(),
                Some("location" | "window.location" | "document.location" | "self.location")
            ) && text_of(prop, code).is_some_and(|p| LOCATION_ORIGIN_PARTS.contains(&p.as_str()))
            {
                return;
            }
            if let Some(full) = member_expr_text_full(n, code) {
                let mut candidate = full.as_str();
                loop {
                    if let Some(DataLabel::Source(caps)) = classify(lang, candidate, extra)
                        && helpers::long_source_path_ok(candidate)
                    {
                        out.push((n, caps, candidate.to_string()));
                        return;
                    }
                    match candidate.rsplit_once('.') {
                        Some((prefix, _)) => candidate = prefix,
                        None => break,
                    }
                }
            }
            if let Some(obj) = n.child_by_field_name("object") {
                collect_rhs_member_sources(obj, lang, code, extra, out);
            }
        }
        "subscript_expression" => {
            if let Some(DataLabel::Source(caps)) = first_member_label(n, lang, code, extra) {
                let text = first_member_text(n, code, true).unwrap_or_default();
                out.push((n, caps, text));
            } else if let Some(obj) = n.child_by_field_name("object") {
                collect_rhs_member_sources(obj, lang, code, extra, out);
            }
        }
        "call_expression" | "new_expression" => {
            if let Some(f) = n
                .child_by_field_name("function")
                .or_else(|| n.child_by_field_name("constructor"))
            {
                collect_rhs_member_sources(f, lang, code, extra, out);
            }
        }
        "arrow_function" | "function_expression" | "function" | "class" => {}
        "binary_expression" if is_location_origin_plus_pathname(n, code) => {}
        _ => {
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                collect_rhs_member_sources(child, lang, code, extra, out);
            }
        }
    }
}

/// Lower a flat chain of `alternative` siblings (Python `elif_clause`s / PHP
/// `else_if_clause`s, optionally trailed by an `else_clause`) into a properly
/// nested else-if CFG.
///
/// tree-sitter exposes these clauses as repeated, FLAT `alternative` fields on
/// a single `if_statement` rather than nesting each `else if` inside the
/// previous `else` (as JS/TS/Rust/Go/Java/C do).  The default single-`else`
/// lowering only consumed the first sibling, silently dropping every 2nd+ elif
/// and the trailing else — so any source/sink/sanitizer/guard living there was
/// invisible to the whole pipeline.  This builder restores the missing CFG
/// nodes by chaining each elif as a guard whose False edge flows into the next
/// alternative.
///
/// `incoming_edge` is the edge label used to enter the chain (the parent `if`'s
/// false edge — `EdgeKind::False` normally, `EdgeKind::True` for Ruby
/// `unless`).  Returns the union of all branch exits plus the final
/// fall-through (when the chain has no terminal `else`).
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn build_alternative_chain<'a>(
    alternatives: &[Node<'a>],
    preds: &[NodeIndex],
    incoming_edge: EdgeKind,
    g: &mut Cfg,
    lang: &str,
    code: &'a [u8],
    summaries: &mut FuncSummaries,
    file_path: &str,
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
    break_targets: &mut Vec<NodeIndex>,
    continue_targets: &mut Vec<NodeIndex>,
    throw_targets: &mut Vec<NodeIndex>,
    bodies: &mut Vec<BodyCfg>,
    next_body_id: &mut u32,
    current_body_id: BodyId,
) -> Vec<NodeIndex> {
    // Predecessor frontier entering the current alternative, and the edge label
    // to use when wiring into it.  Updated as we descend the chain: each elif's
    // False edge becomes the predecessor/edge for the next alternative.
    let mut chain_preds: Vec<NodeIndex> = preds.to_vec();
    let mut chain_edge = incoming_edge;
    let mut exits: Vec<NodeIndex> = Vec::new();

    for &alt in alternatives {
        let is_elif = matches!(alt.fkind(), "elif_clause" | "else_if_clause");

        if is_elif {
            // Guard node for the elif condition.  `push_node` with `StmtKind::If`
            // extracts condition metadata and runs label classification on the
            // clause (its `condition` field), so a source/sink call inside an
            // elif condition is no longer dropped.
            let guard = push_node(
                g,
                StmtKind::If,
                alt,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            connect_all(g, &chain_preds, guard, chain_edge);

            // True branch: the elif body (`consequence` for Python, `body` for
            // PHP / colon-block forms).
            let body = alt
                .child_by_field_name("consequence")
                .or_else(|| alt.child_by_field_name("body"));
            if let Some(b) = body {
                let body_first = NodeIndex::new(g.node_count());
                let body_exits = build_sub(
                    b,
                    &[guard],
                    g,
                    lang,
                    code,
                    summaries,
                    file_path,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                    break_targets,
                    continue_targets,
                    throw_targets,
                    bodies,
                    next_body_id,
                    current_body_id,
                );
                if body_first.index() < g.node_count() {
                    connect_all(g, &[guard], body_first, EdgeKind::True);
                    exits.extend(body_exits);
                } else if let Some(&first) = body_exits.first() {
                    connect_all(g, &[guard], first, EdgeKind::True);
                    exits.extend(body_exits);
                } else {
                    // Empty body: the guard's True edge falls through.
                    exits.push(guard);
                }
            } else {
                exits.push(guard);
            }

            // False branch descends to the next alternative.
            chain_preds = vec![guard];
            chain_edge = EdgeKind::False;
        } else {
            // Terminal `else_clause` (or any non-guard block): lower its body and
            // end the chain.  The else body field is `body` for both Python and
            // PHP `else_clause`; fall back to the clause node itself.
            let body = alt.child_by_field_name("body").unwrap_or(alt);
            let body_first = NodeIndex::new(g.node_count());
            let body_exits = build_sub(
                body,
                &chain_preds,
                g,
                lang,
                code,
                summaries,
                file_path,
                enclosing_func,
                call_ordinal,
                analysis_rules,
                break_targets,
                continue_targets,
                throw_targets,
                bodies,
                next_body_id,
                current_body_id,
            );
            if body_first.index() < g.node_count() {
                connect_all(g, &chain_preds, body_first, chain_edge);
                exits.extend(body_exits);
            } else if let Some(&first) = body_exits.first() {
                connect_all(g, &chain_preds, first, chain_edge);
                exits.extend(body_exits);
            } else {
                exits.extend(chain_preds.iter().copied());
            }
            // An else clause terminates the chain; nothing follows it.
            return exits;
        }
    }

    // Chain ended with an elif (no terminal else): the last guard's False edge
    // is the fall-through path out of the whole if/elif construct.  Materialise
    // it as a synthetic pass-through so the false edge has a concrete target,
    // mirroring the no-else branch in the `Kind::If` arm.
    let pass = g.add_node(NodeInfo {
        kind: StmtKind::Seq,
        ast: AstMeta {
            span: chain_preds
                .first()
                .map(|&n| g[n].ast.span)
                .unwrap_or((0, 0)),
            enclosing_func: enclosing_func.map(|s| s.to_string()),
        },
        ..Default::default()
    });
    connect_all(g, &chain_preds, pass, chain_edge);
    exits.push(pass);
    exits
}

/// Lower the update expressions in source order before returning to the header.
/// The initial frontier contains the body and continue exits.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn lower_loop_update<'a>(
    updates: &[Node<'a>],
    mut exits: Vec<NodeIndex>,
    g: &mut Cfg,
    lang: &str,
    code: &'a [u8],
    summaries: &mut FuncSummaries,
    file_path: &str,
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
    break_targets: &mut Vec<NodeIndex>,
    continue_targets: &mut Vec<NodeIndex>,
    throw_targets: &mut Vec<NodeIndex>,
    bodies: &mut Vec<BodyCfg>,
    next_body_id: &mut u32,
    current_body_id: BodyId,
) -> Vec<NodeIndex> {
    if exits.is_empty() {
        return exits;
    }
    for &update in updates {
        let update_exits = build_sub(
            update,
            &exits,
            g,
            lang,
            code,
            summaries,
            file_path,
            enclosing_func,
            call_ordinal,
            analysis_rules,
            break_targets,
            continue_targets,
            throw_targets,
            bodies,
            next_body_id,
            current_body_id,
        );
        if !update_exits.is_empty() {
            exits = update_exits;
        }
    }
    exits
}

/// Emit one `StmtKind::Call` node for `ast` (a call expression, or an
/// expression that contains one), preceded by its pre-emitted argument
/// source nodes, and register any function expressions nested in it as
/// separate bodies.  Returns the call node and whether its callee never
/// returns (the caller decides whether that ends the frontier).
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn emit_call_node<'a>(
    ast: Node<'a>,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &'a [u8],
    summaries: &mut FuncSummaries,
    file_path: &str,
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
    break_targets: &mut Vec<NodeIndex>,
    continue_targets: &mut Vec<NodeIndex>,
    throw_targets: &mut Vec<NodeIndex>,
    bodies: &mut Vec<BodyCfg>,
    next_body_id: &mut u32,
    current_body_id: BodyId,
) -> (NodeIndex, bool) {
    let ord = *call_ordinal;
    *call_ordinal += 1;
    let (effective_preds, src_bindings, src_uses_only) =
        pre_emit_arg_source_nodes(g, ast, lang, code, enclosing_func, analysis_rules, preds);
    let n = push_node(
        g,
        StmtKind::Call,
        ast,
        lang,
        code,
        enclosing_func,
        ord,
        analysis_rules,
    );
    apply_arg_source_bindings(g, n, &src_bindings, &src_uses_only);
    connect_all(g, &effective_preds, n, EdgeKind::Seq);

    // If the callee never returns, treat as a dead end: no fall-through
    // edge, so a guard whose failing arm aborts stays dominating.  See
    // `is_terminator_call`.
    if let Some(callee) = &g[n].call.callee
        && is_terminator_call(lang, callee, analysis_rules)
    {
        return (n, true);
    }

    // Recurse into any function expressions nested in arguments.
    // Each nested function hits Kind::Function and becomes a separate body.
    // See sibling comment in CallWrapper arm: disconnect the
    // declaration-marker placeholder Seq edge after build_sub
    // returns, so the outer body's CFG isn't artificially branched.
    let nested = collect_nested_function_nodes(ast, lang);
    for func_node in nested {
        let placeholders = build_sub(
            func_node,
            &[n],
            g,
            lang,
            code,
            summaries,
            file_path,
            enclosing_func,
            call_ordinal,
            analysis_rules,
            break_targets,
            continue_targets,
            throw_targets,
            bodies,
            next_body_id,
            current_body_id,
        );
        for ph in placeholders {
            let to_remove: Vec<_> = g.edges_connecting(n, ph).map(|e| e.id()).collect();
            for eid in to_remove {
                g.remove_edge(eid);
            }
        }
    }

    let exit = if lang == "rust" {
        split_rmw_call(g, n, ast, lang, code, analysis_rules)
    } else {
        n
    };
    (exit, false)
}
