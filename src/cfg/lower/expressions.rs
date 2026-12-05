use crate::cfg::file::ternary_split_lang;
use crate::cfg::language::rust_value_branch::{define_value_arm_tails, value_branch_binding};
use crate::cfg::lower::calls::{apply_arg_source_bindings, pre_emit_nested_sinks};
use crate::cfg::lower::emit::{
    pre_emit_sink_assignment_sources, split_rmw_call, try_lower_subscript_write,
};
use crate::cfg::*;

/// A statement that may contain a call (expression statement and similar wrappers). One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_call_wrapper_arm<'a>(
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
) -> Vec<NodeIndex> {
    let mut cursor = ast.walk();

    // `let x = if c { a } else { b };` and `let x = match s { .. };`: lower
    // the `if` or `match` as a branch and let each arm's tail define `x`.
    if lang == "rust"
        && let Some(value) = value_branch_binding(ast, code)
    {
        let first_arm_node = g.node_count();
        let exits = build_sub(
            value.expr,
            preds,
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
        define_value_arm_tails(g, first_arm_node, &exits, &value, code);
        return exits;
    }

    // Recurse into divergent control-flow constructs nested inside
    // an expression-statement wrapper.  Rust's `expression_statement`
    // wraps `return_expression` / `break_expression` /
    // `continue_expression`; without this delegation the wrapper
    // would lower the return as a plain `StmtKind::Call`, losing
    // the return semantics and letting fall-through Seq edges
    // survive into the SSA terminator (the OR-chain rejection-arm
    // defect, see `or_chain_rejection_block_terminates_with_return`).
    //
    // A statement-level Rust `match`, bare `{ .. }` block or
    // `unsafe { .. }` block is wrapped the same way.  Collapsing it
    // into one node would hide every source, sink and definition in
    // its arms or body, so walk it instead.  Only the statement
    // wrapper qualifies: a `let x = match ..` the value lowering above
    // declines (a guarded arm, see `detect_rust_let_match_guard`) and
    // `let v = unsafe { .. }` keep their single-node lowering, and `async` /
    // `const` blocks stay collapsed because their bodies do not run
    // in place.  Known limit, shared with `if` bodies: SSA is keyed
    // by name, so a `let x` inside the block that shadows an outer
    // `x` also replaces it for the code after the block.
    let rust_stmt_block = lang == "rust" && ast.fkind() == "expression_statement";
    if let Some(inner) = ast.children(&mut cursor).find(|c| {
        matches!(
            lookup_node(lang, c),
            Kind::InfiniteLoop
                | Kind::While
                | Kind::For
                | Kind::If
                | Kind::Return
                | Kind::Throw
                | Kind::Break
                | Kind::Continue
        ) || (rust_stmt_block && matches!(c.fkind(), "match_expression" | "block" | "unsafe_block"))
    }) {
        return build_sub(
            inner,
            preds,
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
    }

    // Ternary-RHS split: `var x = c ? a : b;`, `obj.prop = c ? a : b;`,
    // Python `x = a if c else b`, PHP `$x = c ? a : b;` lower to a
    // real diamond CFG so the condition is control-flow (not a
    // data-flow `uses` entry) and an allowlist test in it guards the
    // arm it selects.  Routing Java through the diamond also lets
    // `fold_constant_branches` prune dead constant-condition arms
    // (`cond ? "const" : param`) the same way it does for the if-form.
    if ternary_split_lang(lang)
        && let Some((lhs_ast, ternary_ast)) = find_ternary_rhs_wrapper(ast)
    {
        let (lhs_text, lhs_labels) = classify_ternary_lhs(lhs_ast, lang, code, analysis_rules);
        return build_ternary_diamond(
            lhs_text,
            lhs_labels,
            ternary_ast,
            preds,
            EdgeKind::Seq,
            g,
            lang,
            code,
            enclosing_func,
            call_ordinal,
            analysis_rules,
        );
    }

    //subscript-write lowering when the
    // CallWrapper's inner expression is `arr[i] = v` (JS/TS,
    // Python).  See `try_lower_subscript_write` for shape +
    // bail matrix.
    if crate::pointer::is_enabled()
        && let Some(n) =
            try_lower_subscript_write(ast, preds, g, lang, code, enclosing_func, call_ordinal)
    {
        return vec![n];
    }

    // Rust `let x = &v[0];` reads one element (see
    // `try_lower_rust_index_read`).
    if lang == "rust"
        && crate::pointer::is_enabled()
        && let Some(n) = crate::cfg::rust_collections::try_lower_rust_index_read(
            ast,
            preds,
            g,
            code,
            enclosing_func,
            call_ordinal,
        )
    {
        return vec![n];
    }

    let has_call = has_call_descendant(ast, lang);

    let kind = if has_call {
        StmtKind::Call
    } else {
        StmtKind::Seq
    };
    let ord = if kind == StmtKind::Call {
        let o = *call_ordinal;
        *call_ordinal += 1;
        o
    } else {
        0
    };

    // Pre-emit Source nodes for call arguments containing source
    // member expressions (e.g. `req.body.returnTo` inside
    // `res.redirect(req.body.returnTo)`).  Created BEFORE the Call
    // node so they get lower indices, see doc comment on
    // `pre_emit_arg_source_nodes` for why this ordering matters.
    let (effective_preds, src_bindings, mut src_uses_only) =
        if kind == StmtKind::Call || (lang == "php" && php_output_construct(ast, code).is_some()) {
            pre_emit_arg_source_nodes(g, ast, lang, code, enclosing_func, analysis_rules, preds)
        } else {
            (SmallVec::from_slice(preds), Vec::new(), Vec::new())
        };
    let (effective_preds, rhs_sources) = pre_emit_sink_assignment_sources(
        g,
        ast,
        lang,
        code,
        enclosing_func,
        analysis_rules,
        &effective_preds,
    );
    src_uses_only.extend(rhs_sources);

    let node = push_node(
        g,
        kind,
        ast,
        lang,
        code,
        enclosing_func,
        ord,
        analysis_rules,
    );
    apply_arg_source_bindings(g, node, &src_bindings, &src_uses_only);

    // Python `with_item`: acquisition inside a context manager.
    // Only mark if this is actually an acquisition (Call + defines).
    if ast.fkind() == "with_item"
        && g[node].kind == StmtKind::Call
        && g[node].taint.defines.is_some()
    {
        g[node].managed_resource = true;
    }

    connect_all(g, &effective_preds, node, EdgeKind::Seq);

    // If the callee never returns, treat as a dead end: no
    // fall-through edge, so a guard whose failing arm aborts stays
    // dominating.  See `is_terminator_call`.
    let never_returns = kind == StmtKind::Call
        && g[node]
            .call
            .callee
            .as_deref()
            .is_some_and(|callee| is_terminator_call(lang, callee, analysis_rules));

    // `q += fmt(x)`: evaluate the call, then combine with the old `q`.
    let tail = if never_returns {
        node
    } else {
        split_rmw_call(g, node, ast, lang, code, analysis_rules)
    };

    // React JSX `dangerouslySetInnerHTML={{__html: x}}` synthesis
    // (Phase 06): chained after the wrapper Call/Seq for cases like
    // `<div .../>;` (expression_statement) where the JSX appears as
    // a top-level expression statement.  No-op when the wrapper has
    // no matching JSX descendant.
    let post_jsx_frontier = try_lower_jsx_dangerous_html(
        ast,
        &[tail],
        g,
        lang,
        code,
        enclosing_func,
        call_ordinal,
        analysis_rules,
    );

    if never_returns {
        return Vec::new();
    }

    // Recurse into any function expressions nested in arguments
    // (e.g. `app.get('/path', function(req, res) { ... })`)
    // so that they get proper function summaries.  The build_sub
    // invocation registers the inner body but also adds a
    // Seq-edge `node → placeholder` from the inner Kind::Function
    // arm.  That phantom successor turns the outer call into a
    // 2-successor branch with an empty Return(None) leg, which
    // breaks `validated_params_to_return` summary extraction
    // (CVE-2026-25544).  Disconnect the spurious edge after
    // build_sub returns; the inner body is still reachable to
    // closure-capture passes via `parent_body_id` metadata.
    let nested = collect_nested_function_nodes(ast, lang);
    for func_node in nested {
        let placeholders = build_sub(
            func_node,
            &[node],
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
            let to_remove: Vec<_> = g.edges_connecting(node, ph).map(|e| e.id()).collect();
            for eid in to_remove {
                g.remove_edge(eid);
            }
        }
    }

    // Rust match-guard synthesis: `let <name> = match <scrutinee> { <arm> if <guard> => .., ... }`
    // collapses to this single Call node, hiding the guard from the predicate-classification
    // pipeline. Append a synthetic If node (condition_vars includes <name>) so validation
    // predicates like `.chars().all(|c| c.is_ascii_*())` narrow taint on the guarded branch.
    if lang == "rust"
        && let Some((guard, let_name, alternatives_diverge)) =
            detect_rust_let_match_guard(ast, code)
    {
        let if_node = emit_rust_match_guard_if(g, guard, &let_name, code, enclosing_func);
        connect_all(g, &[node], if_node, EdgeKind::Seq);
        let true_gate = g.add_node(NodeInfo {
            kind: StmtKind::Seq,
            ast: AstMeta {
                span: (ast.end_byte(), ast.end_byte()),
                enclosing_func: enclosing_func.map(|s| s.to_string()),
            },
            ..Default::default()
        });
        let false_gate = g.add_node(NodeInfo {
            kind: StmtKind::Seq,
            ast: AstMeta {
                span: (ast.end_byte(), ast.end_byte()),
                enclosing_func: enclosing_func.map(|s| s.to_string()),
            },
            ..Default::default()
        });
        connect_all(g, &[if_node], true_gate, EdgeKind::True);
        connect_all(g, &[if_node], false_gate, EdgeKind::False);
        // When every other arm diverges (`_ => return`,
        // `_ => panic!(…)`), the guard-false path never reaches the
        // code after the `let`: the binding only exists on the
        // guarded arm.  Leaving the false gate on the frontier would
        // hand the join an unvalidated predecessor, and
        // `validated_must` (AND-on-join) would drop the guard's
        // narrowing, reporting a value the guard already proved safe.
        // The false gate stays in the graph as a dead end, the same
        // CFG shape an explicit `return` arm produces.
        if alternatives_diverge {
            return vec![true_gate];
        }
        return vec![true_gate, false_gate];
    }

    post_jsx_frontier
}

/// A call that appears directly as a statement. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_call_arm<'a>(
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
) -> Vec<NodeIndex> {
    let (n, never_returns) = emit_call_node(
        ast,
        preds,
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
    if never_returns {
        return Vec::new();
    }
    vec![n]
}

/// An assignment that may contain a call. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_assignment_arm<'a>(
    ast: Node<'a>,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &'a [u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
) -> Vec<NodeIndex> {
    // Ternary-RHS split, same rationale as the CallWrapper branch
    // (Ruby `x = c ? a : b` is a bare `assignment` statement).  Not for
    // `x += c ? a : b`, which reads `x`.
    if ternary_split_lang(lang)
        && rmw_assignment(ast).is_none()
        && let (Some(left), Some(right)) = (
            ast.child_by_field_name("left"),
            ast.child_by_field_name("right"),
        )
    {
        let rhs = unwrap_parens(right);
        if ternary_parts(rhs).is_some() {
            let (lhs_text, lhs_labels) = classify_ternary_lhs(left, lang, code, analysis_rules);
            return build_ternary_diamond(
                lhs_text,
                lhs_labels,
                rhs,
                preds,
                EdgeKind::Seq,
                g,
                lang,
                code,
                enclosing_func,
                call_ordinal,
                analysis_rules,
            );
        }
    }

    //subscript-write lowering.  See
    // `try_lower_subscript_write` for the per-language shape
    // matrix and bail conditions.
    if crate::pointer::is_enabled()
        && let Some(n) =
            try_lower_subscript_write(ast, preds, g, lang, code, enclosing_func, call_ordinal)
    {
        return vec![n];
    }

    let has_call = has_call_descendant(ast, lang);
    let kind = if has_call {
        StmtKind::Call
    } else {
        StmtKind::Seq
    };
    let ord = if kind == StmtKind::Call {
        let o = *call_ordinal;
        *call_ordinal += 1;
        o
    } else {
        0
    };
    let (effective_preds, rhs_sources) =
        pre_emit_sink_assignment_sources(g, ast, lang, code, enclosing_func, analysis_rules, preds);
    let n = push_node(
        g,
        kind,
        ast,
        lang,
        code,
        enclosing_func,
        ord,
        analysis_rules,
    );
    // A node carries one label.  When the assigned call is itself a
    // sink (Ruby `out = system(params[:c])`, `f = File.open(params[:p])`),
    // the source written straight into its argument list gets no label
    // of its own, so it is pre-emitted as in the CallWrapper arm.  A
    // call that is not a sink keeps the Source label `push_node`
    // already gives the node.
    let sink_call = kind == StmtKind::Call
        && (g[n]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(_)))
            || !g[n].call.gate_filters.is_empty());
    let (effective_preds, src_bindings, mut src_uses_only) = if sink_call {
        pre_emit_arg_source_nodes(
            g,
            ast,
            lang,
            code,
            enclosing_func,
            analysis_rules,
            &effective_preds,
        )
    } else if kind == StmtKind::Call
        && matches!(lang, "java" | "go")
        && let Some(last) = pre_emit_nested_sinks(
            g,
            ast,
            lang,
            code,
            enclosing_func,
            analysis_rules,
            &effective_preds,
            EdgeKind::Seq,
        )
    {
        (SmallVec::from_slice(&[last]), Vec::new(), Vec::new())
    } else {
        (effective_preds, Vec::new(), Vec::new())
    };
    src_uses_only.extend(rhs_sources);
    apply_arg_source_bindings(g, n, &src_bindings, &src_uses_only);
    connect_all(g, &effective_preds, n, EdgeKind::Seq);
    // `q += fmt(x)`: evaluate the call, then combine with the old `q`.
    let n = split_rmw_call(g, n, ast, lang, code, analysis_rules);
    // Gorilla `sess.Values[k] = v`: a trust boundary sink on the stored value.
    let n = crate::cfg::language::go::append_go_session_store_sink(
        g,
        n,
        ast,
        lang,
        code,
        enclosing_func,
        call_ordinal,
    );
    // React JSX `dangerouslySetInnerHTML={{__html: x}}` synthesis
    // (Phase 06): chained after the assignment for shapes like
    // `const el = <div .../>`. No-op when no matching JSX descendant
    // is found in the assignment subtree.
    try_lower_jsx_dangerous_html(
        ast,
        &[n],
        g,
        lang,
        code,
        enclosing_func,
        call_ordinal,
        analysis_rules,
    )
}
