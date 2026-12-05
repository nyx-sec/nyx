use crate::cfg::blocks::push_pass_node;
use crate::cfg::context::fn_dfs_index;
use crate::cfg::file::ternary_split_lang;
use crate::cfg::language::ruby::mark_implicit_return;
use crate::cfg::language::rust_returns::mark_tail_returns;
use crate::cfg::language::rust_value_branch::{define_value_arm_tails, value_branch_binding};
use crate::cfg::language::spring::try_lower_spring_redirect_return;
use crate::cfg::lower::calls::{apply_arg_source_bindings, pre_emit_nested_sinks};
use crate::cfg::lower::control_flow::{
    build_preproc_group, connect_java_loop_branches, loop_clauses, try_build_python_for_else,
    try_lower_html_return,
};
use crate::cfg::lower::emit::{
    build_alternative_chain, create_body_graph, lower_loop_update,
    pre_emit_sink_assignment_sources, split_rmw_call, try_lower_subscript_write,
};
use crate::cfg::lower::functions::callback_result_is_discarded;
use crate::cfg::lower::stores::{is_js_ts_lang, mark_aliased_defines, mark_nonlocal_defines};
use crate::cfg::summaries::build_callee_site;
use crate::cfg::*;

#[cfg(feature = "dynamic")]
//    The recursive *work‑horse* that converts an AST node into a CFG slice.
//    Returns the set of *exit* nodes that need to be wired further.
//    build_sub recurses once per nesting level of the source, and an
//    unoptimised build gives every `NodeInfo` value built here its own stack
//    slot of about 2 KiB.  Build nodes in helpers such as `push_pass_node`.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn build_sub<'a>(
    ast: Node<'a>,
    preds: &[NodeIndex], // predecessor frontier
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
    // C / C++ `#if` / `#ifdef` / `#elif` / `#else` groups wrap statements,
    // declarations and whole function definitions.  Lower them as a branch
    // with a merge so their contents are analysed instead of collapsing into
    // one opaque node.
    if matches!(lang, "c" | "cpp")
        && matches!(
            ast.fkind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_elifdef" | "preproc_else"
        )
    {
        return build_preproc_group(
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
    }
    match lookup_node(lang, ast) {
        //  IF‑/ELSE: two branches that re‑merge afterwards
        Kind::If => {
            // Some grammars (Go `if init; cond {}`, sibling C-style forms)
            // attach an init / "initializer" subtree that runs before the
            // condition.  Tree-sitter exposes it under the `initializer`
            // field.  Without lowering it, side-effecting calls in the
            // init (e.g. Owncast CVE-2024-31450's
            // `if err := json.NewDecoder(r.Body).Decode(emoji); err != nil`)
            // disappear from the CFG and downstream taint never sees the
            // call.  Languages that don't expose `initializer` here return
            // None and the post-init `preds` is bit-identical to the
            // pre-fix behaviour.  The init's exits become the predecessors
            // for the condition so its side effects are visible to both
            // branches.
            let init_exits_owned = ast.child_by_field_name("initializer").map(|init| {
                build_sub(
                    init,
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
                )
            });
            let preds: &[NodeIndex] = match &init_exits_owned {
                Some(exits) => exits.as_slice(),
                None => preds,
            };
            // Check if condition contains a boolean operator for short-circuit decomposition.
            let cond_subtree = find_condition_subtree(ast, lang);

            let has_short_circuit = cond_subtree
                .map(|c| is_boolean_operator(unwrap_parens(c)).is_some())
                .unwrap_or(false);

            // Check for negation wrapping the entire condition (e.g. `!(a && b)`)
            //, if present, skip short-circuit decomposition (De Morgan out of scope).
            let has_short_circuit = has_short_circuit
                && cond_subtree.map_or(false, |c| {
                    let unwrapped = unwrap_parens(c);
                    !matches!(
                        unwrapped.fkind(),
                        "unary_expression"
                            | "not_operator"
                            | "prefix_unary_expression"
                            | "unary_not"
                            | "unary_op_expression"
                    )
                });

            let is_unless = ast.fkind() == "unless";

            // Determine true/false exit sets for wiring branches.
            let condition_start = g.node_count();
            let (true_exits, false_exits) = if has_short_circuit {
                let cond_ast = cond_subtree.unwrap();
                build_condition_chain(
                    cond_ast,
                    preds,
                    EdgeKind::Seq,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                )
            } else {
                // Single-node path (original behavior)
                let cond = push_node(
                    g,
                    StmtKind::If,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    0,
                    analysis_rules,
                );
                connect_all(g, preds, cond, EdgeKind::Seq);
                (vec![cond], vec![cond])
            };

            // For `unless`, swap: body runs when condition is false.
            let (then_preds, else_preds) = if is_unless {
                (&false_exits, &true_exits)
            } else {
                (&true_exits, &false_exits)
            };
            let (then_edge, else_edge) = if is_unless {
                (EdgeKind::False, EdgeKind::True)
            } else {
                (EdgeKind::True, EdgeKind::False)
            };

            // Locate then & else blocks using field-based lookup first,
            // then positional fallback (Rust uses positional blocks).
            //
            // `alternatives` collects *every* `alternative` field, not just the
            // first.  In tree-sitter-python and tree-sitter-php an
            // `if/elif/.../else` (Python) or `if/elseif/.../else` (PHP) chain
            // produces several FLAT sibling `alternative` fields on one
            // `if_statement` (a list of `elif_clause`/`else_if_clause` nodes
            // optionally trailed by an `else_clause`).  JS/TS/Rust/Go/Java/C
            // nest their `else if`, so they expose at most one `alternative`
            // (the nested if) and the list has length ≤ 1.
            let (then_block, else_block, alternatives) = {
                let field_then = ast
                    .child_by_field_name("consequence")
                    .or_else(|| ast.child_by_field_name("body"));
                let mut alt_cursor = ast.walk();
                let alternatives: Vec<Node> = ast
                    .children_by_field_name("alternative", &mut alt_cursor)
                    .collect();
                let field_else = alternatives.first().copied();

                if field_then.is_some() || field_else.is_some() {
                    (field_then, field_else, alternatives)
                } else {
                    // Fallback: positional block children (Rust `if_expression`)
                    let mut cursor = ast.walk();
                    let blocks: Vec<_> = ast
                        .children(&mut cursor)
                        .filter(|n| lookup_node(lang, n) == Kind::Block)
                        .collect();
                    (blocks.first().copied(), blocks.get(1).copied(), Vec::new())
                }
            };

            // A flat elif/elseif chain has 2+ `alternative` siblings, or a
            // single `alternative` that is itself an elif/else-if clause (the
            // `if a: .. elif b: ..` form with no trailing `else`, where the lone
            // alternative is an `elif_clause` rather than a nested if).  In both
            // cases the default single-`else_block` lowering below would either
            // drop later siblings entirely or fail to treat the elif condition
            // as a branch guard, so route through the dedicated chain builder.
            let is_flat_elif_chain = alternatives.len() > 1
                || alternatives
                    .first()
                    .is_some_and(|a| matches!(a.fkind(), "elif_clause" | "else_if_clause"));

            // THEN branch
            let then_first_node = NodeIndex::new(g.node_count());
            let then_exits = if let Some(b) = then_block {
                let exits = build_sub(
                    b,
                    then_preds,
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
                // Add True/False edge from condition exit(s) to first node of then-branch.
                if then_first_node.index() < g.node_count() {
                    connect_all(g, then_preds, then_first_node, then_edge);
                } else if let Some(&first) = exits.first() {
                    connect_all(g, then_preds, first, then_edge);
                }
                exits
            } else {
                then_preds.to_vec()
            };

            // ELSE branch
            let else_first_node = NodeIndex::new(g.node_count());
            let else_exits = if is_flat_elif_chain {
                // Flat elif/elseif chain: lower every alternative sibling as a
                // proper nested else-if so 2nd+ elif and trailing else clauses
                // are no longer dropped from the CFG.
                build_alternative_chain(
                    &alternatives,
                    else_preds,
                    else_edge,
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
                )
            } else if let Some(b) = else_block {
                let exits = build_sub(
                    b,
                    else_preds,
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
                if else_first_node.index() < g.node_count() {
                    connect_all(g, else_preds, else_first_node, else_edge);
                } else if let Some(&first) = exits.first() {
                    connect_all(g, else_preds, first, else_edge);
                }
                exits
            } else {
                // No explicit else → create a synthetic pass-through node
                // for the false path.
                let pass = push_pass_node(g, ast.end_byte(), enclosing_func);
                connect_all(g, else_preds, pass, else_edge);
                vec![pass]
            };

            crate::cfg::lower::control_flow::record_if_arms(
                g,
                condition_start,
                then_first_node,
                else_first_node,
                is_unless,
            );
            // Frontier = union of both branches
            then_exits.into_iter().chain(else_exits).collect()
        }

        Kind::InfiniteLoop => {
            // Synthetic header node
            let header = push_node(
                g,
                StmtKind::Loop,
                ast,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            connect_all(g, preds, header, EdgeKind::Seq);

            // Fresh break/continue targets scoped to this loop
            let mut loop_breaks = Vec::new();
            let mut loop_continues = Vec::new();

            // The body is the single `block` child
            let body = match ast.child_by_field_name("body") {
                Some(b) => b,
                None => {
                    warn!(
                        "loop without body (error recovery?): kind={} byte={}",
                        ast.fkind(),
                        ast.start_byte()
                    );
                    return vec![header];
                }
            };
            let body_exits = build_sub(
                body,
                &[header],
                g,
                lang,
                code,
                summaries,
                file_path,
                enclosing_func,
                call_ordinal,
                analysis_rules,
                &mut loop_breaks,
                &mut loop_continues,
                throw_targets,
                bodies,
                next_body_id,
                current_body_id,
            );

            // Back-edge from every linear exit to header
            for &e in &body_exits {
                connect_all(g, &[e], header, EdgeKind::Back);
            }
            // Wire continue targets as back edges to header
            for &c in &loop_continues {
                connect_all(g, &[c], header, EdgeKind::Back);
            }
            // Break targets become exits of the loop
            if loop_breaks.is_empty() {
                // No break → infinite loop; header is the only exit for
                // downstream code (fallthrough semantics)
                vec![header]
            } else {
                loop_breaks
            }
        }

        //  WHILE / FOR: classic loop with a back edge.
        Kind::While | Kind::For => {
            if let Some(exits) = try_build_python_for_else(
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
            ) {
                return exits;
            }

            // C-style `for (init; cond; incr) body` loops (C/C++, JS/TS, Go
            // three-clause, PHP) attach `initializer`/`update` (or `increment`)
            // subtrees that the previous loop lowering ignored entirely - so a
            // taint source bound in the init (`for (cmd = getenv("X"); …)`) or a
            // side effect in the increment had no CFG node at all and was
            // invisible to taint analysis.  Tree-sitter exposes these either as
            // direct fields on the loop node (C/C++/JS/TS/PHP) or nested under a
            // `for_clause` child (Go's three-clause form).  The init runs once
            // before the header; its exits become the header's predecessors so
            // its defs flow into both the condition and the body.
            let (init_subtrees, update_subtrees) = loop_clauses(ast, lang);

            // Lower the initializer (if any) from `preds`; its exits become the
            // header's predecessors.  Empty / absent inits leave `preds`
            // bit-identical to the pre-fix behaviour.
            let mut header_preds = std::borrow::Cow::Borrowed(preds);
            for init in init_subtrees {
                let exits = build_sub(
                    init,
                    &header_preds,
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
                if !exits.is_empty() {
                    header_preds = std::borrow::Cow::Owned(exits);
                }
            }

            let header = push_node(
                g,
                StmtKind::Loop,
                ast,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            connect_all(g, &header_preds, header, EdgeKind::Seq);

            // Check for short-circuit condition
            let cond_subtree = ast.child_by_field_name("condition");
            let has_short_circuit = cond_subtree
                .map(|c| {
                    let unwrapped = unwrap_parens(c);
                    is_boolean_operator(unwrapped).is_some()
                        && !matches!(
                            unwrapped.fkind(),
                            "unary_expression"
                                | "not_operator"
                                | "prefix_unary_expression"
                                | "unary_not"
                                | "unary_op_expression"
                        )
                })
                .unwrap_or(false);

            // Fresh break/continue targets scoped to this loop
            let mut loop_breaks = Vec::new();
            let mut loop_continues = Vec::new();

            // Body = first (and usually only) block child.  Tree-sitter error
            // recovery (or a fuzz mutation that truncates a `for`/`while`
            // header before the block) can leave a loop node with no body
            // child at all.  Match the InfiniteLoop arm above and degrade
            // gracefully instead of panicking - header alone is a valid CFG
            // skeleton for the malformed input.
            let body = match ast.child_by_field_name("body").or_else(|| {
                let mut c = ast.walk();
                ast.children(&mut c)
                    .find(|n| lookup_node(lang, n) == Kind::Block)
            }) {
                Some(b) => b,
                None => {
                    warn!(
                        "loop without body (error recovery?): kind={} byte={}",
                        ast.fkind(),
                        ast.start_byte()
                    );
                    return vec![header];
                }
            };

            if has_short_circuit {
                let cond_ast = cond_subtree.unwrap();
                let (mut true_exits, mut false_exits) = build_condition_chain(
                    cond_ast,
                    &[header],
                    EdgeKind::Seq,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                );

                let explicit_branches =
                    lang == "java" && matches!(ast.fkind(), "while_statement" | "for_statement");
                if explicit_branches {
                    connect_java_loop_branches(
                        g,
                        &mut true_exits,
                        &mut false_exits,
                        body.start_byte(),
                        ast.end_byte(),
                        enclosing_func,
                    );
                }

                // Lower the loop body from the successful condition.
                let body_first = NodeIndex::new(g.node_count());
                let body_exits = build_sub(
                    body,
                    &true_exits,
                    g,
                    lang,
                    code,
                    summaries,
                    file_path,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                    &mut loop_breaks,
                    &mut loop_continues,
                    throw_targets,
                    bodies,
                    next_body_id,
                    current_body_id,
                );
                // Add True edges from condition chain to body
                if !explicit_branches && body_first.index() < g.node_count() {
                    connect_all(g, &true_exits, body_first, EdgeKind::True);
                }

                // The increment runs at the end of each iteration before the
                // condition is re-checked, so it sits on the back-edge path
                // between the body/continue exits and the header.
                let mut back_sources: Vec<NodeIndex> = body_exits;
                back_sources.extend(loop_continues.iter().copied());
                let back_sources = lower_loop_update(
                    &update_subtrees,
                    back_sources,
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
                // Back-edges go to header (not into the condition chain)
                for &e in &back_sources {
                    connect_all(g, &[e], header, EdgeKind::Back);
                }

                // Loop exits = false_exits + breaks
                let mut exits: Vec<NodeIndex> = false_exits;
                exits.extend(loop_breaks);
                exits
            } else {
                let body_exits = build_sub(
                    body,
                    &[header],
                    g,
                    lang,
                    code,
                    summaries,
                    file_path,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                    &mut loop_breaks,
                    &mut loop_continues,
                    throw_targets,
                    bodies,
                    next_body_id,
                    current_body_id,
                );

                // The increment runs on the back-edge path (end of each
                // iteration, before the next condition check).
                let mut back_sources: Vec<NodeIndex> = body_exits;
                back_sources.extend(loop_continues.iter().copied());
                let back_sources = lower_loop_update(
                    &update_subtrees,
                    back_sources,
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
                // Back‑edge for every linear exit → header.
                for &e in &back_sources {
                    connect_all(g, &[e], header, EdgeKind::Back);
                }
                // Falling out of the loop = header’s false branch +
                // any break targets that exit the loop.
                let mut exits = vec![header];
                exits.extend(loop_breaks);
                exits
            }
        }

        //  Control-flow sinks (return / break / continue).
        Kind::Return => {
            if has_call_descendant(ast, lang) {
                // Return-call bug fix: emit a Call node BEFORE the Return so
                // that callee labels (source/sanitizer/sink) are applied.
                let ord = *call_ordinal;
                *call_ordinal += 1;
                let (effective_preds, src_bindings, src_uses_only) = pre_emit_arg_source_nodes(
                    g,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    analysis_rules,
                    preds,
                );
                let call_idx = push_node(
                    g,
                    StmtKind::Call,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    ord,
                    analysis_rules,
                );
                apply_arg_source_bindings(g, call_idx, &src_bindings, &src_uses_only);
                connect_all(g, &effective_preds, call_idx, EdgeKind::Seq);
                // React JSX `dangerouslySetInnerHTML={{__html: x}}` synthesis
                // (Phase 06): inserted between the wrapping Call (the inner
                // sanitizer / source call picked up by find_classifiable_inner_call)
                // and the Return so the synthetic sink fires on the
                // post-sanitization payload.
                let post_jsx = try_lower_jsx_dangerous_html(
                    ast,
                    &[call_idx],
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                );
                let post_jsx = try_lower_html_return(
                    ast,
                    &post_jsx,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                );
                let ret = push_node(
                    g,
                    StmtKind::Return,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    0,
                    analysis_rules,
                );
                connect_all(g, &post_jsx, ret, EdgeKind::Seq);

                // Recurse into any function expressions nested inside the
                // returned call's arguments (e.g.
                // `return new Promise((res, rej) => { ... })`). Without this
                // the executor and any further inner callbacks are silently
                // swallowed and the gated sinks they contain become invisible
                // to classification. Mirrors the same recursion done by the
                // CallWrapper / CallFn arms. Motivated by CVE-2025-64430.
                //
                // Disconnect the placeholder Seq edge from the call after
                // build_sub returns; the inner body is independently
                // registered, so the outer call should flow straight to its
                // real successor (the Return below) without a phantom branch.
                let nested = collect_nested_function_nodes(ast, lang);
                for func_node in nested {
                    let placeholders = build_sub(
                        func_node,
                        &[call_idx],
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
                        let to_remove: Vec<_> =
                            g.edges_connecting(call_idx, ph).map(|e| e.id()).collect();
                        for eid in to_remove {
                            g.remove_edge(eid);
                        }
                    }
                }

                Vec::new()
            } else {
                // Spring MVC `return "redirect:" + url` open-redirect
                // synthetic-sink emission.  When matched the synthetic
                // call sequences between `preds` and the Return node.
                let mut effective_preds: Vec<NodeIndex> = preds.to_vec();
                if let Some(synth) = try_lower_spring_redirect_return(
                    ast,
                    &effective_preds,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                ) {
                    effective_preds = vec![synth];
                }
                // React JSX `dangerouslySetInnerHTML={{__html: x}}` synthesis
                // (Phase 06) - fires when the JSX has no descendant call so
                // the wrapping Return arm reaches this branch.
                effective_preds = try_lower_jsx_dangerous_html(
                    ast,
                    &effective_preds,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                );
                effective_preds = try_lower_html_return(
                    ast,
                    &effective_preds,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                    analysis_rules,
                );
                let ret = push_node(
                    g,
                    StmtKind::Return,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    0,
                    analysis_rules,
                );
                connect_all(g, &effective_preds, ret, EdgeKind::Seq);
                Vec::new() // terminates this path
            }
        }
        Kind::Throw => {
            if has_call_descendant(ast, lang) {
                let ord = *call_ordinal;
                *call_ordinal += 1;
                let (effective_preds, src_bindings, src_uses_only) = pre_emit_arg_source_nodes(
                    g,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    analysis_rules,
                    preds,
                );
                let call_idx = push_node(
                    g,
                    StmtKind::Call,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    ord,
                    analysis_rules,
                );
                apply_arg_source_bindings(g, call_idx, &src_bindings, &src_uses_only);
                connect_all(g, &effective_preds, call_idx, EdgeKind::Seq);
                let ret = push_node(
                    g,
                    StmtKind::Throw,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    0,
                    analysis_rules,
                );
                connect_all(g, &[call_idx], ret, EdgeKind::Seq);
                throw_targets.push(ret);

                // Same nested-function recursion as the Return arm: a
                // `throw new Promise(() => { ... })` would otherwise lose
                // any inner gated sinks.  Disconnect the placeholder edge
                // (see Return arm comment).
                let nested = collect_nested_function_nodes(ast, lang);
                for func_node in nested {
                    let placeholders = build_sub(
                        func_node,
                        &[call_idx],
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
                        let to_remove: Vec<_> =
                            g.edges_connecting(call_idx, ph).map(|e| e.id()).collect();
                        for eid in to_remove {
                            g.remove_edge(eid);
                        }
                    }
                }

                Vec::new()
            } else {
                let ret = push_node(
                    g,
                    StmtKind::Throw,
                    ast,
                    lang,
                    code,
                    enclosing_func,
                    0,
                    analysis_rules,
                );
                connect_all(g, preds, ret, EdgeKind::Seq);
                throw_targets.push(ret);
                Vec::new()
            }
        }
        Kind::Try => build_try(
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
        ),
        Kind::Break => {
            let brk = push_node(
                g,
                StmtKind::Break,
                ast,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            connect_all(g, preds, brk, EdgeKind::Seq);
            break_targets.push(brk);
            Vec::new()
        }
        Kind::Continue => {
            let cont = push_node(
                g,
                StmtKind::Continue,
                ast,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            connect_all(g, preds, cont, EdgeKind::Seq);
            continue_targets.push(cont);
            Vec::new()
        }

        Kind::Switch => build_switch(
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
        ),

        //  BLOCK: statements execute sequentially
        Kind::SourceFile | Kind::Block => {
            // Ruby body_statement with rescue/ensure = implicit begin/rescue
            if lang == "ruby" && ast.fkind() == "body_statement" {
                let mut check = ast.walk();
                if ast
                    .children(&mut check)
                    .any(|c| c.fkind() == "rescue" || c.fkind() == "ensure")
                {
                    return build_begin_rescue(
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
                }
            }

            // Ruby methods return the value of their last statement.  Note it
            // so the resource passes can see `def open_log(p) File.open(p) end`
            // and `f = File.open(p); f` hand the handle to the caller.
            let ruby_tail_stmt = if lang == "ruby"
                && ast.fkind() == "body_statement"
                && ast
                    .parent()
                    .is_some_and(|p| matches!(p.fkind(), "method" | "singleton_method"))
            {
                let mut c = ast.walk();
                ast.named_children(&mut c)
                    .filter(|n| n.fkind() != "comment")
                    .last()
                    .map(|n| n.id())
            } else {
                None
            };

            let mut cursor = ast.walk();
            let mut frontier = preds.to_vec();
            // With per-body CFGs, function definitions become placeholder
            // nodes that always have exactly one exit.  The frontier never
            // empties due to a function's internal return.  We still keep a
            // last-live fallback for preprocessor dangling-else edge cases.
            let mut last_live_frontier = preds.to_vec();
            let mut prev_was_preproc = false;
            for child in ast.children(&mut cursor) {
                let child_preds = if frontier.is_empty() && prev_was_preproc {
                    last_live_frontier.clone()
                } else {
                    frontier.clone()
                };

                // Go `defer`: record node count before recursing so we can
                // mark the deferred Call node(s) afterward.
                let is_defer = lang == "go" && child.fkind() == "defer_statement";
                let defer_first_idx = if is_defer { g.node_count() } else { 0 };

                let child_exits = build_sub(
                    child,
                    &child_preds,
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

                // Mark only Call nodes inside the defer as deferred releases.
                if is_defer {
                    for raw in defer_first_idx..g.node_count() {
                        let idx = NodeIndex::new(raw);
                        if g[idx].kind == StmtKind::Call {
                            g[idx].in_defer = true;
                        }
                    }
                }

                if ruby_tail_stmt == Some(child.id()) {
                    mark_implicit_return(g, child, &child_exits, lang, code);
                }

                let is_preproc = child.fkind().starts_with("preproc_");
                if !child_exits.is_empty() {
                    last_live_frontier = child_exits.clone();
                }
                frontier = child_exits;
                prev_was_preproc = is_preproc;
            }
            frontier
        }

        // Function item – create a header and dive into its body
        Kind::Function => {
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
                        params::c_function_declarator(ast)
                            .and_then(|d| d.child_by_field_name("declarator"))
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
            let (fn_container, fn_kind) =
                compute_container_and_kind(ast, ast.fkind(), &fn_name, code);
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
                mark_implicit_return(&mut fn_graph, body_ast, &body_exits, lang, code);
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
            // Exit through that clause's tail instead.
            for idx in fn_graph.node_indices().collect::<Vec<_>>() {
                if matches!(fn_graph[idx].kind, StmtKind::Return | StmtKind::Throw)
                    && idx != fn_exit
                    && !fn_graph[idx].finally_return
                    && !fn_graph.contains_edge(idx, fn_exit)
                {
                    connect_all(&mut fn_graph, &[idx], fn_exit, EdgeKind::Seq);
                }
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
            let route_captures = extract_route_path_captures(ast, lang, code);
            let param_route_capture: Vec<bool> = if lang == "java" {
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

        // Statements that **may** contain a call ---------------------------------
        Kind::CallWrapper => {
            let mut cursor = ast.walk();

            // `let x = if c { a } else { b };` and `let x = match s { .. };`:
            // lower the `if` or `match` as a branch and let each arm's tail
            // define `x`.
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
                ) || (rust_stmt_block
                    && matches!(c.fkind(), "match_expression" | "block" | "unsafe_block"))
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
                let (lhs_text, lhs_labels) =
                    classify_ternary_lhs(lhs_ast, lang, code, analysis_rules);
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
                && let Some(n) = try_lower_subscript_write(
                    ast,
                    preds,
                    g,
                    lang,
                    code,
                    enclosing_func,
                    call_ordinal,
                )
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
            let (effective_preds, src_bindings, mut src_uses_only) = if kind == StmtKind::Call
                || (lang == "php" && php_output_construct(ast, code).is_some())
            {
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
                let true_gate = push_pass_node(g, ast.end_byte(), enclosing_func);
                let false_gate = push_pass_node(g, ast.end_byte(), enclosing_func);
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

        // Direct call nodes (Ruby `call`, Python `call`, etc. when they appear
        // as direct children of a block rather than wrapped in expression_statement)
        Kind::CallFn | Kind::CallMethod | Kind::CallMacro => {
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

        // Assignment that may contain a call (Python `x = os.getenv(...)`, Ruby `x = gets()`)
        Kind::Assignment => {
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
                    let (lhs_text, lhs_labels) =
                        classify_ternary_lhs(left, lang, code, analysis_rules);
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
                && let Some(n) = try_lower_subscript_write(
                    ast,
                    preds,
                    g,
                    lang,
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
            let (effective_preds, rhs_sources) = pre_emit_sink_assignment_sources(
                g,
                ast,
                lang,
                code,
                enclosing_func,
                analysis_rules,
                preds,
            );
            let effective_preds = if kind == StmtKind::Call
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
                ) {
                SmallVec::from_slice(&[last])
            } else {
                effective_preds
            };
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
            apply_arg_source_bindings(g, n, &[], &rhs_sources);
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

        // Trivia we drop completely ---------------------------------------------
        Kind::Trivia => preds.to_vec(),

        // React JSX attribute (`name={value}`).  The CFG builder synthesises
        // a sink Call node when the attribute is `dangerouslySetInnerHTML`
        // with a `{__html: x}` shape; otherwise no node is added (JSX
        // attributes carry no execution semantics on their own).
        Kind::JsxAttr => try_lower_jsx_dangerous_html(
            ast,
            preds,
            g,
            lang,
            code,
            enclosing_func,
            call_ordinal,
            analysis_rules,
        ),

        //  Every other node = simple sequential statement
        _ => {
            // React JSX `dangerouslySetInnerHTML={{__html: x}}` synthesis
            // (Phase 06): handles arrow-bodied components like
            // `() => <div .../>` that reach this arm without a wrapping
            // return / call statement.  Strictly additive - when no JSX
            // attribute matches the helper returns `preds` unchanged.
            let preds_v = try_lower_jsx_dangerous_html(
                ast,
                preds,
                g,
                lang,
                code,
                enclosing_func,
                call_ordinal,
                analysis_rules,
            );
            let n = push_node(
                g,
                StmtKind::Seq,
                ast,
                lang,
                code,
                enclosing_func,
                0,
                analysis_rules,
            );
            connect_all(g, &preds_v, n, EdgeKind::Seq);
            vec![n]
        }
    }
}
