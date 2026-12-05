#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::ruby::mark_implicit_return;
use crate::cfg::language::spring::try_lower_spring_html_return;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::language::spring::try_lower_spring_redirect_return;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::calls::apply_arg_source_bindings;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::calls::awaited_call;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::emit::{build_alternative_chain, lower_loop_update};
use crate::cfg::*;

/// Lower a framework handler's implicit HTML response as a taint sink.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn try_lower_html_return(
    ast: Node,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
) -> Vec<NodeIndex> {
    if lang == "python" {
        return python_flask_html::lower_return(
            ast,
            preds,
            g,
            code,
            enclosing_func,
            call_ordinal,
            analysis_rules,
        );
    }
    if matches!(lang, "typescript" | "tsx") {
        return language::nest::lower_html_return(
            ast,
            preds,
            g,
            lang,
            code,
            enclosing_func,
            call_ordinal,
        );
    }
    try_lower_spring_html_return(ast, preds, g, lang, code, enclosing_func, call_ordinal)
}

/// A decomposed condition has several If nodes, all testing the same statement.
pub(in crate::cfg) fn record_if_arms(
    g: &mut Cfg,
    condition_start: usize,
    then_start: NodeIndex,
    else_start: NodeIndex,
    unless: bool,
) {
    let arms = crate::cfg::model::node::IfArms {
        then_start: then_start.index() as u32,
        else_start: else_start.index() as u32,
        end: g.node_count() as u32,
        unless,
    };
    for index in condition_start..then_start.index() {
        let node = &mut g[NodeIndex::new(index)];
        if node.kind == StmtKind::If {
            node.if_arms = Some(Box::new(arms));
        }
    }
}

/// Give both outcomes of a Java short-circuit loop explicit destinations.
pub(in crate::cfg) fn connect_java_loop_branches(
    g: &mut Cfg,
    true_exits: &mut Vec<NodeIndex>,
    false_exits: &mut Vec<NodeIndex>,
    body_start: usize,
    loop_end: usize,
    enclosing_func: Option<&str>,
) {
    // Even an empty body needs a True destination before the update or
    // back edge. A False destination keeps the outer frontier sequential,
    // so the SSA branch cannot confuse the loop body with the code after it.
    for (frontier, kind, offset) in [
        (true_exits, EdgeKind::True, body_start),
        (false_exits, EdgeKind::False, loop_end),
    ] {
        let target = g.add_node(NodeInfo {
            kind: StmtKind::Seq,
            ast: AstMeta {
                span: (offset, offset),
                enclosing_func: enclosing_func.map(str::to_owned),
            },
            ..Default::default()
        });
        connect_all(g, frontier, target, kind);
        frontier.clear();
        frontier.push(target);
    }
}

pub(in crate::cfg) fn loop_clauses<'a>(
    ast: Node<'a>,
    lang: &str,
) -> (SmallVec<[Node<'a>; 1]>, SmallVec<[Node<'a>; 1]>) {
    if lang == "java" && ast.fkind() == "for_statement" {
        return (
            ast.children_by_field_name("init", &mut ast.walk())
                .collect(),
            ast.children_by_field_name("update", &mut ast.walk())
                .collect(),
        );
    }
    let clause_owner = ast
        .child_by_field_name("body")
        .is_none()
        .then(|| {
            ast.children(&mut ast.walk())
                .find(|n| n.fkind() == "for_clause")
        })
        .flatten();
    let init = ast
        .child_by_field_name("initializer")
        .or_else(|| ast.child_by_field_name("initialize"))
        .or_else(|| clause_owner.and_then(|fc| fc.child_by_field_name("initializer")));
    let update = ast
        .child_by_field_name("update")
        .or_else(|| ast.child_by_field_name("increment"))
        .or_else(|| clause_owner.and_then(|fc| fc.child_by_field_name("update")));
    (init.into_iter().collect(), update.into_iter().collect())
}

#[cfg(not(feature = "dynamic"))]
/// An `if` / `else`: two branches that merge afterwards. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_if_arm<'a>(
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
        .map(|c| is_boolean_operator(unwrap_condition(c)).is_some())
        .unwrap_or(false);

    // Check for negation wrapping the entire condition (e.g. `!(a && b)`)
    //, if present, skip short-circuit decomposition (De Morgan out of scope).
    let has_short_circuit = has_short_circuit
        && cond_subtree.map_or(false, |c| {
            let unwrapped = unwrap_condition(c);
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
        let pass = g.add_node(NodeInfo {
            kind: StmtKind::Seq,
            ast: AstMeta {
                span: (ast.end_byte(), ast.end_byte()),
                enclosing_func: enclosing_func.map(|s| s.to_string()),
            },
            ..Default::default()
        });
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

#[cfg(not(feature = "dynamic"))]
/// A loop with no condition (`loop {}`, `for {}`). One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_infinite_loop_arm<'a>(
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
    throw_targets: &mut Vec<NodeIndex>,
    bodies: &mut Vec<BodyCfg>,
    next_body_id: &mut u32,
    current_body_id: BodyId,
) -> Vec<NodeIndex> {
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

/// Python's `else` suite runs only when iteration ends without a `break`.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn try_build_python_for_else<'a>(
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
) -> Option<Vec<NodeIndex>> {
    if lang != "python" || ast.fkind() != "for_statement" {
        return None;
    }
    let alternative = ast.child_by_field_name("alternative")?;
    let else_body = alternative.child_by_field_name("body")?;
    let body = ast.child_by_field_name("body")?;
    let iterable = ast.child_by_field_name("right")?;
    let target = ast.child_by_field_name("left")?;

    // Evaluate the iterable once. A successful step binds the target. On
    // exhaustion, the target retains its previous binding, even if empty.
    let evaluation = push_node(
        g,
        StmtKind::Loop,
        ast,
        lang,
        code,
        enclosing_func,
        0,
        analysis_rules,
    );
    let temp = format!("__nyx_iter_{}", evaluation.index());
    let mut bind = make_empty_node_info(
        StmtKind::Seq,
        (target.start_byte(), target.end_byte()),
        enclosing_func,
    );
    let info = &mut g[evaluation];
    info.kind = StmtKind::Seq;
    info.ast.span = (iterable.start_byte(), iterable.end_byte());
    bind.taint.defines = info.taint.defines.replace(temp.clone());
    bind.taint.extra_defines = std::mem::take(&mut info.taint.extra_defines);
    bind.taint.uses.push(temp);

    let header = g.add_node(make_empty_node_info(
        StmtKind::Loop,
        (ast.start_byte(), iterable.end_byte()),
        enclosing_func,
    ));
    let bind = g.add_node(bind);
    connect_all(g, preds, evaluation, EdgeKind::Seq);
    connect_all(g, &[evaluation], header, EdgeKind::Seq);
    connect_all(g, &[header], bind, EdgeKind::True);

    let mut loop_breaks = Vec::new();
    let mut loop_continues = Vec::new();
    let body_exits = build_sub(
        body,
        &[bind],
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
    connect_all(g, &body_exits, header, EdgeKind::Back);
    connect_all(g, &loop_continues, header, EdgeKind::Back);

    let exhausted = g.add_node(make_empty_node_info(
        StmtKind::Seq,
        (alternative.start_byte(), alternative.start_byte()),
        enclosing_func,
    ));
    connect_all(g, &[header], exhausted, EdgeKind::False);
    let mut exits = build_sub(
        else_body,
        &[exhausted],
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
    exits.extend(loop_breaks);
    Some(exits)
}

#[cfg(not(feature = "dynamic"))]
/// A `while` or `for` loop. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_while_for_arm<'a>(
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
    let mut init_exits = std::borrow::Cow::Borrowed(preds);
    for init in init_subtrees {
        let exits = build_sub(
            init,
            &init_exits,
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
            init_exits = std::borrow::Cow::Owned(exits);
        }
    }
    let mut header_preds: &[NodeIndex] = &init_exits;

    // JS/TS `for (const f of await this.list())`: the iterable call
    // runs once, before the first iteration.  Lower it as
    // `tmp = this.list(); for (const f of tmp)` so the call gets its
    // labels, sink checks and callee summary, which a loop header
    // never applies.
    let iter_call = (matches!(lang, "javascript" | "typescript" | "tsx")
        && ast.fkind() == "for_in_statement")
        .then(|| ast.child_by_field_name("right"))
        .flatten()
        .and_then(|right| awaited_call(unwrap_parens(right), lang));
    let iter_call_exit;
    let mut iter_temp = None;
    if let Some(call) = iter_call {
        let (n, _) = emit_call_node(
            call,
            header_preds,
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
        let temp = format!("__nyx_iter_{}", n.index());
        g[n].taint.defines = Some(temp.clone());
        iter_temp = Some(temp);
        iter_call_exit = [n];
        header_preds = &iter_call_exit;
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
    if let Some(temp) = iter_temp {
        // The header also reads the call's result; the call node
        // carries the iterable's labels.  The header keeps its own
        // identifier uses, so an unresolved iterable call
        // (`Object.entries(files)`) still binds the loop variable
        // from its operands as before.
        let info = &mut g[header];
        info.taint.uses.push(temp);
        info.taint.labels.clear();
    }
    connect_all(g, header_preds, header, EdgeKind::Seq);

    // Check for short-circuit condition
    let cond_subtree = ast.child_by_field_name("condition");
    let has_short_circuit = cond_subtree
        .map(|c| {
            let unwrapped = unwrap_condition(c);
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

#[cfg(not(feature = "dynamic"))]
/// A `return` statement. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_return_arm<'a>(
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
    if has_call_descendant(ast, lang) {
        // Return-call bug fix: emit a Call node BEFORE the Return so
        // that callee labels (source/sanitizer/sink) are applied.
        let ord = *call_ordinal;
        *call_ordinal += 1;
        let (effective_preds, src_bindings, src_uses_only) =
            pre_emit_arg_source_nodes(g, ast, lang, code, enclosing_func, analysis_rules, preds);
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
        if lang == "go" {
            crate::cfg::language::go::bind_returned_call(ast, g, call_idx, ret, code);
        }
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
                let to_remove: Vec<_> = g.edges_connecting(call_idx, ph).map(|e| e.id()).collect();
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

#[cfg(not(feature = "dynamic"))]
/// A `throw` / `raise` statement. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_throw_arm<'a>(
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
    if has_call_descendant(ast, lang) {
        let ord = *call_ordinal;
        *call_ordinal += 1;
        let (effective_preds, src_bindings, src_uses_only) =
            pre_emit_arg_source_nodes(g, ast, lang, code, enclosing_func, analysis_rules, preds);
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
                let to_remove: Vec<_> = g.edges_connecting(call_idx, ph).map(|e| e.id()).collect();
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

#[cfg(not(feature = "dynamic"))]
/// A source file or block: its children in sequence. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_block_arm<'a>(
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

#[cfg(not(feature = "dynamic"))]
/// Any other node: one sequential statement. One arm of [`build_sub`], kept out of its stack frame (see the
/// note there).
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(in crate::cfg) fn build_seq_arm<'a>(
    ast: Node<'a>,
    preds: &[NodeIndex],
    g: &mut Cfg,
    lang: &str,
    code: &'a [u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
) -> Vec<NodeIndex> {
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

/// Lower one C / C++ preprocessor conditional group.
///
/// The group body runs sequentially from `preds`.  The `alternative` chain
/// (`#elif` / `#else`) is an independent path from the same `preds`.  Without
/// an `#else` the body may also be skipped, so `preds` is an exit too.  Exits
/// are the union, so a definition in one arm never kills one from another.
#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn build_preproc_group<'a>(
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
    let condition = ast.child_by_field_name("condition");
    let name = ast.child_by_field_name("name");
    let alternative = ast.child_by_field_name("alternative");
    let mut frontier = preds.to_vec();
    let mut cursor = ast.walk();
    for child in ast.named_children(&mut cursor) {
        let is_header = [condition, name, alternative]
            .into_iter()
            .flatten()
            .any(|n| n.id() == child.id());
        if is_header {
            continue;
        }
        frontier = build_sub(
            child,
            &frontier,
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
    let mut exits = frontier;
    match alternative {
        Some(alt) => exits.extend(build_sub(
            alt,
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
        )),
        // `#else` is itself the last alternative; every other group can be
        // skipped entirely.
        None if ast.fkind() != "preproc_else" => exits.extend_from_slice(preds),
        None => {}
    }
    let mut seen = std::collections::HashSet::new();
    exits.retain(|n| seen.insert(*n));
    exits
}
