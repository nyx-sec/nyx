#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::calls::awaited_call;
use crate::cfg::lower::control_flow::build_preproc_group;
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::control_flow::{
    build_block_arm, build_if_arm, build_infinite_loop_arm, build_return_arm, build_seq_arm,
    build_throw_arm, build_while_for_arm,
};
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::expressions::{
    build_assignment_arm, build_call_arm, build_call_wrapper_arm,
};
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::functions::build_function_arm;
use crate::cfg::*;

#[cfg(not(feature = "dynamic"))]
//    The recursive *work‑horse* that converts an AST node into a CFG slice.
//    Returns the set of *exit* nodes that need to be wired further.
//    Each large arm of the dispatch below lives in its own `build_*_arm`
//    function.  build_sub recurses once per nesting level of the source
//    (`if` inside a block inside an `if` ...), and an unoptimised build gives
//    a function one stack slot per local of every arm, so keeping the arms
//    out of this frame keeps deep nesting within the worker stack.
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
        Kind::If => build_if_arm(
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

        Kind::InfiniteLoop => build_infinite_loop_arm(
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
            throw_targets,
            bodies,
            next_body_id,
            current_body_id,
        ),

        //  WHILE / FOR: classic loop with a back edge.
        Kind::While | Kind::For => build_while_for_arm(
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

        //  Control-flow sinks (return / break / continue).
        Kind::Return => build_return_arm(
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
        Kind::Throw => build_throw_arm(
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
        Kind::SourceFile | Kind::Block => build_block_arm(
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

        // Function item – create a header and dive into its body
        Kind::Function => build_function_arm(
            ast,
            preds,
            g,
            lang,
            code,
            summaries,
            file_path,
            enclosing_func,
            analysis_rules,
            bodies,
            next_body_id,
            current_body_id,
        ),

        // Statements that **may** contain a call ---------------------------------
        // A JS/TS `await` reaches here on its own only as the expression body
        // of an arrow function (`async (s) => await s.delete(x)`); statement
        // forms are wrapped in an `expression_statement`.  Lower the awaited
        // call itself so it becomes a Call node with its own callee.
        Kind::AwaitForward
            if matches!(lang, "javascript" | "typescript" | "tsx")
                && awaited_call(ast, lang).is_some() =>
        {
            let inner = awaited_call(ast, lang).unwrap_or(ast);
            build_sub(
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
            )
        }

        Kind::CallWrapper => build_call_wrapper_arm(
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

        // Direct call nodes (Ruby `call`, Python `call`, etc. when they appear
        // as direct children of a block rather than wrapped in expression_statement)
        Kind::CallFn | Kind::CallMethod | Kind::CallMacro => build_call_arm(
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

        // Assignment that may contain a call (Python `x = os.getenv(...)`, Ruby `x = gets()`)
        Kind::Assignment => build_assignment_arm(
            ast,
            preds,
            g,
            lang,
            code,
            enclosing_func,
            call_ordinal,
            analysis_rules,
        ),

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
        _ => build_seq_arm(
            ast,
            preds,
            g,
            lang,
            code,
            enclosing_func,
            call_ordinal,
            analysis_rules,
        ),
    }
}
