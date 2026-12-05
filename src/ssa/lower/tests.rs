mod blocks;
mod control_flow;
mod exceptions;
mod field_writes;
mod phis;
mod projections;

use super::{lower_to_ssa, lower_to_ssa_with_params};
use crate::cfg::{Cfg, EdgeKind, NodeInfo, StmtKind, TaintMeta};
use crate::ssa::ir::*;
use petgraph::graph::{Graph, NodeIndex};
use rustc_hash::FxHashMap;
use smallvec::SmallVec;
use std::collections::HashSet;

fn make_node(kind: StmtKind) -> NodeInfo {
    NodeInfo {
        kind,
        ..Default::default()
    }
}

fn parse_to_first_body(
    src: &[u8],
    lang: &str,
    ts_lang: tree_sitter::Language,
    path: &str,
) -> SsaBody {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    let file_cfg = crate::cfg::build_cfg(&tree, src, lang, path, None);
    // Prefer the first non-top-level body (a function), fall back to top.
    let body = if file_cfg.bodies.len() > 1 {
        &file_cfg.bodies[1]
    } else {
        &file_cfg.bodies[0]
    };
    // Mirror the production lowering path: function bodies use
    // lower_to_ssa_with_params so formal parameters get synthetic
    // Param/SelfParam injections at block 0, without them, the
    // FieldProj chain helper has no SSA root to anchor to.
    if body.meta.name.is_some() {
        let func_name = body.meta.name.clone().unwrap_or_default();
        lower_to_ssa_with_params(
            &body.graph,
            body.entry,
            Some(&func_name),
            false,
            &body.meta.params,
        )
        .expect("SSA lowering should succeed")
    } else {
        lower_to_ssa(&body.graph, body.entry, None, true).expect("SSA lowering should succeed")
    }
}

/// REGRESSION: when the body takes a real handler-named formal
/// (`userId`), that formal must NOT end up in
/// `synthetic_externals` — the JS/TS / Java auto-seed pass relies
/// on this distinction to seed only real formals as
/// `Source(UserInput)` and skip closure captures.  Companion
/// integration coverage for the empty-formals shape (arrow
/// `() => {…}` lifting bubbled-up free vars as synthetic) lives
/// in `tests/fixtures/fp_guards/framework_jest_test_callback_arrow/`
/// — that fixture exercises the full CFG construction path which
/// this unit test cannot reproduce in isolation.
#[test]
fn arrow_with_handler_formal_keeps_param_non_synthetic() {
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(NodeInfo {
        ast: crate::cfg::AstMeta {
            enclosing_func: Some("lookup".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Entry)
    });
    let use_node = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["userId".into()],
            ..Default::default()
        },
        ast: crate::cfg::AstMeta {
            enclosing_func: Some("lookup".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(NodeInfo {
        ast: crate::cfg::AstMeta {
            enclosing_func: Some("lookup".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Exit)
    });
    cfg.add_edge(entry, use_node, EdgeKind::Seq);
    cfg.add_edge(use_node, exit, EdgeKind::Seq);

    let formals = vec!["userId".to_string()];
    let body = lower_to_ssa_with_params(&cfg, entry, Some("lookup"), false, &formals)
        .expect("SSA lowering should succeed");
    let user_id_param = body
        .blocks
        .first()
        .and_then(|b| {
            b.body.iter().find(|inst| {
                matches!(inst.op, SsaOp::Param { .. }) && inst.var_name.as_deref() == Some("userId")
            })
        })
        .expect("userId Param should be present");
    assert!(
        !body.synthetic_externals.contains(&user_id_param.value),
        "real formal `userId` must not be marked synthetic; \
         synthetic_externals={:?}",
        body.synthetic_externals,
    );
}
