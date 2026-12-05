use super::super::blocks::debug_assert_bfs_ordering;
use super::*;

#[test]
fn empty_cfg_returns_error() {
    let cfg: Cfg = Graph::new();
    let result = lower_to_ssa(&cfg, NodeIndex::new(0), None, true);
    assert!(result.is_err());
}

#[test]
fn bfs_ordering_holds_for_linear_cfg() {
    // Entry → A → B → Exit, all blocks should satisfy BFS ordering
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let a = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let b = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("y".into()),
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, a, EdgeKind::Seq);
    cfg.add_edge(a, b, EdgeKind::Seq);
    cfg.add_edge(b, exit, EdgeKind::Seq);

    // This exercises the debug_assert_bfs_ordering in debug builds
    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    assert!(!ssa.blocks.is_empty());
}

#[test]
fn bfs_ordering_holds_for_diamond_cfg() {
    // Entry → If → [True] [False] → Join → Exit
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let def_x = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let if_node = cfg.add_node(make_node(StmtKind::If));
    let true_node = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let false_node = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let join = cfg.add_node(make_node(StmtKind::Seq));
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, def_x, EdgeKind::Seq);
    cfg.add_edge(def_x, if_node, EdgeKind::Seq);
    cfg.add_edge(if_node, true_node, EdgeKind::True);
    cfg.add_edge(if_node, false_node, EdgeKind::False);
    cfg.add_edge(true_node, join, EdgeKind::Seq);
    cfg.add_edge(false_node, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    // Exercises both BFS ordering and phi operand count assertions
    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    // The join block should have a phi with exactly 2 operands (== 2 preds)
    let phi_block = ssa.blocks.iter().find(|b| !b.phis.is_empty());
    if let Some(block) = phi_block {
        assert_eq!(
            block.preds.len(),
            2,
            "join block should have 2 predecessors"
        );
        for phi in &block.phis {
            if let SsaOp::Phi(ref ops) = phi.op {
                assert!(
                    ops.len() <= block.preds.len(),
                    "phi operands should not exceed predecessor count"
                );
            }
        }
    }
}

#[test]
fn bfs_ordering_holds_for_loop_with_back_edge() {
    // Entry → x=0 → Loop → body(x=x+1) → [Back→Loop] → Exit
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let def_x = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let loop_h = cfg.add_node(make_node(StmtKind::Loop));
    let body = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, def_x, EdgeKind::Seq);
    cfg.add_edge(def_x, loop_h, EdgeKind::Seq);
    cfg.add_edge(loop_h, body, EdgeKind::True);
    cfg.add_edge(body, loop_h, EdgeKind::Back);
    cfg.add_edge(loop_h, exit, EdgeKind::False);

    // Exercises BFS ordering with back edges and phi on loop header
    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    assert!(!ssa.blocks.is_empty());
}

#[test]
fn bfs_assertion_helper_accepts_valid_orderings() {
    // Direct unit test of the assertion helper with valid input
    let block_preds = vec![
        vec![],     // block 0: entry (no preds)
        vec![0],    // block 1: pred is block 0 (forward)
        vec![0, 1], // block 2: both forward preds
        vec![],     // block 3: orphan (no preds)
        vec![2],    // block 4: forward pred
    ];
    // Should not panic
    debug_assert_bfs_ordering(&block_preds);
}

/// `lower_to_ssa` on a CFG with NO definitions of any variable
/// must still succeed and produce a body with at least entry/exit
/// blocks. Regression for trivial-function lowering.
#[test]
fn empty_function_body_only_entry_and_exit_lowers_cleanly() {
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let exit = cfg.add_node(make_node(StmtKind::Exit));
    cfg.add_edge(entry, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    assert!(
        !ssa.blocks.is_empty(),
        "even an empty body should produce at least one block"
    );
    // No phis (nothing converged), no value_defs except possibly
    // entry sentinels. We just assert it lowered without panic.
}
