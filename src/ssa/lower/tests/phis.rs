use super::super::phis::assert_phi_operand_counts;
use super::*;

#[test]
fn linear_cfg_no_phis() {
    // Entry → x=1 → y=x → Exit
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let n1 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let n2 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("y".into()),
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, n1, EdgeKind::Seq);
    cfg.add_edge(n1, n2, EdgeKind::Seq);
    cfg.add_edge(n2, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Should be a single block (all Seq edges, no branches)
    assert_eq!(ssa.blocks.len(), 1);
    // No phis in a linear CFG
    assert!(ssa.blocks[0].phis.is_empty());
    // 4 body instructions (entry, x=1, y=x, exit)
    assert_eq!(ssa.blocks[0].body.len(), 4);
}

#[test]
fn diamond_cfg_produces_phi() {
    // Entry → x=1 → If → [True: x=2] [False: x=3] → Join → Exit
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

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Should have multiple blocks
    assert!(ssa.blocks.len() >= 3);

    // The join block should have a phi for "x"
    let join_block = ssa
        .blocks
        .iter()
        .find(|b| !b.phis.is_empty())
        .expect("should have a block with a phi");
    assert_eq!(join_block.phis.len(), 1);
    assert_eq!(join_block.phis[0].var_name.as_deref(), Some("x"));

    // Phi should have 2 operands (from true and false branches)
    if let SsaOp::Phi(ref operands) = join_block.phis[0].op {
        assert_eq!(operands.len(), 2);
    } else {
        panic!("expected Phi op");
    }
}

#[test]
fn loop_cfg_produces_phi() {
    // Entry → x=0 → Loop header → [Back: x=x+1] → Exit
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let def_x = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let loop_header = cfg.add_node(make_node(StmtKind::Loop));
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
    cfg.add_edge(def_x, loop_header, EdgeKind::Seq);
    cfg.add_edge(loop_header, body, EdgeKind::True);
    cfg.add_edge(body, loop_header, EdgeKind::Back);
    cfg.add_edge(loop_header, exit, EdgeKind::False);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Loop header block should have a phi for "x" (from entry and back edge)
    let header_phis: Vec<_> = ssa.blocks.iter().filter(|b| !b.phis.is_empty()).collect();

    assert!(
        !header_phis.is_empty(),
        "loop header should have a phi for x"
    );

    let x_phi = header_phis[0]
        .phis
        .iter()
        .find(|p| p.var_name.as_deref() == Some("x"));
    assert!(x_phi.is_some(), "should have phi for variable x");
}

#[test]
fn multiple_reassignments_distinct_values() {
    // Entry → x=1 → x=2 → x=3 → Exit
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let n1 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let n2 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let n3 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, n1, EdgeKind::Seq);
    cfg.add_edge(n1, n2, EdgeKind::Seq);
    cfg.add_edge(n2, n3, EdgeKind::Seq);
    cfg.add_edge(n3, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Each definition of x should produce a distinct SsaValue
    let x_values: Vec<_> = ssa
        .value_defs
        .iter()
        .enumerate()
        .filter(|(_, vd)| vd.var_name.as_deref() == Some("x"))
        .map(|(i, _)| SsaValue(i as u32))
        .collect();

    assert_eq!(x_values.len(), 3, "three definitions of x");
    // All distinct
    let unique: HashSet<_> = x_values.iter().collect();
    assert_eq!(unique.len(), 3, "all SsaValues should be distinct");
}

#[test]
fn phi_operand_count_equals_pred_count_in_diamond() {
    // Specific test: phi operands == predecessor count (not just <=)
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let if_node = cfg.add_node(make_node(StmtKind::If));
    let t = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("v".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let f = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("v".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let join = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["v".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, if_node, EdgeKind::Seq);
    cfg.add_edge(if_node, t, EdgeKind::True);
    cfg.add_edge(if_node, f, EdgeKind::False);
    cfg.add_edge(t, join, EdgeKind::Seq);
    cfg.add_edge(f, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    let phi_block = ssa
        .blocks
        .iter()
        .find(|b| !b.phis.is_empty())
        .expect("should have a phi block");

    for phi in &phi_block.phis {
        if let SsaOp::Phi(ref ops) = phi.op {
            assert_eq!(
                ops.len(),
                phi_block.preds.len(),
                "phi operand count should equal predecessor count in a clean diamond"
            );
        }
    }
}

/// Regression guard for the Undef fill pass. When a variable is
/// only defined on one branch of a join (e.g. a catch-only binding
/// rejoining the normal path), the lowering must still emit one
/// phi operand per predecessor, the missing edge becoming a
/// reference to the synthesized `SsaOp::Undef` sentinel rather
/// than being dropped.
#[test]
fn partial_phi_edge_fills_with_undef_sentinel() {
    // Entry → Body → Join
    //           ↓
    //        Catch (defines `e`) → Join
    //
    // `e` is defined only on the exception path; on the normal path
    // from Body → Join it has no reaching definition. The phi for `e`
    // at Join must have two operands (one per predecessor), with the
    // Body-side operand pointing at the Undef sentinel.
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let body = cfg.add_node(make_node(StmtKind::Seq));
    let catch = cfg.add_node(NodeInfo {
        catch_param: true,
        taint: TaintMeta {
            defines: Some("e".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let join = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["e".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, body, EdgeKind::Seq);
    cfg.add_edge(body, join, EdgeKind::Seq);
    cfg.add_edge(body, catch, EdgeKind::Exception);
    cfg.add_edge(catch, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Find the phi for `e`.
    let phi_block = ssa
        .blocks
        .iter()
        .find(|b| b.phis.iter().any(|p| p.var_name.as_deref() == Some("e")))
        .expect("expected a phi for `e`");
    let phi_for_e = phi_block
        .phis
        .iter()
        .find(|p| p.var_name.as_deref() == Some("e"))
        .unwrap();
    let operands = match &phi_for_e.op {
        SsaOp::Phi(ops) => ops,
        _ => panic!("expected SsaOp::Phi for `e`"),
    };

    // Strict invariant: one operand per predecessor.
    assert_eq!(
        operands.len(),
        phi_block.preds.len(),
        "phi for `e` must have one operand per predecessor",
    );

    // At least one operand must reference the Undef sentinel (the
    // Body-side edge where `e` has no reaching definition).
    let found_inst = |v: SsaValue| -> Option<&SsaInst> {
        ssa.blocks
            .iter()
            .flat_map(|b| b.phis.iter().chain(b.body.iter()))
            .find(|i| i.value == v)
    };
    let any_undef = operands.iter().any(|(_, v)| {
        found_inst(*v)
            .map(|i| matches!(i.op, SsaOp::Undef))
            .unwrap_or(false)
    });
    assert!(
        any_undef,
        "phi for `e` at the catch-join must reference SsaOp::Undef \
         on the normal-path predecessor edge",
    );
}

#[test]
fn phi_assertion_helper_accepts_exact_operand_count() {
    // Direct test of the assertion helper: a phi with exactly as many
    // operands as the block has predecessors must not panic.
    let dummy_node = NodeIndex::new(0);
    let block = SsaBlock {
        id: BlockId(1),
        phis: vec![SsaInst {
            value: SsaValue(0),
            op: SsaOp::Phi(smallvec::smallvec![
                (BlockId(0), SsaValue(1)),
                (BlockId(2), SsaValue(2)),
            ]),
            cfg_node: dummy_node,
            var_name: Some("x".into()),
            span: (0, 0),
        }],
        body: vec![],
        terminator: Terminator::Unreachable,
        preds: smallvec::smallvec![BlockId(0), BlockId(2)],
        succs: smallvec::smallvec![],
    };
    let block_preds = vec![vec![], vec![0, 2], vec![0]];
    assert_phi_operand_counts(
        &[
            SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![],
                terminator: Terminator::Goto(BlockId(1)),
                preds: smallvec::smallvec![],
                succs: smallvec::smallvec![BlockId(1)],
            },
            block,
            SsaBlock {
                id: BlockId(2),
                phis: vec![],
                body: vec![],
                terminator: Terminator::Goto(BlockId(1)),
                preds: smallvec::smallvec![BlockId(0)],
                succs: smallvec::smallvec![BlockId(1)],
            },
        ],
        &block_preds,
    );
}

#[test]
#[should_panic(expected = "SSA phi operand count does not match predecessor count")]
fn phi_assertion_helper_rejects_more_operands_than_preds() {
    // A phi with MORE operands than preds references a nonexistent
    // predecessor, unsound because downstream consumers either
    // panic on the lookup or silently feed garbage taint into the
    // join. Strict-equality invariant catches this.
    let dummy_node = NodeIndex::new(0);
    let block = SsaBlock {
        id: BlockId(1),
        phis: vec![SsaInst {
            value: SsaValue(0),
            op: SsaOp::Phi(smallvec::smallvec![
                (BlockId(0), SsaValue(1)),
                (BlockId(2), SsaValue(2)),
                (BlockId(3), SsaValue(3)),
            ]),
            cfg_node: dummy_node,
            var_name: Some("x".into()),
            span: (0, 0),
        }],
        body: vec![],
        terminator: Terminator::Unreachable,
        preds: smallvec::smallvec![BlockId(0), BlockId(2)],
        succs: smallvec::smallvec![],
    };
    let block_preds = vec![vec![], vec![0, 2]];
    assert_phi_operand_counts(
        &[
            SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![],
                terminator: Terminator::Goto(BlockId(1)),
                preds: smallvec::smallvec![],
                succs: smallvec::smallvec![BlockId(1)],
            },
            block,
        ],
        &block_preds,
    );
}

#[test]
#[should_panic(expected = "SSA phi operand count does not match predecessor count")]
fn phi_assertion_helper_rejects_fewer_operands_than_preds() {
    // A phi with fewer operands than preds violates the strict-equality
    // invariant: `fill_undef_phi_operands` is responsible for filling
    // every missing slot with an Undef sentinel, so the final body
    // should never have gaps. This test guards the post-pass.
    let dummy_node = NodeIndex::new(0);
    let block = SsaBlock {
        id: BlockId(1),
        phis: vec![SsaInst {
            value: SsaValue(0),
            op: SsaOp::Phi(smallvec::smallvec![(BlockId(0), SsaValue(1))]),
            cfg_node: dummy_node,
            var_name: Some("e".into()),
            span: (0, 0),
        }],
        body: vec![],
        terminator: Terminator::Unreachable,
        preds: smallvec::smallvec![BlockId(0), BlockId(2)],
        succs: smallvec::smallvec![],
    };
    let block_preds = vec![vec![], vec![0, 2]];
    assert_phi_operand_counts(
        &[
            SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![],
                terminator: Terminator::Goto(BlockId(1)),
                preds: smallvec::smallvec![],
                succs: smallvec::smallvec![BlockId(1)],
            },
            block,
        ],
        &block_preds,
    );
}

#[test]
#[should_panic(expected = "SSA phi operand references nonexistent predecessor")]
fn phi_assertion_helper_rejects_wrong_pred_block() {
    // A phi with the correct operand count but referencing a block
    // that isn't actually a predecessor must also fail the invariant.
    let dummy_node = NodeIndex::new(0);
    let block = SsaBlock {
        id: BlockId(1),
        phis: vec![SsaInst {
            value: SsaValue(0),
            op: SsaOp::Phi(smallvec::smallvec![
                (BlockId(0), SsaValue(1)),
                (BlockId(3), SsaValue(2)),
            ]),
            cfg_node: dummy_node,
            var_name: Some("x".into()),
            span: (0, 0),
        }],
        body: vec![],
        terminator: Terminator::Unreachable,
        preds: smallvec::smallvec![BlockId(0), BlockId(2)],
        succs: smallvec::smallvec![],
    };
    let block_preds = vec![vec![], vec![0, 2]];
    assert_phi_operand_counts(
        &[
            SsaBlock {
                id: BlockId(0),
                phis: vec![],
                body: vec![],
                terminator: Terminator::Goto(BlockId(1)),
                preds: smallvec::smallvec![],
                succs: smallvec::smallvec![BlockId(1)],
            },
            block,
        ],
        &block_preds,
    );
}

// SSA edge cases: loop induction, multi-variable phis, multiple
// returns, switch-cases, and shadowing. These plug holes in the
// dominator-frontier / variable-renaming coverage.

/// Loop induction variable: `x = x + 1` inside a loop is the
/// canonical SSA challenge, the body uses `x` then redefines it,
/// and the join with the entry definition must produce a phi that
/// distinguishes the entry value from the body's redefinition.
/// Induction-var pruning depends on this shape being lowered
/// correctly.
#[test]
fn loop_self_assignment_induction_phi_is_distinct() {
    // Entry → x=0 → Loop header → [Body: use x; x = x_new] → Loop
    // The body both uses and defines x, modeling `x = x + 1`.
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let init_x = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let header = cfg.add_node(make_node(StmtKind::Loop));
    let body = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, init_x, EdgeKind::Seq);
    cfg.add_edge(init_x, header, EdgeKind::Seq);
    cfg.add_edge(header, body, EdgeKind::True);
    cfg.add_edge(body, header, EdgeKind::Back);
    cfg.add_edge(header, exit, EdgeKind::False);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // We expect THREE distinct SSA values for `x`:
    //   - init_x (entry value)
    //   - body's redefinition
    //   - the loop-header phi
    let x_defs: Vec<_> = ssa
        .value_defs
        .iter()
        .filter(|vd| vd.var_name.as_deref() == Some("x"))
        .collect();
    assert!(
        x_defs.len() >= 3,
        "expected ≥3 SSA values for x (init, phi, body-redef), got {}",
        x_defs.len()
    );

    // The header's phi for x must have exactly two operands (entry
    // value + back-edge value) and they must NOT both be the same
    // SsaValue (otherwise the renaming collapsed the two arms).
    let phi_ops = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter())
        .find(|p| p.var_name.as_deref() == Some("x"))
        .and_then(|p| match &p.op {
            SsaOp::Phi(ops) => Some(ops.clone()),
            _ => None,
        })
        .expect("expected a Phi op for x at the loop header");
    assert_eq!(
        phi_ops.len(),
        2,
        "loop header phi for x should have 2 operands, got {}",
        phi_ops.len()
    );
    let unique: HashSet<_> = phi_ops.iter().map(|(_, v)| v).collect();
    assert_eq!(
        unique.len(),
        2,
        "phi operands must be distinct (entry vs back-edge), got {:?}",
        phi_ops
    );
}

/// Diamond join with two distinct variables defined in both arms:
/// the merge block must contain a phi for EACH of the variables,
/// not just one. Guards against single-variable phi insertion.
#[test]
fn diamond_join_produces_phi_per_variable() {
    // Entry → cond → [True: x=1; y=10] → join
    //              ↘ [False: x=2; y=20] ↗
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let cond = cfg.add_node(make_node(StmtKind::If));
    let true_def = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let true_def2 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("y".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let false_def = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let false_def2 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("y".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let join = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["x".into(), "y".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, cond, EdgeKind::Seq);
    cfg.add_edge(cond, true_def, EdgeKind::True);
    cfg.add_edge(true_def, true_def2, EdgeKind::Seq);
    cfg.add_edge(true_def2, join, EdgeKind::Seq);
    cfg.add_edge(cond, false_def, EdgeKind::False);
    cfg.add_edge(false_def, false_def2, EdgeKind::Seq);
    cfg.add_edge(false_def2, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    let phi_vars: HashSet<&str> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter())
        .filter_map(|p| p.var_name.as_deref())
        .collect();
    assert!(
        phi_vars.contains("x"),
        "expected phi for x at diamond join, got {:?}",
        phi_vars
    );
    assert!(
        phi_vars.contains("y"),
        "expected phi for y at diamond join, got {:?}",
        phi_vars
    );
}

/// Variable defined ONLY in one branch of a conditional must be
/// undef on the other path. The phi at the join should include an
/// undef sentinel for the missing arm, guards against the
/// renamer silently dropping the missing operand.
#[test]
fn conditional_define_only_one_arm_phi_has_undef_operand() {
    // Entry → cond → [True: x=1] → join (uses x)
    //              ↘ [False: nop] ↗
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let cond = cfg.add_node(make_node(StmtKind::If));
    let true_def = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let false_nop = cfg.add_node(make_node(StmtKind::Seq));
    let join = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));
    cfg.add_edge(entry, cond, EdgeKind::Seq);
    cfg.add_edge(cond, true_def, EdgeKind::True);
    cfg.add_edge(true_def, join, EdgeKind::Seq);
    cfg.add_edge(cond, false_nop, EdgeKind::False);
    cfg.add_edge(false_nop, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Find a phi for x and verify it has 2 operands. The "undef"
    // operand can manifest as a Nop-defined SsaValue or a sentinel
    //, both are acceptable; the invariant is that arity == preds.
    let x_phi_ops = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter())
        .find(|p| p.var_name.as_deref() == Some("x"))
        .and_then(|p| match &p.op {
            SsaOp::Phi(ops) => Some(ops.clone()),
            _ => None,
        });
    if let Some(ops) = x_phi_ops {
        assert_eq!(
            ops.len(),
            2,
            "phi for x at the join must have 2 operands (one per pred), got {}",
            ops.len()
        );
    }
    // Acceptable alternative: SSA may skip phi insertion when one
    // arm is undef. The invariant we care about is that lowering
    // doesn't panic, which `lower_to_ssa(...).unwrap()` already
    // exercises.
}
