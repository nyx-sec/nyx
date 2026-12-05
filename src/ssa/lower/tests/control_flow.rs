use super::*;

#[test]
fn three_successor_collapse_produces_switch() {
    // Build a CFG where a single node has 3 successors. The
    // structured `Terminator::Switch` replaced the old
    // `Goto(first)` collapse so every target is visible on the
    // terminator shape (not only on `block.succs`).
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let branch = cfg.add_node(make_node(StmtKind::If));
    let s0 = cfg.add_node(make_node(StmtKind::Seq));
    let s1 = cfg.add_node(make_node(StmtKind::Seq));
    let s2 = cfg.add_node(make_node(StmtKind::Seq));
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, branch, EdgeKind::Seq);
    cfg.add_edge(branch, s0, EdgeKind::True);
    cfg.add_edge(branch, s1, EdgeKind::False);
    cfg.add_edge(branch, s2, EdgeKind::Seq);
    cfg.add_edge(s0, exit, EdgeKind::Seq);
    cfg.add_edge(s1, exit, EdgeKind::Seq);
    cfg.add_edge(s2, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    assert!(!ssa.blocks.is_empty());

    let switch_block = ssa
        .blocks
        .iter()
        .find(|b| matches!(b.terminator, Terminator::Switch { .. }) && b.succs.len() >= 3)
        .expect("expected a block with a Switch terminator and ≥3 succs");

    assert_eq!(
        switch_block.succs.len(),
        3,
        "≥3-successor lowering must retain all succs on block.succs, got {:?}",
        switch_block.succs
    );

    if let Terminator::Switch {
        targets, default, ..
    } = &switch_block.terminator
    {
        // Default is the first succ (deterministic ordering); the
        // remaining N-1 succs populate `targets` in order.
        assert_eq!(
            *default, switch_block.succs[0],
            "Switch default must match succs[0]"
        );
        assert_eq!(
            targets.len(),
            switch_block.succs.len() - 1,
            "Switch targets must cover every succ except default"
        );
        for (i, t) in targets.iter().enumerate() {
            assert_eq!(
                *t,
                switch_block.succs[i + 1],
                "Switch target[{i}] must match succs[{}]",
                i + 1
            );
        }
    }
}

#[test]
fn normal_two_successor_produces_branch() {
    // Regression: normal 2-successor case should still produce Branch
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let if_node = cfg.add_node(make_node(StmtKind::If));
    let t = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let f = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, if_node, EdgeKind::Seq);
    cfg.add_edge(if_node, t, EdgeKind::True);
    cfg.add_edge(if_node, f, EdgeKind::False);
    cfg.add_edge(t, exit, EdgeKind::Seq);
    cfg.add_edge(f, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    let has_branch = ssa
        .blocks
        .iter()
        .any(|b| matches!(b.terminator, Terminator::Branch { .. }));
    assert!(
        has_branch,
        "normal 2-successor case must produce Branch, not Goto"
    );
}

/// Regression: a block containing an explicit Return CFG node must
/// terminate with [`Terminator::Return`], never [`Terminator::Goto`]
/// to a synthetic exit block.  Previously, the bookkeeping
/// `Return → fn_exit` `Seq` edge made early-return blocks fall into
/// the single-successor `Goto` arm, and the fall-through tail
/// expression's body got merged into the shared exit block, every
/// early-return path therefore appeared to also execute the tail.
/// Mirrors the `if cond { return X; } Y` shape that motivated the fix.
#[test]
fn early_return_block_terminates_with_return_not_goto_to_exit() {
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    // Param-style external use (x is read by the if condition).
    let if_node = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::If)
    });
    // True branch: return constant.  uses=[] + const_text=Some triggers
    // the literal-return path, ensuring the block emits a synthetic
    // Const + Return(Some(_)), the same shape `return None` /
    // `return String::new()` produces in real Rust code.
    let early_ret = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            const_text: Some("\"\"".to_string()),
            ..Default::default()
        },
        ..make_node(StmtKind::Return)
    });
    // False branch: tail expression that defines `y` (the implicit
    // function return value).
    let tail = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("y".into()),
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, if_node, EdgeKind::Seq);
    cfg.add_edge(if_node, early_ret, EdgeKind::True);
    cfg.add_edge(if_node, tail, EdgeKind::False);
    // Bookkeeping wire-up the real CFG construction performs in
    // `build_cfg`, Return / Throw → fn_exit via Seq, so the SSA
    // lowering has to handle it.
    cfg.add_edge(early_ret, exit, EdgeKind::Seq);
    cfg.add_edge(tail, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Locate the block containing the early-return CFG node and
    // assert it terminates with Return, not Goto(_) into the
    // shared exit block.
    let early_block = ssa
        .blocks
        .iter()
        .find(|b| {
            b.body
                .iter()
                .chain(b.phis.iter())
                .any(|inst| inst.cfg_node == early_ret)
        })
        .expect("early-return CFG node must live in some SSA block");
    assert!(
        matches!(early_block.terminator, Terminator::Return(_)),
        "early-return block must terminate with Return, got {:?}",
        early_block.terminator
    );
    assert!(
        early_block.succs.is_empty(),
        "early-return block must have no successors at the block level, \
         got succs = {:?}",
        early_block.succs
    );

    // The fall-through (tail) block must NOT have the early-return
    // block as a predecessor.  Pre-fix, both the early-return path
    // and the tail path merged into the shared fn_exit block, so the
    // tail's body was reachable from the early-return path, that's
    // the merged-return defect.
    let tail_block = ssa
        .blocks
        .iter()
        .find(|b| {
            b.body
                .iter()
                .chain(b.phis.iter())
                .any(|inst| inst.cfg_node == tail)
        })
        .expect("tail CFG node must live in some SSA block");
    let early_block_id = early_block.id;
    assert!(
        !tail_block.preds.contains(&early_block_id),
        "tail block must not have early-return block as a predecessor; \
         merged-return defect would re-emerge.  tail.preds = {:?}, \
         early_block_id = {:?}",
        tail_block.preds,
        early_block_id
    );
}

/// Regression: an OR-chain rejection arm such as
/// `if a || b || c { return X; } Y` must have its rejection body emit a
/// `Terminator::Return(_)` and have `succs.is_empty()`.  Pre-fix the
/// rejection body's String::new() Call shared a block whose only
/// successor was the merged tail, losing the early-return semantics
/// entirely and diluting per-return-path PathFact narrowing.
#[test]
fn or_chain_rejection_block_terminates_with_return() {
    use crate::cfg::build_cfg;

    let src = br#"
        fn sanitize_path(s: &str) -> String {
            if s.contains("..") || s.starts_with('/') || s.starts_with('\\') {
                return String::new();
            }
            s.to_string()
        }
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let file_cfg = build_cfg(&tree, src.as_slice(), "rust", "test.rs", None);
    let body = if file_cfg.bodies.len() > 1 {
        &file_cfg.bodies[1]
    } else {
        file_cfg.first_body()
    };
    let cfg = &body.graph;
    let entry = body.entry;

    // Locate the Return CFG node sourced from the if-body and the tail
    // expression's Call node so the assertions are meaningful even if
    // block ordering shifts.
    let mut rejection_call: Option<NodeIndex> = None;
    for idx in cfg.node_indices() {
        let info = &cfg[idx];
        if info.kind == StmtKind::Call {
            if let Some(callee) = &info.call.callee {
                if callee == "String::new" || callee.ends_with("String::new") {
                    rejection_call = Some(idx);
                }
            }
        }
    }
    let rejection_call =
        rejection_call.expect("CFG must contain a String::new() Call node for the rejection arm");

    let ssa = lower_to_ssa(cfg, entry, None, true).expect("SSA lowering should succeed");

    // Find the SSA block containing the String::new() Call.  This is
    // the rejection-arm block.
    let rejection_block = ssa
        .blocks
        .iter()
        .find(|b| {
            b.body
                .iter()
                .chain(b.phis.iter())
                .any(|inst| inst.cfg_node == rejection_call)
        })
        .expect("rejection-arm Call must live in some SSA block");

    assert!(
        rejection_block.succs.is_empty(),
        "rejection-arm block must have no block-level successors after \
         return-frontier strip; got succs = {:?}",
        rejection_block.succs
    );
    assert!(
        matches!(rejection_block.terminator, Terminator::Return(_)),
        "rejection-arm block must terminate with Terminator::Return; got {:?}",
        rejection_block.terminator
    );
}

/// Cross-language regression: the same merged-return defect that the Rust
/// fix closed must not appear in C. The C OR-chain shape from
/// `tests/benchmark/corpus/c/safe/safe_direct_path_sanitizer.c` has both
/// a rejection arm (`return ""`) and a tail return (`return s`).  Both
/// must produce blocks whose terminator is `Terminator::Return(_)`.
#[test]
fn c_or_chain_both_return_arms_terminate_with_return() {
    use crate::cfg::build_cfg;

    let src = br#"
        const char *sanitize_path(const char *s) {
            if (strstr(s, "..") != NULL || s[0] == '/' || s[0] == '\\') {
                return "";
            }
            return s;
        }
    "#;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_c::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src.as_slice(), None).unwrap();
    let file_cfg = build_cfg(&tree, src.as_slice(), "c", "test.c", None);
    let body = file_cfg.first_body();
    let cfg = &body.graph;
    let entry = body.entry;

    let ssa = lower_to_ssa(cfg, entry, None, true).expect("SSA lowering should succeed");

    let return_blocks: Vec<&SsaBlock> = ssa
        .blocks
        .iter()
        .filter(|b| matches!(b.terminator, Terminator::Return(_)))
        .collect();
    assert!(
        return_blocks.len() >= 2,
        "Expected ≥2 Return-terminated blocks (rejection arm + tail); got {}: {:?}",
        return_blocks.len(),
        ssa.blocks
            .iter()
            .map(|b| (b.id, &b.terminator))
            .collect::<Vec<_>>()
    );

    // Each Return-terminated block must have an empty successor list
    // (no fall-through past Return).
    for b in &return_blocks {
        assert!(
            b.succs.is_empty(),
            "Return-terminated block id={:?} has succs={:?}",
            b.id,
            b.succs
        );
    }
}

/// Two reachable Return nodes from different branches must each
/// produce a `Terminator::Return`. Common before: only the last
/// CFG-Return survived as a real return, others were Goto'd to
/// Exit. Regression for the early-return check.
#[test]
fn two_branches_with_returns_each_terminates_with_return() {
    // Entry → cond → [True: r1=1; return r1] / [False: r2=2; return r2]
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let cond = cfg.add_node(make_node(StmtKind::If));
    let r1 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("r1".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let ret1 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["r1".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Return)
    });
    let r2 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("r2".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let ret2 = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["r2".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Return)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, cond, EdgeKind::Seq);
    cfg.add_edge(cond, r1, EdgeKind::True);
    cfg.add_edge(r1, ret1, EdgeKind::Seq);
    cfg.add_edge(ret1, exit, EdgeKind::Seq);
    cfg.add_edge(cond, r2, EdgeKind::False);
    cfg.add_edge(r2, ret2, EdgeKind::Seq);
    cfg.add_edge(ret2, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Count blocks ending with `Terminator::Return(_)`.
    let return_blocks = ssa
        .blocks
        .iter()
        .filter(|b| matches!(&b.terminator, Terminator::Return(_)))
        .count();
    assert_eq!(
        return_blocks, 2,
        "expected 2 Return-terminated blocks, got {}",
        return_blocks
    );
}
