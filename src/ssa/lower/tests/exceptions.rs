use super::*;

#[test]
fn orphan_catch_block_does_not_violate_bfs_ordering() {
    // Entry → body → Exit, with an exception edge body → catch → Exit
    // The catch block becomes an orphan (no normal-flow predecessors)
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let body = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let catch = cfg.add_node(NodeInfo {
        catch_param: true,
        taint: TaintMeta {
            defines: Some("e".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, body, EdgeKind::Seq);
    cfg.add_edge(body, exit, EdgeKind::Seq);
    cfg.add_edge(body, catch, EdgeKind::Exception);
    cfg.add_edge(catch, exit, EdgeKind::Seq);

    // The catch block is reached via exception edge (stripped from normal flow)
    // so it may appear as an orphan. The BFS assertion should skip it.
    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();
    assert!(!ssa.blocks.is_empty());
}

#[test]
fn orphan_catch_with_internal_branch_populates_subtree() {
    // Regression for the soundness hole where a catch block containing
    // internal control flow (`catch(e){ if(cond){ sink(x) } else { y=2 } }`)
    // dropped every instruction past the catch's first basic block: the
    // catch-internal arms were orphan-domain (unreachable from entry) AND
    // absent from the global dominator tree, so their bodies stayed empty
    // and `sink(x)` was silently lost.
    //
    // Layout:
    //   entry → body(defines x) → exit          (normal flow)
    //   body --Exception--> catch(e) → if → [True: sink(x)] [False: y=2] → join → exit
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let body = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let catch = cfg.add_node(NodeInfo {
        catch_param: true,
        taint: TaintMeta {
            defines: Some("e".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let if_node = cfg.add_node(make_node(StmtKind::If));
    let sink = cfg.add_node(NodeInfo {
        call: crate::cfg::CallMeta {
            callee: Some("sink".into()),
            arg_uses: vec![vec!["x".into()]],
            ..Default::default()
        },
        taint: TaintMeta {
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let else_assign = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("y".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let join = cfg.add_node(make_node(StmtKind::Seq));
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, body, EdgeKind::Seq);
    cfg.add_edge(body, exit, EdgeKind::Seq);
    cfg.add_edge(body, catch, EdgeKind::Exception);
    cfg.add_edge(catch, if_node, EdgeKind::Seq);
    cfg.add_edge(if_node, sink, EdgeKind::True);
    cfg.add_edge(if_node, else_assign, EdgeKind::False);
    cfg.add_edge(sink, join, EdgeKind::Seq);
    cfg.add_edge(else_assign, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // The `sink` Call must survive lowering: before the fix the
    // catch-internal True arm was an empty `unreachable` block.
    let has_sink_call = ssa.blocks.iter().any(|b| {
        b.body
            .iter()
            .any(|inst| matches!(&inst.op, SsaOp::Call { callee, .. } if callee == "sink"))
    });
    assert!(
        has_sink_call,
        "catch-internal sink(x) call was dropped; orphan subtree not populated"
    );
}

#[test]
fn orphan_catch_resolves_pre_try_def_not_post_join_kill() {
    // Regression for the reaching-definition hole where the orphan
    // var_stacks rebuild iterated all blocks in ASCENDING block-id order
    // and took `.last()`, picking the highest-block-id def of each variable
    // instead of the one that actually reaches the catch.  For `x` sourced
    // before the try (block 0) and re-killed to a constant AFTER the
    // try/catch join (a later, higher-id block), `.last()` wrongly resolved
    // a catch-side `sink(x)` to the post-join constant — masking the
    // pre-try tainted value (a false negative).
    //
    // Layout (mirrors `x = source(); try{..}catch(e){ sink(x) }; x="safe"`,
    // where the post-try kill lands at a control-flow join in a later
    // block than the pre-try source):
    //   entry → src(defines x = Source) → {b1, b2} → kill(x="safe") → exit
    //   src --Exception--> catch(e) → sink(x)                       (orphan)
    // `src` branches (b1/b2) so it ends block 0; the `kill` join is a
    // higher-id block.  The buggy ascending+`.last()` rebuild seeded the
    // catch with the Const kill; the handler seed records the value live
    // at the exception source (the block-0 Source).  The straight-line
    // `src→kill` shape, one coalesced block, is covered by
    // `orphan_catch_sees_value_live_at_the_exception_source`.
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    // Pure source (no callee) so it lowers to `SsaOp::Source` and defines x.
    let src = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            labels: smallvec::smallvec![
                crate::labels::DataLabel::Source(crate::labels::Cap::all())
            ],
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    // Diamond arms so `src` is a branch point (block boundary) and the
    // `kill` join below starts a strictly-higher-id block.
    let b1 = cfg.add_node(make_node(StmtKind::Seq));
    let b2 = cfg.add_node(make_node(StmtKind::Seq));
    // Post-join kill: defines x from a literal, no uses, not a source →
    // lowers to `SsaOp::Const`.  Higher block id than `src`.
    let kill = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            const_text: Some("safe".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let catch = cfg.add_node(NodeInfo {
        catch_param: true,
        taint: TaintMeta {
            defines: Some("e".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let sink = cfg.add_node(NodeInfo {
        call: crate::cfg::CallMeta {
            callee: Some("sink".into()),
            arg_uses: vec![vec!["x".into()]],
            ..Default::default()
        },
        taint: TaintMeta {
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, src, EdgeKind::Seq);
    cfg.add_edge(src, b1, EdgeKind::Seq);
    cfg.add_edge(src, b2, EdgeKind::Seq);
    cfg.add_edge(b1, kill, EdgeKind::Seq);
    cfg.add_edge(b2, kill, EdgeKind::Seq);
    cfg.add_edge(kill, exit, EdgeKind::Seq);
    cfg.add_edge(src, catch, EdgeKind::Exception);
    cfg.add_edge(catch, sink, EdgeKind::Seq);
    cfg.add_edge(sink, exit, EdgeKind::Seq);

    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // SsaValue of the Source def (the pre-try value that reaches the catch)
    // and of the Const kill (the post-join value that does NOT reach it).
    let source_v = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|inst| matches!(inst.op, SsaOp::Source))
        .map(|inst| inst.value)
        .expect("Source def must be present");
    let kill_v = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|inst| matches!(inst.op, SsaOp::Const(_)))
        .map(|inst| inst.value)
        .expect("Const kill must be present");

    // Find the sink Call and its single argument value.
    let sink_arg = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find_map(|inst| match &inst.op {
            SsaOp::Call { callee, args, .. } if callee == "sink" => {
                args.iter().flat_map(|g| g.iter().copied()).next()
            }
            _ => None,
        })
        .expect("sink(x) Call with an argument must be present");

    assert_eq!(
        sink_arg, source_v,
        "catch sink(x) must resolve to the pre-try Source def {source_v:?} \
         that reaches the handler, not the post-join Const kill {kill_v:?}"
    );
    assert_ne!(
        sink_arg, kill_v,
        "catch sink(x) wrongly resolved to the post-join Const kill"
    );
}

/// Regression guard: a catch block that joins an exception
/// predecessor and a normal control-flow predecessor must lower to a
/// consistent phi. For variables defined before the try (live on
/// *both* edges), the phi at the catch block has exactly two operands
///, one per predecessor, and the release assertion accepts it.
#[test]
fn catch_block_join_phi_has_operand_per_live_predecessor() {
    // Entry → defines `x` → Try → (Seq) → Join ← (Exception via body) Catch
    //                                                      ↑
    //                         A phi for `x` at the join block should carry
    //                         one operand from each of its two predecessors.
    let mut cfg: Cfg = Graph::new();
    let entry = cfg.add_node(make_node(StmtKind::Entry));
    let define_x = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let body = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let catch = cfg.add_node(NodeInfo {
        catch_param: true,
        taint: TaintMeta {
            defines: Some("x".into()),
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let join = cfg.add_node(NodeInfo {
        taint: TaintMeta {
            uses: vec!["x".into()],
            ..Default::default()
        },
        ..make_node(StmtKind::Seq)
    });
    let exit = cfg.add_node(make_node(StmtKind::Exit));

    cfg.add_edge(entry, define_x, EdgeKind::Seq);
    cfg.add_edge(define_x, body, EdgeKind::Seq);
    cfg.add_edge(body, join, EdgeKind::Seq);
    cfg.add_edge(body, catch, EdgeKind::Exception);
    cfg.add_edge(catch, join, EdgeKind::Seq);
    cfg.add_edge(join, exit, EdgeKind::Seq);

    // Lowering must succeed, the assertion is active in release.
    let ssa = lower_to_ssa(&cfg, entry, None, true).unwrap();

    // Locate the block containing a phi for `x`; it must be the join
    // block with two reachable predecessors. The phi must have
    // exactly two operands.
    let phi_block = ssa
        .blocks
        .iter()
        .find(|b| {
            b.phis
                .iter()
                .any(|p| p.var_name.as_deref() == Some("x") && matches!(p.op, SsaOp::Phi(_)))
        })
        .expect("expected a phi for `x` at the catch/normal join");
    assert_eq!(
        phi_block.preds.len(),
        2,
        "catch/normal join block must have 2 predecessors, got {}",
        phi_block.preds.len()
    );
    let phi_for_x = phi_block
        .phis
        .iter()
        .find(|p| p.var_name.as_deref() == Some("x"))
        .unwrap();
    if let SsaOp::Phi(ref operands) = phi_for_x.op {
        assert_eq!(
            operands.len(),
            2,
            "phi for `x` at the catch/normal join must have one operand per \
             predecessor, got {}",
            operands.len()
        );
    } else {
        panic!("expected SsaOp::Phi for `x`");
    }
}

/// Lower the first function body of JavaScript `src`.
fn lower_js_fn(src: &str) -> (crate::cfg::FileCfg, SsaBody) {
    use crate::cfg::build_cfg;
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(
            tree_sitter_javascript::LANGUAGE,
        ))
        .unwrap();
    let tree = parser.parse(src.as_bytes(), None).unwrap();
    let file_cfg = build_cfg(&tree, src.as_bytes(), "javascript", "test.js", None);
    let body = &file_cfg.bodies[1];
    let ssa = lower_to_ssa(&body.graph, body.entry, None, true).expect("lowering succeeds");
    (file_cfg, ssa)
}

fn block_of_call(file_cfg: &crate::cfg::FileCfg, ssa: &SsaBody, callee: &str) -> usize {
    let cfg = &file_cfg.bodies[1].graph;
    let node = cfg
        .node_indices()
        .find(|&n| cfg[n].call.callee.as_deref() == Some(callee))
        .unwrap_or_else(|| panic!("no call node for {callee}"));
    ssa.blocks
        .iter()
        .position(|b| b.body.iter().any(|i| i.cfg_node == node))
        .unwrap_or_else(|| panic!("{callee} is in no block"))
}

/// A return that runs a `finally` clause first ends its block with the
/// return terminator, keeps its return value, and has the clause copy as
/// a successor.  The copy ends in an unreachable block: the value was
/// already returned.
#[test]
fn return_through_finally_keeps_terminator_and_clause_successor() {
    let (file_cfg, ssa) =
        lower_js_fn("function f(x) { try { return g(x); } finally { cleanup(); } }");
    assert!(
        crate::ssa::invariants::check_structural_invariants(&ssa).is_empty(),
        "{:?}",
        crate::ssa::invariants::check_structural_invariants(&ssa)
    );
    let ret = block_of_call(&file_cfg, &ssa, "g");
    let clause = block_of_call(&file_cfg, &ssa, "cleanup");
    assert_ne!(ret, clause, "the clause must start its own block");
    assert!(
        matches!(ssa.blocks[ret].terminator, Terminator::Return(Some(_))),
        "{:?}",
        ssa.blocks[ret].terminator
    );
    assert_eq!(
        ssa.blocks[ret].succs.as_slice(),
        &[BlockId(clause as u32)],
        "the return block continues into the clause"
    );
    assert!(
        matches!(ssa.blocks[clause].terminator, Terminator::Unreachable),
        "{:?}",
        ssa.blocks[clause].terminator
    );
    // The only Return terminator is the original return.
    let returns = ssa
        .blocks
        .iter()
        .filter(|b| matches!(b.terminator, Terminator::Return(_)))
        .count();
    assert_eq!(returns, 1);
}

/// Two returns share the early-exit copy; the copy joins them with a phi
/// and the blocks stay structurally valid.
#[test]
fn two_returns_through_finally_join_at_the_clause() {
    let (file_cfg, ssa) = lower_js_fn(
        "function f(x) { let v = 'a'; try { if (x) { v = h(); return 1; } return 2; } finally { use(v); } }",
    );
    assert!(
        crate::ssa::invariants::check_structural_invariants(&ssa).is_empty(),
        "{:?}",
        crate::ssa::invariants::check_structural_invariants(&ssa)
    );
    let clause = block_of_call(&file_cfg, &ssa, "use");
    assert_eq!(ssa.blocks[clause].preds.len(), 2);
    assert!(
        ssa.blocks[clause]
            .phis
            .iter()
            .any(|p| p.var_name.as_deref() == Some("v")),
        "v has two reaching definitions at the clause"
    );
    for b in &ssa.blocks[clause].preds {
        assert!(matches!(
            ssa.blocks[b.0 as usize].terminator,
            Terminator::Return(_)
        ));
    }
}
/// CFG nodes that define the values passed to the first call of `callee`,
/// following merge `Assign`s down to their operands.
fn arg_def_nodes(ssa: &SsaBody, callee: &str) -> Vec<NodeIndex> {
    let args: Vec<SsaValue> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find_map(|i| match &i.op {
            SsaOp::Call {
                callee: c, args, ..
            } if c == callee => Some(args.iter().flatten().copied().collect()),
            _ => None,
        })
        .unwrap_or_else(|| panic!("no call to {callee}"));
    let mut out = Vec::new();
    let mut stack = args;
    while let Some(v) = stack.pop() {
        let def = ssa
            .blocks
            .iter()
            .flat_map(|b| b.phis.iter().chain(b.body.iter()))
            .find(|i| i.value == v)
            .expect("value has a defining instruction");
        match &def.op {
            SsaOp::Assign(ops) if def.var_name.is_some() && ops.len() > 1 => {
                stack.extend(ops.iter().copied());
            }
            _ => out.push(def.cfg_node),
        }
    }
    out.sort();
    out.dedup();
    out
}

fn defines(cfg: &Cfg, name: &str) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&n| cfg[n].taint.defines.as_deref() == Some(name))
        .collect()
}

/// A handler resolves a variable to the value live where the protected
/// code can raise, not to the definition closest to the entry.
#[test]
fn handler_sees_try_body_definition_after_an_earlier_branch() {
    let (file_cfg, ssa) = lower_js_fn(
        "function f(req) { let cmd = 'ls'; if (req.v) { log('v'); } try { cmd = req.query.cmd; work(); } catch (e) { exec(cmd); } }",
    );
    let cfg = &file_cfg.bodies[1].graph;
    let defs = defines(cfg, "cmd");
    let try_def = *defs.last().expect("the try body defines cmd");
    assert_eq!(arg_def_nodes(&ssa, "exec"), vec![try_def]);
}

/// The straight-line shape, where the pre-try value and the in-try
/// reassignment share one block: the handler sees the value live at the
/// call that can raise, which is the one before the reassignment.
#[test]
fn orphan_catch_sees_value_live_at_the_exception_source() {
    let (file_cfg, ssa) = lower_js_fn(
        "function f(req) { let x = req.query.x; try { work(); x = 'safe'; } catch (e) { sink(x); } }",
    );
    let cfg = &file_cfg.bodies[1].graph;
    let defs = defines(cfg, "x");
    assert_eq!(defs.len(), 2);
    assert_eq!(
        arg_def_nodes(&ssa, "sink"),
        vec![defs[0]],
        "work() raises before x is reassigned"
    );
}

/// Two reaching definitions at different exception sources merge.
#[test]
fn handler_merges_definitions_from_several_exception_sources() {
    let (file_cfg, ssa) = lower_js_fn(
        "function f(c) { let x = 'a'; try { first(); x = 'b'; second(); } catch (e) { sink(x); } }",
    );
    let cfg = &file_cfg.bodies[1].graph;
    let defs = defines(cfg, "x");
    assert_eq!(defs.len(), 2);
    assert_eq!(arg_def_nodes(&ssa, "sink"), defs);
    assert!(crate::ssa::invariants::check_structural_invariants(&ssa).is_empty());
}

/// A handler inside another handler sees the outer handler's locals.
#[test]
fn nested_handler_sees_outer_handler_definition() {
    let (file_cfg, ssa) = lower_js_fn(
        "function f(req) { try { a(); } catch (e) { const c = req.query.c; try { b(); } catch (e2) { exec(c); } } }",
    );
    let cfg = &file_cfg.bodies[1].graph;
    let defs = defines(cfg, "c");
    assert_eq!(defs.len(), 1);
    assert_eq!(arg_def_nodes(&ssa, "exec"), defs);
}

/// A variable defined only after the try, or never reaching a source, is
/// not invented in the handler: it keeps the baseline resolution.
#[test]
fn handler_keeps_baseline_for_unrecorded_variables() {
    let (file_cfg, ssa) = lower_js_fn(
        "function f(req) { let a = req.query.a; try { work(); } catch (e) { sink(a); } a = 'post'; }",
    );
    let cfg = &file_cfg.bodies[1].graph;
    let defs = defines(cfg, "a");
    assert_eq!(arg_def_nodes(&ssa, "sink"), vec![defs[0]]);
    assert!(crate::ssa::invariants::check_structural_invariants(&ssa).is_empty());
}
