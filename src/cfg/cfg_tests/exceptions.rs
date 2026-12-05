use super::*;

#[test]
fn js_try_catch_has_exception_edges() {
    let src = b"function f() { try { foo(); } catch (e) { bar(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    assert!(
        !exception_edges.is_empty(),
        "Expected at least one Exception edge"
    );
    // Verify source is a Call node
    for e in &exception_edges {
        assert_eq!(cfg[e.source()].kind, StmtKind::Call);
    }
}

#[test]
fn js_try_finally_no_exception_edges() {
    let src = b"function f() { try { foo(); } finally { cleanup(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    // No catch clause → no exception edges
    assert!(
        exception_edges.is_empty(),
        "Expected no Exception edges for try/finally without catch"
    );

    // Verify finally nodes are reachable from entry
    let mut reachable = HashSet::new();
    let mut bfs = petgraph::visit::Bfs::new(&cfg, _entry);
    while let Some(nx) = bfs.next(&cfg) {
        reachable.insert(nx);
    }
    assert_eq!(
        reachable.len(),
        cfg.node_count(),
        "All nodes should be reachable (finally connected to try body)"
    );
}

#[test]
fn java_try_catch_has_exception_edges() {
    let src = b"class Foo { void bar() { try { baz(); } catch (Exception e) { qux(); } } }";
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "java", ts_lang);

    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    assert!(
        !exception_edges.is_empty(),
        "Expected at least one Exception edge in Java try/catch"
    );
    for e in &exception_edges {
        assert_eq!(cfg[e.source()].kind, StmtKind::Call);
    }
}

#[test]
fn js_try_catch_finally_all_reachable() {
    let src = b"function f() { try { foo(); } catch (e) { bar(); } finally { baz(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, entry) = parse_and_build(src, "javascript", ts_lang);

    // All nodes should be reachable
    let mut reachable = HashSet::new();
    let mut bfs = petgraph::visit::Bfs::new(&cfg, entry);
    while let Some(nx) = bfs.next(&cfg) {
        reachable.insert(nx);
    }
    assert_eq!(
        reachable.len(),
        cfg.node_count(),
        "All nodes should be reachable in try/catch/finally"
    );

    // Should have exception edges
    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    assert!(!exception_edges.is_empty());
}

#[test]
fn js_throw_in_try_catch_has_exception_edge() {
    let src = b"function f() { try { throw new Error('bad'); } catch (e) { handle(e); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    assert!(
        !exception_edges.is_empty(),
        "throw inside try should create exception edge to catch"
    );
}

#[test]
fn java_multiple_catch_clauses() {
    let src = b"class Foo { void bar() { try { baz(); } catch (IOException e) { a(); } catch (Exception e) { b(); } } }";
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "java", ts_lang);

    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    // Should have exception edges to both catch clauses
    assert!(
        exception_edges.len() >= 2,
        "Expected exception edges to multiple catch clauses, got {}",
        exception_edges.len()
    );
}

#[test]
fn js_catch_param_defines_variable() {
    let src = b"function f() { try { foo(); } catch (e) { bar(e); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    // Find the synthetic catch-param node
    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert_eq!(
        catch_param_nodes.len(),
        1,
        "Expected exactly one catch_param node"
    );
    let cp = &cfg[catch_param_nodes[0]];
    assert_eq!(cp.taint.defines.as_deref(), Some("e"));
    assert_eq!(cp.kind, StmtKind::Seq);

    // Exception edges should target the synthetic node
    let exception_targets: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .map(|e| e.target())
        .collect();
    assert!(exception_targets.iter().all(|&t| t == catch_param_nodes[0]));
}

#[test]
fn java_catch_param_extracted() {
    let src = b"class Foo { void bar() { try { baz(); } catch (Exception e) { qux(e); } } }";
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "java", ts_lang);

    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert_eq!(
        catch_param_nodes.len(),
        1,
        "Expected exactly one catch_param node in Java"
    );
    assert_eq!(
        cfg[catch_param_nodes[0]].taint.defines.as_deref(),
        Some("e")
    );
}

#[test]
fn js_catch_no_param_no_synthetic() {
    // catch {} with no parameter should not create a catch_param node
    let src = b"function f() { try { foo(); } catch { bar(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert!(
        catch_param_nodes.is_empty(),
        "catch without parameter should not create a catch_param node"
    );
}

//  Ruby begin/rescue/ensure tests

#[test]
fn ruby_begin_rescue_has_exception_edges() {
    let src = b"def f()\n  begin\n    foo()\n  rescue => e\n    bar(e)\n  end\nend";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    let exception_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .collect();
    assert!(
        !exception_edges.is_empty(),
        "begin/rescue should produce exception edges"
    );
}

#[test]
fn ruby_rescue_catch_param_defines_variable() {
    let src = b"def f()\n  begin\n    foo()\n  rescue StandardError => e\n    bar(e)\n  end\nend";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert_eq!(
        catch_param_nodes.len(),
        1,
        "Expected exactly one catch_param node in Ruby rescue"
    );
    let cp = &cfg[catch_param_nodes[0]];
    assert_eq!(cp.taint.defines.as_deref(), Some("e"));
    assert_eq!(cp.kind, StmtKind::Seq);

    // Exception edges should target the synthetic node
    let exception_targets: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .map(|e| e.target())
        .collect();
    assert!(exception_targets.iter().all(|&t| t == catch_param_nodes[0]));
}

#[test]
fn ruby_begin_rescue_ensure_complete() {
    let src =
        b"def f()\n  begin\n    foo()\n  rescue => e\n    bar(e)\n  ensure\n    baz()\n  end\nend";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    // Should have exception edges
    let exception_count = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .count();
    assert!(
        exception_count > 0,
        "begin/rescue/ensure should have exception edges"
    );

    // All nodes should be reachable (no orphaned nodes beyond entry/exit)
    let node_count = cfg.node_count();
    assert!(node_count > 3, "CFG should have multiple nodes");
}

#[test]
fn ruby_rescue_no_variable() {
    // bare rescue without => e
    let src = b"def f()\n  begin\n    foo()\n  rescue\n    bar()\n  end\nend";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    // No catch_param node should be created
    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert!(
        catch_param_nodes.is_empty(),
        "rescue without variable should not create a catch_param node"
    );

    // But exception edges should still exist
    let exception_count = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .count();
    assert!(
        exception_count > 0,
        "rescue without variable should still have exception edges"
    );
}

#[test]
fn ruby_body_statement_implicit_begin() {
    // def method body with inline rescue (no explicit begin)
    let src = b"def f()\n  foo()\nrescue => e\n  bar(e)\nend";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    let exception_count = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .count();
    assert!(
        exception_count > 0,
        "implicit begin via body_statement should produce exception edges"
    );

    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert_eq!(
        catch_param_nodes.len(),
        1,
        "implicit begin rescue should have one catch_param node"
    );
    assert_eq!(
        cfg[catch_param_nodes[0]].taint.defines.as_deref(),
        Some("e")
    );
}

#[test]
fn ruby_multiple_rescue_clauses() {
    let src = b"def f()\n  begin\n    foo()\n  rescue IOError => e\n    handle_io(e)\n  rescue => e\n    handle_other(e)\n  end\nend";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    let catch_param_nodes: Vec<_> = cfg.node_indices().filter(|&n| cfg[n].catch_param).collect();
    assert_eq!(
        catch_param_nodes.len(),
        2,
        "Two rescue clauses should produce two catch_param nodes"
    );

    // Both should define "e"
    for &cp in &catch_param_nodes {
        assert_eq!(cfg[cp].taint.defines.as_deref(), Some("e"));
    }

    // Exception edges should target both synthetic nodes
    let exception_targets: std::collections::HashSet<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Exception))
        .map(|e| e.target())
        .collect();
    for &cp in &catch_param_nodes {
        assert!(
            exception_targets.contains(&cp),
            "Exception edges should target each catch_param node"
        );
    }
}

/// `return` in the try body runs the finally clause before leaving: the
/// clause is reachable (it used to be an orphan when every path returned),
/// the return reaches the exit only through it, and the clause is lowered
/// once, not once per path.
#[test]
fn return_in_try_runs_finally_in_every_language() {
    let cases: &[(&str, &[u8])] = &[
        (
            "javascript",
            b"function f() { try { return a(); } finally { cleanup(); } }",
        ),
        (
            "java",
            b"class C { int f() { try { return a(); } finally { cleanup(); } } }",
        ),
        (
            "python",
            b"def f():\n    try:\n        return a()\n    finally:\n        cleanup()\n",
        ),
        (
            "php",
            b"<?php function f() { try { return a(); } finally { cleanup(); } }",
        ),
        (
            "ruby",
            b"def f\n  begin\n    return a()\n  ensure\n    cleanup()\n  end\nend\n",
        ),
        // Method-level `ensure` without a `begin`.
        ("ruby", b"def f\n  return a()\nensure\n  cleanup()\nend\n"),
    ];
    for (lang, src) in cases {
        let (cfg, entry) = lang_cfg(lang, src);
        let src_text = String::from_utf8_lossy(src);
        assert_eq!(
            reachable_from_entry(&cfg, entry),
            cfg.node_count(),
            "{lang}: orphan node:\n{src_text}"
        );
        let cleanup = calls_named(&cfg, "cleanup");
        assert_eq!(cleanup.len(), 1, "{lang}: finally lowered once\n{src_text}");
        let cleanup = cleanup[0];

        let exit = exit_node(&cfg);
        let (tails, real): (Vec<NodeIndex>, Vec<NodeIndex>) = return_nodes(&cfg)
            .into_iter()
            .partition(|&r| cfg[r].finally_tail);
        assert_eq!((real.len(), tails.len()), (1, 1), "{lang}\n{src_text}");
        let (ret, tail) = (real[0], tails[0]);
        assert!(cfg[ret].finally_return, "{lang}");
        assert!(
            !cfg.contains_edge(ret, exit),
            "{lang}: the return left the function without running the finally clause"
        );
        assert!(
            forward_reach(&cfg, ret, &[]).contains(&cleanup),
            "{lang}: the return does not reach the finally clause"
        );
        assert!(
            forward_reach(&cfg, cleanup, &[]).contains(&tail),
            "{lang}: the finally clause does not reach the tail"
        );
        assert!(
            cfg.contains_edge(tail, exit),
            "{lang}: tail must reach Exit"
        );
    }
}

/// A return in a catch handler runs the clause too, and with every path
/// returning there is no normal-path copy left over.
#[test]
fn return_in_catch_runs_finally_once() {
    let (cfg, entry) = lang_cfg(
        "javascript",
        b"function f() { try { return a(); } catch (e) { return b(); } finally { c(); } }",
    );
    assert_eq!(reachable_from_entry(&cfg, entry), cfg.node_count());
    assert_eq!(calls_named(&cfg, "c").len(), 1);
    let exit = exit_node(&cfg);
    let c = calls_named(&cfg, "c")[0];
    let rerouted: Vec<_> = return_nodes(&cfg)
        .into_iter()
        .filter(|&r| cfg[r].finally_return)
        .collect();
    assert_eq!(rerouted.len(), 2);
    for r in rerouted {
        assert!(!cfg.contains_edge(r, exit));
        assert!(forward_reach(&cfg, r, &[]).contains(&c));
    }
}

/// A return on only some paths: the clause exists on the normal path and on
/// the return path, and both reach the exit.
#[test]
fn partial_return_runs_finally_on_both_paths() {
    let (cfg, entry) = lang_cfg(
        "javascript",
        b"function f(x) { try { if (x) { return a(); } b(); } finally { c(); } d(); }",
    );
    assert_eq!(reachable_from_entry(&cfg, entry), cfg.node_count());
    let copies = calls_named(&cfg, "c");
    assert_eq!(copies.len(), 2, "normal-path copy and early-exit copy");
    let exit = exit_node(&cfg);
    let ret = return_nodes(&cfg)
        .into_iter()
        .find(|&r| cfg[r].finally_return)
        .expect("the return is rerouted");
    let reached_from_ret = forward_reach(&cfg, ret, &[]);
    let early = copies
        .iter()
        .copied()
        .find(|c| reached_from_ret.contains(c))
        .unwrap();
    let normal = copies.iter().copied().find(|&c| c != early).unwrap();
    // The code after the try follows the normal copy only.
    let d = call_named(&cfg, "d");
    assert!(forward_reach(&cfg, normal, &[]).contains(&d));
    assert!(!forward_reach(&cfg, early, &[]).contains(&d));
    assert!(forward_reach(&cfg, early, &[]).contains(&exit));
}

/// The inner clause runs before the outer one on the return path.
#[test]
fn nested_finally_runs_inner_before_outer() {
    let (cfg, entry) = lang_cfg(
        "javascript",
        b"function f() { try { try { return a(); } finally { inner(); } } finally { outer(); } }",
    );
    assert_eq!(reachable_from_entry(&cfg, entry), cfg.node_count());
    let (inner, outer) = (call_named(&cfg, "inner"), call_named(&cfg, "outer"));
    let ret = return_nodes(&cfg)
        .into_iter()
        .find(|&r| cfg[r].finally_return)
        .unwrap();
    assert!(forward_reach(&cfg, ret, &[]).contains(&inner));
    assert!(
        !forward_reach(&cfg, ret, &[inner]).contains(&outer),
        "the outer clause ran without the inner one"
    );
    assert!(forward_reach(&cfg, inner, &[]).contains(&outer));
    // Only the outermost tail is a Return: the inner tail flows on.
    let tails: Vec<_> = return_nodes(&cfg)
        .into_iter()
        .filter(|&r| cfg[r].finally_tail)
        .collect();
    assert_eq!(tails.len(), 1);
    assert!(forward_reach(&cfg, outer, &[]).contains(&tails[0]));
}

/// A return inside the clause is the clause's own and is not rerouted
/// through the clause it sits in.
#[test]
fn return_inside_finally_is_not_rerouted() {
    let (cfg, entry) = lang_cfg(
        "javascript",
        b"function f() { try { return a(); } finally { return b(); } }",
    );
    assert_eq!(reachable_from_entry(&cfg, entry), cfg.node_count());
    let exit = exit_node(&cfg);
    let own: Vec<_> = return_nodes(&cfg)
        .into_iter()
        .filter(|&r| !cfg[r].finally_return && !cfg[r].finally_tail)
        .collect();
    assert!(!own.is_empty());
    for r in own {
        assert!(cfg.contains_edge(r, exit));
    }
}

/// Without a finally clause nothing changes: the return goes to the exit.
#[test]
fn return_without_finally_keeps_exit_edge() {
    let (cfg, _) = lang_cfg(
        "javascript",
        b"function f() { try { return a(); } catch (e) { b(); } }",
    );
    let exit = exit_node(&cfg);
    for r in return_nodes(&cfg) {
        assert!(!cfg[r].finally_return && !cfg[r].finally_tail);
        assert!(cfg.contains_edge(r, exit));
    }
}

/// The tail returns what the original returns returned, so ownership of a
/// returned resource still reads as handed to the caller.
#[test]
fn finally_tail_carries_the_returned_names() {
    let (cfg, _) = lang_cfg(
        "javascript",
        b"function f(r) { try { if (r) { return r; } return s; } finally { audit(); } }",
    );
    let tail = return_nodes(&cfg)
        .into_iter()
        .find(|&r| cfg[r].finally_tail)
        .unwrap();
    let mut uses = cfg[tail].taint.uses.clone();
    uses.sort();
    assert_eq!(uses, vec!["r".to_string(), "s".to_string()]);
}

/// A function declared in the clause is registered once even though the
/// clause is lowered for two paths.
#[test]
fn closure_in_duplicated_finally_has_one_body() {
    let src = b"function f(x) { try { if (x) { return a(); } b(); } finally { run(function () { inner(); }); } }";
    let file_cfg = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    // top level, f, and the closure
    assert_eq!(file_cfg.bodies.len(), 3);
    let spans: std::collections::HashSet<_> = file_cfg
        .bodies
        .iter()
        .skip(1)
        .map(|b| b.meta.span)
        .collect();
    assert_eq!(spans.len(), 2, "no body is registered twice");
}

/// With every path returning there is no normal-path copy, so a closure in
/// the clause is still registered by the early-exit copy.
#[test]
fn closure_in_only_finally_copy_is_registered() {
    let src = b"function f() { try { return a(); } finally { run(function () { inner(); }); } }";
    let file_cfg = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert_eq!(file_cfg.bodies.len(), 3);
}

#[cfg(not(feature = "dynamic"))]
/// A call in an inner try/finally that an outer try catches raises into the
/// finally clause first.  Its only exception edge leads to the clause's
/// exception copy, whose rethrow the outer handler receives.
#[test]
fn raising_call_runs_inner_finally_before_outer_handler() {
    let (cfg, entry) = lang_cfg(
        "java",
        b"class C { void f(D d) { try { S s = d.open(); try { s.use(); } finally { s.close(); } } catch (Exception e) { log(e); } } }",
    );
    assert_eq!(reachable_from_entry(&cfg, entry), cfg.node_count());
    let used = calls_named(&cfg, "s.use");
    assert_eq!(used.len(), 1);
    let targets = exception_targets(&cfg, used[0]);
    assert_eq!(targets.len(), 1, "s.use raises only into the finally copy");
    assert!(cfg[targets[0]].finally_exc_entry);

    let closes = calls_named(&cfg, "s.close");
    assert_eq!(closes.len(), 2, "normal copy and exception copy");
    let handler = cfg
        .node_indices()
        .find(|&n| cfg[n].catch_param)
        .expect("catch parameter node");
    let exc_close = closes
        .iter()
        .copied()
        .find(|&c| forward_reach(&cfg, targets[0], &[]).contains(&c))
        .expect("the exception copy closes s");
    let rethrow = cfg
        .node_indices()
        .find(|&n| {
            cfg[n].kind == StmtKind::Throw && forward_reach(&cfg, exc_close, &[]).contains(&n)
        })
        .expect("the exception copy ends in a rethrow");
    assert!(exception_targets(&cfg, rethrow).contains(&handler));

    // The acquire sits outside the inner try: it raises straight to the
    // outer handler.
    let open = calls_named(&cfg, "d.open")[0];
    assert_eq!(exception_targets(&cfg, open), vec![handler]);
}

#[cfg(not(feature = "dynamic"))]
/// A throw in a catch handler runs the finally clause of its try before it
/// leaves the function, so it has no edge of its own to the exit.
#[test]
fn throw_in_catch_runs_finally_before_exit() {
    let (cfg, entry) = lang_cfg(
        "java",
        b"class C { void f() { try { a(); } catch (Exception e) { throw new RuntimeException(e); } finally { b(); } } }",
    );
    assert_eq!(reachable_from_entry(&cfg, entry), cfg.node_count());
    let exit = exit_node(&cfg);
    let throws: Vec<NodeIndex> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Throw)
        .collect();
    assert_eq!(throws.len(), 2, "the handler's throw and the rethrow");
    let (handler_throw, rethrow): (Vec<NodeIndex>, Vec<NodeIndex>) = throws
        .into_iter()
        .partition(|&t| !exception_targets(&cfg, t).is_empty());
    let (handler_throw, rethrow) = (handler_throw[0], rethrow[0]);
    assert!(!cfg.contains_edge(handler_throw, exit));
    let entry_copy = exception_targets(&cfg, handler_throw)[0];
    assert!(cfg[entry_copy].finally_exc_entry);
    assert_eq!(calls_named(&cfg, "b").len(), 2);
    assert!(forward_reach(&cfg, entry_copy, &[]).contains(&rethrow));
    assert!(cfg.contains_edge(rethrow, exit));
    // Nothing encloses the try, so its raising call is not routed.
    let a = calls_named(&cfg, "a")[0];
    assert!(
        exception_targets(&cfg, a)
            .iter()
            .all(|&t| !cfg[t].finally_exc_entry)
    );
}

#[cfg(not(feature = "dynamic"))]
/// Field and element arguments of a C call are projections, `&name` passes
/// an out-parameter (also inside a nested call), and a cast or bare name is
/// neither.
#[test]
fn c_arg_shape_masks() {
    let (cfg, _) = lang_cfg(
        "c",
        b"void f(struct s *c, char **v, void *p, void *q) { g(c->buf, v[1], (char *)p, &p, c, h(&q)); }",
    );
    let g = calls_named(&cfg, "g")[0];
    assert_eq!(cfg[g].call.arg_projection_mask, 0b000011);
    assert_eq!(
        cfg[g].call.out_param_names,
        vec!["p".to_string(), "q".to_string()]
    );
}

#[cfg(not(feature = "dynamic"))]
/// Exception copies of `finally` clauses nest only to a bounded depth, so a
/// deep nest of rethrowing handlers grows the graph polynomially, not by a
/// factor per level.
#[test]
fn nested_finally_exception_copies_are_bounded() {
    let (small, _) = lang_cfg("java", nested_rethrowing_finally(6).as_bytes());
    let (deep, _) = lang_cfg("java", nested_rethrowing_finally(12).as_bytes());
    assert!(
        deep.node_count() < small.node_count() * 8,
        "12 levels: {} nodes, 6 levels: {} nodes",
        deep.node_count(),
        small.node_count()
    );
    assert!(deep.node_count() < 20_000);
}

#[cfg(not(feature = "dynamic"))]
/// A call that runs unguarded before a release in a `finally` clause can
/// raise past the release; a call in a handler inside the clause, and a
/// release itself, do not get that edge.
#[test]
fn finally_call_before_release_raises_past_it() {
    let (cfg, _) = lang_cfg(
        "java",
        b"class C { void f(Connection c, Boolean ac) throws Exception { Statement st = null; try { st = c.createStatement(); st.execute(\"x\"); } finally { if (ac != null) { c.setAutoCommit(ac); } if (st != null) { st.close(); } } } }",
    );
    let resets = calls_named(&cfg, "c.setAutoCommit");
    assert!(!resets.is_empty());
    for r in resets {
        let targets = exception_targets(&cfg, r);
        assert_eq!(targets.len(), 1, "setAutoCommit raises past the close");
        assert_eq!(cfg[targets[0]].kind, StmtKind::Throw);
    }
    for c in calls_named(&cfg, "st.close") {
        assert!(exception_targets(&cfg, c).is_empty());
    }

    let (guarded, _) = lang_cfg(
        "java",
        b"class C { void f(Connection c) throws Exception { Statement st = null; try { st = c.createStatement(); st.execute(\"x\"); } finally { try { c.setAutoCommit(true); } catch (Exception e) { log.warn(\"reset\", e); } if (st != null) { st.close(); } } } }",
    );
    for w in calls_named(&guarded, "log.warn") {
        assert!(exception_targets(&guarded, w).is_empty());
    }
    for r in calls_named(&guarded, "c.setAutoCommit") {
        assert!(
            exception_targets(&guarded, r)
                .iter()
                .all(|&t| guarded[t].kind != StmtKind::Throw),
            "the inner handler receives setAutoCommit"
        );
    }

    let (logged, _) = lang_cfg(
        "java",
        b"class C { static Logger log; void f(Connection c) throws Exception { Statement st = null; try { st = c.createStatement(); st.execute(\"x\"); } finally { log.debug(\"closing\"); if (st != null) { st.close(); } } } }",
    );
    let debugs = calls_named(&logged, "log.debug");
    assert!(!debugs.is_empty());
    for d in debugs {
        assert!(
            exception_targets(&logged, d).is_empty(),
            "a call on a field is not routed past the close"
        );
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn throw_leaves_a_try_whose_catch_may_not_receive_it() {
    let typed: &[u8] = b"class C { void f(InputStream in) throws IOException { try { if (in.read() < 0) { throw new IllegalArgumentException(\"x\"); } } catch (IOException e) { in.close(); } } }";
    let (cfg, _) = lang_cfg("java", typed);
    assert!(throw_reaches_exit(
        &cfg,
        typed,
        "throw new IllegalArgumentException"
    ));

    let all: &[u8] = b"class C { void f(InputStream in) throws IOException { try { if (in.read() < 0) { throw new IllegalArgumentException(\"x\"); } } catch (Exception e) { in.close(); } } }";
    let (cfg, _) = lang_cfg("java", all);
    assert!(!throw_reaches_exit(
        &cfg,
        all,
        "throw new IllegalArgumentException"
    ));

    let error: &[u8] = b"class C { void f(InputStream in) throws IOException { try { if (in.read() < 0) { throw new AssertionError(\"x\"); } } catch (Exception e) { in.close(); } } }";
    let (cfg, _) = lang_cfg("java", error);
    assert!(throw_reaches_exit(&cfg, error, "throw new AssertionError"));

    let multi: &[u8] = b"class C { void f(InputStream in) throws IOException { try { if (in.read() < 0) { throw new AssertionError(\"x\"); } } catch (IOException | Throwable e) { in.close(); } } }";
    let (cfg, _) = lang_cfg("java", multi);
    assert!(!throw_reaches_exit(&cfg, multi, "throw new AssertionError"));

    // A local class named Exception is not java.lang's.
    let shadowed: &[u8] = b"class Exception extends RuntimeException {} class C { void f(InputStream in) throws IOException { try { if (in.read() < 0) { throw new IllegalArgumentException(\"x\"); } } catch (Exception e) { in.close(); } } }";
    let file = parse_to_file_cfg(shadowed, "java", Language::from(tree_sitter_java::LANGUAGE));
    let body = file
        .bodies
        .iter()
        .find(|b| b.graph.node_weights().any(|n| n.kind == StmtKind::Throw))
        .expect("method body");
    assert!(throw_reaches_exit(
        &body.graph,
        shadowed,
        "throw new IllegalArgumentException"
    ));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn raise_leaves_a_try_whose_except_may_not_receive_it() {
    let typed: &[u8] = b"def f(p):\n    fh = open(p)\n    try:\n        if not fh.read():\n            raise ValueError('x')\n    except OSError:\n        fh.close()\n";
    let (cfg, _) = lang_cfg("python", typed);
    assert!(throw_reaches_exit(&cfg, typed, "raise ValueError"));

    let all: &[u8] = b"def f(p):\n    fh = open(p)\n    try:\n        if not fh.read():\n            raise ValueError('x')\n    except (OSError, Exception) as e:\n        fh.close()\n";
    let (cfg, _) = lang_cfg("python", all);
    assert!(!throw_reaches_exit(&cfg, all, "raise ValueError"));

    let exit: &[u8] = b"def f(p):\n    fh = open(p)\n    try:\n        if not fh.read():\n            raise SystemExit(2)\n    except Exception:\n        fh.close()\n";
    let (cfg, _) = lang_cfg("python", exit);
    assert!(throw_reaches_exit(&cfg, exit, "raise SystemExit"));

    let bare: &[u8] = b"def f(p):\n    fh = open(p)\n    try:\n        if not fh.read():\n            raise SystemExit(2)\n    except:\n        fh.close()\n";
    let (cfg, _) = lang_cfg("python", bare);
    assert!(!throw_reaches_exit(&cfg, bare, "raise SystemExit"));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn php_catch_names_resolve_against_the_namespace() {
    let global: &[u8] = b"<?php\nfunction f($p) { $fh = fopen($p, 'r'); try { if (!fgets($fh)) { throw new InvalidArgumentException('x'); } } catch (Exception $e) { fclose($fh); } }\n";
    let (cfg, _) = lang_cfg("php", global);
    assert!(!throw_reaches_exit(
        &cfg,
        global,
        "throw new InvalidArgumentException"
    ));

    // Inside a namespace, `Exception` names that namespace's class.
    let namespaced: &[u8] = b"<?php\nnamespace App;\nfunction f($p) { $fh = fopen($p, 'r'); try { if (!fgets($fh)) { throw new \\InvalidArgumentException('x'); } } catch (Exception $e) { fclose($fh); } }\n";
    let (cfg, _) = lang_cfg("php", namespaced);
    assert!(throw_reaches_exit(
        &cfg,
        namespaced,
        "throw new \\InvalidArgumentException"
    ));

    let imported: &[u8] = b"<?php\nnamespace App;\nuse Exception;\nfunction f($p) { $fh = fopen($p, 'r'); try { if (!fgets($fh)) { throw new \\InvalidArgumentException('x'); } } catch (Exception $e) { fclose($fh); } }\n";
    let (cfg, _) = lang_cfg("php", imported);
    assert!(!throw_reaches_exit(
        &cfg,
        imported,
        "throw new \\InvalidArgumentException"
    ));

    let error: &[u8] = b"<?php\nfunction f($p) { $fh = fopen($p, 'r'); try { if (!fgets($fh)) { throw new \\TypeError('x'); } } catch (\\Exception $e) { fclose($fh); } }\n";
    let (cfg, _) = lang_cfg("php", error);
    assert!(throw_reaches_exit(&cfg, error, "throw new \\TypeError"));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn throw_escaping_a_typed_catch_runs_the_finally_copy() {
    let src: &[u8] = b"class C { void f(InputStream in) throws IOException { try { if (in.read() < 0) { throw new IllegalStateException(\"x\"); } } catch (IOException e) { log(e); } finally { in.close(); } } }";
    let (cfg, _) = lang_cfg("java", src);
    let throw = cfg
        .node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Throw && cfg[n].ast.span.1 > cfg[n].ast.span.0)
        .expect("throw");
    assert!(
        exception_targets(&cfg, throw)
            .iter()
            .any(|&t| cfg[t].finally_exc_entry),
        "the throw the typed catch may miss runs the finally clause on its way out"
    );
}
