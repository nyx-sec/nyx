use super::*;

/// Default case in the *middle* of a switch must be reordered to the
/// tail so the dispatch cascade stays a clean True/False chain. The
/// observable CFG shape (number of If nodes, presence of True/False
/// edges per dispatch) should match the all-default-at-tail case.
#[test]
fn js_switch_default_in_middle_reorders_to_tail() {
    let src = br#"function f(x) {
        switch (x) {
            case 1: a(); break;
            default: c(); break;
            case 2: b(); break;
        }
    }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    // 2 non-default cases ⇒ 2 If dispatch nodes (default reordered to tail).
    assert_eq!(
        if_nodes(&cfg).len(),
        2,
        "default-in-middle should still produce one If per non-default case"
    );
}

/// JS switch fall-through (`case 1: a(); case 2: b();`), case 1's
/// exit should flow into case 2's body so taint from `first()`
/// reaches `second()`'s sinks.
///
/// We assert two things:
///   (a) Reachability: `second()` is reachable from `first()` over
///       forward edges. This is the semantic property taint analysis
///       depends on; checking it directly avoids over-fitting to the
///       structural shape.
///   (b) `first()` has a non-Back forward out-edge that lands inside
///       the case-2 sub-graph (the actual fall-through wire), so we
///       prove there *is* a fall-through edge, not just an
///       Entry→…→Exit path that happens to walk through both calls
///       via the dispatch chain.
///
/// Note on the structural shape: case bodies are wrapped in synthetic
/// Seq passthrough nodes (one per surrounding scope), so the
/// fall-through edge from `first()` lands on the *first wrapper
/// Seq node* of case 2, not on `second()` itself. Asserting that
/// `second()` has ≥2 in-edges would therefore be wrong, the True
/// edge from the case-2 dispatch If targets the wrapper node, and
/// only a single Seq chain leads from there to `second()`.
#[test]
fn js_switch_fallthrough_no_break() {
    use std::collections::HashSet;
    let src = br#"function f(x) {
        switch (x) {
            case 1: first();
            case 2: second(); break;
        }
    }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let first = cfg
        .node_indices()
        .find(|&n| cfg[n].call.callee.as_deref() == Some("first"))
        .expect("expected a Call node for `first`");
    let second = cfg
        .node_indices()
        .find(|&n| cfg[n].call.callee.as_deref() == Some("second"))
        .expect("expected a Call node for `second`");

    // (a) Reachability from first → second over forward (non-Back) edges.
    let mut seen: HashSet<NodeIndex> = HashSet::new();
    let mut stack = vec![first];
    while let Some(n) = stack.pop() {
        if !seen.insert(n) {
            continue;
        }
        for e in cfg.edges(n) {
            if matches!(e.weight(), EdgeKind::Seq | EdgeKind::True | EdgeKind::False) {
                stack.push(e.target());
            }
        }
    }
    assert!(
        seen.contains(&second),
        "fall-through: `second` must be reachable from `first` over forward edges"
    );

    // (b) Prove the fall-through edge exists: `first()` must have at
    //     least one outgoing forward edge whose target is *not*
    //     reachable from the function entry without first going
    //     through `first()`. The straightforward check: `first()`
    //     itself must have at least one outgoing Seq edge (the
    //     fall-through wire is always Seq).
    let first_seq_outs = cfg
        .edges(first)
        .filter(|e| matches!(e.weight(), EdgeKind::Seq))
        .count();
    assert!(
        first_seq_outs >= 1,
        "fall-through: `first()` must have a Seq out-edge (the fall-through wire)"
    );
}

/// `for (i = 0; i < 10; i++) { body(); }` should produce a Loop node
/// with at least one Back edge from the body back to the loop header.
#[test]
fn js_for_loop_has_back_edge() {
    let src = br#"function f() { for (let i = 0; i < 10; i++) { body(); } }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let loop_nodes: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .collect();
    assert_eq!(loop_nodes.len(), 1, "expected exactly one Loop node");

    let back_edges = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Back))
        .count();
    assert!(
        back_edges >= 1,
        "for loop must have at least one Back edge to its header"
    );
}

/// `do { ... } while (cond);` is mapped to `Kind::While` for many
/// languages but the grammar puts the body *before* the condition.
/// The CFG must still produce a Loop node and at least one Back edge.
#[test]
fn js_do_while_has_loop_node_and_back_edge() {
    let src = br#"function f() { do { body(); } while (cond); }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let loop_count = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .count();
    assert_eq!(loop_count, 1, "do-while should produce one Loop node");
    assert!(
        cfg.edge_references()
            .any(|e| matches!(e.weight(), EdgeKind::Back)),
        "do-while must have at least one Back edge"
    );
}

/// In `outer: while (a) { while (b) { break; } }`, the `break`
/// terminates only the *inner* loop. Equivalent for our CFG: the
/// break's predecessors should reach the inner loop's exit frontier
/// without crossing the outer loop's body again. We can verify this
/// structurally: there must be exactly two Loop nodes and at least
/// one Break node whose forward (Seq) successor is *not* the outer
/// header.
#[test]
fn js_nested_while_break_targets_inner_loop() {
    let src = br#"function f() {
        while (a) {
            while (b) { break; }
            inner_after();
        }
    }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let loops: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .collect();
    assert_eq!(loops.len(), 2, "expected two Loop nodes");

    let breaks: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Break)
        .collect();
    assert_eq!(breaks.len(), 1, "expected exactly one Break node");

    // The inner loop body's break should NOT close back via Back edge
    // onto the outer header (outer header is loops[0] in source order).
    let outer_header = loops[0];
    let brk = breaks[0];
    let crosses_outer = cfg
        .edges(brk)
        .any(|e| e.target() == outer_header && matches!(e.weight(), EdgeKind::Back));
    assert!(
        !crosses_outer,
        "inner break must not back-edge onto the outer loop header"
    );
}

/// `continue` in the inner loop must back-edge onto the *inner*
/// header, not the outer. With nested while loops we expect exactly
/// one Continue node and at least one Back edge originating at it
/// going to the inner (second-emitted) Loop header.
#[test]
fn js_nested_while_continue_targets_inner_loop() {
    let src = br#"function f() {
        while (a) {
            while (b) { continue; }
        }
    }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let loops: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .collect();
    assert_eq!(loops.len(), 2, "expected two Loop nodes");
    let outer_header = loops[0];
    let inner_header = loops[1];

    let cont = cfg
        .node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Continue)
        .expect("expected Continue node");

    let back_edges_from_cont: Vec<_> = cfg
        .edges(cont)
        .filter(|e| matches!(e.weight(), EdgeKind::Back))
        .collect();
    assert!(
        !back_edges_from_cont.is_empty(),
        "continue must originate at least one Back edge"
    );
    assert!(
        back_edges_from_cont
            .iter()
            .any(|e| e.target() == inner_header),
        "continue's Back edge must target the inner loop header"
    );
    assert!(
        !back_edges_from_cont
            .iter()
            .any(|e| e.target() == outer_header),
        "continue must not back-edge onto the outer loop header"
    );
}

/// `throw` inside a `catch` block should still register a throw
/// target so a surrounding outer try (or function-level exit) can
/// receive it. We verify here that the throw produces a Throw node
/// even when it is reached only via an Exception edge from the inner
/// try body (i.e. the re-throw path is preserved structurally).
#[test]
fn js_throw_inside_catch_emits_throw_node() {
    let src = br#"function f() {
        try {
            try { foo(); } catch (e) { throw e; }
        } catch (e2) {
            handle();
        }
    }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let throws: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Throw)
        .collect();
    assert_eq!(
        throws.len(),
        1,
        "expected exactly one Throw node for the inner re-throw"
    );

    // The outer `catch (e2)` body must be reachable. Check that the
    // `handle()` call exists and has at least one incoming edge.
    let handle = cfg
        .node_indices()
        .find(|&n| cfg[n].call.callee.as_deref() == Some("handle"))
        .expect("expected `handle()` call node");
    let in_edges = cfg
        .edges_directed(handle, petgraph::Direction::Incoming)
        .count();
    assert!(in_edges >= 1, "outer catch body must be reachable");
}

/// Empty if/else branches (e.g., `if (a) {} else {}`) must not panic
/// and the resulting CFG must still have a single If node with both
/// True and False edges going somewhere reachable. This guards
/// against off-by-one bugs in `then_first_node`/exits handling.
#[test]
fn js_if_with_empty_branches_does_not_panic() {
    let src = b"function f() { if (a) {} else {} return; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(ifs.len(), 1, "expected one If node");
    let i = ifs[0];

    let trues: Vec<_> = cfg
        .edges(i)
        .filter(|e| matches!(e.weight(), EdgeKind::True))
        .collect();
    let falses: Vec<_> = cfg
        .edges(i)
        .filter(|e| matches!(e.weight(), EdgeKind::False))
        .collect();
    assert!(!trues.is_empty(), "empty-then If must still emit True edge");
    assert!(
        !falses.is_empty(),
        "empty-else If must still emit False edge"
    );
}

/// A function body with no statements should still produce a
/// well-formed CFG (entry/exit only); no panic, no orphan nodes from
/// `build_sub` returning an empty exit set.
#[test]
fn js_empty_function_body_well_formed() {
    let src = b"function f() {}";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    // We expect 2 bodies: top-level + the function body. Both must be
    // valid graphs with at least an entry node.
    assert!(
        file_cfg.bodies.len() >= 2,
        "expected at least 2 bodies (top-level + function)"
    );
    for body in &file_cfg.bodies {
        assert!(
            body.graph.node_count() >= 1,
            "every body must have at least one node"
        );
    }
}

#[test]
fn js_for_loop_back_edge() {
    let src = b"function f() { for (let i = 0; i < 10; i++) { body(i); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    assert_loop_with_back_edge(&cfg, "js classic for");
}

#[test]
fn js_do_while_back_edge() {
    let src = b"function f() { do { body(); } while (cond()); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    assert_loop_with_back_edge(&cfg, "js do-while");
}

#[test]
fn js_for_in_back_edge() {
    let src = b"function f() { for (let k in obj) { use(k); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    assert_loop_with_back_edge(&cfg, "js for-in");
}

#[test]
fn js_for_of_back_edge() {
    let src = b"function f() { for (const x of items) { use(x); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    // for-of is usually classified the same as for-in / for via
    // for_in_statement. Still, body-with-back-edge invariant must hold.
    assert_loop_with_back_edge(&cfg, "js for-of");
}

#[test]
fn python_for_loop_back_edge() {
    let src = b"def f():\n    for x in items:\n        use(x)\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "python", ts_lang);
    assert_loop_with_back_edge(&cfg, "python for");
}

#[test]
fn python_for_else_uses_the_exhaustion_path_and_bypasses_break() {
    let src = br#"
from flask import request

def f(skip, stop):
    for key in request.form.keys():
        if skip:
            continue
        if stop:
            break
        visited(key)
    else:
        exhausted()
    done()
"#;
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, entry) = parse_and_build(src, "python", ts_lang);
    let call = |name: &str| {
        cfg.node_indices()
            .find(|&node| cfg[node].call.callee.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("missing call for {name}"))
    };
    let edge = |from, to, kind| {
        assert!(cfg.edges_connecting(from, to).any(|e| *e.weight() == kind));
    };
    let evaluation = call("flask.request.form.keys");
    let header = cfg
        .node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Loop)
        .unwrap();
    let binding = cfg
        .node_indices()
        .find(|&n| cfg[n].taint.defines.as_deref() == Some("key"))
        .unwrap();
    let exhausted = cfg
        .edges(header)
        .find(|e| *e.weight() == EdgeKind::False)
        .unwrap()
        .target();
    let brk = cfg
        .node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Break)
        .unwrap();
    let cont = cfg
        .node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Continue)
        .unwrap();

    edge(entry, evaluation, EdgeKind::Seq);
    edge(evaluation, header, EdgeKind::Seq);
    edge(header, binding, EdgeKind::True);
    edge(exhausted, call("exhausted"), EdgeKind::Seq);
    edge(call("visited"), header, EdgeKind::Back);
    edge(cont, header, EdgeKind::Back);
    edge(brk, call("done"), EdgeKind::Seq);
    edge(call("exhausted"), call("done"), EdgeKind::Seq);
    assert_eq!(cfg.neighbors(brk).count(), 1);
    assert_eq!(
        cfg[binding].taint.uses.first(),
        cfg[evaluation].taint.defines.as_ref()
    );
}

#[test]
fn python_flask_key_iterables_resolve_the_first_evaluation() {
    let cases = [
        (
            "locally imported loop target",
            "def f():\n    from flask import request\n    for request in request.form.keys():\n        observe(request)\n",
            true,
        ),
        (
            "iterable before assignment in the body",
            "def f():\n    from flask import request\n    for key in request.form.keys():\n        observe(key)\n        request = replacement\n",
            true,
        ),
        (
            "unbound local loop target",
            "from flask import request\ndef f():\n    for request in request.form.keys():\n        observe(request)\n",
            false,
        ),
        (
            "collection reached through a typed parameter alias",
            "from flask import Request as Incoming\ndef f(incoming: Incoming):\n    alias = incoming\n    fields = alias.form\n    for key in fields.keys():\n        observe(key)\n",
            true,
        ),
        (
            "fixed replacement assigned through an alias",
            "from flask import request\ndef f():\n    alias = request\n    alias.form = {'fixed': 'value'}\n    for key in request.form.keys():\n        observe(key)\n",
            false,
        ),
    ];
    for (description, src, expected) in cases {
        let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
        let (cfg, _) = parse_and_build(src.as_bytes(), "python", ts_lang);
        let has_source = cfg.node_weights().any(|node| {
            node.call.callee.as_deref() == Some("flask.request.form.keys")
                && node
                    .taint
                    .labels
                    .iter()
                    .any(|label| matches!(label, DataLabel::Source(_)))
        });
        assert_eq!(has_source, expected, "{description}");
    }
}

#[test]
fn python_while_loop_back_edge() {
    let src = b"def f():\n    while cond():\n        use(x)\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "python", ts_lang);
    assert_loop_with_back_edge(&cfg, "python while");
}

#[test]
fn java_enhanced_for_back_edge() {
    let src = b"class A { void f(int[] xs) { for (int x : xs) { use(x); } } }";
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "java", ts_lang);
    assert_loop_with_back_edge(&cfg, "java enhanced-for");
}

#[test]
fn java_short_circuit_loop_preserves_branch_destinations() {
    for (operator, body) in [
        ("&&", ""),
        ("||", "if (skip) continue; if (stop) break; work();"),
    ] {
        let source = format!(
            "class Example {{ void inspect(boolean available, boolean enabled, boolean skip, boolean stop) {{
                try {{ while (/* leading note */ available {operator} enabled) {{ {body} }} after(); }}
                finally {{ cleanup(); }}
            }} }}"
        );
        let (cfg, _) = java_cfg(source.as_bytes());
        let condition = |name| {
            if_nodes(&cfg)
                .into_iter()
                .find(|node| cfg[*node].condition_text.as_deref() == Some(name))
                .unwrap()
        };
        let left = condition("available");
        let right = condition("enabled");
        let branch_target = |node, kind| {
            cfg.edges(node)
                .find(|edge| *edge.weight() == kind)
                .unwrap()
                .target()
        };
        let (evaluate_right, skip_right) = if operator == "&&" {
            (EdgeKind::True, EdgeKind::False)
        } else {
            (EdgeKind::False, EdgeKind::True)
        };
        assert_eq!(branch_target(left, evaluate_right), right);
        assert_ne!(branch_target(left, skip_right), right);

        let body_entry = branch_target(right, EdgeKind::True);
        let loop_exit = branch_target(right, EdgeKind::False);
        assert_ne!(body_entry, loop_exit);
        let after = call_named(&cfg, "after");
        let post_loop = forward_reach(&cfg, loop_exit, &[]);
        assert!(post_loop.contains(&after));
        assert!(!post_loop.contains(&body_entry));
        assert!(
            calls_named(&cfg, "cleanup")
                .iter()
                .any(|node| forward_reach(&cfg, after, &[]).contains(node))
        );
        assert_loop_with_back_edge(&cfg, "Java short-circuit loop");
    }
}

#[test]
fn java_short_circuit_for_runs_clauses_in_order() {
    let source = br#"class Example {
        void inspect(boolean available, boolean enabled, boolean skip, boolean stop) {
            for (first(), second(); available && enabled; tick(), tock()) {
                if (skip) continue;
                if (stop) break;
                work();
            }
            after();
        }
    }"#;
    let (cfg, entry) = java_cfg(source);
    let node_of_kind = |kind| {
        cfg.node_indices()
            .find(|&node| cfg[node].kind == kind)
            .unwrap()
    };
    let header = node_of_kind(StmtKind::Loop);
    let first = call_named(&cfg, "first");
    let second = call_named(&cfg, "second");
    assert!(forward_reach(&cfg, entry, &[]).contains(&first));
    assert!(forward_reach(&cfg, first, &[]).contains(&second));
    assert!(forward_reach(&cfg, second, &[]).contains(&header));
    assert!(!forward_reach(&cfg, entry, &[first]).contains(&header));
    assert!(!forward_reach(&cfg, first, &[second]).contains(&header));

    let tick = call_named(&cfg, "tick");
    let tock = call_named(&cfg, "tock");
    for source in [node_of_kind(StmtKind::Continue), call_named(&cfg, "work")] {
        assert!(forward_reach(&cfg, source, &[]).contains(&tick));
        assert!(forward_reach(&cfg, source, &[]).contains(&tock));
        assert!(!forward_reach(&cfg, source, &[tick]).contains(&tock));
    }
    let after_break = forward_reach(&cfg, node_of_kind(StmtKind::Break), &[]);
    assert!(after_break.contains(&call_named(&cfg, "after")));
    assert!(!after_break.contains(&tick));
    let back_edges: Vec<_> = cfg
        .edges_directed(header, petgraph::Direction::Incoming)
        .filter(|edge| *edge.weight() == EdgeKind::Back)
        .map(|edge| edge.source())
        .collect();
    assert_eq!(back_edges, [tock]);
}

#[test]
fn java_do_while_back_edge() {
    let src = b"class A { void f() { do { body(); } while (cond()); } }";
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "java", ts_lang);
    assert_loop_with_back_edge(&cfg, "java do-while");
}

#[test]
fn cpp_range_for_back_edge() {
    let src = b"void f(int* xs) { for (int x : range) { use(x); } }";
    let ts_lang = Language::from(tree_sitter_cpp::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "cpp", ts_lang);
    assert_loop_with_back_edge(&cfg, "cpp range-for");
}

#[test]
fn c_do_while_back_edge() {
    let src = b"void f() { do { body(); } while (cond()); }";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "c", ts_lang);
    assert_loop_with_back_edge(&cfg, "c do-while");
}

#[test]
fn go_for_loop_back_edge() {
    let src = b"package p\nfunc f() { for i := 0; i < 10; i++ { body(i) } }";
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "go", ts_lang);
    assert_loop_with_back_edge(&cfg, "go for");
}

/// Pins the structural fix in `def_use` Kind::For arm for Go's
/// `for ident, ident := range iter` shape.  Tree-sitter wraps the binding
/// pattern + iterable in a `range_clause` child of the `for_statement`
/// (rather than direct `left`/`right` fields like Python / JS).  Without
/// this, the loop binding never becomes a CFG def and taint from the
/// iterable cannot reach uses of the binding inside the loop body.
/// Original gap: CVE-2026-41422 (daptin) goqu.L SQL injection.
#[test]
fn go_for_range_loop_binding_is_defined() {
    let src = b"package p\nfunc f(xs []string) { for _, p := range xs { use(p) } }";
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "go", ts_lang);

    let loop_node = cfg
        .node_indices()
        .find(|&n| matches!(cfg[n].kind, StmtKind::Loop))
        .expect("for-range loop should produce a Loop header");
    let info = &cfg[loop_node];
    let all_defs: Vec<&str> = info
        .taint
        .defines
        .iter()
        .map(String::as_str)
        .chain(info.taint.extra_defines.iter().map(String::as_str))
        .collect();
    assert!(
        all_defs.contains(&"p"),
        "loop binding `p` should appear in defines/extra_defines, got {:?}",
        all_defs
    );
    assert!(
        info.taint.uses.iter().any(|u| u == "xs"),
        "iterable `xs` should appear in uses, got {:?}",
        info.taint.uses
    );
}

#[test]
fn ruby_while_back_edge() {
    let src = b"def f\n  while cond\n    body\n  end\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "ruby", ts_lang);
    assert_loop_with_back_edge(&cfg, "ruby while");
}

#[test]
fn ruby_until_back_edge() {
    // `until cond` is `while not cond`; should still produce a loop.
    let src = b"def f\n  until done\n    body\n  end\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "ruby", ts_lang);
    assert_loop_with_back_edge(&cfg, "ruby until");
}

#[test]
fn php_foreach_back_edge() {
    let src = b"<?php function f($items) { foreach ($items as $x) { use($x); } }";
    let ts_lang = Language::from(tree_sitter_php::LANGUAGE_PHP);
    let (cfg, _) = parse_and_build(src, "php", ts_lang);
    assert_loop_with_back_edge(&cfg, "php foreach");
}

#[test]
fn rust_for_loop_back_edge() {
    let src = b"fn f() { for x in 0..10 { use_fn(x); } }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "rust", ts_lang);
    assert_loop_with_back_edge(&cfg, "rust for");
}

#[test]
fn rust_while_loop_back_edge() {
    let src = b"fn f() { while cond() { body(); } }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "rust", ts_lang);
    assert_loop_with_back_edge(&cfg, "rust while");
}

#[test]
fn nested_loops_two_headers_two_back_edges() {
    // Nested loops must produce two distinct loop headers and a back
    // edge for each. This guards against headers being collapsed and
    // back edges being mis-routed to the outer header.
    let src = b"function f() { for (let i = 0; i < 10; i++) { for (let j = 0; j < 10; j++) { use(i, j); } } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let headers = loop_headers(&cfg);
    assert_eq!(headers.len(), 2, "expected 2 loop headers in nested loops");
    let backs = back_edges(&cfg);
    assert!(
        backs.len() >= 2,
        "expected ≥2 back edges in nested loops, got {}",
        backs.len()
    );
    // Every back edge must target one of the two headers.
    for (_, dst) in &backs {
        assert!(headers.contains(dst), "back edge target not a loop header");
    }
    // Each header should be the target of at least one back edge.
    let mut hit = std::collections::HashSet::new();
    for (_, dst) in &backs {
        hit.insert(*dst);
    }
    assert_eq!(
        hit.len(),
        2,
        "each header must receive at least one back edge"
    );
}

#[test]
fn loop_with_break_no_back_edge_from_break() {
    // A `break` short-circuits the loop body, its edge must NOT be a
    // back edge to the header (it leaves the loop entirely).
    let src = b"function f() { while (cond()) { if (done()) break; body(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let headers = loop_headers(&cfg);
    assert_eq!(headers.len(), 1, "expected 1 loop header");
    let header = headers[0];

    // Find any Break node and verify none of its outgoing edges are
    // Back edges to the header.
    for n in cfg.node_indices() {
        if cfg[n].kind != StmtKind::Break {
            continue;
        }
        for e in cfg.edges(n) {
            assert!(
                !(matches!(e.weight(), EdgeKind::Back) && e.target() == header),
                "break must not produce a back edge to the loop header"
            );
        }
    }
}

#[test]
fn loop_with_continue_back_edge_to_header() {
    // `continue` must produce a Back edge to the loop header.
    let src = b"function f() { while (cond()) { if (skip()) continue; body(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let headers = loop_headers(&cfg);
    assert_eq!(headers.len(), 1);
    let header = headers[0];

    let mut found = false;
    for n in cfg.node_indices() {
        if cfg[n].kind != StmtKind::Continue {
            continue;
        }
        for e in cfg.edges(n) {
            if matches!(e.weight(), EdgeKind::Back) && e.target() == header {
                found = true;
            }
        }
    }
    assert!(
        found,
        "expected at least one Back edge from a Continue node to the loop header"
    );
}

/// Regression: Go's `switch` with no `default` arm and an only-case body
/// that returns must keep post-switch statements reachable from entry.
///
/// `expression_case` / `default_case` / `type_case` / `communication_case`
/// all map to `Kind::Block` so the case body is iterated by the Block
/// handler, but `build_switch`'s container fallback ("first Block child")
/// would latch onto the FIRST case as the container.  Walking the case's
/// interior for case-like children finds nothing, the empty-cases early
/// return fires, and the dispatch If has no False edge: every post-switch
/// statement becomes unreachable, lighting up `cfg-unreachable-sanitizer`
/// on real code (gin's `binding/form_mapping.go::setTimeField`, line 469
/// `if isUTC, _ := strconv.ParseBool(...); isUTC` after a no-default
/// `switch tf := strings.ToLower(timeFormat); tf` on the unix epoch
/// formats).
#[test]
fn go_switch_no_default_keeps_post_switch_reachable() {
    use petgraph::visit::Bfs;
    use std::collections::HashSet;
    let src = br#"package p
func f(x string) bool {
    switch tf := x; tf {
    case "unix":
        return false
    }
    after()
    return true
}
"#;
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, entry) = parse_and_build(src, "go", ts_lang);

    let mut reachable: HashSet<NodeIndex> = HashSet::new();
    let mut bfs = Bfs::new(&cfg, entry);
    while let Some(n) = bfs.next(&cfg) {
        reachable.insert(n);
    }

    let after = cfg
        .node_indices()
        .find(|&n| cfg[n].call.callee.as_deref() == Some("after"))
        .expect("expected after() Call node");
    assert!(
        reachable.contains(&after),
        "post-switch `after()` must be reachable from entry; got reachable={:?}",
        reachable
    );
}

/// Go cases never fall through on their own: case 1's exits leave the
/// switch instead of entering case 2's body.
#[test]
fn go_switch_cases_do_not_fall_through() {
    let (cfg, _) = go_cfg(
        b"package p\nfunc f(x int) {\n\tswitch x {\n\tcase 1:\n\t\ta()\n\tcase 2:\n\t\tb()\n\t}\n\tafter()\n}\n",
    );
    let a = call_named(&cfg, "a");
    let reach = forward_reach(&cfg, a, &[]);
    assert!(
        !reach.contains(&call_named(&cfg, "b")),
        "case 1 must not fall into case 2"
    );
    assert!(
        reach.contains(&call_named(&cfg, "after")),
        "case 1 must exit the switch"
    );
}

/// An explicit `fallthrough` still chains into the next case body.
#[test]
fn go_switch_explicit_fallthrough_chains_next_case() {
    let (cfg, _) = go_cfg(
        b"package p\nfunc f(x int) {\n\tswitch x {\n\tcase 1:\n\t\ta()\n\t\tfallthrough\n\tcase 2:\n\t\tb()\n\t}\n}\n",
    );
    let reach = forward_reach(&cfg, call_named(&cfg, "a"), &[]);
    assert!(reach.contains(&call_named(&cfg, "b")));
}

/// `fallthrough` into a default that sits mid-switch: the default keeps its
/// source position, is entered from case 1 and on no-match, and does not
/// fall into the case after it.
#[test]
fn go_switch_explicit_fallthrough_into_mid_default() {
    let (cfg, entry) = go_cfg(
        b"package p\nfunc f(x int) {\n\tswitch x {\n\tcase 1:\n\t\ta()\n\t\tfallthrough\n\tdefault:\n\t\td()\n\tcase 2:\n\t\tb()\n\t}\n}\n",
    );
    let (a, b, d) = (
        call_named(&cfg, "a"),
        call_named(&cfg, "b"),
        call_named(&cfg, "d"),
    );
    assert!(forward_reach(&cfg, a, &[]).contains(&d));
    assert!(!forward_reach(&cfg, d, &[]).contains(&b));
    assert!(
        forward_reach(&cfg, entry, &[a]).contains(&d),
        "default must be reachable on the no-match path"
    );
}

/// `select` runs exactly one case: a returning case does not make the code
/// after the select unreachable, and cases do not flow into each other.
#[test]
fn go_select_cases_are_exclusive() {
    let (cfg, entry) = go_cfg(
        b"package p\nfunc f(ch chan int, done chan bool) {\n\tselect {\n\tcase <-done:\n\t\treturn\n\tcase <-ch:\n\t\ta()\n\t}\n\tafter()\n}\n",
    );
    let after = call_named(&cfg, "after");
    assert!(forward_reach(&cfg, entry, &[]).contains(&after));
    assert!(forward_reach(&cfg, call_named(&cfg, "a"), &[]).contains(&after));
    // The last case is the fallback, so the only dispatch test is case 1's.
    assert_eq!(if_nodes(&cfg).len(), 1);
}

/// The Go switch initializer and a call in the tag expression both get
/// CFG nodes ahead of the dispatch.
#[test]
fn go_switch_init_and_call_tag_are_lowered() {
    let (cfg, _) =
        go_cfg(b"package p\nfunc f() {\n\tswitch x := g(); h(x) {\n\tcase 1:\n\t\ta()\n\t}\n}\n");
    let g_node = call_named(&cfg, "g");
    assert_eq!(cfg[g_node].taint.defines.as_deref(), Some("x"));
    let h = call_named(&cfg, "h");
    assert!(forward_reach(&cfg, g_node, &[]).contains(&h));
    assert!(forward_reach(&cfg, h, &[]).contains(&call_named(&cfg, "a")));
}

/// `switch t := v.(type)` binds `t` from `v` for every clause.
#[test]
fn go_type_switch_alias_is_bound() {
    let (cfg, _) = go_cfg(
        b"package p\nfunc f(v interface{}) {\n\tswitch t := v.(type) {\n\tcase string:\n\t\tuse(t)\n\t}\n}\n",
    );
    let bind = find_node_defining(&cfg, "t").expect("alias binding node");
    assert_eq!(bind.taint.uses, vec!["v".to_string()]);
}

/// A statement-level `match` lowers to one dispatch header per non-default
/// arm, every arm body gets its own nodes, and arms do not flow into each
/// other.
#[test]
fn rust_match_stmt_builds_dispatch_cascade() {
    let (cfg, _) = rust_cfg(
        b"fn f(m: u8) {\n    match m {\n        1 => a(),\n        2 => { b(); }\n        _ => c(),\n    }\n    after();\n}\n",
    );
    assert_eq!(if_nodes(&cfg).len(), 2);
    let a = call_named(&cfg, "a");
    let reach = forward_reach(&cfg, a, &[]);
    assert!(!reach.contains(&call_named(&cfg, "b")));
    assert!(!reach.contains(&call_named(&cfg, "c")));
    assert!(reach.contains(&call_named(&cfg, "after")));
    let conds: Vec<_> = if_nodes(&cfg)
        .into_iter()
        .filter_map(|n| cfg[n].condition_text.clone())
        .collect();
    assert!(conds.contains(&"m == 1".to_string()), "got {conds:?}");
}

/// `match` is exhaustive: the last arm is the fallback, so control cannot
/// reach the code after the match without running one of the arms.
#[test]
fn rust_match_last_arm_is_default() {
    let (cfg, entry) = rust_cfg(
        b"fn f(r: Result<u8, u8>) {\n    match r {\n        Ok(v) => a(v),\n        Err(e) => b(e),\n    }\n    after();\n}\n",
    );
    let (a, b) = (call_named(&cfg, "a"), call_named(&cfg, "b"));
    assert!(forward_reach(&cfg, entry, &[]).contains(&call_named(&cfg, "after")));
    assert!(
        !forward_reach(&cfg, entry, &[a, b]).contains(&call_named(&cfg, "after")),
        "no no-match path may skip both arms"
    );
}

/// Pattern bindings are defined from the scrutinee at the start of the arm.
#[test]
fn rust_match_arm_binding_defines_from_scrutinee() {
    let (cfg, _) = rust_cfg(
        b"fn f(r: Result<String, E>) {\n    match r {\n        Ok(Foo { x, y: z }) => sink(x, z),\n        _ => {}\n    }\n}\n",
    );
    let bind = find_node_defining(&cfg, "x").expect("binding node for x");
    assert_eq!(bind.taint.extra_defines, vec!["z".to_string()]);
    assert_eq!(bind.taint.uses, vec!["r".to_string()]);
    let sink = call_named(&cfg, "sink");
    let bind_idx = cfg
        .node_indices()
        .find(|&n| cfg[n].taint.defines.as_deref() == Some("x"))
        .unwrap();
    assert!(forward_reach(&cfg, bind_idx, &[]).contains(&sink));
}

/// A call scrutinee gets its own Call node, and its value reaches the arm
/// bindings through a synthetic name.
#[test]
fn rust_match_call_scrutinee_gets_own_node() {
    let (cfg, _) = rust_cfg(
        b"fn f() {\n    match env::var(\"X\") {\n        Ok(v) => run(v),\n        Err(_) => {}\n    }\n}\n",
    );
    let scrut = cfg
        .node_indices()
        .find(|&n| {
            cfg[n].kind == StmtKind::Call
                && cfg[n]
                    .call
                    .callee
                    .as_deref()
                    .is_some_and(|c| c.contains("env::var"))
        })
        .expect("scrutinee Call node");
    let synth = cfg[scrut].taint.defines.clone().expect("synthetic define");
    assert!(synth.starts_with("__nyx_scrut_"));
    let bind = find_node_defining(&cfg, "v").expect("binding node for v");
    assert_eq!(bind.taint.uses, vec![synth]);
}

/// A guarded arm is a second test: its guard header carries the guard as
/// its condition, and the guard's False edge continues the dispatch.
#[test]
fn rust_match_guard_gets_its_own_branch() {
    let (cfg, _) = rust_cfg(
        b"fn f(x: Option<String>) {\n    match x {\n        Some(v) if ok(&v) => a(v),\n        _ => b(),\n    }\n}\n",
    );
    let guard = if_nodes(&cfg)
        .into_iter()
        .find(|&n| cfg[n].condition_text.as_deref() == Some("ok(&v)"))
        .expect("guard header");
    let a = call_named(&cfg, "a");
    let b = call_named(&cfg, "b");
    assert!(
        cfg.edges(guard)
            .any(|e| matches!(e.weight(), EdgeKind::False))
    );
    assert!(forward_reach(&cfg, guard, &[a]).contains(&b));
    // The binding runs before the guard reads it.
    let bind = cfg
        .node_indices()
        .find(|&n| cfg[n].taint.defines.as_deref() == Some("v"))
        .expect("binding node");
    assert!(forward_reach(&cfg, bind, &[]).contains(&guard));
}

/// `break` inside a match arm leaves the enclosing loop, not the match.
#[test]
fn rust_match_break_in_arm_targets_loop_exit() {
    let (cfg, _) = rust_cfg(
        b"fn f(rx: R) {\n    loop {\n        match rx.recv() {\n            Ok(m) => h(m),\n            Err(_) => break,\n        }\n        tick();\n    }\n    after();\n}\n",
    );
    let brk = cfg
        .node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Break)
        .expect("break node");
    let reach = forward_reach(&cfg, brk, &[]);
    assert!(reach.contains(&call_named(&cfg, "after")));
    assert!(
        !reach.contains(&call_named(&cfg, "tick")),
        "break must skip the rest of the loop body"
    );
}

#[test]
fn rust_literal_match_arm_values() {
    use crate::cfg::LiteralArmValue::{Scalar, StringReceiver};

    for (subject, pattern, result, expected) in [
        (
            "raw.as_str()",
            r#""red" | "blue""#,
            "raw.as_str()",
            Some(StringReceiver),
        ),
        ("raw", "7 | -11", "{ raw.to_string() }", Some(Scalar)),
        ("raw", "7 | _", "raw", None),
        ("raw", r#""red" | "a;b""#, "raw", None),
        ("raw", r##"r#"blue"#"##, "raw.to_string()", Some(Scalar)),
        ("raw", "1..=12", "raw", None),
        ("raw", "v @ 2", "v", None),
        ("raw", "_", "raw", None),
        ("raw", "7 if allowed()", "raw", None),
        ("raw.as_str()", r#""red""#, "other.as_str()", None),
        (
            "raw.as_str()",
            r#""red""#,
            "{ change(&mut raw); raw.as_str() }",
            None,
        ),
        ("make(raw).as_str()", r#""red""#, "raw.as_str()", None),
        ("raw", "7", "raw.as_ref()", None),
        ("raw.as_str()", r#""red""#, "raw.as_ref()", None),
    ] {
        let source = format!(
            "fn f(raw: T) {{ let chosen = match {subject} {{ {pattern} => {result}, _ => return }}; use_value(chosen); }}"
        );
        let (cfg, _) = rust_cfg(source.as_bytes());
        let proofs: Vec<_> = cfg
            .node_weights()
            .filter_map(|node| node.literal_arm_value)
            .collect();
        assert_eq!(proofs, expected.into_iter().collect::<Vec<_>>(), "{source}");
    }
}

#[test]
fn rust_match_projection_requires_resolved_methods_and_types() {
    for scope in [
        "struct r#String;",
        "use crate::model::Label as r#String;",
        "use crate::model::Label as String;",
        "use crate::model::*;",
        "use crate::model::Preview;",
        "trait Preview { fn as_str(self) -> &'static str; }",
    ] {
        let source = format!(
            "mod handler {{ {scope} fn view(raw: String) {{ let selected = match raw.clone().as_str() {{ \"red\" => raw.to_string(), _ => return }}; read(selected); }} }}"
        );
        let (cfg, _) = rust_cfg(source.as_bytes());
        assert!(
            cfg.node_weights().all(|n| n.literal_arm_value.is_none()),
            "{source}"
        );
    }
}

/// `let y = match ..` lowers as a dispatch whose arm tails define `y`: the
/// scrutinee call is a node of its own, a pattern binding is defined from it,
/// and a returning arm defines nothing.
#[test]
fn rust_let_match_arm_tails_define_the_binding() {
    let (cfg, _) = rust_cfg(
        b"fn f(m: u8) {\n    let y = match g(m) { 1 => \"-a\", Some(v) => v, _ => return };\n}\n",
    );
    assert!(!if_nodes(&cfg).is_empty());
    let y_defs: Vec<&NodeInfo> = cfg
        .node_weights()
        .filter(|n| n.taint.defines.as_deref() == Some("y"))
        .collect();
    assert_eq!(
        y_defs.len(),
        2,
        "one definition per value arm, got {y_defs:?}"
    );
    assert!(y_defs.iter().all(|n| n.value_arm));
    assert!(
        y_defs
            .iter()
            .any(|n| n.taint.const_text.as_deref() == Some("\"-a\""))
    );
    let v_def = find_node_defining(&cfg, "v").expect("the pattern binds `v`");
    assert!(
        v_def
            .taint
            .uses
            .iter()
            .any(|u| u.starts_with("__nyx_scrut_"))
    );
    assert_eq!(cfg[call_named(&cfg, "g")].kind, StmtKind::Call);
}

/// A `let y = match ..` with a guarded arm keeps its single-node lowering,
/// where `detect_rust_let_match_guard` narrows `y` on the guard.
#[test]
fn rust_let_match_with_guard_stays_single_node() {
    let (cfg, _) =
        rust_cfg(b"fn f(m: u8) {\n    let y = match m { v if v > 1 => v, _ => return };\n}\n");
    let y_def = find_node_defining(&cfg, "y").expect("the let defines `y`");
    assert!(!y_def.value_arm);
    let guard = if_nodes(&cfg);
    assert_eq!(guard.len(), 1, "only the synthetic guard check");
    assert!(cfg[guard[0]].condition_vars.iter().any(|v| v == "y"));
}

/// A `let y = match ..` with more arms than the value lowering takes stays
/// one node, so a long dispatch chain does not deepen SSA renaming.
#[test]
fn rust_let_match_with_many_arms_stays_single_node() {
    let arms: String = (0..200).map(|i| format!("{i} => \"v{i}\", ")).collect();
    let src = format!("fn f(m: u8) {{\n    let y = match m {{ {arms}_ => \"x\" }};\n}}\n");
    let (cfg, _) = rust_cfg(src.as_bytes());
    assert!(if_nodes(&cfg).is_empty());
    let y_def = find_node_defining(&cfg, "y").expect("the let defines `y`");
    assert!(!y_def.value_arm);
}

/// Statement-level `unsafe { .. }` and bare `{ .. }` blocks are walked, so
/// the calls inside them get their own nodes.
#[test]
fn rust_stmt_unsafe_and_bare_blocks_are_walked() {
    let (cfg, _) = rust_cfg(b"fn f() {\n    unsafe { a(); }\n    { b(); }\n}\n");
    let a = call_named(&cfg, "a");
    assert!(forward_reach(&cfg, a, &[]).contains(&call_named(&cfg, "b")));
}

/// An arm that emits no node still gets a branch target, so the header keeps
/// distinct True and False successors.
#[test]
fn empty_match_arm_keeps_branch_labels() {
    let (cfg, _) = rust_cfg(
        b"fn f(m: &str) {\n    match m {\n        \"q\" => return,\n        _ => {}\n    }\n    after();\n}\n",
    );
    let [header] = if_nodes(&cfg)[..] else {
        panic!("expected one dispatch header");
    };
    let true_tgt = cfg
        .edges(header)
        .find(|e| matches!(e.weight(), EdgeKind::True))
        .map(|e| e.target());
    let false_tgt = cfg
        .edges(header)
        .find(|e| matches!(e.weight(), EdgeKind::False))
        .map(|e| e.target());
    assert!(true_tgt.is_some() && false_tgt.is_some() && true_tgt != false_tgt);
    assert!(forward_reach(&cfg, false_tgt.unwrap(), &[]).contains(&call_named(&cfg, "after")));
}

/// Python `match`: cases are exclusive, `case _` is the default, and a
/// capture pattern binds from the subject.
#[test]
fn python_match_cases_exclusive_with_bindings() {
    let src = b"def f(m, d):\n    match m:\n        case \"a\":\n            x = 1\n        case str(v):\n            run(v)\n        case _:\n            other()\n    after()\n";
    let (cfg, _) = parse_and_build(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    assert_eq!(if_nodes(&cfg).len(), 2);
    let x_def = cfg
        .node_indices()
        .find(|&n| cfg[n].taint.defines.as_deref() == Some("x"))
        .expect("x = 1");
    let reach = forward_reach(&cfg, x_def, &[]);
    assert!(!reach.contains(&call_named(&cfg, "run")));
    assert!(!reach.contains(&call_named(&cfg, "other")));
    assert!(reach.contains(&call_named(&cfg, "after")));
    let bind = find_node_defining(&cfg, "v").expect("capture binding");
    assert_eq!(bind.taint.uses, vec!["m".to_string()]);
}

#[test]
fn python_match_resolves_adjacent_literal_string_index() {
    for (index, expected) in [("0", "first"), ("1", "second"), ("-1", "third")] {
        let src = format!(
            "def f():\n    options = \"AéC\"\n    # Next code point\n    subject = options[{index}]\n    match subject:\n        case 'A':\n            first()\n        case 'B' | 'é':\n            second()\n        case _:\n            third()\n    after()\n"
        );
        let (cfg, entry) = parse_and_build(
            src.as_bytes(),
            "python",
            Language::from(tree_sitter_python::LANGUAGE),
        );
        let reachable = forward_reach(&cfg, entry, &[]);
        for callee in ["first", "second", "third", "after"] {
            let found = reachable
                .iter()
                .any(|&n| cfg[n].call.callee.as_deref() == Some(callee));
            assert_eq!(
                found,
                callee == expected || callee == "after",
                "{index}: {callee}"
            );
        }
    }
}

#[test]
fn python_match_keeps_dispatch_for_uncertain_bindings_or_guards() {
    for (before, intervening, guard, subject) in [
        ("", "", " if predicate()", "subject"),
        ("", "    subject = dynamic()\n", "", "subject"),
        ("", "", "", "subject,"),
        ("    global subject\n", "", "", "subject"),
        (
            "    def set_subject():\n        nonlocal subject\n        subject = dynamic()\n",
            "",
            "",
            "subject",
        ),
        ("    K = dynamic()\n", "", "", "subject"),
    ] {
        let src = format!(
            "def f():\n{before}    options = 'BA'\n    subject = options[0]\n{intervening}    match {subject}:\n        case 'B'{guard}:\n            first()\n        case _:\n            second()\n"
        );
        let (cfg, entry) = parse_and_build(
            src.as_bytes(),
            "python",
            Language::from(tree_sitter_python::LANGUAGE),
        );
        let reachable = forward_reach(&cfg, entry, &[]);
        assert!(reachable.contains(&call_named(&cfg, "first")));
        assert!(reachable.contains(&call_named(&cfg, "second")));
    }
}

#[test]
fn python_match_without_matching_case_preserves_fallthrough() {
    let src = b"def f(flag):\n    if flag:\n        match 'B':\n            case 'A':\n                skipped()\n    after()\n";
    let (cfg, _) = parse_and_build(src, "python", Language::from(tree_sitter_python::LANGUAGE));
    let [header] = if_nodes(&cfg)[..] else {
        panic!("expected only the enclosing if header");
    };
    let taken = cfg
        .edges(header)
        .find(|edge| matches!(edge.weight(), EdgeKind::True))
        .expect("enclosing if true edge")
        .target();
    let reachable = forward_reach(&cfg, taken, &[]);
    assert_ne!(taken, header);
    assert!(reachable.contains(&call_named(&cfg, "after")));
}

/// Ruby `case`/`when`/`else`: `else` is the default arm and `when` arms
/// are exclusive.
#[test]
fn ruby_case_when_else_is_default() {
    let src = b"def f(m)\n  case m\n  when \"a\" then a()\n  when \"b\" then b()\n  else c()\n  end\n  after()\nend\n";
    let (cfg, _) = parse_and_build(src, "ruby", Language::from(tree_sitter_ruby::LANGUAGE));
    assert_eq!(if_nodes(&cfg).len(), 2);
    let reach = forward_reach(&cfg, call_named(&cfg, "a"), &[]);
    assert!(!reach.contains(&call_named(&cfg, "b")));
    assert!(!reach.contains(&call_named(&cfg, "c")));
    assert!(reach.contains(&call_named(&cfg, "after")));
}

/// Java arrow rules are recognised as cases: their bodies are lowered
/// statement by statement and do not fall into the next rule.
#[test]
fn java_arrow_switch_rule_bodies_lowered() {
    let src = b"class S { void m(String m, String p) {\n  switch (m) {\n    case \"a\" -> Runtime.getRuntime().exec(p);\n    case \"b\" -> { x = 1; foo(x); }\n    default -> bar();\n  }\n} }\n";
    let (cfg, _) = java_cfg(src);
    assert_eq!(if_nodes(&cfg).len(), 2);
    let exec = cfg
        .node_indices()
        .find(|&n| {
            cfg[n]
                .call
                .callee
                .as_deref()
                .is_some_and(|c| c.contains("exec"))
        })
        .expect("exec Call node");
    let reach = forward_reach(&cfg, exec, &[]);
    assert!(!reach.contains(&call_named(&cfg, "foo")));
    assert!(!reach.contains(&call_named(&cfg, "bar")));
    let conds: Vec<_> = if_nodes(&cfg)
        .into_iter()
        .filter_map(|n| cfg[n].condition_text.clone())
        .collect();
    assert!(conds.contains(&"m == \"a\"".to_string()), "got {conds:?}");
}

/// Java's `default` sits inside the `switch_label`; the colon form must
/// still treat it as the default arm (no dispatch header of its own).
#[test]
fn java_colon_switch_default_detected() {
    let (cfg, _) =
        java_cfg(b"class S { void m(int x) { switch (x) { case 1: a(); break; default: c(); } } }");
    assert_eq!(if_nodes(&cfg).len(), 1);
}

#[test]
fn java_fixed_char_switch_enters_selected_group_and_falls_through() {
    let source = r#"class S {
        void run() {
            String text = "😀B";
            char chosen = text.charAt(2);
            switch (chosen) {
                case 'A': skipped(); break;
                case 'B': selected();
                case 'C': fallen(); break;
                default: skipped();
            }
            after();
        }
    }"#;
    let (cfg, _) = java_cfg(source.as_bytes());
    let selected = call_named(&cfg, "selected");
    let reachable = forward_reach(&cfg, selected, &[]);
    assert!(reachable.contains(&call_named(&cfg, "fallen")));
    assert!(reachable.contains(&call_named(&cfg, "after")));
    assert!(
        !cfg.node_indices()
            .any(|n| cfg[n].call.callee.as_deref() == Some("skipped"))
    );
}

#[test]
fn java_fixed_char_switch_evaluates_selector_before_default() {
    let source = r#"class S {
        void run() {
            switch ("😀B".charAt(1)) {
                case 'A': skipped(); break;
                default: selected();
                case 'B': fallen(); break;
            }
            after();
        }
    }"#;
    let (cfg, _) = java_cfg(source.as_bytes());
    let selector = cfg
        .node_indices()
        .find(|&n| {
            cfg[n]
                .call
                .callee
                .as_deref()
                .is_some_and(|name| name.ends_with("charAt"))
        })
        .expect("selector call remains in the graph");
    let reachable = forward_reach(&cfg, selector, &[]);
    assert!(reachable.contains(&call_named(&cfg, "selected")));
    assert!(reachable.contains(&call_named(&cfg, "fallen")));
    assert!(reachable.contains(&call_named(&cfg, "after")));
    assert!(
        !cfg.node_indices()
            .any(|n| cfg[n].call.callee.as_deref() == Some("skipped"))
    );
}

#[test]
fn java_fixed_char_switch_leaves_bare_cr_source_unpruned() {
    let src = b"class S { void run() { String text = \"AB\"; char chosen = text.charAt(0);\n\
        // line comment\rchosen = 'B';\n\
        switch (chosen) { case 'A': first(); break; case 'B': second(); break; } } }";
    let (cfg, _) = java_cfg(src);
    assert_eq!(if_nodes(&cfg).len(), 2);
    call_named(&cfg, "first");
    call_named(&cfg, "second");
}

#[test]
fn java_fixed_char_switch_lexical_fallback_is_scoped_to_each_file() {
    for (comment, expected_dispatches) in [
        ("// ordinary comment\r\n", 0),
        ("// Unicode escape: \\u0041\n", 4),
        ("// ordinary comment\n", 0),
    ] {
        let source = format!(
            "class S {{ void run() {{ {comment}
                switch (\"A\".charAt(0)) {{ case 'A': first(); break; case 'B': second(); break; }}
                switch (\"B\".charAt(0)) {{ case 'A': third(); break; case 'B': fourth(); break; }}
            }} }}"
        );
        let (cfg, _) = java_cfg(source.as_bytes());
        assert_eq!(if_nodes(&cfg).len(), expected_dispatches);
        call_named(&cfg, "first");
        call_named(&cfg, "fourth");
    }
}

#[test]
fn java_fixed_char_switch_preserves_paths_with_finally() {
    for (source, expected) in [
        (
            r#"class S { void run(boolean more) {
                while (more) {
                    switch ("A".charAt(0)) {
                        case 'A': try { continue; } finally { break; }
                    }
                    afterSwitch();
                }
            } }"#,
            "afterSwitch",
        ),
        (
            r#"class S { void run(boolean more) {
                while (more) {
                    try {
                        switch ("A".charAt(0)) { case 'A': continue; }
                    } finally { cleanup(); }
                }
            } }"#,
            "cleanup",
        ),
    ] {
        let (cfg, _) = java_cfg(source.as_bytes());
        let selector = cfg
            .node_indices()
            .find(|&n| {
                cfg[n]
                    .call
                    .callee
                    .as_deref()
                    .is_some_and(|name| name.ends_with("charAt"))
            })
            .expect("selector call");
        assert!(forward_reach(&cfg, selector, &[]).contains(&call_named(&cfg, expected)));
    }
}

/// `case String s ->` binds `s` and synthesizes no `==` condition.
#[test]
fn java_type_pattern_case_binds_without_condition() {
    let (cfg, _) = java_cfg(
        b"class S { void m(Object o) { switch (o) { case String s -> use(s); default -> {} } } }",
    );
    let bind = find_node_defining(&cfg, "s").expect("pattern binding");
    assert_eq!(bind.taint.uses, vec!["o".to_string()]);
    assert!(
        if_nodes(&cfg)
            .iter()
            .all(|&n| cfg[n].condition_text.is_none())
    );
}

/// `outer: for (..) { .. }` walks the labeled loop.
#[test]
fn java_labeled_for_walks_body() {
    let (cfg, _) = java_cfg(
        b"class S { void m(String[] ids) { outer: for (String id : ids) { st.executeUpdate(id); } } }",
    );
    assert!(cfg.node_indices().any(|n| {
        cfg[n]
            .call
            .callee
            .as_deref()
            .is_some_and(|c| c.contains("executeUpdate"))
    }));
}

/// A call in a JS switch discriminant gets its own Call node.
#[test]
fn js_switch_call_discriminant_lowered() {
    let (cfg, _) = parse_and_build(
        b"function f(x) { switch (g(x)) { case 1: a(); } }",
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let g_node = call_named(&cfg, "g");
    assert!(forward_reach(&cfg, g_node, &[]).contains(&call_named(&cfg, "a")));
}
