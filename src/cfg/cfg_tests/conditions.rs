use super::*;

#[test]
fn js_if_and_short_circuit() {
    // `if (a && b) { then(); }`
    // Should produce 2 If nodes: [a] --True--> [b]
    // False from a → else-path, False from b → else-path
    let src = b"function f() { if (a && b) { then(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        2,
        "Expected 2 If nodes for `a && b`, got {}",
        ifs.len()
    );

    // Find which is `a` and which is `b` by condition_vars
    let a_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"a".to_string()))
        .copied()
        .unwrap();
    let b_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"b".to_string()))
        .copied()
        .unwrap();

    // True edge from a to b
    assert!(
        has_edge(&cfg, a_node, b_node, |e| matches!(e, EdgeKind::True)),
        "Expected True edge from a to b"
    );

    // Both a and b should have False edges going somewhere (else-path)
    let a_false: Vec<_> = cfg
        .edges(a_node)
        .filter(|e| matches!(e.weight(), EdgeKind::False))
        .collect();
    let b_false: Vec<_> = cfg
        .edges(b_node)
        .filter(|e| matches!(e.weight(), EdgeKind::False))
        .collect();
    assert!(!a_false.is_empty(), "Expected False edge from a");
    assert!(!b_false.is_empty(), "Expected False edge from b");
}

#[test]
fn js_if_or_short_circuit() {
    // `if (a || b) { then(); }`
    // Should produce 2 If nodes: [a] --False--> [b]
    // True from a → then-path, True from b → then-path
    let src = b"function f() { if (a || b) { then(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        2,
        "Expected 2 If nodes for `a || b`, got {}",
        ifs.len()
    );

    let a_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"a".to_string()))
        .copied()
        .unwrap();
    let b_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"b".to_string()))
        .copied()
        .unwrap();

    // False edge from a to b
    assert!(
        has_edge(&cfg, a_node, b_node, |e| matches!(e, EdgeKind::False)),
        "Expected False edge from a to b"
    );

    // Both a and b should have True edges
    let a_true: Vec<_> = cfg
        .edges(a_node)
        .filter(|e| matches!(e.weight(), EdgeKind::True))
        .collect();
    let b_true: Vec<_> = cfg
        .edges(b_node)
        .filter(|e| matches!(e.weight(), EdgeKind::True))
        .collect();
    assert!(!a_true.is_empty(), "Expected True edge from a");
    assert!(!b_true.is_empty(), "Expected True edge from b");
}

#[test]
fn js_if_nested_and_or() {
    // `if (a && (b || c)) { then(); }`
    // 3 If nodes: [a] --True--> [b], [b] --False--> [c]
    // True from b or c → then; False from a or c → else
    let src = b"function f() { if (a && (b || c)) { then(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        3,
        "Expected 3 If nodes for `a && (b || c)`, got {}",
        ifs.len()
    );

    let a_node = ifs
        .iter()
        .find(|&&n| {
            let vars = &cfg[n].condition_vars;
            vars.contains(&"a".to_string()) && vars.len() == 1
        })
        .copied()
        .unwrap();
    let b_node = ifs
        .iter()
        .find(|&&n| {
            let vars = &cfg[n].condition_vars;
            vars.contains(&"b".to_string()) && vars.len() == 1
        })
        .copied()
        .unwrap();
    let c_node = ifs
        .iter()
        .find(|&&n| {
            let vars = &cfg[n].condition_vars;
            vars.contains(&"c".to_string()) && vars.len() == 1
        })
        .copied()
        .unwrap();

    // a --True--> b
    assert!(has_edge(&cfg, a_node, b_node, |e| matches!(
        e,
        EdgeKind::True
    )));
    // b --False--> c
    assert!(has_edge(&cfg, b_node, c_node, |e| matches!(
        e,
        EdgeKind::False
    )));
}

#[test]
fn js_while_and_short_circuit() {
    // `while (a && b) { body(); }`
    // Loop header + 2 If nodes, back-edge goes to header
    let src = b"function f() { while (a && b) { body(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        2,
        "Expected 2 If nodes in while condition, got {}",
        ifs.len()
    );

    // There should be a Loop header
    let loop_headers: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .collect();
    assert_eq!(loop_headers.len(), 1, "Expected 1 Loop header");
    let header = loop_headers[0];

    // Back-edges should go to header
    let back_edges: Vec<_> = cfg
        .edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Back))
        .collect();
    assert!(!back_edges.is_empty(), "Expected back edges");
    for e in &back_edges {
        assert_eq!(
            e.target(),
            header,
            "Back edge should go to loop header, not into condition chain"
        );
    }
}

#[test]
fn python_if_and() {
    // Python uses `boolean_operator` with `and` token
    let src = b"def f():\n    if a and b:\n        pass\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "python", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        2,
        "Expected 2 If nodes for Python `a and b`, got {}",
        ifs.len()
    );

    let a_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"a".to_string()))
        .copied()
        .unwrap();
    let b_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"b".to_string()))
        .copied()
        .unwrap();

    assert!(
        has_edge(&cfg, a_node, b_node, |e| matches!(e, EdgeKind::True)),
        "Expected True edge from a to b in Python and"
    );
}

#[test]
fn ruby_unless_and() {
    // `unless a && b`, chain built, branches swapped
    // Body should run when condition is false
    let src = b"def f\n  unless a && b\n    x\n  end\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        2,
        "Expected 2 If nodes for Ruby `unless a && b`, got {}",
        ifs.len()
    );

    let a_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"a".to_string()))
        .copied()
        .unwrap();
    let b_node = ifs
        .iter()
        .find(|&&n| cfg[n].condition_vars.contains(&"b".to_string()))
        .copied()
        .unwrap();

    // Still has True edge from a to b (the chain is the same)
    assert!(
        has_edge(&cfg, a_node, b_node, |e| matches!(e, EdgeKind::True)),
        "Expected True edge from a to b in unless"
    );

    // For `unless`, the False exits should connect to the body with False edge
    // (since body runs when condition is false)
    let a_false_targets: Vec<_> = cfg
        .edges(a_node)
        .filter(|e| matches!(e.weight(), EdgeKind::False))
        .map(|e| e.target())
        .collect();
    // a's false exit should connect to the body (not to a pass-through)
    // because for `unless (a && b)`, when a is false the full condition is false,
    // meaning the body should execute
    assert!(
        !a_false_targets.is_empty(),
        "a should have False edges in unless"
    );
}

#[test]
fn while_short_circuit_continue() {
    // `while (a && b) { if (cond) { continue; } body(); }`
    // Verify continue goes to loop header
    let src = b"function f() { while (a && b) { if (cond) { continue; } body(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let loop_headers: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .collect();
    assert_eq!(loop_headers.len(), 1);
    let header = loop_headers[0];

    // Continue nodes should have back-edge to header
    let continue_nodes: Vec<_> = cfg
        .node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Continue)
        .collect();
    assert!(!continue_nodes.is_empty(), "Expected continue node");
    for &cont in &continue_nodes {
        assert!(
            has_edge(&cfg, cont, header, |e| matches!(e, EdgeKind::Back)),
            "Continue should have back-edge to loop header"
        );
    }
}

#[test]
fn negated_boolean_no_decomposition() {
    // `!(a && b)` should NOT be decomposed (De Morgan out of scope)
    let src = b"function f() { if (!(a && b)) { then(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    // Should be exactly 1 If node (no decomposition)
    assert_eq!(
        ifs.len(),
        1,
        "Negated boolean should NOT be decomposed, got {} If nodes",
        ifs.len()
    );
}

#[test]
fn js_triple_and_chain() {
    // `if (a && b && c) { then(); }`
    // Tree-sitter parses as `(a && b) && c` → left-to-right chain
    let src = b"function f() { if (a && b && c) { then(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        3,
        "Expected 3 If nodes for `a && b && c`, got {}",
        ifs.len()
    );
}

#[test]
fn js_or_precedence_with_and() {
    // `if (a || b && c) { then(); }`
    // Tree-sitter respects precedence: `a || (b && c)`
    // → [a] --False--> [b] --True--> [c]
    // True from a or c → then; False from c (and b) → else
    let src = b"function f() { if (a || b && c) { then(); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let ifs = if_nodes(&cfg);
    assert_eq!(
        ifs.len(),
        3,
        "Expected 3 If nodes for `a || b && c`, got {}",
        ifs.len()
    );
}

/// Ternary-RHS branches are lowered into a diamond CFG by
/// `build_ternary_diamond` so the condition is control-flow and the
/// branches are data-flow that joins at a phi.  But push_node only does
/// suffix/prefix matching on the branch text, so a source-shaped member
/// expression like `req.query.lng` does not classify (the rule matcher
/// is `req.query`, which neither suffix-matches nor prefix-matches
/// `req.query.lng`).  `lower_ternary_branch` runs the segment-strip-
/// and-retry classifier on the branch AST to recover the source label,
/// mirroring what `pre_emit_arg_source_nodes` does for call arguments.
///
/// Without this, `let arr = cond ? req.query.lng : "";` lowers each
/// branch to a labelless Assign-with-empty-uses, the join phi sees no
/// taint, and downstream sinks miss the flow.  Motivated by the
/// i18next-http-middleware advisory GHSA-jfgf-83c5-2c4m / CVE-2026-42353.
#[test]
fn js_ternary_branch_member_expression_classified_as_source() {
    let src = b"function h(req) { const arr = req.query.lng ? req.query.lng : ''; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let mut found_source_branch = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("arr")
            && info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Source(_)))
        {
            found_source_branch = true;
            break;
        }
    }
    assert!(
        found_source_branch,
        "expected at least one ternary branch defining `arr` to carry a \
         Source label after segment-strip classification of `req.query.lng`"
    );
}

#[test]
fn js_ternary_branch_const_strings_have_no_source() {
    // Both branches are constant strings -> no Source label should be
    // synthesised by the segment-strip pass.  Pins precision: the fix
    // only fires when first_member_label finds a real source-shaped
    // expression in the branch AST.
    let src = b"function h(cond) { const x = cond ? 'a' : 'b'; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("x") {
            assert!(
                !info
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, crate::labels::DataLabel::Source(_))),
                "constant-string ternary branch must not carry a Source label; \
                 got labels = {:?}",
                info.taint.labels
            );
        }
    }
}

#[test]
fn js_ternary_branch_subscript_source_classified() {
    // Subscript-form sources (`req.body['key']`) reach via the
    // first_member_label subscript-expression arm.  Pins the same fix
    // for subscript-shaped source branches.
    let src = b"function h(req) { const x = req.body ? req.body['k'] : ''; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let mut found_source_branch = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("x")
            && info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, crate::labels::DataLabel::Source(_)))
        {
            found_source_branch = true;
            break;
        }
    }
    assert!(
        found_source_branch,
        "expected ternary subscript branch defining `x` to carry a Source label"
    );
}

/// A loop over a member read whose prefix is a Source is itself a read of
/// that Source, so its header carries the Source label.  Nothing of the loop
/// body (here a gated sink call) reaches the header.
#[test]
fn for_of_header_over_a_source_field_takes_only_that_source() {
    let src = b"function h(req) { for (const id of req.body.ids) { fetch(\"https://x\"); } }";
    let (cfg, _) = lang_cfg("javascript", src);
    let headers = header_nodes(&cfg);
    assert!(!headers.is_empty());
    for h in headers {
        let info = &cfg[h];
        assert!(
            !info.taint.labels.is_empty()
                && info
                    .taint
                    .labels
                    .iter()
                    .all(|l| matches!(l, DataLabel::Source(_))),
            "{:?}",
            info.taint.labels
        );
        assert!(info.call.sink_payload_args.is_none());
    }
}

/// A sink call in a branch or loop body labels its own node, never the
/// header: neither the gated-sink walk nor the statement text may reach
/// into the body.
#[test]
fn header_nodes_do_not_take_labels_from_the_body() {
    let cases: &[(&str, &[u8], &str)] = &[
        (
            "javascript",
            b"function h(req, db) { const f = req.query.f; if (f === \"y\") { db.query(\"SELECT 1\"); } }",
            "db.query",
        ),
        (
            "javascript",
            b"function h(req) { let n = req.query.n; while (n > 0) { fetch(\"https://x\"); n--; } }",
            "fetch",
        ),
        (
            "javascript",
            b"function h(req, cp) { const flag = req.query.f; do { cp.exec(\"ls\"); } while (flag); }",
            "cp.exec",
        ),
        (
            "javascript",
            b"function h(req, pool) { const id = req.query.id; for (let i = 0; i < id.length; i++) { pool.query(\"SELECT now()\"); } }",
            "pool.query",
        ),
        (
            "javascript",
            b"function h(ids) { for (const id of ids) { fetch(\"https://x\"); } }",
            "fetch",
        ),
        (
            "javascript",
            b"function h(req, exec) { const c = req.query.c; if (c) exec(\"ls\"); }",
            "exec",
        ),
        (
            "python",
            b"def h(self, flag):\n    if flag:\n        self.cursor.execute(\"select 1\")\n",
            "self.cursor.execute",
        ),
        (
            "python",
            b"def h(event):\n    if event == \"a\":\n        pass\n    elif event == \"push\":\n        requests.post(\"https://h\", json={})\n",
            "requests.post",
        ),
        (
            "python",
            b"def h(cmd):\n    while cmd:\n        subprocess.run(cmd, shell=True)\n        break\n",
            "subprocess.run",
        ),
        (
            "ruby",
            b"def h(mode)\n  if mode == \"x\"\n    User.connection.execute(\"SELECT 1\")\n  end\nend\n",
            "execute",
        ),
        (
            "ruby",
            b"def h(payload)\n  unless payload =~ /a/\n    x = 1\n  else\n    STDOUT.print(payload)\n  end\nend\n",
            "STDOUT.print",
        ),
        (
            "rust",
            b"fn h(p: &str, flag: bool) { if flag { std::fs::remove_file(p).unwrap(); } }",
            "std::fs::remove_file",
        ),
        (
            "c",
            b"int main(int argc, char **argv) { if (argc > 1) { execv(\"/bin/ls\", argv); } return 0; }",
            "execv",
        ),
        (
            "go",
            b"package main\nfunc h(flag bool) {\n\tif flag {\n\t\texec.Command(\"ls\").Run()\n\t}\n}\n",
            "exec.Command",
        ),
    ];
    for (lang, src, body_callee) in cases {
        let (cfg, _) = lang_cfg(lang, src);
        let headers = header_nodes(&cfg);
        assert!(!headers.is_empty(), "{lang}: no header node");
        for h in headers {
            let info = &cfg[h];
            assert!(
                info.taint.labels.is_empty(),
                "{lang}: header took labels {:?} from its body",
                info.taint.labels
            );
            assert!(info.call.callee.is_none(), "{lang}: {:?}", info.call.callee);
            assert!(info.call.sink_payload_args.is_none(), "{lang}");
            assert!(info.call.gate_filters.is_empty(), "{lang}");
        }
        assert!(
            cfg.node_indices().any(|n| cfg[n]
                .call
                .callee
                .as_deref()
                .is_some_and(|c| c.contains(body_callee))),
            "{lang}: the body call `{body_callee}` lost its node"
        );
    }
}

/// A Rust `loop {}` header evaluates nothing: no uses, no labels.
#[test]
fn rust_loop_header_is_empty() {
    let (cfg, _) = rust_cfg(
        b"fn h(name: String) { loop { std::process::Command::new(\"ls\").status().unwrap(); println!(\"{}\", name); break; } }",
    );
    let headers = header_nodes(&cfg);
    assert_eq!(headers.len(), 1);
    let info = &cfg[headers[0]];
    assert!(info.taint.uses.is_empty(), "{:?}", info.taint.uses);
    assert!(info.taint.labels.is_empty());
}

/// Header uses are the condition's identifiers.  A C-style `for` keeps its
/// init / update clauses (Go and Java do not lower them separately) but
/// never the body.
#[test]
fn header_uses_come_from_the_condition() {
    let (cfg, _) = lang_cfg(
        "javascript",
        b"function h(f, q, db) { if (f === \"y\") { db.query(q); } }",
    );
    let h = header_nodes(&cfg)[0];
    assert_eq!(cfg[h].taint.uses, vec!["f".to_string()]);

    let (cfg, _) = lang_cfg(
        "python",
        b"def h(a, mode, payload):\n    if a:\n        pass\n    elif mode == \"x\":\n        send(payload)\n",
    );
    for h in header_nodes(&cfg) {
        assert!(
            !cfg[h].taint.uses.contains(&"payload".to_string()),
            "{:?}",
            cfg[h].taint.uses
        );
    }

    let (cfg, _) = go_cfg(
        b"package main\nfunc h(n int, body string) {\n\tfor i := 0; i < n; i++ {\n\t\tuse(body)\n\t}\n}\n",
    );
    let h = header_nodes(&cfg)[0];
    let uses = &cfg[h].taint.uses;
    assert!(uses.contains(&"i".to_string()) && uses.contains(&"n".to_string()));
    assert!(!uses.contains(&"body".to_string()), "{uses:?}");
}

/// Header work is proportional to the condition, not the nested body: the
/// uses summed over a long else-if chain stay linear in its length.
#[test]
fn else_if_chain_header_uses_are_linear() {
    let mut src = String::from("function h(x, y) {\n");
    for i in 0..20 {
        let kw = if i == 0 { "if" } else { "} else if" };
        src.push_str(&format!("  {kw} (x === {i}) {{\n    y = g{i}(y);\n"));
    }
    src.push_str("  }\n}\n");
    let (cfg, _) = lang_cfg("javascript", src.as_bytes());
    let headers: Vec<_> = if_nodes(&cfg);
    assert_eq!(headers.len(), 20);
    let total: usize = headers.iter().map(|&h| cfg[h].taint.uses.len()).sum();
    assert_eq!(total, 20, "each header reads only `x`");
}

/// Calls in the condition still classify the header: an output-parameter
/// source (`fgets`) in `if`, `while`, `do .. while` and a C-style `for`, a
/// bare call condition (Python, Ruby), an elif condition, and an `if let`
/// value.
#[test]
fn header_condition_calls_still_classify() {
    let cases: &[(&str, &[u8])] = &[
        (
            "c",
            b"void f(void) { char buf[10]; if (!fgets(buf, 10, stdin)) return; system(buf); }",
        ),
        (
            "c",
            b"void f(void) { char buf[10]; while (fgets(buf, 10, stdin)) { system(buf); } }",
        ),
        (
            "c",
            b"void f(void) { char buf[10]; do { puts(\"x\"); } while (!fgets(buf, 10, stdin)); }",
        ),
        (
            "c",
            b"void f(void) { char buf[10]; for (; fgets(buf, 10, stdin); ) { system(buf); } }",
        ),
        ("python", b"def h(cmd):\n    if os.system(cmd):\n        pass\n"),
        (
            "python",
            b"def h(cmd):\n    if cmd == \"a\":\n        pass\n    elif os.system(cmd):\n        pass\n",
        ),
        ("ruby", b"def h(cmd)\n  if system(cmd)\n    x = 1\n  end\nend\n"),
        (
            "rust",
            b"fn h() { if let Ok(c) = std::env::var(\"X\") { run(c); } }",
        ),
    ];
    for (lang, src) in cases {
        let (cfg, _) = lang_cfg(lang, src);
        assert!(
            header_nodes(&cfg)
                .iter()
                .any(|&h| !cfg[h].taint.labels.is_empty()),
            "{lang}: condition call lost its label:\n{}",
            String::from_utf8_lossy(src)
        );
    }
}

#[test]
fn python_condition_helpers_keep_their_own_arguments() {
    let code = b"from workers import check\ndef inspect(target, ready, replacement):\n    if not check(target):\n        pass\n    while ready and check(target, 'fixed'):\n        break\n    if replacement(target):\n        pass\n    if ready:\n        check(target)\n";
    let (cfg, _) = lang_cfg("python", code);
    let headers = header_nodes(&cfg);
    let calls: Vec<_> = headers
        .iter()
        .map(|&n| &cfg[n])
        .filter(|node| node.call.callee.as_deref() == Some("check"))
        .collect();
    assert_eq!(calls.len(), if cfg!(feature = "dynamic") { 0 } else { 2 });
    if cfg!(feature = "dynamic") {
        return;
    }
    assert!(
        calls
            .iter()
            .any(|n| n.call.arg_uses == [vec!["target".to_owned()]])
    );
    assert!(
        calls
            .iter()
            .any(|n| n.call.arg_uses.len() == 2 && n.call.arg_uses[1].is_empty())
    );
    assert!(
        headers
            .iter()
            .all(|&n| cfg[n].call.callee.as_deref() != Some("replacement"))
    );
}

/// A gated sink in the condition (`await axios.get(url)`) gates on the
/// condition call itself, with its own argument positions.
#[test]
fn header_condition_gated_sink_uses_condition_call() {
    let (cfg, _) = lang_cfg(
        "javascript",
        b"async function h(url) { if (await axios.get(url)) { log(1); } }",
    );
    let h = header_nodes(&cfg)[0];
    assert!(has_any_sink(&cfg[h]), "{:?}", cfg[h].taint.labels);
    assert_eq!(cfg[h].call.callee.as_deref(), Some("axios.get"));
    assert_eq!(cfg[h].call.arg_uses, vec![vec!["url".to_string()]]);
}

/// A for-each header classifies on its iterable, in every language.
#[test]
fn for_each_header_classifies_iterable() {
    let (cfg, _) = lang_cfg(
        "javascript",
        b"function h(req) { for (const x of req.body) { use(x); } }",
    );
    let h = header_nodes(&cfg)[0];
    assert!(
        cfg[h]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Source(_))),
        "{:?}",
        cfg[h].taint.labels
    );

    // Go: the iterable is `range_clause.right`; an index iterable
    // classifies on its base call.
    let (cfg, _) = go_cfg(
        b"package main\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tfor _, v := range r.URL.Query()[\"c\"] {\n\t\tuse(v)\n\t}\n}\n",
    );
    let h = header_nodes(&cfg)[0];
    assert!(
        cfg[h]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Source(_))),
        "{:?}",
        cfg[h].taint.labels
    );
    let info = &cfg[h];
    assert!(
        info.taint.defines.as_deref() == Some("v")
            || info.taint.extra_defines.contains(&"v".into())
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn cpp_short_circuit_condition_clause_decomposes_into_operands() {
    // C++ wraps the `while` condition in a `condition_clause`; its `&&` must
    // split into operand nodes like C's parenthesised condition, so the
    // operand's output-argument source keeps its argument groups.
    let src = b"bool P::x() {\n struct archive_entry *entry;\n while (!QThread::currentThread()->isInterruptionRequested() && (archive_read_next_header(m_r.data(), &entry) == ARCHIVE_OK)) {\n  use(entry);\n }\n return true;\n}\n";
    let ts_lang = Language::from(tree_sitter_cpp::LANGUAGE);
    let (g, _entry) = parse_and_build(src, "cpp", ts_lang);
    let operand = g
        .node_indices()
        .find(|&i| {
            g[i].kind == StmtKind::If
                && g[i]
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Source(_)))
        })
        .expect("the reading operand is a branch node of its own");
    assert_eq!(g[operand].call.arg_uses.len(), 2);
    assert!(g[operand].call.arg_uses[1].iter().any(|u| u == "entry"));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn cpp_condition_clause_with_initializer_is_not_decomposed() {
    let src = b"void f(int a) {\n if (int n = g(); n > 0 && a > 0) {\n  h(n);\n }\n}\n";
    let ts_lang = Language::from(tree_sitter_cpp::LANGUAGE);
    let (g, _entry) = parse_and_build(src, "cpp", ts_lang);
    let branches = g
        .node_indices()
        .filter(|&i| g[i].kind == StmtKind::If)
        .count();
    assert_eq!(branches, 1);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn cpp_short_circuit_operands_name_their_call() {
    // A split C++ condition keeps what the whole condition header had: the
    // operand that is a bare call, a negated call or a comparison of a call
    // is named after the call and carries its argument groups, so the reader
    // fills its output argument.
    for (src, callee, out) in [
        (
            &b"int f() {\n std::string line;\n if (std::getline(std::cin, line) && !line.empty()) {\n  return 1;\n }\n return 0;\n}\n"[..],
            "std::getline",
            "line",
        ),
        (
            &b"int f(FILE *in, bool off) {\n char cmd[64];\n if (off || !fgets(cmd, sizeof cmd, in)) {\n  return 0;\n }\n return 1;\n}\n"[..],
            "fgets",
            "cmd",
        ),
        (
            &b"int f(FILE *in, bool on) {\n char cmd[64];\n if (fgets(cmd, sizeof cmd, in) != NULL && on) {\n  return 1;\n }\n return 0;\n}\n"[..],
            "fgets",
            "cmd",
        ),
    ] {
        let ts_lang = Language::from(tree_sitter_cpp::LANGUAGE);
        let (g, _entry) = parse_and_build(src, "cpp", ts_lang);
        let operand = g
            .node_indices()
            .find(|&i| g[i].kind == StmtKind::If && g[i].call.callee.as_deref() == Some(callee))
            .unwrap_or_else(|| panic!("an operand node named {callee}"));
        assert!(
            g[operand]
                .call
                .arg_uses
                .iter()
                .any(|group| group.iter().any(|u| u == out)),
            "{callee} operand keeps the argument groups"
        );
    }
}

#[test]
fn env_reads_are_operator_config_only_by_literal_operator_name() {
    use crate::labels::Cap;
    let op = Cap::OPERATOR_CONFIG;
    let all = Cap::all();
    // (source, language, grammar, [(statement prefix, expected caps)])
    type Case<'a> = (&'a [u8], &'a str, Language, Vec<(&'a str, Cap)>);
    let cases: Vec<Case> = vec![
        (
            b"int main(void){ FILE *a = fopen(getenv(\"PATH_TRANSLATED\"), \"r\"); FILE *b = fopen(getenv(\"HOME\"), \"r\"); char *c = getenv(\"TMPDIR\"); char *d = getenv(QS_VAR); char *e = getenv(\"SSH_ORIGINAL_COMMAND\"); return 0; }\n",
            "c",
            Language::from(tree_sitter_c::LANGUAGE),
            vec![
                ("FILE *a", all),
                ("FILE *b", op),
                ("char *c", op),
                ("char *d", all),
                ("char *e", all),
            ],
        ),
        (
            b"const char *var(const char *n) { return getenv(n); }\n",
            "c",
            Language::from(tree_sitter_c::LANGUAGE),
            vec![("return getenv(n)", all)],
        ),
        (
            b"package main\nfunc main() {\n a := os.Getenv(\"HOME\")\n b := os.Environ()\n c := os.Getenv(pkg.Name)\n d := os.Getenv(\"http_cookie\")\n}\n",
            "go",
            Language::from(tree_sitter_go::LANGUAGE),
            vec![("a :=", op), ("b :=", all), ("c :=", all), ("d :=", all)],
        ),
        (
            b"import os\ndef f():\n    a = os.environ\n    b = os.environ.get('B')\n    c = os.environ['QUERY_STRING']\n    d = os.getenv('D')\n    e = os.environ.copy()\n    g = os.environ.get(name)\n",
            "python",
            Language::from(tree_sitter_python::LANGUAGE),
            vec![
                ("a = ", all),
                ("b = ", op),
                ("c = ", all),
                ("d = ", op),
                ("e = ", all),
                ("g = ", all),
            ],
        ),
        (
            b"function f(){ const { QUERY_STRING } = process.env; const { HOME, PATH: p } = process.env; const a = process.env.HOME; const b = process.env['X']; const k = process.env[name]; const port = process.env.PORT?.trim(); const all = {...process.env}; const h = process.env.GITHUB_HEAD_REF; }\n",
            "javascript",
            Language::from(tree_sitter_javascript::LANGUAGE),
            vec![
                ("const { QUERY_STRING }", all),
                ("const { HOME", op),
                ("const a =", op),
                ("const b =", op),
                ("const k =", all),
                ("const port =", op),
                ("const all =", all),
                ("const h =", all),
            ],
        ),
        (
            b"class A { void f() { String a = System.getenv(\"HOME\"); java.util.Map env = System.getenv(); String b = System.getenv(\"PATH_INFO\"); String c = System.getenv(K).trim(); String d = System.getenv(\"X\").trim(); } }\n",
            "java",
            Language::from(tree_sitter_java::LANGUAGE),
            vec![
                ("String a", op),
                ("java.util.Map env", all),
                ("String b", all),
                ("String c", all),
                ("String d", op),
            ],
        ),
        (
            b"fn f() { let a = std::env::var(\"HOME\").unwrap(); let b = env::var(KEY).unwrap(); }\n",
            "rust",
            Language::from(tree_sitter_rust::LANGUAGE),
            vec![("let a", op), ("let b", all)],
        ),
        (
            b"<?php function f() { $a = $_ENV['HOME']; $b = $_ENV['QUERY_STRING']; }\n",
            "php",
            Language::from(tree_sitter_php::LANGUAGE_PHP),
            vec![("$a = ", op), ("$b = ", all)],
        ),
    ];
    for (src, lang, ts_lang, expect) in cases {
        let fc = parse_to_file_cfg(src, lang, ts_lang);
        for (stmt, caps) in expect {
            assert_eq!(env_source_caps(&fc, src, stmt), caps, "{lang}: `{stmt}`");
        }
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn cpp_very_long_short_circuit_condition_stays_whole() {
    // Past the split depth the condition stays one branch node, as before
    // C++ conditions were split, instead of recursing once per operand.
    let operands: Vec<String> = (0..200).map(|i| format!("v[{i}]")).collect();
    let src = format!(
        "void f(int *v, const char *cmd) {{\n if ({}) {{\n  system(cmd);\n }}\n}}\n",
        operands.join(" && ")
    );
    let ts_lang = Language::from(tree_sitter_cpp::LANGUAGE);
    let (g, _entry) = parse_and_build(src.as_bytes(), "cpp", ts_lang);
    let branches = g
        .node_indices()
        .filter(|&i| g[i].kind == StmtKind::If)
        .count();
    assert_eq!(branches, 1);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn ternary_call_arm_is_a_call_node() {
    let src = b"function h(req, flag) { const raw = req.query.h; const t = flag ? '-' : clean(raw); run(t); }";
    let fc = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let arm = fc
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .find(|n| n.call.callee.as_deref() == Some("clean"))
        .expect("the call arm is a Call node");
    assert_eq!(arm.kind, StmtKind::Call);
    assert_eq!(arm.taint.defines.as_deref(), Some("t"));
    assert_eq!(arm.call.arg_uses, vec![vec!["raw".to_string()]]);
}
