use super::*;

#[test]
fn js_subscript_read_lowers_to_index_get_call() {
    with_pointer_on(|| {
        // `arr[0]` as a sink call argument should be pre-emitted as a
        // synth `__index_get__` call before the consuming sink.
        let src = br#"function f(arr) {
            sink(arr[0]);
        }"#;
        let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
        let node = find_node_with_callee(&cfg, "__index_get__")
            .expect("__index_get__ node should be present");
        assert_eq!(node.call.receiver.as_deref(), Some("arr"));
        assert_eq!(node.call.arg_uses.len(), 1, "expect one arg group (index)");
        assert_eq!(node.call.arg_uses[0], vec!["0"]);
        assert!(
            node.taint
                .defines
                .as_deref()
                .is_some_and(|d| d.starts_with("__nyx_idxget_")),
            "synth defines should use the __nyx_idxget_ prefix"
        );
    });
}

#[test]
fn js_subscript_write_lowers_to_index_set_call() {
    with_pointer_on(|| {
        let src = br#"function f(arr, v) {
            arr[0] = v;
        }"#;
        let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
        let node = find_node_with_callee(&cfg, "__index_set__")
            .expect("__index_set__ node should be present");
        assert_eq!(node.call.receiver.as_deref(), Some("arr"));
        assert_eq!(
            node.call.arg_uses.len(),
            2,
            "expect arg_uses [[idx], [val]]"
        );
        assert_eq!(node.call.arg_uses[0], vec!["0"]);
        assert_eq!(node.call.arg_uses[1], vec!["v"]);
    });
}

#[test]
fn py_subscript_read_lowers_to_index_get_call() {
    with_pointer_on(|| {
        let src = br#"def f(arr):
    sink(arr[0])
"#;
        let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "python", ts_lang);
        let node = find_node_with_callee(&cfg, "__index_get__")
            .expect("python: __index_get__ node should be present");
        assert_eq!(node.call.receiver.as_deref(), Some("arr"));
    });
}

#[test]
fn py_subscript_write_lowers_to_index_set_call() {
    with_pointer_on(|| {
        let src = br#"def f(arr, v):
    arr[0] = v
"#;
        let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "python", ts_lang);
        let node = find_node_with_callee(&cfg, "__index_set__")
            .expect("python: __index_set__ node should be present");
        assert_eq!(node.call.receiver.as_deref(), Some("arr"));
        assert_eq!(node.call.arg_uses.len(), 2);
        assert_eq!(node.call.arg_uses[1], vec!["v"]);
    });
}

#[test]
fn go_selector_expression_call_sets_receiver() {
    // Regression for Phase 15 deferred GORM tuple-return case.
    // Go's `userDb.Raw(sql)` parses as `call_expression` whose `function`
    // field is a `selector_expression` (operand=userDb, field=Raw).
    // The CFG-side `Kind::CallFn` arm must extract `userDb` as the
    // receiver so type-qualified resolution can rewrite `userDb.Raw` →
    // `GormDb.Raw` once `userDb`'s SSA value is tagged via
    // `constructor_type(Lang::Go, "gorm.Open")`.  Pre-fix the arm only
    // recognised JS/TS `member_expression`, Python `attribute`, and Rust
    // `field_expression`; Go fell through to receiver=None.
    let src = br#"package main
func f(userDb int) {
    userDb.Raw("SELECT 1")
}
"#;
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "go", ts_lang);
    let node =
        find_node_with_callee(&cfg, "userDb.Raw").expect("go: userDb.Raw node should be present");
    assert_eq!(node.call.receiver.as_deref(), Some("userDb"));
}

#[test]
fn go_multi_target_assign_binds_first_ident_as_primary_define() {
    // `f, err = os.Open(p)` — a bare multi-target `=` assignment whose LHS is
    // Go's `expression_list` (not a recognised destructure pattern).  The
    // primary `defines` must be the FIRST target `f` (the acquired resource
    // handle), with the trailing `err` recorded as an `extra_define` — never
    // dropped and never made primary.  Before the fix `def_use`'s Assignment
    // arm used `idents.pop()` (the LAST ident) so `err` became the primary
    // define: the resource-lifecycle transfer then bound the file handle to
    // Go's trailing `error` return (never closeable) and every
    // `handle, err = open()` reported a false resource-leak on `err` while the
    // real handle went untracked.  Distilled from hugo
    // internal/js/esbuild/build.go:139 (`contentr, err = hugofs.Os.Open(...)`).
    let src = br#"package main
import "os"
func run(p string) error {
    var (
        f   *os.File
        err error
    )
    f, err = os.Open(p)
    _ = f
    return err
}
"#;
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "go", ts_lang);
    let node = find_node_with_callee(&cfg, "os.Open").expect("go: os.Open node should be present");
    assert_eq!(
        node.taint.defines.as_deref(),
        Some("f"),
        "resource handle `f` (first LHS target) must be the primary define, not the trailing `err`"
    );
    assert!(
        node.taint.extra_defines.contains(&"err".to_string()),
        "trailing `err` must be recorded as an extra define, not dropped: {:?}",
        node.taint.extra_defines
    );
}

#[test]
fn go_index_expr_read_lowers_to_index_get_call() {
    with_pointer_on(|| {
        let src = br#"package main
func f(arr []string) {
    sink(arr[0])
}
"#;
        let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "go", ts_lang);
        let node = find_node_with_callee(&cfg, "__index_get__")
            .expect("go: __index_get__ node should be present");
        assert_eq!(node.call.receiver.as_deref(), Some("arr"));
    });
}

#[test]
fn go_index_expr_write_lowers_to_index_set_call() {
    with_pointer_on(|| {
        let src = br#"package main
func f(m map[string]int, k string, v int) {
    m[k] = v
}
"#;
        let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "go", ts_lang);
        let node = find_node_with_callee(&cfg, "__index_set__")
            .expect("go: __index_set__ node should be present");
        assert_eq!(node.call.receiver.as_deref(), Some("m"));
        assert_eq!(node.call.arg_uses.len(), 2);
        assert_eq!(node.call.arg_uses[0], vec!["k"]);
        assert_eq!(node.call.arg_uses[1], vec!["v"]);
    });
}

#[test]
fn pointer_disabled_skips_subscript_synthesis() {
    // Strict-additive contract: when NYX_POINTER_ANALYSIS=0 the CFG
    // must contain zero __index_get__/__index_set__ nodes regardless
    // of the source shape.  This is the off-by-default invariant the
    // bit-identity gate relies on.
    with_pointer_env(Some("0"), || {
        let src = br#"function f(arr, v) {
            sink(arr[0]);
            arr[1] = v;
        }"#;
        let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
        let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
        assert_eq!(count_nodes_with_callee(&cfg, "__index_get__"), 0);
        assert_eq!(count_nodes_with_callee(&cfg, "__index_set__"), 0);
    });
}

//   Gap-filling: switch / for / do-while / nested loops / re-throw

/// JS `switch` should produce one synthetic dispatch `If` node per
/// case (default excluded when at the tail), plus True edges into
/// each case body. Verifies the discriminant cascade is wired.
#[test]
fn js_switch_cascade_has_one_if_per_case() {
    let src = br#"function f(x) {
        switch (x) {
            case 1: a(); break;
            case 2: b(); break;
            default: c();
        }
    }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    // Two non-default cases => 2 dispatch If nodes (the tail default
    // is wired via the previous header's False edge, not its own If).
    assert_eq!(
        if_nodes(&cfg).len(),
        2,
        "switch with 2 explicit cases + default should emit 2 dispatch If nodes"
    );

    // Each dispatch If must have at least one True and one False edge
    // (True → case body, False → next case / default).
    for i in if_nodes(&cfg) {
        let trues = cfg
            .edges(i)
            .filter(|e| matches!(e.weight(), EdgeKind::True))
            .count();
        let falses = cfg
            .edges(i)
            .filter(|e| matches!(e.weight(), EdgeKind::False))
            .count();
        assert!(
            trues >= 1,
            "case dispatch should have at least one True edge"
        );
        assert!(
            falses >= 1,
            "case dispatch should have at least one False edge"
        );
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn ptr_equality_c_shapes() {
    let c = || Language::from(tree_sitter_c::LANGUAGE);
    let case = |cond: &str| {
        let src = format!("void g(void) {{ if ({cond}) {{ h(); }} }}");
        ptr_equalities(src.as_bytes(), "c", c())
    };
    let eq = |l: &str, r: &str, t: bool| vec![(l.to_string(), r.to_string(), t)];
    assert_eq!(case("out == buf"), eq("out", "buf", true));
    assert_eq!(case("out != buf"), eq("out", "buf", false));
    assert_eq!(case("(out) != (buf)"), eq("out", "buf", false));
    assert_eq!(case("!(out == buf)"), eq("out", "buf", false));
    // A null test, a field, a literal or the same name twice is not a
    // comparison of two handles.
    assert!(case("out == NULL").is_empty());
    assert!(case("out == p->buf").is_empty());
    assert!(case("n == 1").is_empty());
    assert!(case("a == a").is_empty());
    assert!(case("a < b").is_empty());
    // Each operand of a short-circuit chain carries its own.
    let mut got = case("a != b && c == d");
    got.sort();
    assert_eq!(
        got,
        vec![
            ("a".to_string(), "b".to_string(), false),
            ("c".to_string(), "d".to_string(), true)
        ]
    );
    // Only C and C++.
    assert!(
        ptr_equalities(
            b"def g(a, b):\n    if a == b:\n        h()\n",
            "python",
            Language::from(tree_sitter_python::LANGUAGE)
        )
        .is_empty()
    );
}

#[test]
fn null_check_cpp_nullptr() {
    let src = b"int g() { FILE* fp = fopen(p, \"r\"); if (fp == nullptr) return -1; return 0; }";
    assert_eq!(
        one_null_check(src, "cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
        Some(("fp".into(), true))
    );
}

#[test]
fn null_check_short_circuit_operand() {
    // `if (f && g)` is decomposed into one If node per operand; each bare
    // operand carries its own null check.
    let src = b"void g(void) { if (f && g) { h(); } }";
    let mut got = null_checks(src, "c", Language::from(tree_sitter_c::LANGUAGE));
    got.sort();
    assert_eq!(got, vec![("f".into(), false), ("g".into(), false)]);
}

#[test]
fn null_check_python_shapes() {
    let py = || Language::from(tree_sitter_python::LANGUAGE);
    let case = |cond: &str| {
        let src = format!("def g(f):\n    if {cond}:\n        h()\n");
        one_null_check(src.as_bytes(), "python", py())
    };
    assert_eq!(case("not f"), Some(("f".into(), true)));
    assert_eq!(case("f is None"), Some(("f".into(), true)));
    assert_eq!(case("f is not None"), Some(("f".into(), false)));
    assert_eq!(case("f"), Some(("f".into(), false)));
    assert_eq!(case("f.closed"), None);
}

#[test]
fn null_check_php_js_java_go_shapes() {
    let php = b"<?php function g($p) { $fh = fopen($p, 'r'); if ($fh === false) { return null; } }";
    assert_eq!(
        one_null_check(php, "php", Language::from(tree_sitter_php::LANGUAGE_PHP)),
        Some(("fh".into(), true))
    );
    let php_not = b"<?php function g($p) { $fh = fopen($p, 'r'); if (!$fh) { return null; } }";
    assert_eq!(
        one_null_check(
            php_not,
            "php",
            Language::from(tree_sitter_php::LANGUAGE_PHP)
        ),
        Some(("fh".into(), true))
    );
    let js = b"function g(p) { const fd = open(p); if (fd === null) { return -1; } }";
    assert_eq!(
        one_null_check(
            js,
            "javascript",
            Language::from(tree_sitter_javascript::LANGUAGE)
        ),
        Some(("fd".into(), true))
    );
    let java = b"class A { void g() { if (s != null) { s.close(); } } }";
    assert_eq!(
        one_null_check(java, "java", Language::from(tree_sitter_java::LANGUAGE)),
        Some(("s".into(), false))
    );
    let go = b"package m\nfunc g() error { f, err := os.Open(p)\n if err != nil { return err }\n return f.Close() }";
    assert_eq!(
        one_null_check(go, "go", Language::from(tree_sitter_go::LANGUAGE)),
        Some(("err".into(), false))
    );
}

#[test]
fn return_escapes_go_shapes() {
    let go = |body: &str| {
        let src = format!("package m\nfunc g() {{ {body} }}");
        return_escapes(
            src.as_bytes(),
            "go",
            Language::from(tree_sitter_go::LANGUAGE),
        )
    };
    assert_eq!(go("return f, nil"), vec![(vec!["f".to_string()], vec![])]);
    assert_eq!(go("return &W{f: f}"), vec![(vec!["f".to_string()], vec![])]);
    assert_eq!(go("return W{f}"), vec![(vec!["f".to_string()], vec![])]);
    assert_eq!(
        go("return os.Open(p)"),
        vec![(vec![], vec!["os.Open".to_string()])]
    );
    // The handle is an argument of a plain call: it does not escape.
    assert_eq!(
        go("return io.ReadAll(f)"),
        vec![(vec![], vec!["io.ReadAll".to_string()])]
    );
    let (idents, _) = &go("return f.Name()")[0];
    assert!(
        idents.is_empty(),
        "method receiver does not escape: {idents:?}"
    );
}

#[test]
fn return_escapes_python_java_c_shapes() {
    let py = |body: &str| {
        let src = format!("def g(p):\n    {body}\n");
        return_escapes(
            src.as_bytes(),
            "python",
            Language::from(tree_sitter_python::LANGUAGE),
        )
    };
    assert_eq!(py("return f")[0].0, vec!["f".to_string()]);
    assert_eq!(py("return f, 1")[0].0, vec!["f".to_string()]);
    assert_eq!(py("return {'h': f}")[0].0, vec!["f".to_string()]);
    assert!(py("return f.read()")[0].0.is_empty());
    assert_eq!(py("return open(p)")[0].1, vec!["open".to_string()]);
    assert_eq!(py("return self.conn")[0].0, vec!["self.conn".to_string()]);

    let java = b"class A { Reader g(InputStream in) { return new BufferedReader(new InputStreamReader(in)); } }";
    let got = return_escapes(java, "java", Language::from(tree_sitter_java::LANGUAGE));
    assert_eq!(got.len(), 1);
    assert_eq!(
        got[0].0,
        vec!["in".to_string()],
        "a wrapped stream escapes with its wrapper"
    );
    assert!(got[0].1.iter().any(|c| c.contains("BufferedReader")));

    let c = b"char *g(void) { char *b = malloc(4); return (char *)b; }";
    let got = return_escapes(c, "c", Language::from(tree_sitter_c::LANGUAGE));
    assert_eq!(got[0].0, vec!["b".to_string()]);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn direct_jumps_enter_detached_c_and_cpp_labels() {
    let source = b"int f(int mode) { if (mode) goto end; return 1; end: record(); return 2; }";
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        let (cfg, entry) = parse_and_build(source, lang, grammar);
        let node_at = |text: &[u8]| {
            cfg.node_indices()
                .find(|&i| {
                    let (start, end) = cfg[i].ast.span;
                    &source[start..end] == text
                })
                .unwrap()
        };
        let jump = node_at(b"goto end;");
        let label = node_at(b"end");
        assert_eq!(cfg.neighbors(jump).collect::<Vec<_>>(), vec![label]);
        assert!(petgraph::algo::has_path_connecting(
            &cfg,
            entry,
            call_named(&cfg, "record"),
            None
        ));
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn a_nested_cpp_label_does_not_receive_outer_jumps() {
    let src = b"int f(int i) { auto g = [](){ here: note(); }; if (i) goto here; return 1; here: done(); return 2; }";
    let file = parse_to_file_cfg(src, "cpp", tree_sitter_cpp::LANGUAGE.into());
    let body = file
        .bodies
        .iter()
        .find(|b| {
            b.graph
                .node_indices()
                .any(|i| b.graph[i].call.callee.as_deref() == Some("done"))
        })
        .unwrap();
    assert!(petgraph::algo::has_path_connecting(
        &body.graph,
        body.entry,
        call_named(&body.graph, "done"),
        None
    ));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn c_direct_jumps_retain_the_complete_structured_graph_outside_the_acyclic_subset() {
    for source in [
        "void f(int n) { if(n) goto done; while(n) n--; return; done: finish(); }",
        "void f(int n) { for(int i=0;i<n;i++) { mark(); } if(n) goto done; return; done: finish(); }",
        "void f(int n) { if(n) goto done; switch(n) { case 1: mark(); } return; done: finish(); }",
        "void f(int n) { if(n) goto done;\n#if FEATURE\nmark();\n#endif\nreturn; done: finish(); }",
        "#if FEATURE\nvoid f(int n) { if(n) goto done; return; done: finish(); }\n#endif",
        "#define PASS(x) mark(x)\nvoid f(int n) { if(n) goto done; PASS(n); return; done: finish(); }",
        "#define if(x) while(x)\nvoid f(int n) { if(n) goto done; return; done: finish(); }",
    ] {
        for (lang, grammar) in [
            ("c", Language::from(tree_sitter_c::LANGUAGE)),
            ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
        ] {
            let (cfg, entry) = parse_and_build(source.as_bytes(), lang, grammar);
            let dest = call_named(&cfg, "finish");
            assert!(
                !petgraph::algo::has_path_connecting(&cfg, entry, dest, None),
                "{lang}: {source}"
            );
        }
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn local_c_macros_only_affect_later_uses_in_their_own_file() {
    let body = "void f(int n) { check(n); if(n) goto done; return; done: finish(); }";
    let definition = "#define check(x) mark(x)";
    for (source, expected) in [
        (format!("{body}\n{definition}\n"), true),
        (
            format!("void other(void) {{\n{definition}\n}}\n{body}"),
            false,
        ),
        (format!("#include <string.h>\n{body}"), true),
        (
            format!(
                "#include <assert.h>\n{}",
                body.replace("check(n)", "assert(0)")
            ),
            false,
        ),
        (
            format!(
                "#include <stddef.h>\n{}",
                body.replace("check(n)", "unreachable()")
            ),
            false,
        ),
        (format!("#include \"local.h\"\n{body}"), false),
        (format!("#include <package.h>\n{body}"), false),
        (format!("#include HEADER\n{body}"), false),
        (format!("%:define goto (void)\n{body}"), false),
        (format!("#define go\\\nto (void)\n{body}"), false),
        (format!("{body}\n#include \"later.h\""), true),
        (body.to_owned(), true),
    ] {
        let file = parse_to_file_cfg(source.as_bytes(), "c", tree_sitter_c::LANGUAGE.into());
        // A digraph directive can confuse the raw parser's function name.
        // Locate the observable marker in the graph, independently of its name.
        let (function, marker) = file
            .bodies
            .iter()
            .find_map(|body| {
                body.graph
                    .node_indices()
                    .find(|&i| body.graph[i].call.callee.as_deref() == Some("finish"))
                    .map(|i| (body, i))
            })
            .expect("function containing the marker");
        assert_eq!(
            petgraph::algo::has_path_connecting(&function.graph, function.entry, marker, None),
            expected,
            "{source}"
        );
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn entering_a_detached_block_preserves_other_direct_jump_targets() {
    let src =
        b"void f(int n) { if (n) goto first; goto last; first: visit(); return; last: finish(); }";
    let (cfg, entry) = parse_and_build(src, "c", tree_sitter_c::LANGUAGE.into());
    for call in ["visit", "finish"] {
        assert!(petgraph::algo::has_path_connecting(
            &cfg,
            entry,
            call_named(&cfg, call),
            None
        ));
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn mixed_direction_c_jumps_keep_structured_lowering() {
    let src =
        b"void f(int n) { early: if (n) goto late; if (n) goto early; return; late: finish(); }";
    let (cfg, entry) = parse_and_build(src, "c", tree_sitter_c::LANGUAGE.into());
    assert!(!petgraph::algo::has_path_connecting(
        &cfg,
        entry,
        call_named(&cfg, "finish"),
        None
    ));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn direct_jumps_do_not_detach_a_macro_target() {
    let src = b"#define DONE(x) do { if (x) goto a; } while (0)
void f(int x) { DONE(x); goto b; a: visit(); return; b: finish(); }";
    let (cfg, entry) = parse_and_build(src, "c", tree_sitter_c::LANGUAGE.into());
    assert!(petgraph::algo::has_path_connecting(
        &cfg,
        entry,
        call_named(&cfg, "visit"),
        None
    ));
}

#[test]
fn c_and_cpp_address_of_a_projection_preserves_possible_owner_aliases() {
    let src = b"void inspect(struct S *obj, int *arr, int i) { view(&obj->member, &arr[i], &obj, &*obj, &arr[0UL], &arr[1]); free(&obj->member); }";
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        let (cfg, _) = parse_and_build(src, lang, grammar);
        let view = call_named(&cfg, "view");
        assert_eq!(cfg[view].call.arg_projection_mask, 0b100000, "{lang}");
        assert_eq!(cfg[call_named(&cfg, "free")].call.arg_projection_mask, 0);
        assert_eq!(cfg[view].call.out_param_names, ["obj"]);
    }
}

#[test]
fn c_and_cpp_names_only_under_sizeof_are_unevaluated() {
    let src =
        b"void g(char *p, char *q, char *d) { memset(d, 0, sizeof(*p)); memcpy(d, q, sizeof *q); }";
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        let (cfg, _) = parse_and_build(src, lang, grammar);
        assert_eq!(
            cfg[call_named(&cfg, "memset")].call.unevaluated_names,
            ["p"],
            "{lang}"
        );
        assert!(
            cfg[call_named(&cfg, "memcpy")]
                .call
                .unevaluated_names
                .is_empty(),
            "{lang}"
        );
    }
}

#[test]
fn c_and_cpp_pointer_reads_list_derefs_hand_offs_and_returns() {
    let src = b"char *g(struct S *p, char *q, char *r, char *s, char *t, int i) { use(p->a, q[i], *r, &p->b, &q[1], s + 2, sizeof(*s)); load(&t); return s; }";
    // A name whose address the function takes anywhere has no reads.
    let taken = b"char *h(char *s) { use(*s); load(&s); return s; }";
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        let reads_of = |cfg: &Cfg, callee: &str| {
            cfg[call_named(cfg, callee)]
                .pointer_reads
                .as_deref()
                .cloned()
                .unwrap_or_default()
        };
        let returned = |cfg: &Cfg| {
            cfg.node_weights()
                .find(|n| n.kind == StmtKind::Return)
                .and_then(|n| n.pointer_reads.as_deref())
                .and_then(|r| r.returned.clone())
        };
        let (cfg, _) = parse_and_build(src, lang, grammar.clone());
        let reads = reads_of(&cfg, "use");
        assert_eq!(reads.deref, ["p", "q", "r"], "{lang}");
        let passed: Vec<(&str, bool)> = reads
            .passed
            .iter()
            .map(|(callee, name, whole)| {
                assert_eq!(callee, "use", "{lang}");
                (name.as_str(), *whole)
            })
            .collect();
        assert_eq!(passed, [("p", false), ("q", false), ("s", false)], "{lang}");
        assert!(reads.addressed.is_empty(), "{lang}");
        assert_eq!(reads_of(&cfg, "load").addressed, ["t"], "{lang}");
        assert_eq!(returned(&cfg).as_deref(), Some("s"), "{lang}");

        let (cfg, _) = parse_and_build(taken, lang, grammar);
        assert!(reads_of(&cfg, "use").deref.is_empty(), "{lang}");
        assert_eq!(returned(&cfg), None, "{lang}");
    }
}

#[test]
fn c_and_cpp_pointer_reads_cover_stores_and_operands_but_not_shadowed_or_captured_names() {
    let deref_names = |cfg: &Cfg| {
        let mut names: Vec<String> = cfg
            .node_weights()
            .filter_map(|n| n.pointer_reads.as_deref())
            .flat_map(|r| r.deref.iter().cloned())
            .collect();
        names.sort();
        names.dedup();
        names
    };
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        // A store through `buf[i]` and a short-circuit operand read through
        // `it->id` both count.
        let src = b"void f(char *buf, struct item *it, int i, int ok) { buf[i] = 1; if (ok && it->id) i++; }";
        let (cfg, _) = with_pointer_on(|| parse_and_build(src, lang, grammar.clone()));
        assert_eq!(deref_names(&cfg), ["buf", "it"], "{lang}");

        // `p` names the parameter and, inside the loop, a local: the two
        // are told apart by scope only, which the analysis keys away.
        let src = b"int g(struct item *p, struct item *q) { for (;;) { struct item *p = 0; q->id = p->id; } return p->id; }";
        let (cfg, _) = parse_and_build(src, lang, grammar);
        assert_eq!(deref_names(&cfg), ["q"], "{lang}");
    }

    // A C++ lambda capturing `p` by reference, explicitly or by default,
    // can store into it whenever it runs.
    let grammar = Language::from(tree_sitter_cpp::LANGUAGE);
    for src in [
        &b"int h(T *p, T *q) { auto f = [&p]() { p = 0; }; f(); return p->x + q->x; }"[..],
        &b"int h(T *p, T *q) { auto f = [&]() { p = 0; }; f(); return p->x + q->x; }"[..],
    ] {
        let (cfg, _) = parse_and_build(src, "cpp", grammar.clone());
        assert_eq!(deref_names(&cfg), ["q"]);
    }
    // A copy capture leaves the caller's `p` alone.
    let src = b"int h(T *p, T *q) { auto f = [p]() { return p->x; }; return f() + p->x + q->x; }";
    let (cfg, _) = parse_and_build(src, "cpp", grammar);
    assert_eq!(deref_names(&cfg), ["p", "q"]);
}
