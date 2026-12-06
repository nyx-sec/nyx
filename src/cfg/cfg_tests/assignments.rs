use super::*;

#[test]
fn c_variadic_sibling_call_preserves_argument_positions() {
    let src = b"int report(char *left, char *right, char *next) {
        int status = inspect(left, right) || fallback(next, 0, 1);
        return status;
    }";
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        let (graph, _) = parse_and_build(src, lang, grammar);
        let call = graph
            .node_weights()
            .find(|n| n.call.callee.as_deref() == Some("inspect"))
            .unwrap();
        assert_eq!(call.call.arg_uses, [vec!["left"], vec!["right"]]);
    }
}

#[test]
fn c_function_extracts_param_names() {
    let src = b"void handle_command(int cmd, char *arg) { }";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "c", ts_lang);
    let params: Vec<_> = file_cfg
        .summaries
        .values()
        .flat_map(|s| s.param_names.iter().cloned())
        .collect();
    assert!(
        params.contains(&"cmd".to_string()),
        "expected 'cmd' in params, got: {:?}",
        params
    );
    assert!(
        params.contains(&"arg".to_string()),
        "expected 'arg' in params, got: {:?}",
        params
    );
}

#[test]
fn c_pointer_returning_functions_keep_param_names() {
    let src = b"static FILE *open_pipe(char *cmd, int mode) { return 0; }\n\
char **table(char *key) { return 0; }\n\
void *(*pick(int sel))(void) { return 0; }\n";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "c", ts_lang);
    let by_name = |n: &str| {
        file_cfg
            .summaries
            .iter()
            .find(|(k, _)| k.name == n)
            .map(|(_, s)| s.param_names.clone())
    };
    assert_eq!(
        by_name("open_pipe"),
        Some(vec!["cmd".into(), "mode".into()])
    );
    assert_eq!(by_name("table"), Some(vec!["key".into()]));
    assert_eq!(by_name("pick"), Some(vec!["sel".into()]));
}

#[test]
fn c_condition_assignment_defines_target() {
    let src = b"void f(void) {\n\
    char *e;\n\
    int c;\n\
    if ((e = getenv(\"X\")) == NULL) return;\n\
    while ((c = getc(stdin)) != EOF) { }\n\
    if (!(e = getenv(\"Y\"))) return;\n\
    if ((c += 1) > 2) return;\n\
}\n";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let (g, _entry) = parse_and_build(src, "c", ts_lang);
    let defs: Vec<(StmtKind, Option<String>)> = g
        .node_indices()
        .filter(|&i| matches!(g[i].kind, StmtKind::If | StmtKind::Loop))
        .map(|i| (g[i].kind, g[i].taint.defines.clone()))
        .collect();
    assert_eq!(
        defs,
        vec![
            (StmtKind::If, Some("e".to_string())),
            (StmtKind::Loop, Some("c".to_string())),
            (StmtKind::If, Some("e".to_string())),
            (StmtKind::If, None),
        ],
        "plain assignments in a condition define their target; compound ones do not"
    );
}

#[test]
fn c_preproc_group_bodies_are_lowered() {
    let src = b"#ifndef X\nvoid f(void) { char *e = getenv(\"A\"); system(e); }\n#endif\n";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "c", ts_lang);
    assert!(
        file_cfg.summaries.keys().any(|k| k.name == "f"),
        "a function inside #ifndef must be summarised"
    );
}

#[test]
fn cpp_function_extracts_param_names() {
    let src = b"void process(int x, std::string name) { }";
    let ts_lang = Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "cpp", ts_lang);
    let params: Vec<_> = file_cfg
        .summaries
        .values()
        .flat_map(|s| s.param_names.iter().cloned())
        .collect();
    assert!(
        params.contains(&"x".to_string()),
        "expected 'x' in params, got: {:?}",
        params
    );
    assert!(
        params.contains(&"name".to_string()),
        "expected 'name' in params, got: {:?}",
        params
    );
}

#[test]
fn numeric_length_access_detected_on_js_property_read() {
    // `var count = items.length`, property access on a member expression
    // should mark the CFG node as a numeric-length access so the
    // type-fact analysis infers TypeKind::Int for `count`.
    let src = br#"function f(items) {
            var count = items.length;
            return count;
        }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let node = find_node_defining(&cfg, "count").expect("defines count");
    assert!(
        node.is_numeric_length_access,
        "Expected is_numeric_length_access=true for `count = items.length`"
    );
}

#[test]
fn numeric_length_access_detected_on_js_zero_arg_method_call() {
    // `var n = str.length()`, zero-arg method call form (uncommon in JS
    // but present in other languages).  Detector should unwrap a
    // zero-arg call around a member expression.
    let src = br#"function f(list) {
            var n = list.size();
            return n;
        }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let node = find_node_defining(&cfg, "n").expect("defines n");
    assert!(
        node.is_numeric_length_access,
        "Expected is_numeric_length_access=true for `n = list.size()`"
    );
}

#[test]
fn numeric_length_access_ignores_unrelated_properties() {
    // `var v = arr.foo`, arbitrary property reads must not be flagged.
    let src = br#"function f(arr) {
            var v = arr.foo;
            return v;
        }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let node = find_node_defining(&cfg, "v").expect("defines v");
    assert!(
        !node.is_numeric_length_access,
        "is_numeric_length_access must stay false for unrelated property `arr.foo`"
    );
}

#[test]
fn numeric_length_access_ignores_method_calls_with_args() {
    // `var r = s.indexOf('x')`, the detector must reject any call with
    // positional arguments because those aren't pure length reads.
    let src = br#"function f(s) {
            var r = s.indexOf('x');
            return r;
        }"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let node = find_node_defining(&cfg, "r").expect("defines r");
    assert!(
        !node.is_numeric_length_access,
        "is_numeric_length_access must stay false for arg-bearing calls"
    );
}

/// `qs = User.objects` at module/function level lowers as a Python
/// `expression_statement` wrapping an `assignment`.  The CFG-level
/// `member_field` detector must unwrap the wrapper and pick up
/// `Some("objects")` from the inner RHS so the type-fact pass can tag
/// the bound value as `DjangoQuerySet`.
#[test]
fn python_member_field_assignment_detected_for_bare_objects() {
    let src = b"def view(req):\n    qs = User.objects\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "python", ts_lang);
    let detected: Vec<Option<String>> = cfg
        .node_indices()
        .filter_map(|n| {
            let info = &cfg[n];
            if info.taint.defines.as_deref() == Some("qs") {
                Some(info.member_field.clone())
            } else {
                None
            }
        })
        .collect();
    assert!(
        detected.iter().any(|m| m.as_deref() == Some("objects")),
        "expected at least one `qs = ...` CFG node with member_field=Some(\"objects\"); got {:?}",
        detected
    );
}

/// Negative shape: `qs = User.something_else` must NOT set
/// `member_field == Some("objects")`.  Guards against the unwrap
/// accidentally picking up the wrong field name.
#[test]
fn python_member_field_assignment_non_objects_does_not_match() {
    let src = b"def view(req):\n    qs = User.profile\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "python", ts_lang);
    let detected: Vec<Option<String>> = cfg
        .node_indices()
        .filter_map(|n| {
            let info = &cfg[n];
            if info.taint.defines.as_deref() == Some("qs") {
                Some(info.member_field.clone())
            } else {
                None
            }
        })
        .collect();
    assert!(
        detected.iter().any(|m| m.as_deref() == Some("profile")),
        "expected `qs = User.profile` to detect member_field=Some(\"profile\"); got {:?}",
        detected
    );
    assert!(
        detected.iter().all(|m| m.as_deref() != Some("objects")),
        "must not falsely tag non-`objects` field; got {:?}",
        detected
    );
}

/// `collect_array_pattern_bindings_indexed` walks JS/TS `array_pattern`
/// children in source order and records `(name, position)` for each
/// simple-identifier binding. Skip slots (commas with no binding
/// between) advance the position counter without emitting a binding,
/// so `const [, b]` produces `[("b", 1)]` and `const [a, ,]` produces
/// `[("a", 0)]`. Complex sub-patterns (`assignment_pattern`,
/// `rest_pattern`, nested `array_pattern`) cause the helper to return
/// an empty vec so the lowering rewrite falls back to scalar union.
#[test]
fn array_pattern_indexed_bindings_recognise_skip_slots() {
    use crate::cfg::helpers::collect_array_pattern_bindings_indexed;
    fn first_array_pattern<'t>(n: tree_sitter::Node<'t>) -> Option<tree_sitter::Node<'t>> {
        if n.kind() == "array_pattern" {
            return Some(n);
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            if let Some(found) = first_array_pattern(child) {
                return Some(found);
            }
        }
        None
    }
    fn parse_first(src: &[u8]) -> (tree_sitter::Tree, Vec<u8>) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&Language::from(tree_sitter_javascript::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        (tree, src.to_vec())
    }
    fn run_case(src: &[u8]) -> Vec<(String, usize)> {
        let (tree, bytes) = parse_first(src);
        let pat = first_array_pattern(tree.root_node()).expect("array_pattern in fixture");
        collect_array_pattern_bindings_indexed(pat, &bytes)
            .into_iter()
            .collect()
    }
    assert_eq!(
        run_case(b"const [a, b] = x;"),
        vec![("a".into(), 0), ("b".into(), 1)],
    );
    assert_eq!(run_case(b"const [, b] = x;"), vec![("b".into(), 1)]);
    assert_eq!(run_case(b"const [a, ,] = x;"), vec![("a".into(), 0)]);
    assert_eq!(
        run_case(b"const [a, , c] = x;"),
        vec![("a".into(), 0), ("c".into(), 2)],
    );
    // Rest patterns bail to empty so callers fall back to scalar union.
    assert!(run_case(b"const [a, ...rest] = x;").is_empty());
    // Default value patterns also bail.
    assert!(run_case(b"const [a = 1, b] = x;").is_empty());
    // Nested array patterns bail.
    assert!(run_case(b"const [[a, b], c] = x;").is_empty());
}

/// Rust `tuple_pattern` shares the helper. The `_` wildcard
/// (`_pattern` node) advances the position counter without binding,
/// mirroring JS skip-slot semantics. Other complex sub-patterns
/// (tuple-struct, parenthesized) bail to empty.
#[test]
fn tuple_pattern_indexed_bindings_recognise_rust_wildcards() {
    use crate::cfg::helpers::collect_array_pattern_bindings_indexed;
    fn first_tuple_pattern<'t>(n: tree_sitter::Node<'t>) -> Option<tree_sitter::Node<'t>> {
        if n.kind() == "tuple_pattern" {
            return Some(n);
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            if let Some(found) = first_tuple_pattern(child) {
                return Some(found);
            }
        }
        None
    }
    fn parse_first_rust(src: &[u8]) -> (tree_sitter::Tree, Vec<u8>) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        (tree, src.to_vec())
    }
    fn run_case(src: &[u8]) -> Vec<(String, usize)> {
        let (tree, bytes) = parse_first_rust(src);
        let pat = first_tuple_pattern(tree.root_node()).expect("tuple_pattern in fixture");
        collect_array_pattern_bindings_indexed(pat, &bytes)
            .into_iter()
            .collect()
    }
    assert_eq!(
        run_case(b"fn f() { let (a, b) = (1, 2); }"),
        vec![("a".into(), 0), ("b".into(), 1)],
    );
    assert_eq!(
        run_case(b"fn f() { let (_, b) = (1, 2); }"),
        vec![("b".into(), 1)],
    );
    assert_eq!(
        run_case(b"fn f() { let (a, _) = (1, 2); }"),
        vec![("a".into(), 0)],
    );
    assert_eq!(
        run_case(b"fn f() { let (a, _, c) = (1, 2, 3); }"),
        vec![("a".into(), 0), ("c".into(), 2)],
    );
}

/// Python `pattern_list` (bare `a, b = ...`) and `tuple_pattern`
/// (parenthesised `(a, b) = ...`) share the helper.  Python's `_` is
/// a normal identifier binding (not a wildcard), so every identifier
/// child emits a `(name, position)` entry — `_` lands at its source
/// position alongside any other names.  `list_splat_pattern`
/// (`a, *rest`) bails to empty so callers fall back to scalar union.
#[test]
fn pattern_list_indexed_bindings_recognise_python_destructure() {
    use crate::cfg::helpers::collect_array_pattern_bindings_indexed;
    fn first_pattern<'t>(
        n: tree_sitter::Node<'t>,
        kinds: &[&str],
    ) -> Option<tree_sitter::Node<'t>> {
        if kinds.contains(&n.kind()) {
            return Some(n);
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            if let Some(found) = first_pattern(child, kinds) {
                return Some(found);
            }
        }
        None
    }
    fn parse_first_python(src: &[u8]) -> (tree_sitter::Tree, Vec<u8>) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        (tree, src.to_vec())
    }
    fn run_case(src: &[u8], kinds: &[&str]) -> Vec<(String, usize)> {
        let (tree, bytes) = parse_first_python(src);
        let pat = first_pattern(tree.root_node(), kinds)
            .unwrap_or_else(|| panic!("no {kinds:?} in fixture"));
        collect_array_pattern_bindings_indexed(pat, &bytes)
            .into_iter()
            .collect()
    }
    // Bare comma-list `a, b = ...` is `pattern_list`.
    assert_eq!(
        run_case(b"a, b = (1, 2)\n", &["pattern_list"]),
        vec![("a".into(), 0), ("b".into(), 1)],
    );
    // Three-binding bare comma list.
    assert_eq!(
        run_case(b"a, b, c = (1, 2, 3)\n", &["pattern_list"]),
        vec![("a".into(), 0), ("b".into(), 1), ("c".into(), 2)],
    );
    // Underscore is a regular identifier binding in Python.
    assert_eq!(
        run_case(b"_, b = (1, 2)\n", &["pattern_list"]),
        vec![("_".into(), 0), ("b".into(), 1)],
    );
    assert_eq!(
        run_case(b"a, _ = (1, 2)\n", &["pattern_list"]),
        vec![("a".into(), 0), ("_".into(), 1)],
    );
    // Parenthesised destructure surfaces as `tuple_pattern`.
    assert_eq!(
        run_case(b"(a, b) = (1, 2)\n", &["tuple_pattern"]),
        vec![("a".into(), 0), ("b".into(), 1)],
    );
    // Splat / rest bindings bail because positional mapping breaks.
    assert!(run_case(b"a, *rest = (1, 2, 3)\n", &["pattern_list"]).is_empty());
    // Nested destructure bails — recogniser doesn't recurse into
    // sub-patterns to preserve flat-binding-only semantics.
    assert!(run_case(b"(a, b), c = ((1, 2), 3)\n", &["pattern_list"]).is_empty());
}

/// Ruby `left_assignment_list` is the LHS node tree-sitter-ruby produces
/// for `a, b = ...`.  The helper walks comma-separated identifier
/// children in source order, emitting `(name, position)` for each.
/// Ruby `_` is a normal identifier (matches Python convention).
/// `rest_assignment` (`*rest`) and `destructured_left_assignment`
/// (parenthesised nested destructure) hit the bail branch so callers
/// fall back to scalar union for those advanced shapes.
#[test]
fn left_assignment_list_indexed_bindings_recognise_ruby_destructure() {
    use crate::cfg::helpers::collect_array_pattern_bindings_indexed;
    fn first_left_assignment_list<'t>(n: tree_sitter::Node<'t>) -> Option<tree_sitter::Node<'t>> {
        if n.kind() == "left_assignment_list" {
            return Some(n);
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            if let Some(found) = first_left_assignment_list(child) {
                return Some(found);
            }
        }
        None
    }
    fn parse_first_ruby(src: &[u8]) -> (tree_sitter::Tree, Vec<u8>) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&Language::from(tree_sitter_ruby::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        (tree, src.to_vec())
    }
    fn run_case(src: &[u8]) -> Vec<(String, usize)> {
        let (tree, bytes) = parse_first_ruby(src);
        let pat =
            first_left_assignment_list(tree.root_node()).expect("left_assignment_list in fixture");
        collect_array_pattern_bindings_indexed(pat, &bytes)
            .into_iter()
            .collect()
    }
    assert_eq!(
        run_case(b"a, b = [x, y]\n"),
        vec![("a".into(), 0), ("b".into(), 1)],
    );
    assert_eq!(
        run_case(b"a, b, c = [x, y, z]\n"),
        vec![("a".into(), 0), ("b".into(), 1), ("c".into(), 2)],
    );
    // Underscore is a regular identifier binding in Ruby (idiomatic
    // "unused" marker, but still resolvable in scope).
    assert_eq!(
        run_case(b"_, b = [x, y]\n"),
        vec![("_".into(), 0), ("b".into(), 1)],
    );
    assert_eq!(
        run_case(b"a, _ = [x, y]\n"),
        vec![("a".into(), 0), ("_".into(), 1)],
    );
    // Call return value, helper walks LHS regardless of RHS shape.
    assert_eq!(
        run_case(b"a, b = func()\n"),
        vec![("a".into(), 0), ("b".into(), 1)],
    );
    // Splat tail bails because rest_assignment is a complex sub-pattern.
    assert!(run_case(b"a, *rest = [x, y, z]\n").is_empty());
    // Parenthesised nested destructure bails because
    // destructured_left_assignment isn't in the simple-identifier
    // whitelist.
    assert!(run_case(b"(a, b) = [x, y]\n").is_empty());
}

/// Helper for `src/ssa/lower.rs` bare-array destructure rewrite.
/// Walks the RHS of a destructure assignment and emits one slot per
/// source-order element. Each slot is `Ident(name)`, `Literal`, or
/// `Complex(inner_uses)`. Bails (empty) on shapes that shift index
/// alignment (spread / list splat).
#[test]
fn rhs_array_literal_elements_recognise_per_language_shapes() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::RhsArraySlot;
    use crate::cfg::helpers::collect_rhs_array_literal_elements;

    fn parse(lang_label: &str, src: &[u8]) -> (tree_sitter::Tree, Vec<u8>) {
        let mut parser = tree_sitter::Parser::new();
        let lang = match lang_label {
            "javascript" => Language::from(tree_sitter_javascript::LANGUAGE),
            "typescript" => Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            "python" => Language::from(tree_sitter_python::LANGUAGE),
            "ruby" => Language::from(tree_sitter_ruby::LANGUAGE),
            "rust" => Language::from(tree_sitter_rust::LANGUAGE),
            other => panic!("unsupported lang: {}", other),
        };
        parser.set_language(&lang).unwrap();
        let tree = parser.parse(src, None).unwrap();
        (tree, src.to_vec())
    }

    fn find_first<'t>(n: tree_sitter::Node<'t>, kinds: &[&str]) -> Option<tree_sitter::Node<'t>> {
        if kinds.iter().any(|k| *k == n.kind()) {
            return Some(n);
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            if let Some(found) = find_first(child, kinds) {
                return Some(found);
            }
        }
        None
    }

    fn run(lang: &str, src: &[u8], rhs_kinds: &[&str]) -> Vec<RhsArraySlot> {
        let (tree, bytes) = parse(lang, src);
        let rhs = find_first(tree.root_node(), rhs_kinds).expect("rhs in fixture");
        collect_rhs_array_literal_elements(rhs, lang, &bytes, None)
            .into_iter()
            .collect()
    }

    fn ident(name: &str) -> RhsArraySlot {
        RhsArraySlot::Ident(name.to_string())
    }
    fn complex(uses: &[&str]) -> RhsArraySlot {
        RhsArraySlot::Complex {
            uses: uses.iter().map(|s| s.to_string()).collect(),
            source_cap: crate::labels::Cap::empty(),
        }
    }
    fn complex_source(uses: &[&str]) -> RhsArraySlot {
        RhsArraySlot::Complex {
            uses: uses.iter().map(|s| s.to_string()).collect(),
            source_cap: crate::labels::Cap::all(),
        }
    }

    // JS/TS `array` literal: two bare idents.
    assert_eq!(
        run("javascript", b"const _ = [safe, tainted];\n", &["array"]),
        vec![ident("safe"), ident("tainted")],
    );
    // JS/TS `array` mixed ident + string literal.
    assert_eq!(
        run("javascript", b"const _ = [tainted, \"ok\"];\n", &["array"]),
        vec![ident("tainted"), RhsArraySlot::Literal],
    );
    // JS/TS now classifies a call as `Complex` carrying inner idents
    // rather than bailing. `collect_idents_with_paths` lifts both paths
    // and bare idents, so a member access surfaces as the dotted path
    // (e.g. `req.query.x`) followed by its component idents.
    assert_eq!(
        run("javascript", b"const _ = [fn(x), 'lit'];\n", &["array"]),
        vec![complex(&["fn", "x"]), RhsArraySlot::Literal],
    );
    // JS/TS member access becomes Complex; dotted path + component idents.
    // Per-slot Source classification fires when the slot's subtree carries
    // a member-expression that strip-and-retry-classifies as Source
    // (`req.query.x` → strip `.x` → `req.query` matches the JS Source rule).
    assert_eq!(
        run(
            "javascript",
            b"const _ = [req.query.x, 'lit'];\n",
            &["array"],
        ),
        vec![
            complex_source(&["req.query.x", "req", "query", "x"]),
            RhsArraySlot::Literal,
        ],
    );
    #[cfg(feature = "dynamic")]
    // Sibling-precision: a Source-classified Complex slot ALONGSIDE a
    // Complex slot whose subtree does NOT classify as Source. Pre-session
    // 0047 every Complex slot was conservatively re-emitted as Source by
    // the outer-node fallback in `src/ssa/lower.rs`; with per-slot
    // classification the safe sibling stays empty so the SSA lowering can
    // emit `Assign(safe)` instead.
    assert_eq!(
        run(
            "javascript",
            b"const _ = [process.env.X, helper(local)];\n",
            &["array"],
        ),
        vec![
            complex_source(&["process.env.X", "process", "env", "X"]),
            complex(&["helper", "local"]),
        ],
    );

    #[cfg(not(feature = "dynamic"))]
    // Sibling-precision: a Source-classified Complex slot ALONGSIDE a
    // Complex slot whose subtree does NOT classify as Source. Pre-session
    // 0047 every Complex slot was conservatively re-emitted as Source by
    // the outer-node fallback in `src/ssa/lower.rs`; with per-slot
    // classification the safe sibling stays empty so the SSA lowering can
    // emit `Assign(safe)` instead.
    assert_eq!(
        run(
            "javascript",
            b"const _ = [req.query.X, helper(local)];\n",
            &["array"],
        ),
        vec![
            complex_source(&["req.query.X", "req", "query", "X"]),
            complex(&["helper", "local"]),
        ],
    );

    // JS/TS spread bails entirely (index alignment shifts).
    assert!(run("javascript", b"const _ = [...arr, b];\n", &["array"]).is_empty());
    // JS/TS binary expression becomes Complex with the inner ident.
    assert_eq!(
        run(
            "javascript",
            b"const _ = ['log-' + x, 'lit'];\n",
            &["array"],
        ),
        vec![complex(&["x"]), RhsArraySlot::Literal],
    );

    // Python `list` shape.
    assert_eq!(
        run("python", b"a = [safe, tainted]\n", &["list"]),
        vec![ident("safe"), ident("tainted")],
    );
    // Python `expression_list` (bare commas RHS in `a, b = x, y`).
    assert_eq!(
        run("python", b"a, b = safe, tainted\n", &["expression_list"]),
        vec![ident("safe"), ident("tainted")],
    );
    // Python `tuple` (parenthesised).
    assert_eq!(
        run("python", b"x = (safe, 42)\n", &["tuple"]),
        vec![ident("safe"), RhsArraySlot::Literal],
    );
    // Python list-splat bails.
    assert!(run("python", b"x = [*a, b]\n", &["list"]).is_empty());

    // Ruby `array`.
    assert_eq!(
        run("ruby", b"a, b = [safe, tainted]\n", &["array"]),
        vec![ident("safe"), ident("tainted")],
    );
    // Ruby `array` with literal + ident.
    assert_eq!(
        run("ruby", b"a, b = [tainted, \"safe\"]\n", &["array"]),
        vec![ident("tainted"), RhsArraySlot::Literal],
    );

    // Rust `tuple_expression`.
    assert_eq!(
        run(
            "rust",
            b"fn f(safe: &str, tainted: &str) { let _ = (safe, tainted); }\n",
            &["tuple_expression"]
        ),
        vec![ident("safe"), ident("tainted")],
    );

    // Non-array-shape node returns empty (defensive guard).
    assert!(run("javascript", b"const x = tainted;\n", &["identifier"]).is_empty());
}

#[test]
fn compound_assign_reads_target_javascript() {
    assert_compound_reads_target(
        b"function f(y) { let x = 'a'; x += y; return x; }",
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_typescript() {
    assert_compound_reads_target(
        b"function f(y: string) { let x = 'a'; x ??= y; return x; }",
        "typescript",
        Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
    );
}

#[test]
fn compound_assign_reads_target_python() {
    assert_compound_reads_target(
        b"def f(y):\n    x = 'a'\n    x += y\n    return x\n",
        "python",
        Language::from(tree_sitter_python::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_php() {
    assert_compound_reads_target(
        b"<?php function f($y) { $x = 'a'; $x .= $y; return $x; }",
        "php",
        Language::from(tree_sitter_php::LANGUAGE_PHP),
    );
}

#[test]
fn compound_assign_reads_target_rust() {
    assert_compound_reads_target(
        b"fn f(y: &str) -> String { let mut x = String::new(); x += y; x }",
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_java() {
    assert_compound_reads_target(
        b"class A { String f(String y) { String x = \"a\"; x += y; return x; } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_go() {
    assert_compound_reads_target(
        b"package main\nfunc f(y string) string {\n\tx := \"a\"\n\tx += y\n\treturn x\n}\n",
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_c() {
    assert_compound_reads_target(
        b"int f(int y) { int x = 1; x += y; return x; }",
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_cpp() {
    assert_compound_reads_target(
        b"int f(int y) { int x = 1; x <<= y; return x; }",
        "cpp",
        Language::from(tree_sitter_cpp::LANGUAGE),
    );
}

#[test]
fn compound_assign_reads_target_ruby() {
    assert_compound_reads_target(
        b"def f(y)\n  x = 'a'\n  x ||= y\n  x\nend\n",
        "ruby",
        Language::from(tree_sitter_ruby::LANGUAGE),
    );
}

/// A plain `x = y` must not start reading its own target.
#[test]
fn plain_assign_does_not_read_target() {
    let nodes = rmw_all_nodes(
        b"package main\nfunc f(y string) string {\n\tx := \"a\"\n\tx = y\n\treturn x\n}\n",
        "go",
        Language::from(tree_sitter_go::LANGUAGE),
    );
    let n = nodes
        .iter()
        .find(|n| n.taint.defines.as_deref() == Some("x") && n.taint.uses == ["y"])
        .expect("`x = y` should define x from y alone");
    assert!(!n.rmw_assign);
}

/// `n += 1` keeps its literal operand as an Add, so SSA lowering builds
/// `n' = n + 1` instead of a stale copy or the constant `1`.
#[test]
fn compound_assign_literal_operand_is_bin_op() {
    let nodes = rmw_all_nodes(
        b"class A { void f(int n) { n += 1; g(n); } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
    );
    let n = rmw_def_node(&nodes, "n");
    assert_eq!(n.taint.uses, vec!["n".to_string()]);
    assert_eq!(n.bin_op, Some(BinOp::Add));
    assert_eq!(n.bin_op_const, Some(1));
    assert!(n.taint.const_text.is_none());
}

/// The operator comes from the compound token, not from a binary
/// expression inside the right-hand side.
#[test]
fn compound_assign_bin_op_ignores_rhs_operator() {
    let nodes = rmw_all_nodes(
        b"class A { String f(String s, int a, int b) { s += a - b; return s; } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
    );
    assert_eq!(rmw_def_node(&nodes, "s").bin_op, Some(BinOp::Add));
}

/// Python `*=` / `%=` / `/=` work on strings and paths, so they must not
/// type the result as an integer.
#[test]
fn compound_assign_python_overloaded_ops_have_no_bin_op() {
    for op in ["*=", "%=", "/=", "|="] {
        let src = format!("def f(s, y):\n    s {op} y\n    return s\n");
        let nodes = rmw_all_nodes(
            src.as_bytes(),
            "python",
            Language::from(tree_sitter_python::LANGUAGE),
        );
        assert_eq!(rmw_def_node(&nodes, "s").bin_op, None, "python `{op}`");
    }
}

/// A member target reads its own dotted path only, never the receiver:
/// `el.innerHTML += "<b>"` does not read `el` as a value.
#[test]
fn compound_assign_member_target_reads_path_only() {
    let nodes = rmw_all_nodes(
        b"function f(el) { el.innerHTML += '<b>x</b>'; }",
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let n = rmw_def_node(&nodes, "el.innerHTML");
    assert_eq!(n.taint.uses, vec!["el.innerHTML".to_string()]);
}

/// `q += fmt(x)` splits into the call (which neither reads nor defines
/// `q`) and an unlabelled combine node `q = q + <call>` fed by the call.
#[test]
fn compound_assign_call_rhs_splits_off_combine_node() {
    let src = b"function f(x) { let q = 'a'; q += fmt(x); return q; }";
    let fc = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let body = &fc.bodies[1];
    let g = &body.graph;
    let call = g
        .node_indices()
        .find(|&i| g[i].call.callee.as_deref() == Some("fmt"))
        .expect("call node for fmt");
    assert!(g[call].taint.defines.is_none());
    assert!(!g[call].taint.uses.iter().any(|u| u == "q"));
    let succs: Vec<_> = g.neighbors(call).collect();
    assert_eq!(
        succs.len(),
        1,
        "call should flow only into the combine node"
    );
    let combine = &g[succs[0]];
    assert!(combine.rmw_assign && combine.rmw_rhs_from_pred);
    assert_eq!(combine.taint.defines.as_deref(), Some("q"));
    assert_eq!(combine.taint.uses, vec!["q".to_string()]);
    assert!(combine.taint.labels.is_empty());
    assert_eq!(combine.bin_op, Some(BinOp::Add));
}

/// `conn ||= Conn.new(..)` stays a single node that defines the target, so
/// the memoised-acquire idiom keeps its type and resource tracking.
#[test]
fn logical_assign_call_rhs_is_not_split() {
    let nodes = rmw_all_nodes(
        b"def f(dsn)\n  conn ||= PG::Connection.new(dsn)\n  conn\nend\n",
        "ruby",
        Language::from(tree_sitter_ruby::LANGUAGE),
    );
    let n = rmw_def_node(&nodes, "conn");
    assert_eq!(n.kind, StmtKind::Call);
    assert!(!n.rmw_rhs_from_pred);
}

/// Java `x += c ? a : b` must not take the ternary diamond, which rebinds
/// the target as a plain overwrite.
#[test]
fn compound_assign_ternary_rhs_keeps_target() {
    let nodes = rmw_all_nodes(
        b"class A { String f(String x, boolean c, String a, String b) { x += c ? a : b; return x; } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
    );
    let n = rmw_def_node(&nodes, "x");
    assert_eq!(n.taint.uses.first().map(String::as_str), Some("x"));
    assert!(n.taint.uses.iter().any(|u| u == "a"));
    assert!(n.taint.uses.iter().any(|u| u == "b"));
}

/// `counts[k] += 1` updates an existing slot; it is not a
/// prototype-pollution write even with an attacker-chosen key.
#[test]
fn compound_subscript_write_is_not_prototype_pollution_sink() {
    let nodes = rmw_all_nodes(
        b"function f(req) { const counts = {}; counts[req.query.k] += 1; }",
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert!(
        !nodes.iter().any(|n| n
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::PROTOTYPE_POLLUTION)))),
        "compound subscript store must not carry a PROTOTYPE_POLLUTION sink"
    );
}

#[test]
fn update_expr_defines_operand_javascript() {
    assert_update_defines_operand(
        b"function f() { let i = 0; i++; return i; }",
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
        "i",
        BinOp::Add,
    );
}

#[test]
fn update_expr_defines_operand_typescript() {
    assert_update_defines_operand(
        b"function f(): number { let i = 0; --i; return i; }",
        "typescript",
        Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
        "i",
        BinOp::Sub,
    );
}

#[test]
fn update_expr_defines_operand_java() {
    assert_update_defines_operand(
        b"class A { int f() { int i = 0; i++; return i; } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
        "i",
        BinOp::Add,
    );
}

#[test]
fn update_expr_defines_operand_c() {
    assert_update_defines_operand(
        b"char *f(char *p) { ++p; return p; }",
        "c",
        Language::from(tree_sitter_c::LANGUAGE),
        "p",
        BinOp::Add,
    );
}

#[test]
fn update_expr_defines_operand_cpp() {
    assert_update_defines_operand(
        b"int f() { int n = 3; n--; return n; }",
        "cpp",
        Language::from(tree_sitter_cpp::LANGUAGE),
        "n",
        BinOp::Sub,
    );
}

#[test]
fn update_expr_defines_operand_php() {
    assert_update_defines_operand(
        b"<?php function f() { $i = 0; $i++; return $i; }",
        "php",
        Language::from(tree_sitter_php::LANGUAGE_PHP),
        "i",
        BinOp::Add,
    );
}

#[test]
fn update_expr_defines_operand_go() {
    for (stmt, op) in [("i++", BinOp::Add), ("i--", BinOp::Sub)] {
        let src = format!("package main\nfunc f() int {{\n\ti := 0\n\t{stmt}\n\treturn i\n}}\n");
        assert_update_defines_operand(
            src.as_bytes(),
            "go",
            Language::from(tree_sitter_go::LANGUAGE),
            "i",
            op,
        );
    }
}

/// The `for` update clause is a real definition, so the loop header gets a
/// phi joining the initial value and the incremented one.
#[test]
fn for_update_clause_defines_counter() {
    let nodes = rmw_all_nodes(
        b"function f(xs) { for (let i = 0; i < xs.length; i++) { g(xs[i]); } }",
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let n = rmw_def_node(&nodes, "i");
    assert_eq!(n.bin_op, Some(BinOp::Add));
}

#[test]
fn koa_ctx_throw_dead_ends_the_call() {
    let ts = Language::from(tree_sitter_javascript::LANGUAGE);
    let src = b"async function h(ctx) {\n  const c = ctx.query.c;\n  if (!A.includes(c)) { ctx.throw(400, 'bad'); }\n  run(c);\n}\n";
    assert_eq!(
        call_fallthrough_count(src, "javascript", ts, "ctx.throw"),
        0
    );
}

#[test]
fn conditional_expression_assignments_lower_to_a_diamond() {
    let py = b"def h(s):\n    sort = s if s in SORTABLE else 'name'\n    run(sort)\n";
    let conds = if_condition_texts(py, "python", Language::from(tree_sitter_python::LANGUAGE));
    assert!(
        conds.iter().any(|c| c == "s in SORTABLE"),
        "python: {conds:?}"
    );

    let rb = b"def h\n  sort = SORTABLE.include?(params[:sort]) ? params[:sort] : 'created_at'\n  run(sort)\nend\n";
    let conds = if_condition_texts(rb, "ruby", Language::from(tree_sitter_ruby::LANGUAGE));
    assert!(
        conds.iter().any(|c| c.starts_with("SORTABLE.include?")),
        "ruby: {conds:?}"
    );

    let php = b"<?php\nfunction h($a) {\n  $sort = in_array($_GET['s'], $a, true) ? $_GET['s'] : 'name';\n  run($sort);\n}\n";
    let conds = if_condition_texts(php, "php", Language::from(tree_sitter_php::LANGUAGE_PHP));
    assert!(
        conds.iter().any(|c| c.starts_with("in_array(")),
        "php: {conds:?}"
    );

    // PHP `a ?: b` has no separate consequence and stays a plain assignment.
    let short = b"<?php\nfunction h() {\n  $sort = $_GET['s'] ?: 'name';\n  run($sort);\n}\n";
    let conds = if_condition_texts(short, "php", Language::from(tree_sitter_php::LANGUAGE_PHP));
    assert!(conds.is_empty(), "php short ternary: {conds:?}");
    let fc = parse_to_file_cfg(short, "php", Language::from(tree_sitter_php::LANGUAGE_PHP));
    let defines_sort = fc
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .any(|n| n.taint.defines.as_deref() == Some("sort"));
    assert!(defines_sort, "php short ternary assignment was dropped");
}

#[test]
fn js_object_assign_pollutes_only_a_prototype_target() {
    let src = b"function h(body) {\n\
                  Object.assign({}, body);\n\
                  Object.assign(Session.prototype, body);\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let assigns = js_call_nodes(&file_cfg, "Object.assign");
    assert_eq!(assigns.len(), 2);
    assert!(!has_sink(assigns[0], Cap::PROTOTYPE_POLLUTION));
    assert!(has_sink(assigns[1], Cap::PROTOTYPE_POLLUTION));
}

/// Go request formals are classified by declared type: `req *http.Request`
/// reads are sources under any binding name, an inner closure formal of an
/// unrelated type shadows the outer one, and the alias stack is empty again
/// once the CFG is built.
#[test]
fn go_request_typed_formal_classifies_as_source() {
    fn source_callees(cfg: &Cfg) -> Vec<String> {
        cfg.node_indices()
            .filter(|&n| {
                cfg[n]
                    .taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Source(_)))
            })
            .filter_map(|n| cfg[n].call.callee.clone())
            .collect()
    }
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);

    let src = b"package main\nfunc h(w http.ResponseWriter, req *http.Request) {\n\tx := req.Header.Get(\"a\")\n\t_ = x\n}\n";
    let (cfg, _) = parse_and_build(src, "go", ts_lang.clone());
    assert!(
        source_callees(&cfg).iter().any(|c| c == "req.Header.Get"),
        "req.Header.Get on a *http.Request formal must be a Source; got {:?}",
        source_callees(&cfg)
    );

    let src = b"package main\nfunc h(c *gin.Context) {\n\tx := c.ShouldBindJSON(&in)\n\t_ = x\n}\n";
    let (cfg, _) = parse_and_build(src, "go", ts_lang.clone());
    assert!(
        source_callees(&cfg).iter().any(|c| c == "c.ShouldBindJSON"),
        "gin binder on a *gin.Context formal must be a Source; got {:?}",
        source_callees(&cfg)
    );

    let src = b"package main\nfunc h(w http.ResponseWriter, req *http.Request) {\n\tf := func(req *Spec) {\n\t\tx := req.Header.Get(\"a\")\n\t\t_ = x\n\t}\n\t_ = f\n}\n";
    let file_cfg = parse_to_file_cfg(src, "go", ts_lang);
    let inner_sources: Vec<String> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| source_callees(&b.graph))
        .collect();
    assert!(
        inner_sources.is_empty(),
        "the closure's own `req *Spec` formal shadows the request; got {inner_sources:?}"
    );
    assert!(
        crate::labels::classify("go", "req.Header.Get", None).is_none(),
        "receiver aliases must not outlive build_cfg"
    );
}

#[test]
fn null_check_c_shapes() {
    let c = || Language::from(tree_sitter_c::LANGUAGE);
    let case = |cond: &str| {
        let src = format!("void g(void) {{ if ({cond}) {{ h(); }} }}");
        one_null_check(src.as_bytes(), "c", c())
    };
    assert_eq!(case("f"), Some(("f".into(), false)));
    assert_eq!(case("!f"), Some(("f".into(), true)));
    assert_eq!(case("!(f)"), Some(("f".into(), true)));
    assert_eq!(case("f == NULL"), Some(("f".into(), true)));
    assert_eq!(case("NULL == f"), Some(("f".into(), true)));
    assert_eq!(case("f != NULL"), Some(("f".into(), false)));
    assert_eq!(case("NULL != f"), Some(("f".into(), false)));
    assert_eq!(case("!(f == NULL)"), Some(("f".into(), false)));
    assert_eq!(case("fd < 0"), Some(("fd".into(), true)));
    assert_eq!(case("fd == -1"), Some(("fd".into(), true)));
    assert_eq!(case("fd >= 0"), Some(("fd".into(), false)));
    assert_eq!(case("0 > fd"), Some(("fd".into(), true)));
    // Not a failure test: descriptor 0 is valid, and these are not
    // single-variable null tests at all.
    assert_eq!(case("fd == 0"), None);
    assert_eq!(case("f == g"), None);
    assert_eq!(case("x == 1"), None);
    assert_eq!(case("f->ok"), None);
    assert_eq!(case("valid(f)"), None);
}

#[test]
fn escaping_store_c_deref_global_and_static() {
    let c = || Language::from(tree_sitter_c::LANGUAGE);
    let src = b"static char *g;\n\
        int out_param(char **out) { char *b = malloc(4); *out = b; return 0; }\n\
        void global(void) { g = malloc(4); }\n\
        void keep(void) { static char *s; s = malloc(4); }\n\
        void late_local(void) { char *p; p = malloc(4); }\n";
    assert_eq!(
        escaping_defines(src, "c", c()),
        vec!["g".to_string(), "out".to_string(), "s".to_string()],
        "`p` is a plain local and must stay tracked"
    );
}

#[test]
fn escaping_store_java_unqualified_field_only() {
    let src = b"class A {\n  java.io.InputStream in;\n\
        void field(String p) throws Exception { in = new java.io.FileInputStream(p); }\n\
        void local(String p) throws Exception { java.io.InputStream s; s = new java.io.FileInputStream(p); }\n}\n";
    assert_eq!(
        escaping_defines(src, "java", Language::from(tree_sitter_java::LANGUAGE)),
        vec!["in".to_string()]
    );
}

#[test]
fn escaping_store_go_package_var() {
    let src = b"package m\nvar logFile *os.File\nfunc init() {\n\tvar err error\n\tlogFile, err = os.Create(\"x\")\n\t_ = err\n}\nfunc local() {\n\tf, err := os.Create(\"y\")\n\t_, _ = f, err\n}\n";
    assert_eq!(
        escaping_defines(src, "go", Language::from(tree_sitter_go::LANGUAGE)),
        vec!["logFile".to_string()]
    );
}

#[test]
fn ctor_owned_args_java_wrappers() {
    let src = b"class A { void m(java.io.InputStream in) throws Exception {\n\
        java.io.BufferedReader br = new java.io.BufferedReader(new java.io.InputStreamReader(in));\n\
        Object o = new Object();\n} }\n";
    let owned: Vec<Vec<String>> =
        all_nodes(src, "java", Language::from(tree_sitter_java::LANGUAGE))
            .into_iter()
            .map(|n| n.call.ctor_owned_args)
            .filter(|a| !a.is_empty())
            .collect();
    assert_eq!(owned, vec![vec!["in".to_string()]]);
}

#[test]
fn cpp_smart_pointer_declarations() {
    let cpp = || Language::from(tree_sitter_cpp::LANGUAGE);
    let src = b"struct Foo { int x; };\n\
        void a() { std::unique_ptr<Foo> p(new Foo()); }\n\
        void b(Foo *raw) { std::unique_ptr<Foo> q(raw); }\n\
        void c() { Foo *plain = new Foo(); }\n";
    let nodes = all_nodes(src, "cpp", cpp());
    let news: Vec<bool> = nodes
        .iter()
        .filter(|n| n.call.callee.as_deref() == Some("new"))
        .map(|n| n.managed_resource)
        .collect();
    assert_eq!(
        news,
        vec![true, false],
        "only the smart-pointer `new` is managed"
    );
    assert!(
        nodes
            .iter()
            .any(|n| n.call.ctor_owned_args == vec!["raw".to_string()]),
        "`std::unique_ptr<Foo> q(raw)` adopts raw"
    );
}

#[test]
fn java_php_member_lhs_defines_whole_path() {
    let java = defines_of(
        b"class A { String cmd; void f(A o, String x) { o.cmd = x; this.cmd = x; } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
    );
    assert_eq!(
        java,
        vec![
            (Some("o.cmd".to_string()), vec![]),
            (Some("cmd".to_string()), vec![])
        ],
        "Java `this.f` keeps the bare field name, and `cmd` is not an extra define"
    );

    let php = defines_of(
        b"<?php class A { function f($p) { $this->fh = fopen($p, 'r'); } }",
        "php",
        Language::from(tree_sitter_php::LANGUAGE_PHP),
    );
    assert_eq!(php, vec![(Some("this.fh".to_string()), vec![])]);

    let java_arr = defines_of(
        b"class A { void f(String[] arr, int i, String v) { arr[i] = v; } }",
        "java",
        Language::from(tree_sitter_java::LANGUAGE),
    );
    assert_eq!(
        java_arr,
        vec![(Some("arr".to_string()), vec![])],
        "the index is read, not assigned"
    );
}

#[test]
fn rust_dyn_let_annotation_makes_toml_decode_a_sink() {
    assert!(rust_has_deserialize_sink(
        b"fn f(s: &str) { let v: Box<dyn P> = toml::from_str(s).unwrap(); }"
    ));
    assert!(rust_has_deserialize_sink(
        b"fn f(s: &str) -> R { let v: Box<dyn P> = ron::from_str(s).map_err(e)?; Ok(()) }"
    ));
    assert!(!rust_has_deserialize_sink(
        b"fn f(s: &str) { let v: Config = toml::from_str(s).unwrap(); }"
    ));
    assert!(!rust_has_deserialize_sink(
        b"fn f(s: &str) { let v: Box<Config> = toml::from_str(s).unwrap(); }"
    ));
    assert!(!rust_has_deserialize_sink(
        b"fn f(s: &str) { let v: Result<Config, Box<dyn Error>> = toml::from_str(s); }"
    ));
    assert!(rust_has_deserialize_sink(
        b"fn f(s: &str) { let v: Result<Box<dyn P>, E> = toml::from_str(s); }"
    ));
    assert!(
        !rust_has_deserialize_sink(
            b"fn f(s: &str) { let (a, b): (Box<dyn P>, X) = (build(), toml::from_str(s)?); }"
        ),
        "a dyn annotation that is not the decode target must not label it"
    );
}

#[test]
fn go_membership_lookup_accepts_constant_index_key() {
    let src = b"package p\n\
        func f(parts []string, m map[string]bool) {\n\
          _, ok := m[parts[0]]\n\
          _, ok2 := m[parts[i]]\n\
        }";
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "go", ts_lang);
    let lookups: Vec<_> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter_map(|n| n.membership_lookup.as_ref())
        .collect();
    assert_eq!(lookups.len(), 1);
    assert_eq!(lookups[0].key, "parts[0]");
    assert_eq!(lookups[0].base, "m");
}

#[test]
fn go_map_stores_record_key_identifiers() {
    let src = b"package p\n\
        func f(cols []string) {\n\
          m := map[string]bool{}\n\
          n := map[string]bool{k: true, \"lit\": true}\n\
          for _, c := range cols { m[c] = true }\n\
          m[\"fixed\"] = true\n\
        }";
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "go", ts_lang);
    let stores: Vec<_> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .flat_map(|n| n.map_stores.iter())
        .map(|s| (s.base.as_str(), s.key_idents.join(",")))
        .collect();
    assert!(stores.contains(&("m", "c".to_string())), "{stores:?}");
    assert!(stores.contains(&("n", "k".to_string())), "{stores:?}");
    assert!(stores.contains(&("m", String::new())), "{stores:?}");
}

#[test]
fn go_address_prefilter_sees_unary_address_of_names_only() {
    use crate::cfg::go_body_takes_address_of_name as f;
    assert!(f(b"func f() { p := 1; g(&p) }"));
    assert!(f(b"func f() *T { var t T; return &t }"));
    assert!(f(b"func f() { x := &s.field }"));
    assert!(f(b"func f() { y = &(z) }"));
    assert!(!f(b"func f() { if a && b { g() } }"));
    assert!(!f(b"func f() { x := a & b; y &= 3; z := a &^ b }"));
    assert!(!f(b"func f() *T { return &T{A: 1} }"));
    assert!(!f(b"func f() { m := &pkg.Config{} }"));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn php_call_records_named_constant_arguments() {
    let src = br#"<?php
$host = parse_url($url, PHP_URL_HOST);
$user = parse_url($url, \PHP_URL_USER);
$other = parse_url($url, Ns\PHP_URL_HOST);
$plain = parse_url($url);
$named = parse_url(url: $url, component: PHP_URL_HOST);
$off = curl_setopt($ch, CURLOPT_FOLLOWLOCATION, FALSE);
$zero = curl_setopt($ch, CURLOPT_FOLLOWLOCATION, 0);
$on = curl_setopt($ch, CURLOPT_FOLLOWLOCATION, $follow);
"#;
    let ts_lang = Language::from(tree_sitter_php::LANGUAGE_PHP);
    let (cfg, _) = parse_and_build(src, "php", ts_lang);
    let consts = |var: &str| {
        cfg.node_indices()
            .map(|i| &cfg[i])
            .find(|n| n.taint.defines.as_deref() == Some(var))
            .map(|n| n.call.arg_const_names.clone())
            .unwrap_or_else(|| panic!("no node defines {var}"))
    };
    assert_eq!(consts("host"), vec![None, Some("PHP_URL_HOST".to_string())]);
    assert_eq!(consts("user"), vec![None, Some("PHP_URL_USER".to_string())]);
    assert!(consts("other").is_empty());
    assert!(consts("plain").is_empty());
    assert!(consts("named").is_empty());
    let opt = || Some("CURLOPT_FOLLOWLOCATION".to_string());
    assert_eq!(consts("off"), vec![None, opt(), Some("false".to_string())]);
    assert_eq!(consts("zero"), vec![None, opt(), Some("0".to_string())]);
    assert_eq!(consts("on"), vec![None, opt(), None]);
}

#[test]
fn module_record_fields_require_direct_non_escaping_accesses() {
    let language = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let source = |extra: &str| {
        format!(
            "import type {{ Request }} from 'express';
             const record = {{ note: 'a', title: 'b' }};
             function save(req: Request) {{ record.note = req.body.note; }}
             function read() {{ return record.note + record.title; }}
             {extra}"
        )
    };
    let direct = source("");
    let cfg = parse_to_file_cfg(direct.as_bytes(), "typescript", language.clone());
    assert_eq!(
        cfg.isolated_module_record_fields["record"],
        ["record.note", "record.title"]
    );
    for extra in [
        "export { record };",
        "function use() { const alias = record; return alias.note; }",
        "function send() { observe(record.note); }",
        "function replace() { const record = { note: 'x' }; record.note = 'y'; }",
        "function readShadow() { class record { static note = 'fixed'; } return '' + record.note; }",
        "function use(key: string) { return record[key]; }",
        "function erase() { delete (record.note); }",
        "function replace(next: { note: string }) { ({ note: record.note } = next); }",
        "record.note = 'another';",
        "function evaluate(code: string) { eval(code); }",
    ] {
        let code = source(extra);
        let cfg = parse_to_file_cfg(code.as_bytes(), "typescript", language.clone());
        assert!(
            cfg.isolated_module_record_fields.is_empty(),
            "unexpected record isolation for {extra}"
        );
    }
}

#[test]
fn rust_if_value_arm_tails_define_the_binding() {
    // `let x = if c { a } else { "lit" };`: each arm tail defines `x`, the
    // condition stays on the If node, and the literal tail keeps its text.
    // A labeled block arm can also yield a `break 'label v` value, so `z`
    // keeps the plain branch lowering and no arm defines it.
    let src = br#"
        fn f(c: bool, a: String) {
            let x = if c { a.clone() } else { "lit".to_string() };
            let y = if c { "-la" } else { return; };
            let z = if c { "-a" } else { 'b: { if a.is_empty() { break 'b "-b"; } "-c" } };
            use_it(x, y, z);
        }"#;
    let (cfg, _) = parse_and_build(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));
    let defining = |var: &str| -> Vec<&NodeInfo> {
        cfg.node_weights()
            .filter(|n| n.taint.defines.as_deref() == Some(var))
            .collect()
    };
    let x_defs = defining("x");
    assert_eq!(x_defs.len(), 2, "one definition per arm, got {x_defs:?}");
    assert!(
        x_defs
            .iter()
            .all(|n| n.value_arm && !n.taint.uses.iter().any(|u| u == "c"))
    );
    let y_defs = defining("y");
    assert_eq!(y_defs.len(), 1, "the returning arm defines nothing");
    assert_eq!(y_defs[0].taint.const_text.as_deref(), Some("\"-la\""));
    assert!(defining("z").is_empty(), "a labeled block arm is not split");
}

/// A literal-initialised C array is a buffer later calls may fill, so its
/// initialiser is not a constant value.  A `const` array and a pointer to a
/// literal keep it.
#[test]
fn c_array_literal_initialiser_is_not_constant() {
    let const_text_of = |src: &str, lang: &str, ts_lang: Language, var: &str| {
        rmw_all_nodes(src.as_bytes(), lang, ts_lang)
            .into_iter()
            .find(|n| n.taint.defines.as_deref() == Some(var))
            .unwrap_or_else(|| panic!("no definition of {var} in {src}"))
            .taint
            .const_text
    };
    let c = || Language::from(tree_sitter_c::LANGUAGE);
    let cpp = || Language::from(tree_sitter_cpp::LANGUAGE);
    assert_eq!(
        const_text_of("void f(void) { char buf[64] = \"\"; }", "c", c(), "buf"),
        None
    );
    assert_eq!(
        const_text_of(
            "void f() { char buf[64] = \"data/\"; }",
            "cpp",
            cpp(),
            "buf"
        ),
        None
    );
    assert_eq!(
        const_text_of("void f(void) { const char p[] = \"/etc\"; }", "c", c(), "p").as_deref(),
        Some("\"/etc\"")
    );
    assert_eq!(
        const_text_of("void f(void) { char *p = \"/etc\"; }", "c", c(), "p").as_deref(),
        Some("\"/etc\"")
    );
}

/// A file-scope array keeps its literal until a call in the file writes it
/// through a modelled output argument.
#[test]
fn c_file_scope_array_literal_dropped_when_written() {
    let top_const_text = |src: &str, var: &str| {
        let fc = parse_to_file_cfg(src.as_bytes(), "c", Language::from(tree_sitter_c::LANGUAGE));
        let top = fc
            .bodies
            .iter()
            .find(|b| b.meta.kind == BodyKind::TopLevel)
            .expect("top-level body");
        top.graph
            .node_weights()
            .find(|n| n.taint.defines.as_deref() == Some(var))
            .unwrap_or_else(|| panic!("no file-scope definition of {var} in {src}"))
            .taint
            .const_text
            .clone()
    };
    assert_eq!(
        top_const_text(
            "static char cmd[] = \"ls\";\nint main(void) { return system(cmd); }",
            "cmd"
        )
        .as_deref(),
        Some("\"ls\"")
    );
    assert_eq!(
        top_const_text(
            "static char cmd[64] = \"ls \";\nvoid add(const char *a) { strcat(cmd, a); }",
            "cmd"
        ),
        None
    );
    assert_eq!(
        top_const_text(
            "static char name[64] = \"\";\nvoid f(void) { if (fgets(name, 64, stdin)) {} }",
            "name"
        ),
        None
    );
}

#[test]
fn object_keys_do_not_read_same_named_variables() {
    let src = b"const record = {port: 3, nested: {value: item.path}, short, [selector]: other};";
    for lang in [
        tree_sitter_javascript::LANGUAGE.into(),
        tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
    ] {
        let tree = parse_tree(src, lang);
        let object = tree
            .root_node()
            .named_child(0)
            .unwrap()
            .named_child(0)
            .unwrap()
            .child_by_field_name("value")
            .unwrap();
        let mut idents = Vec::new();
        helpers::collect_idents(object, src, &mut idents);
        assert_eq!(idents, ["item", "path", "short", "selector", "other"]);
        let mut with_paths = Vec::new();
        let mut paths = Vec::new();
        helpers::collect_idents_with_paths(object, src, &mut with_paths, &mut paths);
        assert_eq!(with_paths, idents);
        assert_eq!(paths, ["item.path"]);
    }
}

#[test]
fn php_concatenation_keeps_only_string_operands() {
    for (expression, reads_input) in [
        ("($value ? 'visible' : 'hidden')", false),
        ("($value ? $value : 'hidden')", true),
        ("($value ? 'visible' : $value)", true),
        ("($value ?: 'hidden')", true),
        ("($value ? 'on' : 'off') . $value", true),
        ("($value ? 'on' : 'off') . $copy", true),
        ("$options['shade'] . ($value ? 'on' : 'off')", true),
        ("($value ? 'on' : 'off') . label()", true),
        ("Palette::label('key') . ($value ? 'on' : 'off')", true),
        (r#"($value ? "visible" : "hidden")"#, false),
        (r#"($value ? "tone {$palette['shade']}" : "hidden")"#, true),
        ("$value . ($value ? 'on' : 'off')", true),
        (r#"($value ? "note $value" : 'hidden')"#, true),
        ("($flag ? 'visible' $value : 'hidden')", true),
        ("(($flag ? 'visible' : 'hidden') $value)", true),
    ] {
        let code = format!(
            "<?php\nfunction line($value) {{ $text = '[' . {expression} . ']'; echo $text; }}"
        );
        let nodes = rmw_all_nodes(
            code.as_bytes(),
            "php",
            Language::from(tree_sitter_php::LANGUAGE_PHP),
        );
        let assignment = nodes
            .iter()
            .find(|node| node.taint.defines.as_deref() == Some("text"))
            .unwrap();
        assert_eq!(
            assignment.taint.uses.iter().any(|s| s == "value"),
            reads_input,
            "{expression}"
        );
    }
}
