use super::*;

/// `Ok(Reader { meta: <tainted>, tasks: File::open(const) })` collapses the
/// whole aggregate into one CFG node whose `Sink(FILE_IO)` label is
/// contributed by the nested `File::open`.  The node's def-use set includes
/// the tainted sibling field `meta`, which is NOT the sink's argument.
/// `sink_reaching_uses` must capture the inner sink call's own identifiers
/// (`dir`) and exclude the sibling (`meta`) so the taint sink scan does not
/// spuriously report `meta` as reaching the `File::open` path argument
/// (meilisearch `crates/dump/src/reader/v{2..6}/mod.rs`).
#[test]
fn rust_inner_sink_in_aggregate_records_reaching_uses_excluding_sibling() {
    let src = br#"
fn open(dir: &std::path::Path) -> std::io::Result<Reader> {
    let meta_file = std::fs::read(dir.join("metadata.json")).unwrap();
    let meta = String::from_utf8(meta_file).unwrap();
    Ok(Reader { meta, tasks: File::open(dir.join("data.jsonl")).unwrap() })
}
"#;
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let node = cfg
        .node_indices()
        .find(|&n| {
            let info = &cfg[n];
            info.call.outer_callee.as_deref() == Some("Ok")
                && info.call.sink_reaching_uses.is_some()
        })
        .expect("expected an inner-sink override node (outer=Ok) with sink_reaching_uses");
    let reaching = cfg[node].call.sink_reaching_uses.as_ref().unwrap();
    assert!(
        reaching.iter().any(|u| u == "dir"),
        "inner File::open path ident `dir` must be recorded, got {reaching:?}"
    );
    assert!(
        !reaching.iter().any(|u| u == "meta"),
        "sibling struct field `meta` must NOT be recorded, got {reaching:?}"
    );
}

/// `format!("{x}")` uses x even though x is captured via the format
/// string's named-argument syntax rather than as a separate AST
/// argument.  Without this lift, taint stops at the macro boundary
/// for any caller whose format string reads a tainted variable by
/// name (matrix-rust-sdk CVE-2025-53549, log!() / println!() across
/// most Rust 1.58+ codebases).
#[test]
fn rust_format_macro_named_arg_lifted_into_uses() {
    let src = b"fn f() { let x = 1; let y = format!(\"v={x}\"); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let mut found = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("y") {
            assert!(
                info.taint.uses.iter().any(|u| u == "x"),
                "expected `x` in uses for `let y = format!(\"v={{x}}\")`; got {:?}",
                info.taint.uses
            );
            found = true;
        }
    }
    assert!(found, "no node found defining `y`");
}

#[test]
fn rust_format_macro_named_arg_with_format_spec() {
    let src = b"fn f() { let x = 1; let y = format!(\"{x:?}\"); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let mut found = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("y") {
            assert!(
                info.taint.uses.iter().any(|u| u == "x"),
                "expected `x` lifted past `{{x:?}}` format spec; got {:?}",
                info.taint.uses
            );
            found = true;
        }
    }
    assert!(found, "no node found defining `y`");
}

#[test]
fn rust_format_macro_escaped_braces_not_lifted() {
    // `{{` and `}}` are escapes for literal `{` / `}`, NOT named
    // argument captures.  No identifier should be lifted from the
    // sequence between them.
    let src = b"fn f() { let q = format!(\"{{x}}\"); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("q") {
            assert!(
                !info.taint.uses.iter().any(|u| u == "x"),
                "must not lift `x` from escaped `{{{{x}}}}`; got {:?}",
                info.taint.uses
            );
        }
    }
}

#[test]
fn rust_format_macro_positional_index_not_lifted() {
    // Positional placeholders like `{0}` reference args by position,
    // not by name.  Don't accidentally treat a digit as an identifier.
    let src = b"fn f() { let a = 1; let q = format!(\"{0}\", a); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("q") {
            assert!(
                !info.taint.uses.iter().any(|u| u == "0"),
                "must not lift digit-only positional placeholder; got {:?}",
                info.taint.uses
            );
            assert!(
                info.taint.uses.iter().any(|u| u == "a"),
                "expected `a` in uses (positional arg) for `format!(\"{{0}}\", a)`; got {:?}",
                info.taint.uses
            );
        }
    }
}

#[test]
fn rust_println_macro_named_arg_lifted() {
    let src = b"fn f() { let user = String::from(\"x\"); println!(\"hi {user}\"); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let mut found = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.call.callee.as_deref() == Some("println") {
            assert!(
                info.taint.uses.iter().any(|u| u == "user"),
                "expected `user` lifted into println! uses; got {:?}",
                info.taint.uses
            );
            found = true;
        }
    }
    assert!(found, "no println! macro_invocation node found");
}

/// `format!(URL_FMT, path)` where `URL_FMT` resolves to a top-level
/// `const &str` literal must seed a `string_prefix` on the let-binding
/// node so `is_string_safe_for_ssrf` can lock the host the same way
/// `format!("https://api/{}", path)` does. The bridge fires only when
/// the first non-string token in the macro is an identifier whose
/// matching `const_item` has a string-literal value.
#[test]
fn rust_format_macro_const_first_arg_seeds_string_prefix() {
    let src = b"const URL_FMT: &str = \"https://api.example.com/users/{}\";\n\
                fn f(path: String) { let u = format!(URL_FMT, path); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let mut prefix: Option<String> = None;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("u")
            && let Some(p) = info.string_prefix.as_deref()
        {
            prefix = Some(p.to_string());
        }
    }
    assert_eq!(
        prefix.as_deref(),
        Some("https://api.example.com/users/"),
        "expected URL_FMT const to bridge into the format!() string_prefix",
    );
}

/// Counter-test: when the named const has no string-literal initializer
/// (e.g. `const X: usize = 4;`), the bridge must not fabricate a
/// prefix from a non-string value.
#[test]
fn rust_format_macro_const_first_arg_non_string_skipped() {
    let src = b"const N: usize = 4;\n\
                fn f(path: String) { let u = format!(N, path); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("u") {
            assert!(
                info.string_prefix.is_none(),
                "non-string const must not seed a prefix; got {:?}",
                info.string_prefix
            );
        }
    }
}

/// `static NAME: &str = "...";` declarations participate alongside
/// `const_item`: both shapes carry a `name` field and a string-literal
/// `value` so the bridge resolves either form identically.
#[test]
fn rust_format_macro_static_first_arg_seeds_string_prefix() {
    let src = b"static API_BASE: &str = \"https://api.example.com/users/{}\";\n\
                fn f(path: String) { let u = format!(API_BASE, path); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let mut prefix: Option<String> = None;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("u")
            && let Some(p) = info.string_prefix.as_deref()
        {
            prefix = Some(p.to_string());
        }
    }
    assert_eq!(
        prefix.as_deref(),
        Some("https://api.example.com/users/"),
        "expected static API_BASE to bridge into the format!() string_prefix",
    );
}

/// A const declared inside a function body must not bridge: only
/// file-level `const_item` declarations participate to keep the
/// lookup deterministic. (The macro's first arg can shadow a
/// file-level const with an inner-fn const, but inner consts are
/// off-scope for the AST-time prefix bridge.)
#[test]
fn rust_format_macro_inner_const_not_bridged() {
    let src = b"fn f(path: String) {\n\
                  const URL_FMT: &str = \"https://api/{}\";\n\
                  let u = format!(URL_FMT, path);\n\
                }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.taint.defines.as_deref() == Some("u") {
            assert!(
                info.string_prefix.is_none(),
                "inner-fn const must not bridge; got {:?}",
                info.string_prefix
            );
        }
    }
}

/// `extract_arg_string_literals` must capture an interpolation-free JS/TS
/// template literal (backtick) as a constant string, and return `None` for a
/// template with `${...}` interpolation.  This is what lets the raw-SQL
/// payload-const suppression recognise `sequelize.query(`…const DDL…`, opts)`.
#[test]
fn extract_arg_string_literals_handles_template_literals() {
    fn first_call<'a>(n: tree_sitter::Node<'a>) -> Option<tree_sitter::Node<'a>> {
        if n.kind() == "call_expression" {
            return Some(n);
        }
        let mut w = n.walk();
        for c in n.children(&mut w) {
            if let Some(f) = first_call(c) {
                return Some(f);
            }
        }
        None
    }
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter_javascript::LANGUAGE.into())
        .unwrap();

    // No-interpolation template → captured as a literal.
    let src_const = b"q(`SELECT * FROM t`, opts);";
    let tree = parser.parse(src_const.as_ref(), None).unwrap();
    let call = first_call(tree.root_node()).unwrap();
    let lits = extract_arg_string_literals(call, src_const);
    assert_eq!(lits.len(), 2, "two positional args");
    assert!(
        lits[0].is_some(),
        "no-interpolation template literal (arg 0) must be captured, got {lits:?}"
    );
    assert!(
        lits[1].is_none(),
        "the `opts` identifier (arg 1) is not a literal, got {lits:?}"
    );

    // Interpolated template → NOT a constant.
    let src_interp = b"q(`SELECT ${name}`, opts);";
    let tree = parser.parse(src_interp.as_ref(), None).unwrap();
    let call = first_call(tree.root_node()).unwrap();
    let lits = extract_arg_string_literals(call, src_interp);
    assert!(
        lits[0].is_none(),
        "an interpolated template literal must NOT be captured as constant, got {lits:?}"
    );
}

#[test]
fn url_prefix_reads_the_left_spine_of_a_concat_chain() {
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "function h(id) { axios.get('https://h.example/items/' + id + '/details'); }",
            "javascript",
            js,
            Some("get"),
            None
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
    let go = Language::from(tree_sitter_go::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "package p\nfunc h(id string) { url := \"https://h.example/items/\" + id + \"/d\"; http.Get(url) }",
            "go",
            go,
            None,
            Some("url")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
}

#[test]
fn url_prefix_reads_go_var_and_const_declarations() {
    let go = Language::from(tree_sitter_go::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "package p\nfunc h(id string) { var url = \"https://h.example/items/\" + id; http.Get(url) }",
            "go",
            go,
            None,
            Some("url")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
}

#[test]
fn url_prefix_reads_the_url_argument_not_the_first() {
    let go = Language::from(tree_sitter_go::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "package p\nfunc h(id string) { req, _ := http.NewRequest(\"GET\", \"https://h.example/items/\"+id, nil); _ = req }",
            "go",
            go,
            Some("NewRequest"),
            None
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
}

#[test]
fn url_prefix_reads_format_calls() {
    let go = Language::from(tree_sitter_go::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "package p\nfunc h(id string) { url := fmt.Sprintf(\"https://h.example/items/%s\", id); _ = url }",
            "go",
            go,
            None,
            Some("url")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
    let py = Language::from(tree_sitter_python::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "def h(i):\n    u = 'https://h.example/items/{}'.format(i)\n",
            "python",
            py.clone(),
            None,
            Some("u")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
    assert_eq!(
        url_prefix_of(
            "def h(i):\n    u = 'https://h.example/items/%s' % i\n",
            "python",
            py.clone(),
            None,
            Some("u")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
    assert_eq!(
        url_prefix_of(
            "def h(i):\n    u = f'https://h.example/items/{i}'\n",
            "python",
            py,
            None,
            Some("u")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
    let java = Language::from(tree_sitter_java::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "class A { void h(String id) { String u = String.format(\"https://h.example/items/%s\", id); } }",
            "java",
            java,
            None,
            Some("u")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
}

#[test]
fn url_prefix_reads_php_call_arguments_and_interpolation() {
    let php = Language::from(tree_sitter_php::LANGUAGE_PHP);
    assert_eq!(
        url_prefix_of(
            "<?php function h($c) { file_get_contents('https://h.example/w?city=' . $c); }",
            "php",
            php.clone(),
            Some("file_get_contents"),
            None
        )
        .as_deref(),
        Some("https://h.example/w?city=")
    );
    assert_eq!(
        url_prefix_of(
            "<?php function h($id) { $u = \"https://h.example/items/{$id}\"; }",
            "php",
            php,
            None,
            Some("u")
        )
        .as_deref(),
        Some("https://h.example/items/")
    );
}

#[test]
fn url_prefix_does_not_read_interpolated_hosts() {
    let py = Language::from(tree_sitter_python::LANGUAGE);
    // The host is interpolated: the literal head is only the scheme.
    let p = url_prefix_of(
        "def h(host):\n    u = f'https://{host}/x/'\n",
        "python",
        py,
        None,
        Some("u"),
    );
    assert_eq!(p.as_deref(), Some("https://"));
}

#[test]
fn url_prefix_resolves_module_level_string_constants() {
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    let src = |body: &str| {
        format!("const API = 'https://api.example.com/';\nfunction h(p) {{ {body} }}\n")
    };
    assert_eq!(
        url_prefix_of(
            &src("axios.get(API + p);"),
            "javascript",
            js.clone(),
            Some("get"),
            None
        )
        .as_deref(),
        Some("https://api.example.com/")
    );
    assert_eq!(
        url_prefix_of(
            &src("axios.get(`${API}users/${p}`);"),
            "javascript",
            js.clone(),
            Some("get"),
            None
        )
        .as_deref(),
        Some("https://api.example.com/users/")
    );
    assert_eq!(
        url_prefix_of(
            &src("const url = API + p;"),
            "javascript",
            js.clone(),
            None,
            Some("url")
        )
        .as_deref(),
        Some("https://api.example.com/")
    );
    // A URL sink takes the bare constant itself.
    assert_eq!(
        url_prefix_of(&src("axios.get(API);"), "javascript", js, Some("get"), None).as_deref(),
        Some("https://api.example.com/")
    );
}

#[test]
fn url_prefix_ignores_constants_that_are_not_unique_definitions() {
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    // Reassigned at module level.
    assert_eq!(
        url_prefix_of(
            "let API = 'https://api.example.com/';\nAPI = process.argv[2];\nfunction h(p) { axios.get(API + p); }",
            "javascript",
            js.clone(),
            Some("get"),
            None
        ),
        None
    );
    // Shadowed by a local of the same name.
    assert_eq!(
        url_prefix_of(
            "const API = 'https://api.example.com/';\nfunction h(p) { const API = p; axios.get(API + p); }",
            "javascript",
            js.clone(),
            Some("get"),
            None
        ),
        None
    );
    // Shadowed by a parameter.
    assert_eq!(
        url_prefix_of(
            "const API = 'https://api.example.com/';\nfunction h(API, p) { axios.get(API + p); }",
            "javascript",
            js.clone(),
            Some("get"),
            None
        ),
        None
    );
    // Not a string literal.
    assert_eq!(
        url_prefix_of(
            "const API = process.env.API;\nfunction h(p) { axios.get(API + p); }",
            "javascript",
            js,
            Some("get"),
            None
        ),
        None
    );
}

#[test]
fn url_prefix_resolves_python_and_go_module_constants() {
    let py = Language::from(tree_sitter_python::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "API = 'https://api.example.com/v1/'\ndef h(c):\n    requests.get(API + c)\n",
            "python",
            py.clone(),
            Some("get"),
            None
        )
        .as_deref(),
        Some("https://api.example.com/v1/")
    );
    assert_eq!(
        url_prefix_of(
            "API = 'https://api.example.com/v1/'\ndef h(c):\n    u = f'{API}city/{c}'\n",
            "python",
            py,
            None,
            Some("u")
        )
        .as_deref(),
        Some("https://api.example.com/v1/city/")
    );
    let go = Language::from(tree_sitter_go::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "package p\nconst apiBase = \"https://api.example.com/\"\nfunc h(id string) { http.Get(apiBase + id) }",
            "go",
            go,
            Some("Get"),
            None
        )
        .as_deref(),
        Some("https://api.example.com/")
    );
}

#[test]
fn url_prefix_does_not_read_through_a_call_inside_a_concatenation() {
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    // `wrap` can return any string, so its argument's head is not the head of
    // the concatenation.
    assert_eq!(
        url_prefix_of(
            "function h(p) { axios.get(wrap('https://h.example/') + p); }",
            "javascript",
            js.clone(),
            Some("get"),
            None
        ),
        None
    );
    // A format call is read: its result starts with the format's head.
    let go = Language::from(tree_sitter_go::LANGUAGE);
    assert_eq!(
        url_prefix_of(
            "package p\nfunc h(id string) { http.Get(fmt.Sprintf(\"https://h.example/%s\", id) + \"/d\") }",
            "go",
            go,
            Some("Get"),
            None
        )
        .as_deref(),
        Some("https://h.example/")
    );
}

#[test]
fn ruby_file_level_local_is_not_a_module_prefix() {
    let rb = Language::from(tree_sitter_ruby::LANGUAGE);
    // A file-level local is not visible inside `def`: there `api` is a
    // method call, so it says nothing about the URL.
    assert_eq!(
        url_prefix_of(
            "api = 'https://api.example.com/'\ndef h(id)\n  u = api + id\nend\n",
            "ruby",
            rb,
            None,
            Some("u")
        ),
        None
    );
}

#[test]
fn arg_bare_names_marks_name_arguments_only() {
    let mask_of = |src: &str, lang_str: &str, ts_lang: Language, callee_suffix: &str| {
        let file_cfg = parse_to_file_cfg(src.as_bytes(), lang_str, ts_lang);
        file_cfg
            .bodies
            .iter()
            .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
            .find(|n| {
                n.call
                    .callee
                    .as_deref()
                    .is_some_and(|c| c.ends_with(callee_suffix))
            })
            .map(|n| n.call.arg_bare_names)
            .expect("call node")
    };
    let go = Language::from(tree_sitter_go::LANGUAGE);
    // "/var/data" (literal), c (name), cfg.Dir (member path), c + "/x"
    // (expression), p[1:] (slice).
    assert_eq!(
        mask_of(
            "package p\nfunc h(c string, p string) { filepath.Join(\"/var/data\", c, cfg.Dir, c + \"/x\", p[1:]) }",
            "go",
            go,
            "Join"
        ),
        0b00110
    );
    let py = Language::from(tree_sitter_python::LANGUAGE);
    // Keyword arguments do not take a position.
    assert_eq!(
        mask_of(
            "def h(base, p):\n    urljoin(base, (p), timeout=t)\n",
            "python",
            py,
            "urljoin"
        ),
        0b11
    );
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    assert_eq!(
        mask_of(
            "function h(p) { new URL(p.slice(1), base); }",
            "javascript",
            js,
            "URL"
        ),
        0b10
    );
}

#[test]
fn nested_sanitizer_does_not_replace_a_gated_sink_callee() {
    let py = Language::from(tree_sitter_python::LANGUAGE);
    let src = "import subprocess, html\ndef h(name):\n    subprocess.Popen(['sh', '-c', html.escape(name)])\n";
    let file_cfg = parse_to_file_cfg(src.as_bytes(), "python", py);
    let node = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .find(|n| {
            n.call
                .outer_callee
                .as_deref()
                .or(n.call.callee.as_deref())
                .is_some_and(|c| c.ends_with("Popen"))
        })
        .expect("Popen call node");
    // The gated sink keeps its callee, so its gate still classifies it.
    assert_eq!(node.call.callee.as_deref(), Some("subprocess.Popen"));
    assert!(
        node.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE))),
        "{:?}",
        node.taint.labels
    );
}

/// `.unwrap()` is rebound to the call underneath for gate payload positions,
/// but the literal-argument check never sees the receiver of that call.  A
/// literal argument list on a possibly tainted receiver must not read as
/// "all arguments literal", or the sink would be suppressed.
#[test]
fn rust_unwrap_rebind_never_counts_as_all_literal() {
    let flags = rust_call_literal_flags(
        b"fn f(h: Handle) { h.run(\"literal\").unwrap(); h.run(\"literal\"); }",
    );
    let unwrapped = flags
        .iter()
        .find(|(c, _)| c.contains("unwrap"))
        .expect("unwrap call node");
    assert!(!unwrapped.1, "peeled call must stay not-all-literal");
}

#[test]
fn js_root_constant_without_trailing_separator_is_flagged() {
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    let flagged = |root: &str| {
        let src = format!(
            "const path = require('path');\nconst ROOT = {root};\n\
             function f(p) {{ if (!p.startsWith(ROOT)) {{ return; }} use(p); }}"
        );
        first_prefix_test_root_unterminated(src.as_bytes(), "javascript", js.clone())
    };
    // path.resolve strips a trailing separator; a bare literal has none.
    assert!(flagged("path.resolve('/srv/files')"));
    assert!(flagged("'/srv/files'"));
    // A separator at the end of the literal, or appended to the call, makes
    // the root a directory prefix.
    assert!(!flagged("'/srv/files/'"));
    assert!(!flagged("path.resolve('/srv/files') + path.sep"));
    assert!(!flagged("path.resolve('/srv/files') + '/'"));
    // An opaque value is not resolved, so the lock stays accepted.
    assert!(!flagged("loadRoot()"));
    assert!(!flagged("process.env.ROOT"));
}

#[test]
fn root_constant_rebound_or_shadowed_is_not_flagged() {
    let js = Language::from(tree_sitter_javascript::LANGUAGE);
    // Two definitions: the value at the test is unknown.
    let rebound = b"let ROOT = '/srv/files';\nROOT = loadRoot();\n\
                    function f(p) { if (!p.startsWith(ROOT)) { return; } use(p); }";
    assert!(!first_prefix_test_root_unterminated(
        rebound,
        "javascript",
        js.clone()
    ));
    // A parameter named like the constant shadows it.
    let shadowed = b"const ROOT = '/srv/files';\n\
                     function f(p, ROOT) { if (!p.startsWith(ROOT)) { return; } use(p); }";
    assert!(!first_prefix_test_root_unterminated(
        shadowed,
        "javascript",
        js
    ));
}

#[test]
fn python_root_constant_without_trailing_separator_is_flagged() {
    let py = Language::from(tree_sitter_python::LANGUAGE);
    let flagged = |root: &str| {
        let src = format!(
            "import os\nROOT = {root}\n\
             def f(p):\n    if not p.startswith(ROOT):\n        return\n    use(p)\n"
        );
        first_prefix_test_root_unterminated(src.as_bytes(), "python", py.clone())
    };
    assert!(flagged("'/srv/files'"));
    assert!(flagged("os.path.abspath('/srv/files')"));
    assert!(flagged("os.path.realpath(BASE)"));
    assert!(!flagged("'/srv/files/'"));
    assert!(!flagged("os.path.abspath('/srv/files') + os.sep"));
    assert!(!flagged("os.path.join(BASE, '')"));
    assert!(!flagged("load_root()"));
}

#[test]
fn java_and_rust_root_constants_are_not_resolved() {
    // `startsWith` / `starts_with` may be component-wise `Path` methods there.
    let java = Language::from(tree_sitter_java::LANGUAGE);
    let src = b"class C { static final String ROOT = \"/srv/files\";\n\
                void f(String p) { if (!p.startsWith(ROOT)) { return; } use(p); } }";
    assert!(!first_prefix_test_root_unterminated(src, "java", java));
}
