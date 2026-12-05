use super::*;

#[test]
fn sql_placeholder_detection() {
    // Positive cases
    assert!(has_sql_placeholders("SELECT * FROM users WHERE id = $1"));
    assert!(has_sql_placeholders("SELECT * FROM users WHERE id = ?"));
    assert!(has_sql_placeholders("SELECT * FROM users WHERE id = %s"));
    assert!(has_sql_placeholders("INSERT INTO t (a, b) VALUES ($1, $2)"));
    assert!(has_sql_placeholders("SELECT * FROM t WHERE x = :name"));
    assert!(has_sql_placeholders("WHERE id = ? AND name = ?"));

    // Negative cases
    assert!(!has_sql_placeholders("SELECT * FROM users"));
    assert!(!has_sql_placeholders("SELECT * FROM users WHERE id = 1"));
    assert!(!has_sql_placeholders("SELECT $dollar FROM t")); // $d not $N
    assert!(!has_sql_placeholders("SELECT * FROM t WHERE x = $0")); // $0 not valid
    assert!(!has_sql_placeholders("ratio = 50%")); // %<not s>
}

#[test]
fn parameterized_query_constant_text_is_skipped() {
    let src = b"def f(cur, uid):\n    cur.execute(\"SELECT * FROM t WHERE id = ?\", (uid,))\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "python", ts_lang), "execute");
    assert!(n.parameterized_query);
    assert!(!n.parameterized_query_interpolated);
}

#[test]
fn parameterized_query_python_fstring_keeps_the_sink_on_arg0() {
    let src = b"def f(cur, sort, n):\n    cur.execute(f\"SELECT * FROM t ORDER BY {sort} LIMIT ?\", (n,))\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "python", ts_lang), "execute");
    assert!(!n.parameterized_query);
    assert!(n.parameterized_query_interpolated);
    assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
}

#[test]
fn parameterized_query_python_concatenated_fstring_part() {
    let src = b"def f(cur, sort, n):\n    cur.execute(\"SELECT * FROM t ORDER BY \" f\"{sort}\" \" LIMIT ?\", (n,))\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "python", ts_lang), "execute");
    assert!(!n.parameterized_query);
    assert!(n.parameterized_query_interpolated);
    assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
}

#[test]
fn parameterized_query_placeholder_inside_interpolation_is_not_a_placeholder() {
    // The `?` belongs to the embedded expression, so this is not a
    // parameterized query at all: no skip, and no payload narrowing.
    let src = b"def f(cur, a, b, n):\n    cur.execute(f\"SELECT {a if b else 1} FROM t\", (n,))\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "python", ts_lang), "execute");
    assert!(!n.parameterized_query);
    assert!(!n.parameterized_query_interpolated);
}

#[test]
fn parameterized_query_ruby_interpolated_where() {
    let src = b"def index\n  q = params[:q]\n  User.where(\"name LIKE '%#{q}%' AND active = ?\", true)\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "ruby", ts_lang), "where");
    assert!(!n.parameterized_query);
    assert!(n.parameterized_query_interpolated);
    assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
}

#[test]
fn parameterized_query_ruby_constant_where_is_skipped() {
    let src = b"def index\n  User.where(\"name = ? AND active = ?\", params[:q], true)\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "ruby", ts_lang), "where");
    assert!(n.parameterized_query);
    assert!(!n.parameterized_query_interpolated);
}

#[test]
fn parameterized_query_js_template_with_substitution() {
    let src = b"async function f(pool, t, id) { await pool.query(`SELECT * FROM ${t} WHERE id = $1`, [id]); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let n = node_with_callee_suffix(&parse_to_file_cfg(src, "javascript", ts_lang), "query");
    assert!(!n.parameterized_query);
    assert!(n.parameterized_query_interpolated);
    assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
}

#[test]
fn go_replace_single_metachar_strip_earns_no_credit() {
    for call in [
        r#"strings.ReplaceAll(s, ";", "")"#,
        r#"strings.ReplaceAll(s, "|", "")"#,
        r#"strings.ReplaceAll(s, "'", "")"#,
        r#"strings.Replace(s, ";", "", -1)"#,
    ] {
        let src = format!("package main\nfunc f(s string) string {{\n\treturn {call}\n}}\n");
        let caps = go_body_sanitizer_caps(src.as_bytes());
        assert!(
            caps.is_empty(),
            "{call} must not earn sanitizer credit; got {caps:?}"
        );
    }
}

#[test]
fn go_replace_complete_escape_earns_credit() {
    let src = b"package main\nfunc f(s string) string {\n\treturn strings.ReplaceAll(s, \"<\", \"\")\n}\n";
    let caps = go_body_sanitizer_caps(src);
    assert!(
        caps.iter().any(|c| c.contains(Cap::HTML_ESCAPE)),
        "tag strip should earn HTML_ESCAPE; got {caps:?}"
    );
    let src = b"package main\nfunc f(s string) string {\n\treturn strings.ReplaceAll(s, \"..\", \"\")\n}\n";
    let caps = go_body_sanitizer_caps(src);
    assert!(
        caps.iter().any(|c| c.contains(Cap::FILE_IO)),
        "traversal strip should earn FILE_IO; got {caps:?}"
    );
}

#[test]
fn go_replace_with_count_is_only_a_full_replace_for_minus_one() {
    let full = b"package main\nfunc f(s string) string {\n\treturn strings.Replace(s, \"<\", \"\", -1)\n}\n";
    assert!(
        go_body_sanitizer_caps(full)
            .iter()
            .any(|c| c.contains(Cap::HTML_ESCAPE)),
        "Replace(.., -1) is a full replace"
    );
    let first_only = b"package main\nfunc f(s string) string {\n\treturn strings.Replace(s, \"<\", \"\", 1)\n}\n";
    assert!(
        go_body_sanitizer_caps(first_only).is_empty(),
        "Replace(.., 1) only strips the first match"
    );
}

#[test]
fn replace_chain_single_shell_or_quote_strip_earns_no_credit() {
    for body in [
        r#"s.replace(";", "")"#,
        r#"s.replace("|", "").replace("&", "")"#,
        r#"s.replace("'", "")"#,
        r#"s.replace("--", "")"#,
    ] {
        let src = format!("fn f(s: &str) -> String {{\n    {body}\n}}\n");
        let caps = rust_body_sanitizer_caps(src.as_bytes());
        assert!(
            caps.is_empty(),
            "{body} must not earn sanitizer credit; got {caps:?}"
        );
    }
}

#[test]
fn replace_chain_replacen_hop_earns_no_credit_but_keeps_the_walk() {
    // replacen only strips the first n matches.
    let src = br#"
fn f(s: &str) -> String {
    s.replacen("<", "", 1)
}
"#;
    assert!(rust_body_sanitizer_caps(src).is_empty());
    // A real full strip beneath a replacen hop still counts.
    let src = br#"
fn f(s: &str) -> String {
    s.replace("..", "").replacen("x", "y", 1)
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.iter().any(|c| c.contains(Cap::FILE_IO)),
        "the replace hop under replacen should still earn FILE_IO; got {caps:?}"
    );
}

#[test]
fn replace_chain_strips_file_io_for_path_traversal_literals() {
    // `.replace("..", "").replace("/", "_")` should earn FILE_IO stripping.
    let src = br#"
fn sanitize_input(s: &str) -> String {
    s.replace("..", "").replace("/", "_")
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.iter().any(|c| c.contains(Cap::FILE_IO)),
        "Expected a Sanitizer(FILE_IO) on the replace chain; got {:?}",
        caps
    );
}

#[test]
fn replace_chain_strips_html_escape_for_angle_brackets() {
    // Stripping `<` and `>` earns HTML_ESCAPE, not FILE_IO.
    let src = br#"
fn strip_tags(s: &str) -> String {
    s.replace("<", "").replace(">", "")
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.iter().any(|c| c.contains(Cap::HTML_ESCAPE)),
        "Expected a Sanitizer(HTML_ESCAPE) on angle-bracket strip; got {:?}",
        caps
    );
    assert!(
        !caps.iter().any(|c| c.contains(Cap::FILE_IO)),
        "Angle-bracket strip should NOT earn FILE_IO credit; got {:?}",
        caps
    );
}

/// HTML credit of a character map in a helper's tail.
fn rust_tail_html_credit(body: &str) -> bool {
    let src = format!("fn esc(s: &str) -> String {{\n    {body}\n}}\n");
    rust_body_sanitizer_caps(src.as_bytes())
        .iter()
        .any(|c| c.contains(Cap::HTML_ESCAPE))
}

#[test]
fn char_map_unknown_output_keeps_taint() {
    for arms in [
        r#"b'X' => "X".to_owned(), _ => format!("{:02X}", Label(unit as char))"#,
        r#"separator => "x".to_string(), _ => (unit as char).to_string()"#,
        r#"#[cfg(any())] b'\x00'..=b'\x7f' => "_".to_string(), _ => (unit as char).to_string()"#,
        r#"b'\x00' .. /* ..= */ b'>' => "x".to_owned(), _ => (unit as char).to_string()"#,
    ] {
        let body = format!("s.bytes().map(|unit| match unit {{ {arms} }}).collect::<String>()");
        assert!(!rust_tail_html_credit(&body), "{body}");
    }
}

#[test]
fn byte_map_requires_standard_types_and_formatter() {
    let body = r#"s.bytes().map(|b| match b { b'X' => "X".to_owned(), _ => format!("{:02X}", b) }).collect::<String>()"#;
    for src in [
        format!("fn encode(s: &Record) -> String {{ {body} }}"),
        format!(
            "macro_rules! format {{ ($fmt:literal, $c:expr) => {{ ($c as char).to_string() }} }}\nfn encode(s: &str) -> String {{ {body} }}"
        ),
        format!(
            "fn encode(s: &str) -> DisplayText {{ {} }}",
            body.replace("::<String>", "::<DisplayText>")
        ),
    ] {
        assert!(rust_body_sanitizer_caps(src.as_bytes()).is_empty(), "{src}");
    }
}

#[test]
fn byte_map_percent_encoding_earns_html_escape_only() {
    let src = br#"
fn enc(s: &str) -> String {
    let out: String = s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (b as char).to_string(),
        _ => format!("%{:02X}", b),
    }).collect();
    out
}
"#;
    assert_eq!(rust_body_sanitizer_caps(src), vec![Cap::HTML_ESCAPE]);
    // Passing the quote through leaves an attribute hole.
    let src = br#"
fn enc(s: &str) -> String {
    let out: String = s.bytes().map(|b| match b {
        b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'\'' => (b as char).to_string(),
        _ => format!("%{:02X}", b),
    }).collect();
    out
}
"#;
    assert!(rust_body_sanitizer_caps(src).is_empty());
}

#[test]
fn replace_chain_rejects_unrecognised_literals() {
    // `.replace("foo", "bar")` contains no dangerous pattern, must NOT be
    // credited as a sanitizer.  Preserves the FP→TN guard: replace calls
    // that don't strip anything dangerous must stay transparent to taint.
    let src = br#"
fn rewrite(s: &str) -> String {
    s.replace("foo", "bar").replace("baz", "qux")
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.is_empty(),
        "Generic replace chain should not earn sanitizer credit; got {:?}",
        caps
    );
}

#[test]
fn replace_chain_rejects_when_replacement_reintroduces_pattern() {
    // `.replace("x", "..")` strips `x` but *reintroduces* `..`, be
    // maximally conservative and abandon all credit for this chain.
    let src = br#"
fn evil(s: &str) -> String {
    s.replace("x", "..")
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.is_empty(),
        "Replacement reintroducing dangerous pattern must kill credit; got {:?}",
        caps
    );
}

#[test]
fn replace_chain_rejects_dynamic_arg() {
    // `.replace(var, "")`, search is not a literal; pattern analysis can
    // say nothing about what was stripped.  Must not earn credit.
    let src = br#"
fn dynamic(s: &str, needle: &str) -> String {
    s.replace(needle, "")
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.is_empty(),
        "Dynamic replace arg must not earn credit; got {:?}",
        caps
    );
}

#[test]
fn replace_chain_rejects_non_identifier_base() {
    // `get_s().replace("..", "")`, innermost receiver is a call, not a
    // parameter.  We have no reason to believe `get_s()` returns a value
    // that benefits the caller; refuse credit.
    let src = br#"
fn base_is_call() -> String {
    get_s().replace("..", "")
}
"#;
    let caps = rust_body_sanitizer_caps(src);
    assert!(
        caps.is_empty(),
        "Non-identifier chain base must not earn credit; got {:?}",
        caps
    );
}

#[test]
fn numeric_confined_only_on_sink_nodes() {
    // A non-sink node (`let n = e.parse::<u16>()` with no sink label) must not
    // carry confinement entries — the field is gated to Sink nodes.
    let src = b"fn f() { let e = std::env::var(\"P\").unwrap_or_default(); \
                let n = e.parse::<u16>().unwrap(); let _ = n; }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    for i in cfg.node_indices() {
        assert!(
            cfg[i].numeric_confined_uses.is_empty(),
            "non-sink node carried confinement entries: {:?}",
            cfg[i].numeric_confined_uses
        );
    }
}

#[test]
fn numeric_confined_js_parse_method_is_not_numeric() {
    // Outside Rust a `.parse` method returns an object (`url.parse`,
    // `JSON.parse`), so `x` inside `url.parse(x)` must not be confined, while
    // `parseInt(y)` still confines `y`.
    let src = b"var fs = require('fs'); function h(req) { var x = req.query.a; \
                var y = req.query.b; fs.readFile(url.parse(x).pathname); \
                fs.readFile('/d/' + parseInt(y)); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let confined: Vec<&String> = cfg
        .node_indices()
        .flat_map(|i| cfg[i].numeric_confined_uses.iter())
        .collect();
    assert!(
        !confined.iter().any(|u| *u == "x"),
        "`url.parse(x)` must not numeric-confine `x`; got {confined:?}"
    );
    assert!(
        confined.iter().any(|u| *u == "y"),
        "`parseInt(y)` must numeric-confine `y`; got {confined:?}"
    );
}

#[test]
fn numeric_confined_format_macro_parse_chain() {
    // `fs::read(format!("/d/{}", g.parse::<u32>().unwrap()))` — tree-sitter
    // flattens the macro body to a token_tree, so `g` is recovered as confined
    // only by re-parsing the interpolated argument expression.
    let src = b"fn f() { let g = std::env::var(\"ID\").unwrap(); \
                let _ = std::fs::read(format!(\"/d/{}\", g.parse::<u32>().unwrap())); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "fs::read").expect("sink node present");
    assert!(
        confined.iter().any(|u| u == "g"),
        "expected `g` numeric-confined inside format!; got {confined:?}"
    );
}

#[test]
fn numeric_confined_format_macro_mixed_idents() {
    // `format!("/d/{}/{}", h, g.parse::<u32>())` — `g` is numeric-confined but
    // the raw `h` interpolation must NOT be, so the path traversal via `h`
    // still fires.
    let src = b"fn f() { let h = std::env::var(\"A\").unwrap(); \
                let g = std::env::var(\"B\").unwrap(); \
                let _ = std::fs::read(format!(\"/d/{}/{}\", h, g.parse::<u32>().unwrap())); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "fs::read").expect("sink node present");
    assert!(
        confined.iter().any(|u| u == "g"),
        "expected `g` confined; got {confined:?}"
    );
    assert!(
        !confined.iter().any(|u| u == "h"),
        "raw `h` interpolation must not be confined; got {confined:?}"
    );
}

#[test]
fn numeric_confined_format_macro_pathbuf_turbofish_not_confined() {
    // `format!("/d/{}", p.parse::<PathBuf>())` — a non-numeric explicit
    // turbofish target proves the value is NOT an integer, so `p` must stay
    // un-confined and the FILE_IO flow fires.
    let src = b"fn f() { let p = std::env::var(\"C\").unwrap(); \
                let _ = std::fs::read(format!(\"/d/{}\", p.parse::<std::path::PathBuf>().unwrap())); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "fs::read").expect("sink node present");
    assert!(
        !confined.iter().any(|u| u == "p"),
        "`parse::<PathBuf>()` must not be numeric-confined; got {confined:?}"
    );
}

#[test]
fn numeric_confined_format_macro_blocked_by_raw_occurrence() {
    // Same leaf raw AND parsed inside one format!: `format!("/d/{}/{}", v,
    // v.parse::<u32>())` — the raw `v` occurrence blocks confinement.
    let src = b"fn f() { let v = std::env::var(\"E\").unwrap(); \
                let _ = std::fs::read(format!(\"/d/{}/{}\", v, v.parse::<u32>().unwrap())); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "fs::read").expect("sink node present");
    assert!(
        !confined.iter().any(|u| u == "v"),
        "raw `v` occurrence must block confinement; got {confined:?}"
    );
}

#[test]
fn numeric_confined_shares_enclosing_call_verdict_across_callbacks() {
    // Sink argument is a chained call whose callee text carries a whole
    // callback body.  Each identifier is judged by its nearest enclosing
    // call: `n` and `m` only ever feed `parseInt`, so they are confined
    // (both occurrences of `m`); `x` and `items` feed `filter` and stay raw.
    let src = b"function h(req, res) { \
                res.send(items.filter(function (x) { return parseInt(n + m) > x; }).size(), parseInt(m)); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let confined = confined_uses_of(&cfg, "res.send").expect("sink node present");
    let mut got: Vec<&str> = confined.iter().map(String::as_str).collect();
    got.sort_unstable();
    assert_eq!(got, ["m", "n"], "confined idents");
}

#[test]
fn numeric_confined_raw_occurrence_inside_callback_blocks() {
    // `n` feeds `parseInt` in the outer argument but appears raw (argument
    // of the non-numeric `log`) inside the callback, so it is not confined.
    let src = b"function h(req, res) { \
                res.send(items.map(function (y) { log(n); return y; }).size(), parseInt(n)); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let confined = confined_uses_of(&cfg, "res.send").expect("sink node present");
    assert!(
        !confined.iter().any(|u| u == "n"),
        "raw `log(n)` occurrence must block confinement; got {confined:?}"
    );
}

#[test]
fn format_macro_method_idents_records_machinery() {
    // The phantom method/macro-name tokens (`format`, `parse`, `unwrap`) of a
    // confined format! interpolation are recorded so the structural confinement
    // check can skip the SSA Param operands they lower to.
    let src = b"fn f() { let g = std::env::var(\"ID\").unwrap(); \
                let _ = std::fs::read(format!(\"/d/{}\", g.parse::<u32>().unwrap())); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let sink = cfg
        .node_indices()
        .map(|i| &cfg[i])
        .find(|n| {
            n.call
                .callee
                .as_deref()
                .is_some_and(|c| c.contains("fs::read"))
        })
        .expect("sink node present");
    for name in ["format", "parse", "unwrap"] {
        assert!(
            sink.format_macro_method_idents.iter().any(|m| m == name),
            "expected `{name}` in format_macro_method_idents; got {:?}",
            sink.format_macro_method_idents
        );
    }
    // The confined value leaf `g` is a real value, not machinery.
    assert!(
        !sink.format_macro_method_idents.iter().any(|m| m == "g"),
        "value leaf `g` must not be machinery; got {:?}",
        sink.format_macro_method_idents
    );
}

#[test]
fn single_quote_shell_word_retains_taint_until_consumed() {
    for body in [
        r#"format!("'{}'", s.replace('\'', "'\\''"))"#,
        r#"format!("'{}'", s.replace("'", "'\"'\"'"))"#,
        r#"local::format!("'{}'", s.replace('\'', "'\\''"))"#,
    ] {
        let src = format!("fn q(s: &str) -> String {{\n    {body}\n}}\n");
        let caps = rust_body_sanitizer_caps(src.as_bytes());
        assert!(
            !caps.iter().any(|c| c.contains(Cap::SHELL_ESCAPE)),
            "{body}"
        );
    }
}
