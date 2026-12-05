use super::*;

/// When a classifiable call (here `eval`, a built-in JS sink) is nested
/// inside a multi-line statement, the CFG node's `classification_span()`
/// should point at the inner call, not at the outer statement's start ,
/// so finding display reports the line the dangerous call actually lives
/// on.  `ast.span` must still cover the whole outer statement for
/// structural passes that need the statement grain.
#[test]
fn inner_call_override_narrows_classification_span() {
    // Byte offsets chosen so the outer statement spans two lines:
    //   line 2 (row 1): `x = \``
    //   line 3 (row 2): `  ${eval('1')}`
    //   line 4 (row 3): `\`;`
    let src = b"function f() {\n  x = `\n  ${eval('1')}\n  `;\n}\n";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    // Find the node whose callee was overridden to `eval`.
    let sink = cfg
        .node_indices()
        .find(|&i| cfg[i].call.callee.as_deref() == Some("eval"))
        .expect("inner-call override should produce a node with callee=eval");

    let info = &cfg[sink];

    // The outer `ast.span` starts at the `x = ...` expression statement
    // on line 2; the inner eval call lives on line 3.
    let outer_byte = info.ast.span.0;
    let inner_byte = info.classification_span().0;
    assert!(
        inner_byte > outer_byte,
        "classification span should start *inside* the outer statement (outer={outer_byte}, inner={inner_byte})"
    );

    let line_of = |b: usize| src[..b].iter().filter(|&&c| c == b'\n').count() + 1;
    assert_eq!(line_of(outer_byte), 2, "outer ast.span on line 2");
    assert_eq!(line_of(inner_byte), 3, "classification_span on eval's line");

    // callee_span must be populated (that's the whole point).
    assert!(
        info.call.callee_span.is_some(),
        "inner-call override should record callee_span"
    );
}

/// Ruby (and any language without an `expression_statement` wrapper)
/// reaches `push_node` with `ast.kind() == "call"` (`Kind::CallMethod`)
/// for top-level statement-position calls.  The inner-call fallback at
/// `push_node` line ~1690 must include `Kind::CallFn | Kind::CallMethod
/// | Kind::CallMacro` in its kind gate, otherwise an unclassified outer
/// wrapper around a sink (e.g. `YAML.safe_load(File.read(filename))`,
/// `String.new(File.read(x))`, `JSON.parse(File.read(x))` — every
/// chain-style sink wrapper used in real Ruby helpers) loses the inner
/// sink's classification entirely.  Cross-function summary extraction
/// then misses the wrapper's `param_to_sink` and downstream callers
/// silently lose detection.  Regression guard for CVE-2023-38337
/// (rswag-api `parse_file → load_yaml/load_json → File.read` chain)
/// and CVE-2021-21288 (CarrierWave `download → OpenURI.open_uri`).
#[test]
fn ruby_inner_call_fallback_classifies_wrapper_around_file_read() {
    let src = b"def f(x)\n  YAML.safe_load(File.read(x))\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    // The outer call `YAML.safe_load(...)` does not classify by itself;
    // the fallback must descend into its argument list and pick up the
    // inner `File.read(x)` Sink(FILE_IO) label.
    let sink = cfg
        .node_indices()
        .find(|&i| cfg[i].call.callee.as_deref() == Some("File.read"))
        .expect(
            "inner-call fallback should override the outer YAML.safe_load callee with File.read",
        );

    let info = &cfg[sink];
    assert!(
        info.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(crate::labels::Cap::FILE_IO))),
        "wrapper-around-File.read node must carry the FILE_IO sink label"
    );
    // outer_callee should preserve the original callee text so cross-fn
    // summary lookup can still find the wrapping function.
    assert_eq!(
        info.call.outer_callee.as_deref(),
        Some("YAML.safe_load"),
        "outer_callee must preserve the original wrapping callee"
    );
}

/// Identical-shape regression guard for the *bare-function* call
/// variant (`outer(File.read(x))`) — exercises the `Kind::CallFn`
/// branch of the gate, where Ruby/Python/etc.'s top-level free
/// function calls lacking a method receiver land.
#[test]
fn ruby_inner_call_fallback_classifies_bare_outer_around_file_read() {
    let src = b"def f(x)\n  outer(File.read(x))\nend\n";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "ruby", ts_lang);

    let sink = cfg
        .node_indices()
        .find(|&i| cfg[i].call.callee.as_deref() == Some("File.read"))
        .expect("inner-call fallback must override `outer` callee with File.read");

    let info = &cfg[sink];
    assert!(
        info.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(crate::labels::Cap::FILE_IO))),
        "wrapper-around-File.read node must carry FILE_IO sink label"
    );
}

/// A FILE_IO sink nested as an argument to a *Sanitizer*-labelled outer call
/// (`JSON.parse(fs.readFileSync(x))`) must still be surfaced: the outer
/// sanitizer label fills `labels`, so the legacy `labels.is_empty()` gate
/// skipped it and the inner sink was shadowed.  `find_inner_sink_call`
/// recurses PAST the non-sink outer call.  Motivated by vite CVE-2026-39365.
#[test]
fn js_sanitizer_shadow_surfaces_inner_file_io_sink() {
    let src =
        b"function f(x) {\n  const m = JSON.parse(fs.readFileSync(x, 'utf-8'));\n  return m;\n}\n";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let sink = cfg
        .node_indices()
        .find(|&i| cfg[i].call.callee.as_deref() == Some("fs.readFileSync"))
        .expect("inner FILE_IO sink must be surfaced past the JSON.parse sanitizer");
    let info = &cfg[sink];
    assert!(
        info.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(crate::labels::Cap::FILE_IO))),
        "nested fs.readFileSync under JSON.parse must carry the FILE_IO sink label"
    );
    assert_eq!(
        info.call.outer_callee.as_deref(),
        Some("JSON.parse"),
        "outer_callee must preserve the wrapping JSON.parse sanitizer callee"
    );
}

/// Same Sanitizer-shadow shape, but the inner sink is the `node:fs/promises`
/// import-alias form (`fsp.readFile`) whose label is only resolvable once the
/// per-file import view is built (the gated post-pass).
/// `apply_gated_label_rules` must walk into the JSON.parse argument and surface
/// the import-gated FILE_IO sink.  Verbatim vite CVE-2026-39365 sink shape.
#[test]
fn js_sanitizer_shadow_surfaces_inner_fsp_readfile_via_import_view() {
    let src = b"import fsp from 'node:fs/promises';\nasync function f(x) {\n  const m = JSON.parse(await fsp.readFile(x, 'utf-8'));\n  return m;\n}\n";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let sink = cfg
        .node_indices()
        .find(|&i| cfg[i].call.callee.as_deref() == Some("fsp.readFile"))
        .expect("import-gated fsp.readFile must be surfaced past the JSON.parse sanitizer");
    let info = &cfg[sink];
    assert!(
        info.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(crate::labels::Cap::FILE_IO))),
        "nested fsp.readFile under JSON.parse must carry the FILE_IO sink label"
    );
    assert_eq!(
        info.call.outer_callee.as_deref(),
        Some("JSON.parse"),
        "outer_callee must preserve the wrapping JSON.parse sanitizer callee"
    );
}

/// `classification_span()` must fall back to `ast.span` when no narrower
/// sub-expression was recorded, so existing structural code paths keep
/// working unchanged for nodes whose classification applies to the whole
/// outer node.
#[test]
fn classification_span_falls_back_to_ast_span() {
    let info = NodeInfo {
        ast: AstMeta {
            span: (100, 200),
            enclosing_func: None,
        },
        ..Default::default()
    };
    assert!(info.call.callee_span.is_none());
    assert_eq!(info.classification_span(), (100, 200));

    let narrowed = NodeInfo {
        ast: AstMeta {
            span: (100, 200),
            enclosing_func: None,
        },
        call: CallMeta {
            callee_span: Some((150, 170)),
            ..Default::default()
        },
        ..Default::default()
    };
    assert_eq!(narrowed.classification_span(), (150, 170));
    assert_eq!(narrowed.ast.span, (100, 200));
}

/// The narrowed `callee_span` must remain strictly narrower than
/// `ast.span` on real-world CFG nodes.  When the classification applies
/// to (or degenerates to) the outer node, `callee_span` is left `None`
/// so we don't bloat every labeled node with a redundant span copy.
#[test]
fn callee_span_unset_when_no_narrowing_is_possible() {
    // A bare `eval(x);` on one line: `first_call_ident` finds the
    // call_expression whose span is nearly the whole expression_statement
    // (different by the trailing `;`).  `classification_span` still
    // returns a sensible line, but the exact trimming is an
    // implementation detail.  What we assert here is the invariant:
    // if callee_span *is* set, it must be contained in ast.span.
    let src = b"function f() { eval(x); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let sink = cfg
        .node_indices()
        .find(|&i| cfg[i].call.callee.as_deref() == Some("eval"))
        .expect("should find eval call");
    let info = &cfg[sink];
    if let Some(cs) = info.call.callee_span {
        assert!(
            cs.0 >= info.ast.span.0 && cs.1 <= info.ast.span.1,
            "callee_span {:?} must be contained in ast.span {:?}",
            cs,
            info.ast.span,
        );
        assert_ne!(
            cs, info.ast.span,
            "callee_span should only be set when it narrows ast.span"
        );
    }
}

#[test]
fn js_regex_and_query_exec_are_not_shell_sinks() {
    let src = b"const re = /a(b)/;\n\
                function f(x, Model) { re.exec(x); Model.find({ a: x }).exec(); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let shell_nodes: Vec<_> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| has_sink(n, Cap::SHELL_ESCAPE))
        .map(|n| n.call.callee.clone())
        .collect();
    assert!(
        shell_nodes.is_empty(),
        "unexpected shell sinks: {shell_nodes:?}"
    );
}

#[test]
fn js_child_process_alias_is_import_gated_shell_sink() {
    // `cp.spawn` is a sink only because `cp` is bound to child_process; arg 0
    // is the payload, and `{ shell: true }` adds the argv array at arg 1.
    let src = b"const cp = require('child_process');\n\
                function a(bin, args) { cp.spawn(bin, args); }\n\
                function b(bin, args) { cp.spawn(bin, args, { shell: true }); }\n\
                function c(bin, args) { cp.spawn(bin, args, { shell: false, cwd: '/' }); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = js_call_nodes(&file_cfg, "cp.spawn");
    assert_eq!(nodes.len(), 3);
    let mut payloads: Vec<Vec<usize>> = nodes
        .iter()
        .map(|n| {
            assert!(
                has_sink(n, Cap::SHELL_ESCAPE),
                "cp.spawn should be a shell sink"
            );
            n.call.sink_payload_args.clone().unwrap_or_default()
        })
        .collect();
    payloads.sort();
    assert_eq!(payloads, vec![vec![0], vec![0], vec![0, 1]]);
}

#[test]
fn js_import_gated_chain_head_sink_checks_head_payload() {
    // `execFileSync` is a sink only through the import binding, so the gated
    // post-pass labels the chained call `execFileSync(..).toString()`.  The
    // head call's payload (arg 0) is what reaches the sink; a constant
    // binary with request data in the argv array is not a sink at all.
    let src = b"const { execFileSync } = require('child_process');\n\
                function f(bin) { return execFileSync(bin).toString(); }\n\
                function g(file) { return execFileSync('docker', ['ps', file]).trim(); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let shell: Vec<_> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| has_sink(n, Cap::SHELL_ESCAPE))
        .collect();
    assert!(
        !shell.is_empty(),
        "execFileSync(bin).toString() is a shell sink"
    );
    for n in &shell {
        assert_eq!(
            n.call.sink_reaching_uses.as_deref(),
            Some(&["bin".to_string()][..]),
            "only the head call's binary argument reaches the sink"
        );
    }
}

#[test]
fn js_http_client_response_is_an_html_only_source() {
    // The package call and its verbs are sources only through the import
    // binding; a same-named method on another object is not.  The global
    // `fetch` is matched bare.
    let src = b"import axios from 'axios';\n\
                const http = require('superagent');\n\
                function f(u, store, client) {\n\
                  axios.get(u);\n\
                  http.post(u);\n\
                  fetch(u);\n\
                  client.get(u);\n\
                  store.fetch(u);\n\
                  axios.create({ baseURL: u });\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let source_of = |callee: &str| -> Vec<Cap> {
        js_call_nodes(&file_cfg, callee)
            .iter()
            .flat_map(|n| n.taint.labels.iter())
            .filter_map(|l| match l {
                DataLabel::Source(c) => Some(*c),
                _ => None,
            })
            .collect()
    };
    for callee in ["axios.get", "http.post", "fetch"] {
        assert_eq!(source_of(callee), vec![Cap::REMOTE_CONTENT], "{callee}");
    }
    for callee in ["client.get", "store.fetch", "axios.create"] {
        assert!(source_of(callee).is_empty(), "{callee}");
    }
}

#[test]
fn js_require_member_call_uses_module_callee() {
    let src = b"function f(x) { require('node:child_process').exec(x, { cwd: x }); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = js_call_nodes(&file_cfg, "child_process.exec");
    assert_eq!(
        nodes.len(),
        1,
        "require('node:child_process').exec canonicalises"
    );
    assert!(has_sink(nodes[0], Cap::SHELL_ESCAPE));
    assert_eq!(
        nodes[0].call.sink_payload_args.as_deref(),
        Some(&[0usize][..])
    );
}

#[test]
fn js_split_shell_argv_array_is_shell_payload() {
    // `spawnSync('bash', ['-c', cmd])`: the shell is arg 0, its `-c` command
    // lives in the argv array at arg 1.
    let src = b"function f(spawnSync, cmd) { spawnSync('bash', ['-c', 'ls ' + cmd]); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = js_call_nodes(&file_cfg, "spawnSync");
    assert_eq!(nodes.len(), 1);
    assert!(has_sink(nodes[0], Cap::SHELL_ESCAPE));
    assert_eq!(
        nodes[0].call.sink_payload_args.as_deref(),
        Some(&[1usize][..])
    );
    assert_eq!(
        nodes[0].call.destination_uses.as_deref(),
        Some(&["cmd".to_string()][..])
    );
}

#[test]
fn js_timer_string_arg_is_code_exec_but_callbacks_are_not() {
    // Only a string-valued first argument is compiled.  Callbacks (literal,
    // named, bound, a Promise `resolve`) and unresolved names are not.
    let src = b"function retry() {}\n\
                class P { start() { setInterval(this.poll, 10); } poll() {} }\n\
                function f(cb, name) {\n\
                  const code = location.hash.substring(1);\n\
                  setTimeout(code, 10);\n\
                  setTimeout('render(' + name + ')', 10);\n\
                  setTimeout(() => console.log(name), 10);\n\
                  setTimeout(retry, 10);\n\
                  setTimeout(cb, 10);\n\
                  setTimeout(this.tick.bind(this, name), 10);\n\
                  return new Promise((resolve) => setTimeout(resolve, 10));\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let mut code_exec: Vec<Vec<String>> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| has_sink(n, Cap::CODE_EXEC))
        .map(|n| n.call.arg_uses.first().cloned().unwrap_or_default())
        .collect();
    code_exec.sort();
    assert_eq!(
        code_exec,
        vec![vec!["code".to_string()], vec!["name".to_string()]],
        "only the string-valued timer arguments compile code"
    );
}

#[test]
fn js_inner_sink_under_zero_arg_chain_keeps_its_sink() {
    // The inner `child_process.execSync(cmd)` call supplies the node's sink;
    // the outer zero-arg `.toString().trim()` call must not empty its
    // payload set.
    let src = b"function f(hash) {\n\
                  return require('child_process').execSync('git show ' + hash).toString().trim();\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = js_call_nodes(&file_cfg, "child_process.execSync");
    assert!(
        !nodes.is_empty(),
        "the inner execSync call classifies the node"
    );
    assert!(nodes.iter().all(|n| has_sink(n, Cap::SHELL_ESCAPE)));
}

#[test]
fn js_fluent_response_chain_classifies_by_final_method() {
    let src = b"function h(req, res) {\n\
                  res.status(200).send(req.query.q);\n\
                  res.set('Content-Type', 'text/html').send(req.query.q);\n\
                  return res.status(302).redirect(req.query.next);\n\
                }\n\
                function e(req, res) { res.status(204).json(); }\n\
                function g(db, q) { db.collection('users').find(q); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let sends = js_call_nodes(&file_cfg, "res.send");
    assert_eq!(sends.len(), 2, "both chains end in res.send");
    for n in &sends {
        assert!(has_sink(n, Cap::HTML_ESCAPE));
        assert!(
            !has_sink(n, Cap::HEADER_INJECTION),
            "the res.set chain head must not label the send call"
        );
        assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
    }
    // The `return` wrapper and its call both carry the callee.
    let redirects = js_call_nodes(&file_cfg, "res.redirect");
    assert!(!redirects.is_empty());
    assert!(redirects.iter().all(|n| has_sink(n, Cap::OPEN_REDIRECT)));
    // `res.status(204).json()` passes no body, so it is not a sink.  It sits
    // in its own function: in one that sets `text/html` a `res.json` call
    // is named `res.send`.
    let empty_bodies: Vec<_> = js_call_nodes(&file_cfg, "res.json");
    assert_eq!(empty_bodies.len(), 1);
    assert!(!has_sink(empty_bodies[0], Cap::HTML_ESCAPE));
    // `collection` is not a fluent response method: the chain keeps its text.
    assert!(js_call_nodes(&file_cfg, "db.find").is_empty());
}

/// Regression guard for the 2026-04-27 chained-method-call inner-gate
/// rebinding (CVE-2025-64430 hunt session).  Without the fix, the outer
/// `.on('error', cb)` call swallows classification of the inner
/// `http.get(uri, cb)` so neither the gate label nor `sink_payload_args`
/// are populated for this CFG node.
#[test]
fn chained_method_call_rebinds_to_inner_gated_sink() {
    // Use `https.get` (a gated SSRF sink) so the gate fires only when
    // the inner-call rebinding works.  The outer `.on(...)` is a plain
    // method call that does not classify on its own.
    let src = b"function f(uri) { https.get(uri, r => {}).on('error', e => {}); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);

    // Find a Call node whose `text` was rebound to the inner gated callee.
    let mut found = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.kind != StmtKind::Call {
            continue;
        }
        let Some(callee) = info.call.callee.as_deref() else {
            continue;
        };
        // The inner callee is `https.get`; the outer chained `.on` should
        // no longer be the recorded callee for this node.
        if callee.ends_with("https.get") {
            // The inner-gate path must have populated sink_payload_args
            // (the gate's payload arg is position 0, the URL string).
            assert!(
                info.call.sink_payload_args.is_some(),
                "expected sink_payload_args to be populated for chained \
                 inner-gate https.get; got None on call node with callee {callee:?}"
            );
            found = true;
            break;
        }
    }
    assert!(
        found,
        "expected at least one Call node whose callee was rebound from \
         the outer `.on(...)` to the inner `https.get` after the chained- \
         call inner-gate rebinding fired"
    );
}

/// Regression guard for RUSTSEC-2022-0072 (hyper-staticfile open redirect).
/// The gated `header` Location sink sits in the MIDDLE of a builder chain
/// (`new().status(..).header(LOCATION, target).body(..)`).  The original
/// `find_chained_inner_call` descended to the structurally-innermost
/// `.status(..)` call, so the rebind dispatch saw no gate and the
/// open-redirect flow was lost.  `find_chained_gated_sink_call` selects the
/// chain level by GATE MATCH, so the chained node rebinds to `.header` and
/// the Location gate populates `sink_payload_args` (payload arg position 1).
#[test]
fn chained_builder_rebinds_to_middle_gated_location_sink() {
    let src =
        b"fn f(target: String) { B::new().status(301).header(\"Location\", target).body(e); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "rust", ts_lang);

    let mut found = false;
    for n in cfg.node_indices() {
        let info = &cfg[n];
        if info.kind != StmtKind::Call {
            continue;
        }
        let Some(callee) = info.call.callee.as_deref() else {
            continue;
        };
        if callee.contains("header") && info.call.sink_payload_args.is_some() {
            found = true;
            break;
        }
    }
    assert!(
        found,
        "expected the builder chain to rebind to the middle `.header` gated \
         Location sink and populate sink_payload_args"
    );
}

/// Go `db.QueryRow(sql, v).Scan(&x)` classifies on its head.  The node binds
/// to the `QueryRow` call, so the gate's SQL position indexes that call's
/// arguments and the bound value is not a payload.  The head's gate judges
/// the statement only when nothing else in it can carry a payload: a GORM
/// level that takes SQL text of its own (`.Order(col)`, `.Select(col)`,
/// `.First(&out, cond)`), a call that may build SQL in a bind position (a
/// subquery, `gorm.Expr`) or a second sink call in the statement keeps the
/// outer call and its full argument scan.
#[test]
fn go_chained_sql_sink_rebinds_only_when_its_gate_covers_the_statement() {
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let callees = |stmt: &str| {
        let src = format!("package p\n\nfunc f(id, col, q string) {{\n\t{stmt}\n}}\n");
        let (cfg, _) = parse_and_build(src.as_bytes(), "go", ts_lang.clone());
        cfg.node_indices()
            .filter_map(|n| {
                let call = &cfg[n].call;
                let callee = call.callee.clone()?;
                Some((
                    callee,
                    call.sink_payload_args.clone(),
                    call.arg_uses.clone(),
                ))
            })
            .collect::<Vec<_>>()
    };

    let bound = callees(r#"db.QueryRow("SELECT n FROM t WHERE id = ?", id).Scan(&n)"#);
    assert!(
        bound.contains(&(
            "db.QueryRow".to_string(),
            Some(vec![0]),
            vec![Vec::new(), vec!["id".to_string()]],
        )),
        "the QueryRow chain binds to its head call: {bound:?}"
    );
    // A context argument is plain data; the SQL text follows it.
    let ctx_bound =
        callees(r#"db.QueryRowContext(r.Context(), "SELECT n FROM t WHERE id = ?", id).Scan(&n)"#);
    assert!(
        ctx_bound
            .iter()
            .any(|(c, p, _)| c == "db.QueryRowContext" && p.as_deref() == Some(&[1][..])),
        "the QueryRowContext chain binds to its head call: {ctx_bound:?}"
    );

    for stmt in [
        r#"db.Where("a = ?", id).Order(col).Find(&out)"#,
        r#"db.Where("a = ?", id).Select(col).Find(&out)"#,
        r#"db.Where("a = ?", id).First(&out, col)"#,
        r#"db.Where("id IN (?)", db.Table(col).Select("id")).Find(&out)"#,
        r#"db.Where("score > ?", gorm.Expr(col)).Find(&out)"#,
        r#"e1, e2 := db.QueryRow("SELECT a FROM t WHERE id = ?", id).Scan(&a), db.QueryRow(q).Scan(&b)"#,
    ] {
        let found = callees(stmt);
        assert!(
            found
                .iter()
                .any(|(c, _, _)| c.starts_with("db.") && c.contains(").")),
            "{stmt}: expected the outer chain call, got {found:?}"
        );
        assert!(
            found
                .iter()
                .all(|(c, _, _)| c != "db.Where" && c != "db.QueryRow"),
            "{stmt}: must not bind to its head call, got {found:?}"
        );
    }
}

/// Interpolated inner SQL: the same wrapper shape but the inner query payload
/// is a `${…}` template (non-const).  The recorded `HoistedSink` must leave
/// payload position 0 non-literal so the syntactic payload-const suppression
/// does NOT fire and a tainted inner flow still reports.
#[test]
fn transaction_wrapper_hoisted_sink_interpolated_payload_not_literal() {
    let src = br#"async function h(name) {
  await sequelize.transaction(async (transaction) => {
    await sequelize.query(`SELECT * FROM u WHERE n = '${name}'`, { transaction });
  });
}
"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let fc = parse_to_file_cfg(src, "javascript", ts_lang);
    let wrapper = fc
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .find(|n| n.call.callee.as_deref() == Some("sequelize.transaction"))
        .expect("transaction wrapper node");
    let h = wrapper
        .call
        .hoisted_sink
        .as_ref()
        .expect("wrapper carries HoistedSink provenance");
    assert_eq!(h.payload_args.as_deref(), Some(&[0usize][..]));
    // Interpolated template => no captured literal at the payload position.
    assert_eq!(h.arg_string_literals.first(), Some(&None));
}

/// Ordinary member-source-on-wrapper hoist (no callback body) must NOT be
/// treated as a hoisted callback sink: `storeInto(req.query.input, items)`
/// hoists the `req.query.input` Source onto the wrapper, which is not a
/// callback-nested Sink, so `hoisted_sink` stays `None`.
#[test]
fn member_source_wrapper_has_no_hoisted_sink() {
    let src = b"function h(req, items) { storeInto(req.query.input, items); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let fc = parse_to_file_cfg(src, "javascript", ts_lang);
    for b in &fc.bodies {
        for i in b.graph.node_indices() {
            assert!(
                b.graph[i].call.hoisted_sink.is_none(),
                "no callback sink hoist expected for a member-source wrapper"
            );
        }
    }
}

#[test]
fn a_member_call_with_a_request_field_remains_callable() {
    let src = b"function accept(req) { telemetry.record(req.body.value); const value = window.location.origin; }";
    let lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let cfg = parse_to_file_cfg(src, "javascript", lang);
    let nodes: Vec<_> = cfg
        .bodies
        .iter()
        .flat_map(|body| body.graph.node_weights())
        .collect();
    assert!(nodes.iter().any(|node| {
        node.call.callee.as_deref() == Some("telemetry.record")
            && node.call.callee_nesting == CalleeNesting::Own
    }));
    assert!(nodes.iter().any(|node| {
        node.call.callee.as_deref() == Some("window.location.origin")
            && node.call.callee_nesting == CalleeNesting::Hoisted
    }));
}

/// A chained call must not inherit `HoistedSink` provenance from a sink nested
/// in its RECEIVER's callback.  In
/// `http.get(target, res => { res.send('ok') }).on('error', cb)` the `.on` node
/// owns only `'error'` and `cb`; `res.send('ok')` belongs to the `http.get`
/// receiver.  Recording it made the unrelated `'ok'` literal look like a
/// constant payload for the `.on` node, and `sink_payload_args_syntactic_const`
/// then suppressed a real SSRF finding (benchmark case `js-ssrf-003`).
#[test]
fn chained_call_takes_no_hoisted_sink_from_receiver_callback() {
    let src = br#"const http = require('http');
app.get('/probe', (req, res) => {
    const target = req.query.url;
    http.get(target, response => {
        res.send('ok');
    }).on('error', e => {
        res.status(500).send(e.message);
    });
});
"#;
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let fc = parse_to_file_cfg(src, "javascript", ts_lang);
    let on_node = fc
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .find(|n| {
            n.call
                .outer_callee
                .as_deref()
                .is_some_and(|c| c.ends_with(".on"))
        });
    if let Some(n) = on_node {
        // Provenance may be absent, or present only from the `.on` node's own
        // argument callback (`res.status(500).send(e.message)`), whose payload
        // is NOT a literal.  What must never happen is inheriting the
        // receiver's constant `'ok'`.
        if let Some(h) = &n.call.hoisted_sink {
            assert!(
                !h.arg_string_literals
                    .iter()
                    .any(|l| l.as_deref() == Some("ok")),
                "chained `.on` node inherited `'ok'` from the receiver's callback: {h:?}"
            );
        }
    }
}

#[test]
fn js_sink_assignment_member_source_is_pre_emitted() {
    let src = b"function f() {\n\
                  const el = document.getElementById('a');\n\
                  el.innerHTML = '<b>' + location.hash + '</b>';\n\
                  el.textContent = location.hash;\n\
                  el.innerHTML = DOMPurify.sanitize(location.search);\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = file_cfg_nodes(&file_cfg);
    let synth: Vec<&&NodeInfo> = nodes
        .iter()
        .filter(|n| {
            n.taint
                .defines
                .as_deref()
                .is_some_and(|d| d.starts_with("__nyx_src_") && d.contains("_rhs"))
        })
        .collect();
    // Only the concatenation written into `innerHTML` gets one: `textContent`
    // is not a sink and the sanitizer call's argument is left to the call.
    assert_eq!(synth.len(), 1, "{synth:?}");
    assert!(
        synth[0]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Source(_)))
    );
    let name = synth[0].taint.defines.clone().unwrap();
    let sink = nodes
        .iter()
        .find(|n| n.taint.uses.contains(&name))
        .expect("the assignment uses the synthetic source");
    assert!(has_sink(sink, Cap::HTML_ESCAPE));
}

#[test]
fn js_for_of_over_source_field_is_a_source() {
    let src = b"function h(req, config) {\n\
                  for (const f of req.body.items) { run(f); }\n\
                  for (const g of config.items) { run(g); }\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let loop_sources: Vec<String> = file_cfg_nodes(&file_cfg)
        .into_iter()
        .filter(|n| {
            n.taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Source(_)))
        })
        .filter_map(|n| n.call.callee.clone())
        .collect();
    assert!(
        loop_sources.iter().any(|c| c == "req.body.items"),
        "{loop_sources:?}"
    );
    assert!(!loop_sources.iter().any(|c| c.contains("config")));
}

#[test]
fn ts_sql_tagged_templates_bind_substitutions() {
    let src = b"import { sql } from 'drizzle-orm';\n\
                import { Prisma } from '@prisma/client';\n\
                async function h(prisma, db, name, col) {\n\
                  await prisma.$queryRaw`SELECT * FROM t WHERE n = ${name}`;\n\
                  await prisma.$queryRaw`SELECT ${Prisma.raw(col)} FROM t WHERE n = ${name}`;\n\
                  await db.execute(sql`select * from t where n = ${name}`);\n\
                  const q = sql`select * from t where n = ${name}`;\n\
                }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
    let raws = js_call_nodes(&file_cfg, "prisma.$queryRaw");
    assert_eq!(raws.len(), 2);
    // Plain substitutions are parameters: no SQL sink.
    assert!(!has_sink(raws[0], Cap::SQL_QUERY));
    // The raw splice is the only payload: `${Prisma.raw(col)}` is the
    // template's second named child.
    assert!(has_sink(raws[1], Cap::SQL_QUERY));
    assert_eq!(
        raws[1].call.sink_payload_args.as_deref(),
        Some(&[1usize][..])
    );
    // A SQL executor fed a parameterized tag is not a sink either.
    let execs = js_call_nodes(&file_cfg, "db.execute");
    assert_eq!(execs.len(), 1);
    assert!(!has_sink(execs[0], Cap::SQL_QUERY));
    // The builder's result is SQL-safe.
    let builder = file_cfg_nodes(&file_cfg)
        .into_iter()
        .find(|n| n.taint.defines.as_deref() == Some("q"))
        .unwrap();
    assert!(
        builder
            .taint
            .labels
            .contains(&DataLabel::Sanitizer(Cap::SQL_QUERY))
    );
}

#[test]
fn ts_query_builder_chain_condition_is_a_sql_sink() {
    let src = b"async function h(repo, name) {\n\
                  await repo.createQueryBuilder('u').leftJoin('u.p', 'p').where(`u.name = '${name}'`).getMany();\n\
                  await repo.createQueryBuilder('u').where({ name }).getMany();\n\
                }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
    let wheres = js_call_nodes(&file_cfg, "QueryBuilder.where");
    assert_eq!(wheres.len(), 2, "both chains rebind to their where link");
    assert!(has_sink(wheres[0], Cap::SQL_QUERY));
    assert_eq!(
        wheres[0].call.sink_payload_args.as_deref(),
        Some(&[0usize][..])
    );
    // An object condition is bound by the ORM.
    assert!(!has_sink(wheres[1], Cap::SQL_QUERY));
}

#[test]
fn ts_query_builder_object_argument_is_bound_only_for_conditions() {
    let src = b"async function h(repo, col, name, dir) {\n\
                  await repo.createQueryBuilder('u').orderBy({ [col]: 'ASC' }).getMany();\n\
                  await repo.createQueryBuilder('u').orderBy({ 'u.name': 'ASC' }).getMany();\n\
                  await repo.createQueryBuilder('u').orderBy({ ...col }).getMany();\n\
                  await repo.createQueryBuilder('u').orderBy({ 'u.name': dir }).getMany();\n\
                  await repo.createQueryBuilder('u').orderBy({ 'u.id': { order: 'DESC', nulls: 'NULLS LAST' } }).getMany();\n\
                  await repo.createQueryBuilder('u').groupBy(new String(col)).getMany();\n\
                  await repo.createQueryBuilder('u').where(new Brackets(q => q.where('a = 1'))).getMany();\n\
                  await repo.createQueryBuilder('u').where(new String(name)).getMany();\n\
                }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
    let order = js_call_nodes(&file_cfg, "QueryBuilder.orderBy");
    assert_eq!(order.len(), 5);
    // A computed key or a spread puts an attacker-chosen column into SQL.
    assert!(has_sink(order[0], Cap::SQL_QUERY));
    assert!(!has_sink(order[1], Cap::SQL_QUERY));
    assert!(has_sink(order[2], Cap::SQL_QUERY));
    // The direction is written into SQL too, so it has to be static.
    assert!(has_sink(order[3], Cap::SQL_QUERY));
    assert!(!has_sink(order[4], Cap::SQL_QUERY));
    let group = js_call_nodes(&file_cfg, "QueryBuilder.groupBy");
    assert!(has_sink(group[0], Cap::SQL_QUERY));
    let wheres = js_call_nodes(&file_cfg, "QueryBuilder.where");
    assert!(
        wheres
            .iter()
            .any(|w| w.call.arg_uses[0].iter().any(|u| u == "name") && has_sink(w, Cap::SQL_QUERY)),
        "where(new String(name)) is not a Brackets group"
    );
    assert!(wheres.iter().any(|w| !has_sink(w, Cap::SQL_QUERY)));
}

#[test]
fn ts_reexported_sql_tag_and_client_values_are_parameterized() {
    // A tag re-exported by a project module, or a client built by a call, is
    // a library tag; only a function the file defines itself is not.
    for src in [
        &b"import { sql } from '@/db';\n\
           async function h(db, name) {\n\
             await db.execute(sql`select * from t where n = ${name}`);\n\
           }"[..],
        &b"import postgres from 'postgres';\n\
           export const sql = postgres(process.env.DB_URL);\n\
           async function h(db, name) {\n\
             await db.execute(sql`select * from t where n = ${name}`);\n\
           }"[..],
    ] {
        let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
        let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
        let execs = js_call_nodes(&file_cfg, "db.execute");
        assert_eq!(execs.len(), 1);
        assert!(
            !has_sink(execs[0], Cap::SQL_QUERY),
            "{}",
            String::from_utf8_lossy(src)
        );
    }
    // An arrow function the file defines is its own tag.
    let src = b"const sql = (s, ...v) => s.join('');\n\
                async function h(db, name) {\n\
                  await db.execute(sql`select * from t where n = ${name}`);\n\
                }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
    let execs = js_call_nodes(&file_cfg, "db.execute");
    assert!(has_sink(execs[0], Cap::SQL_QUERY));
}

#[test]
fn ts_user_defined_sql_tag_is_not_parameterized() {
    // Same shapes as the drizzle test, with no SQL library import: the tag
    // and the `raw` helper are the file's own functions.
    let src = b"function sql(s, ...v) { return s.join(''); }\n\
                async function h(db, name) {\n\
                  await db.execute(sql`select * from t where n = ${name}`);\n\
                }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
    let execs = js_call_nodes(&file_cfg, "db.execute");
    assert_eq!(execs.len(), 1);
    assert!(has_sink(execs[0], Cap::SQL_QUERY));
    let builder = file_cfg_nodes(&file_cfg)
        .into_iter()
        .find(|n| n.call.callee.as_deref() == Some("sql"));
    assert!(builder.is_none_or(|b| {
        !b.taint
            .labels
            .contains(&DataLabel::Sanitizer(Cap::SQL_QUERY))
    }));
}

#[test]
fn ts_query_builder_chain_binds_an_inline_member_source() {
    let src = b"async function h(repo, req) {\n\
                  await repo.createQueryBuilder('u').where(`u.name = '${req.query.name}'`).getMany();\n\
                }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_to_file_cfg(src, "typescript", ts_lang);
    let wheres = js_call_nodes(&file_cfg, "QueryBuilder.where");
    assert_eq!(wheres.len(), 1, "the chain rebinds to its where link");
    assert!(has_sink(wheres[0], Cap::SQL_QUERY));
    // The inline `req.query.name` is bound to the where condition's argument.
    assert!(
        wheres[0].call.arg_uses[0]
            .iter()
            .any(|u| u.starts_with("__nyx_src_")),
        "{:?}",
        wheres[0].call.arg_uses
    );
}

#[test]
fn js_sink_assignment_from_source_receiver_call_keeps_the_sink() {
    let src = b"function f() {\n\
                  location.href = location.hash.substring(1);\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = file_cfg_nodes(&file_cfg);
    let synth = nodes
        .iter()
        .find(|n| {
            n.taint
                .defines
                .as_deref()
                .is_some_and(|d| d.contains("_rhs"))
        })
        .expect("location.hash is pre-emitted");
    let name = synth.taint.defines.clone().unwrap();
    let sink = nodes
        .iter()
        .find(|n| n.taint.uses.contains(&name))
        .unwrap_or_else(|| panic!("no node uses {name}: {nodes:#?}"));
    assert!(
        sink.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(_))),
        "{sink:#?}"
    );
}

/// The page's own origin parts are not attacker input: same-origin
/// navigation built from them gets no pre-emitted Source, while the path or
/// query of the location still does.
#[test]
fn js_sink_assignment_from_own_origin_has_no_source() {
    let count = |body: &str| {
        let src = format!("function f(name) {{\n  {body}\n}}");
        let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
        let file_cfg = parse_to_file_cfg(src.as_bytes(), "javascript", ts_lang);
        file_cfg_nodes(&file_cfg)
            .iter()
            .filter(|n| {
                n.taint
                    .defines
                    .as_deref()
                    .is_some_and(|d| d.starts_with("__nyx_src_") && d.contains("_rhs"))
            })
            .count()
    };
    assert_eq!(
        count("window.location.href = window.location.origin + window.location.pathname;"),
        0
    );
    assert_eq!(
        count("window.location.href = `/auth/${name}?host=${window.location.host}`;"),
        0
    );
    assert_eq!(
        count("window.location.href = window.location.origin + window.location.search;"),
        1
    );
    assert_eq!(
        count("window.location.href = window.location.hash.slice(1);"),
        1
    );
}

#[test]
fn ruby_connection_chain_keeps_the_connection_segment() {
    for src in [
        &b"def f(q)\n  ActiveRecord::Base.connection.execute(q)\nend"[..],
        b"def f(q)\n  Report.connection.execute(\n    \"S\" + q\n  )\nend",
        b"def f(q)\n  Report.lease_connection.execute(q)\nend",
    ] {
        assert!(
            ruby_has_sink(src, Cap::SQL_QUERY),
            "{}",
            String::from_utf8_lossy(src)
        );
    }
    assert!(!ruby_has_sink(
        b"def f(q)\n  Report.execute(q)\nend",
        Cap::SQL_QUERY
    ));
    assert!(!ruby_has_sink(
        b"def f(q)\n  Report.connection.reload(q)\nend",
        Cap::SQL_QUERY
    ));
}

#[test]
fn rust_receiver_decl_type_follows_the_declaration() {
    use crate::ssa::type_facts::TypeKind;
    let src = br#"
use rusqlite::Connection;
use std::sync::{Arc, Mutex};
struct Store { conn: Connection, pool: Arc<Mutex<Connection>>, log: Vec<String>, other: Other }
struct Other { n: u32 }
impl Store {
    fn field(&self) { self.conn.execute("a", []); }
    fn field_chain(&self) { self.conn.execute("b", []).unwrap(); }
    fn locked(&self) { let c = self.pool.lock().unwrap(); c.execute("c", []); }
    fn not_conn(&self) { self.log.push(1); self.other.touch(); }
    fn no_self() { self.conn.execute("d", []); }
    fn shadowed(&self) { let c = self.pool.lock().unwrap(); let c = make(); c.run_it(); }
    fn closure_shadow(&self) { let c = self.pool.lock().unwrap(); items.iter().for_each(|c| c.visit_it()); }
}
fn annotated() { let c: Connection = open_db(); c.execute("e", []); }
fn formal(pool: &Arc<Mutex<Connection>>) { let g = pool.lock().unwrap(); g.execute("f", []); }
fn pool_formal(pool: &Pool) { let g = pool.get().unwrap(); g.execute("g", []); }
fn plain_formal(conn: &Connection) { conn.execute("h", []); }
"#;
    let types = rust_receiver_decl_types(src);
    let kind_of = |callee_part: &str| {
        types
            .iter()
            .find(|(c, _)| c.contains(callee_part))
            .unwrap_or_else(|| panic!("no call node for {callee_part}: {types:?}"))
            .1
            .clone()
    };
    let conn = Some(TypeKind::DatabaseConnection);
    assert_eq!(kind_of("self.conn.execute"), conn, "{types:?}");
    assert_eq!(kind_of("c.execute"), conn);
    assert_eq!(kind_of("g.execute"), conn);
    assert_eq!(kind_of("self.log.push"), None);
    assert_eq!(kind_of("self.other.touch"), None);
    assert_eq!(kind_of("c.run_it"), None, "a later let shadows the guard");
    assert_eq!(
        kind_of("c.visit_it"),
        None,
        "a closure formal shadows the guard"
    );
    let no_self: Vec<_> = types
        .iter()
        .filter(|(c, _)| c.contains("self.conn.execute(\"d\""))
        .collect();
    assert!(no_self.iter().all(|(_, k)| k.is_none()), "{no_self:?}");
    let pool_get: Vec<_> = types
        .iter()
        .filter(|(c, _)| c.starts_with("g.execute(\"g\""))
        .collect();
    assert!(pool_get.iter().all(|(_, k)| k.is_none()), "{pool_get:?}");
}

#[test]
fn ruby_bare_identifier_argument_is_an_implicit_call_unless_bound() {
    let calls = |body: &str| {
        let src = format!("class C\n  def a(formal)\n{body}\n  end\nend\n");
        ruby_nested_callees(src.as_bytes(), "redirect_to")
            .unwrap_or_else(|| panic!("no redirect_to node in {src}"))
    };
    assert_eq!(calls("    redirect_to helper"), ["redirect_to", "helper"]);
    assert_eq!(calls("    redirect_to helper()"), ["redirect_to", "helper"]);
    // Locals, formals and block parameters are variables.
    assert!(
        calls("    helper = 1\n    redirect_to helper")
            .iter()
            .all(|c| c != "helper")
    );
    assert!(
        calls("    redirect_to formal")
            .iter()
            .all(|c| c != "formal")
    );
    assert!(
        calls("    [1].each { |helper| redirect_to helper }")
            .iter()
            .all(|c| c != "helper")
    );
    assert!(
        calls("    a, helper = pair\n    redirect_to helper")
            .iter()
            .all(|c| c != "helper")
    );
    assert!(
        calls("    for helper in list\n      redirect_to helper\n    end")
            .iter()
            .all(|c| c != "helper")
    );
    assert!(
        calls("    begin\n      go\n    rescue => helper\n      redirect_to helper\n    end")
            .iter()
            .all(|c| c != "helper")
    );
    // A name bound later in the method is still a variable: nothing is
    // guessed about control flow.
    assert!(
        calls("    redirect_to helper\n    helper = 1")
            .iter()
            .all(|c| c != "helper")
    );
    // A name that carries a label keeps its label handling.
    assert!(
        calls("    redirect_to params")
            .iter()
            .all(|c| c != "params")
    );
}

#[test]
fn c_short_circuit_condition_assignment_is_a_source_node() {
    let src = b"void f(void) {\n char *x;\n if ((x = getenv(\"T\")) == NULL || strlen(x) > 5) return;\n system(x);\n}\n";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let (g, _entry) = parse_and_build(src, "c", ts_lang);
    let n = g
        .node_indices()
        .find(|&i| g[i].taint.defines.as_deref() == Some("x") && g[i].kind == StmtKind::If)
        .expect("the assigning operand defines x");
    assert_eq!(g[n].call.callee.as_deref(), Some("getenv"));
    assert!(
        g[n].taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Source(_)))
    );
}

#[test]
fn c_condition_assignment_target_is_not_a_read() {
    let src =
        b"void f(void) {\n char *cmd = getenv(\"X\");\n if ((cmd = safe) == NULL) return;\n}\n";
    let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
    let (g, _entry) = parse_and_build(src, "c", ts_lang);
    let n = g
        .node_indices()
        .find(|&i| g[i].taint.defines.as_deref() == Some("cmd") && g[i].kind == StmtKind::If)
        .expect("the condition defines cmd");
    assert_eq!(g[n].taint.uses, vec!["safe".to_string()]);
}

#[test]
fn c_call_through_a_local_function_pointer_has_no_function_callee() {
    // `cmp` is a variable here, so the call must not resolve to a function
    // that shares the name in this or another file.
    let callees_of = |src: &[u8]| -> Vec<String> {
        let ts_lang = Language::from(tree_sitter_c::LANGUAGE);
        let (g, _entry) = parse_and_build(src, "c", ts_lang);
        g.node_indices()
            .filter_map(|i| g[i].call.callee.clone())
            .collect()
    };
    let local = callees_of(
        b"int f(int (*pick)(const char *, const char *), const char *s) {\n int (*cmp)(const char *, const char *) = pick;\n int a = cmp(s, s);\n int b = pick(s, s);\n return a + b;\n}\n",
    );
    assert!(local.iter().any(|c| c == "(*cmp)"), "{local:?}");
    assert!(local.iter().any(|c| c == "(*pick)"), "{local:?}");
    let global = callees_of(b"int g(const char *s) { return cmp(s, s); }\n");
    assert!(global.iter().any(|c| c == "cmp"), "{global:?}");
}

/// A block argument (`&blk`) is not a positional argument, so it must not
/// change the call's arity or add an `arg_uses` group.
#[test]
fn ruby_block_argument_is_not_positional() {
    let src = b"
def outer(p, blk)
  inner(p, &blk)
end
";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "ruby", ts_lang);
    let call = ruby_call_node(&file_cfg, 1, "inner");
    assert_eq!(call.call.arg_uses, vec![vec!["p".to_string()]]);
}

/// Keyword arguments aimed at a same-file method move to the slot of the
/// parameter of that name; omitted parameters leave an empty slot.
#[test]
fn ruby_keyword_args_follow_callee_parameter_order() {
    let src = b"
def target(a, dir: '.', name: 'x')
  use(a, dir, name)
end
def outer(p, q)
  target(p, name: q)
end
";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "ruby", ts_lang);
    let call = ruby_call_node(&file_cfg, 2, "target");
    assert_eq!(
        call.call.arg_uses,
        vec![vec!["p".to_string()], vec![], vec!["q".to_string()]]
    );
}

/// A keyword the callee does not declare leaves the call in syntactic order.
#[test]
fn ruby_unknown_keyword_keeps_syntactic_order() {
    let src = b"
def target(a, dir: '.')
  use(a, dir)
end
def outer(p, q)
  target(p, other: q)
end
";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "ruby", ts_lang);
    let call = ruby_call_node(&file_cfg, 2, "target");
    assert_eq!(
        call.call.arg_uses,
        vec![vec!["p".to_string()], vec!["q".to_string()]]
    );
}

/// Optional and keyword parameters count as parameters; splat and block
/// parameters do not.
#[test]
fn ruby_param_kinds_cover_optional_and_keyword() {
    let src = b"
def target(a, b = 1, *rest, c:, d: 2, &blk)
  use(a)
end
";
    let ts_lang = Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "ruby", ts_lang);
    let names: Vec<_> = file_cfg
        .summaries
        .iter()
        .find(|(k, _)| k.name == "target")
        .map(|(_, s)| s.param_names.clone())
        .expect("summary for target");
    assert_eq!(names, vec!["a", "b", "c", "d"]);
}

#[cfg(test)]
mod popen_shell_shape_tests {
    use crate::cfg::literals::extract_shell_array_payload_idents;
    use tree_sitter::Parser;

    fn matches(src: &str) -> usize {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter_python::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let stmt = tree.root_node().named_child(0).unwrap();
        let call = stmt.named_child(0).unwrap();
        extract_shell_array_payload_idents(call, src.as_bytes()).len()
    }

    #[test]
    fn popen_shapes_that_run_code() {
        for src in [
            r#"Popen(["bash", "-lc", x])"#,
            r#"Popen(("bash", "-c", x))"#,
            r#"Popen(["env", "bash", "-c", x])"#,
            r#"Popen(["sudo", "-u", "root", "sh", "-c", x])"#,
            r#"Popen(["python", "-c", x])"#,
            r#"Popen(args=["bash", "-c", f"echo {x}"])"#,
            r#"Popen([x, "a"])"#,
            r#"Popen(args=[x, "a"])"#,
            r#"Popen(["bash", "-c", x], **opts)"#,
        ] {
            assert_eq!(matches(src), 1, "{src}");
        }
    }

    #[test]
    fn popen_shapes_that_do_not() {
        for src in [
            r#"Popen(["git", "log", x])"#,
            r#"Popen(["bash", "run.sh", x])"#,
            r#"Popen(["bash", "-c", "ls"])"#,
            r#"Popen(args=["git", "log", x])"#,
            r#"Popen(x)"#,
            r#"other([x, "a"])"#,
        ] {
            assert_eq!(matches(src), 0, "{src}");
        }
    }
}

#[test]
fn go_elem_base_with_other_write_routes_is_unstable() {
    let wrap = |mid: &str| {
        format!(
            "package p\nfunc f(s string) {{\n  parts := strings.Split(s, \" \")\n  {mid}\n  use(parts[0])\n}}"
        )
    };
    for mid in [
        "sort.Strings(parts)",
        "copy(parts, other)",
        "fill(parts)",
        "p := &parts; (*p)[0] = s",
        "q := parts; q[0] = s",
        "parts[0] = s",
        "set := func() { parts[0] = s }; set()",
        "r := parts[1:]; r[0] = s",
        "parts = append(parts, s)",
    ] {
        assert!(go_elem_base_unstable_in(&wrap(mid)), "{mid}");
    }
    for mid in [
        "n := len(parts)",
        "i := 1; _ = parts[i]",
        "for _, p := range parts { use(p) }",
        "parts = strings.Split(s, \",\")",
        "",
    ] {
        assert!(!go_elem_base_unstable_in(&wrap(mid)), "{mid}");
    }
}

#[test]
fn go_constant_index_reads_are_recorded() {
    let src = b"package p\n\
        func f(s string) {\n\
          parts := strings.Split(s, \" \")\n\
          x := parts[0]\n\
          y := parts[i]\n\
          if parts[1] != \"asc\" { return }\n\
          parts[2] = s\n\
          z := parts[0] + parts[1]\n\
          w := strings.Join(parts, parts[0])\n\
        }";
    let reads = go_elem_reads_of(src);
    assert!(reads.contains(&vec!["parts[0]".to_string()]), "{reads:?}");
    assert!(reads.contains(&vec!["parts[1]".to_string()]), "{reads:?}");
    assert!(
        reads.contains(&vec!["parts[0]".to_string(), "parts[1]".to_string()]),
        "{reads:?}"
    );
    // Variable index, an element store, and a base that is also read whole
    // record nothing.
    assert!(
        reads
            .iter()
            .flatten()
            .all(|e| e != "parts[2]" && e != "parts[i]"),
        "{reads:?}"
    );
    assert_eq!(reads.len(), 3, "{reads:?}");
}

fn remote_source_nodes(file_cfg: &FileCfg) -> Vec<&NodeInfo> {
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| {
            n.taint
                .labels
                .contains(&DataLabel::Source(Cap::REMOTE_CONTENT))
        })
        .collect()
}

#[test]
fn js_same_origin_response_is_not_a_source() {
    // A path on the page's own origin returns the program's data; an
    // absolute URL or one the builder cannot read keeps the label.
    let src = b"import axios from 'axios';\n\
                async function f(u, id) {\n\
                  const a = await fetch('/api/notice');\n\
                  const b = await axios.get(`/api/pages/${id}`);\n\
                  const c = await fetch('https://cms.example.com/x');\n\
                  const d = await axios.get(u);\n\
                  const e = await fetch('//cms.example.com/x');\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let defined: Vec<_> = remote_source_nodes(&file_cfg)
        .iter()
        .filter_map(|n| n.taint.defines.clone())
        .collect();
    assert_eq!(defined, vec!["c", "d", "e"]);
}

#[test]
fn js_promise_chain_head_keeps_then_callbacks() {
    // The chain is rebound to its head so the URL sink sees the head's
    // arguments; the `.then` callbacks, not the `.catch` one, receive the
    // resolved value.
    let src = b"import axios from 'axios';\n\
                function f(u, show, report) {\n\
                  axios.get(u).then(show).catch(report).then((r) => r);\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = js_call_nodes(&file_cfg, "axios.get");
    assert_eq!(nodes.len(), 1);
    assert!(has_sink(nodes[0], Cap::SSRF));
    assert!(
        nodes[0]
            .taint
            .labels
            .contains(&DataLabel::Source(Cap::REMOTE_CONTENT))
    );
    let cbs = &nodes[0].call.resolved_value_callbacks;
    assert_eq!(cbs.len(), 2, "{cbs:?}");
    assert_eq!(cbs[0], "show");
}

#[test]
fn js_response_call_with_encoded_url_keeps_its_source() {
    // The sanitizer in the URL does not stand in for the client call.
    let src = b"import ky from 'ky';\n\
                async function f(id) {\n\
                  const a = await ky.get(`https://cms.example.com/a/${encodeURIComponent(id)}`).json();\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let nodes = remote_source_nodes(&file_cfg);
    assert_eq!(nodes.len(), 1);
    assert!(
        nodes[0]
            .call
            .callee
            .as_deref()
            .is_some_and(|c| c.starts_with("ky.get("))
    );
    assert!(
        !nodes[0]
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(_)))
    );
}

#[test]
fn js_fetch_in_file_without_imports_is_a_source() {
    // The global `fetch` needs no import binding; a `.then` chain whose
    // callback holds the sink keeps the source on its head.
    let src = b"function f(u) {\n\
                  fetch(u).then((r) => r.text()).then((h) => { document.write(h); });\n\
                }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    assert_eq!(remote_source_nodes(&file_cfg).len(), 1);
}

#[test]
fn js_response_sources_follow_bindings_and_base_urls() {
    let src = br#"import axios from 'axios';
      function local(fetch, axios) {
        const a = fetch('https://example.invalid');
        const b = axios.get('https://example.invalid');
      }
      function global() {
        const c = fetch /* comment */ ('https://example.invalid');
        const d = axios.get('/article', {baseURL: 'https://example.invalid'});
        const e = axios({url: '/article', ...options});
        const f = axios({url: '/article', url: 'https://example.invalid'});
        const g = axios.get('/article', {baseURL: '/api'});
      }"#;
    let file = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let mut names: Vec<_> = remote_source_nodes(&file)
        .iter()
        .filter_map(|n| n.taint.defines.as_deref())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["c", "d", "e", "f"]);
}

#[test]
fn js_receivers_replaced_before_the_render_callback() {
    let src = br#"import DOMPurify from "dompurify";
        function example() {
            fetch("https://example.invalid").then(() => "local").then(markup => { document.write(markup); });
            const resp = window.fetch("https://example.invalid");
        }"#;
    let cfg = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let nodes: Vec<_> = cfg
        .bodies
        .iter()
        .flat_map(|body| body.graph.node_weights())
        .collect();
    assert!(nodes.iter().any(|n| {
        n.call.raw_fetch_response
            && n.call.callee.as_deref() == Some("window.fetch")
            && n.taint
                .labels
                .contains(&DataLabel::Source(Cap::REMOTE_CONTENT))
    }));
    assert!(
        nodes
            .iter()
            .filter(|n| n
                .call
                .callee
                .as_deref()
                .is_some_and(|c| c.ends_with("then")))
            .all(|n| !n
                .taint
                .labels
                .contains(&DataLabel::Source(Cap::REMOTE_CONTENT)))
    );
}

#[test]
fn js_private_dom_writes_require_an_unescaped_node() {
    let src = br#"function render(html, iframe) {
        const detached = document.createElement("div");
        const privateAlias = detached;
        privateAlias.innerHTML = html;
        const later = document.createElement("div");
        later.innerHTML = html;
        document.body.appendChild(later);
        const early = document.createElement("div");
        opaque(early);
        early.innerHTML = html;
        iframe.contentDocument?.write(html);
    }"#;
    let cfg = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let snippets: Vec<_> = cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| n.call.page_markup)
        .map(|n| std::str::from_utf8(&src[n.ast.span.0..n.ast.span.1]).unwrap())
        .collect();
    assert!(snippets.iter().any(|s| s.starts_with("later.innerHTML")));
    assert!(snippets.iter().any(|s| s.starts_with("early.innerHTML")));
    assert!(
        snippets
            .iter()
            .any(|s| s.starts_with("iframe.contentDocument"))
    );
    assert!(
        snippets
            .iter()
            .all(|s| !s.starts_with("privateAlias.innerHTML"))
    );
}

#[test]
fn js_http_default_base_is_shared_by_client_aliases() {
    let src = br#"import axios from "axios";
        const proxy=axios;
        const defaults=proxy.defaults;
        defaults.baseURL="https://content.example.invalid";
        async function render() {const received = await axios.get("/notice");}"#;
    let cfg = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    assert!(
        remote_source_nodes(&cfg)
            .iter()
            .any(|n| n.taint.defines.as_deref() == Some("received"))
    );
}

#[test]
fn js_detached_dom_names_repeat_in_disjoint_functions() {
    let src=br#"function privatePane(html) {const target=document.createElement('div');target.innerHTML=html;return target.textContent;}
    function visiblePane(html) {const target=document.createElement('article');target.innerHTML=html;document.body.append(target);}"#;
    let cfg = parse_to_file_cfg(
        src,
        "javascript",
        Language::from(tree_sitter_javascript::LANGUAGE),
    );
    let writers: Vec<_> = cfg
        .bodies
        .iter()
        .flat_map(|body| body.graph.node_weights())
        .filter(|n| n.call.page_markup)
        .filter_map(|n| n.ast.enclosing_func.as_deref())
        .collect();
    assert_eq!(writers, ["visiblePane"]);
}

#[test]
fn js_mutations_resolve_to_the_declared_client() {
    for (setup, external) in [
        (
            "let copy; {copy=axios;} copy.defaults.baseURL='https://docs.example.invalid';",
            true,
        ),
        (
            "function configure(axios){ axios.defaults.baseURL='https://docs.example.invalid'; }",
            false,
        ),
    ] {
        let src = format!(
            "import axios from 'axios'; {setup} export async function read(){{const response=await axios.get('/article');}}"
        );
        let cfg = parse_to_file_cfg(
            src.as_bytes(),
            "javascript",
            Language::from(tree_sitter_javascript::LANGUAGE),
        );
        assert_eq!(
            remote_source_nodes(&cfg)
                .into_iter()
                .any(|n| n.taint.defines.as_deref() == Some("response")),
            external,
            "{setup}"
        );
    }
}

#[test]
fn go_cookie_header_confines_only_the_field_value() {
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    for (fields, statement, expected) in [
        (
            r#"Name:"accent", Value:raw"#,
            r#"w.Header().Add("Set-Cookie", c.String())"#,
            true,
        ),
        (
            r#"Name:"accent", Domain:raw, Value:"blue""#,
            r#"w.Header().Add("Set-Cookie", c.String())"#,
            false,
        ),
        (
            r#"Name:"accent", Value:raw"#,
            r#"w.Header().Add("Location", c.String())"#,
            false,
        ),
        (
            r#"Name:"accent", Value:raw"#,
            r#"w.Header().Add("Set-Cookie", fmt.Sprintf("%.2s", c.String()))"#,
            false,
        ),
        (
            r#"Name:"accent", Value:raw"#,
            r#"w.Header().Add("Set-Cookie", fmt.Sprintf("%s; Secure", c.String()))"#,
            true,
        ),
        (
            r#"Name:"accent", Value:raw"#,
            r#"update(c); w.Header().Add("Set-Cookie", c.String())"#,
            false,
        ),
    ] {
        let src = format!(
            "package p\nimport (\"net/http\";\"fmt\")\nfunc f(w http.ResponseWriter, raw string) {{ c := &http.Cookie{{{fields}}}; {statement} }}"
        );
        let (cfg, _) = parse_and_build(src.as_bytes(), "go", ts_lang.clone());
        let header = cfg
            .node_weights()
            .find(|n| {
                n.call
                    .callee
                    .as_ref()
                    .is_some_and(|c| c.ends_with(".Header().Add"))
            })
            .expect("header sink");
        let tree = header.call.nested_calls.as_ref().expect("nested calls");
        assert_eq!(
            tree.confined_go_cookie_value == Some(crate::cfg::GoCookieValue::EntirePayload),
            expected,
            "{src}: {tree:?}"
        );
    }
}
