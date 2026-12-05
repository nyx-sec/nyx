use super::*;
use crate::cfg::helpers::first_call_ident;

#[test]
fn first_call_ident_skips_lambda_body() {
    // `process(lambda: eval(dangerous))`, Python-style.
    // first_call_ident should return "process", not "eval".
    let src = b"process(lambda: eval(dangerous))";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let tree = parse_tree(src, ts_lang);
    let root = tree.root_node();
    let result = first_call_ident(root, "python", src);
    assert_eq!(result.as_deref(), Some("process"));
}

#[test]
fn first_call_ident_skips_arrow_function_body() {
    // `process(() => eval(dangerous))`, JS arrow function in argument.
    let src = b"process(() => eval(dangerous))";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let tree = parse_tree(src, ts_lang);
    let root = tree.root_node();
    let result = first_call_ident(root, "javascript", src);
    assert_eq!(result.as_deref(), Some("process"));
}

#[test]
fn first_call_ident_skips_named_function_in_arg() {
    // `process(function inner() { eval(dangerous); })`, named function expression in arg.
    let src = b"process(function inner() { eval(dangerous); })";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let tree = parse_tree(src, ts_lang);
    let root = tree.root_node();
    let result = first_call_ident(root, "javascript", src);
    assert_eq!(result.as_deref(), Some("process"));
}

#[test]
fn first_call_ident_normal_nested_call() {
    // `outer(inner(x))`, inner is NOT behind a function boundary, should be reachable.
    let src = b"outer(inner(x))";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let tree = parse_tree(src, ts_lang);
    let root = tree.root_node();
    let result = first_call_ident(root, "javascript", src);
    // first_call_ident returns the first call it encounters (outer)
    assert_eq!(result.as_deref(), Some("outer"));
}

#[test]
fn first_call_ident_finds_call_not_blocked_by_function() {
    // Ensure a call at the same level as a function literal is still found.
    // `[function() {}, actual_call()]`, array with function and call.
    let src = b"[function() {}, actual_call()]";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let tree = parse_tree(src, ts_lang);
    let root = tree.root_node();
    let result = first_call_ident(root, "javascript", src);
    assert_eq!(result.as_deref(), Some("actual_call"));
}

// ── Callee classification with nested function regression ───────────

#[test]
fn callee_not_resolved_from_nested_function_arg() {
    // `safe_wrapper(function() { eval(user_input); })`, the CFG for the
    // outer call should resolve the callee as "safe_wrapper", never "eval".
    let src = b"function f() { safe_wrapper(function() { eval(user_input); }); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);

    // Find the node whose callee is "safe_wrapper"
    let body = &file_cfg.bodies[1]; // function body
    let has_safe = body
        .graph
        .node_weights()
        .any(|info| info.call.callee.as_deref() == Some("safe_wrapper"));
    assert!(has_safe, "expected a node with callee 'safe_wrapper'");

    // The outer body should NOT have a node with callee "eval" attributed
    // to the outer expression, eval lives inside the nested function body.
    let outer_eval = body.graph.node_weights().any(|info| {
        info.call.callee.as_deref() == Some("eval") && info.ast.enclosing_func.is_none()
    });
    assert!(
        !outer_eval,
        "eval should not appear as a callee in the outer scope from a nested function"
    );
}

// ── callee-site metadata extraction ──────────────────────────────────

/// Callees collected into `LocalFuncSummary` should now carry structured
/// arity, receiver, and qualifier fields, not just a bare name.
#[test]
fn local_summary_callees_carry_arity_and_receiver() {
    // Two calls: one is a plain function call with 2 args, the other is
    // a method call on an explicit receiver.
    let src = br"
            function outer(x, y) {
                helper(x, y);
                obj.method(x);
            }
        ";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let summaries = &file_cfg.summaries;

    // Pull the outer function's summary.
    let (_key, outer) = summaries
        .iter()
        .find(|(k, _)| k.name == "outer")
        .expect("outer summary should exist");

    // Both calls should be recorded.
    let helper_site = outer
        .callees
        .iter()
        .find(|c| c.name == "helper")
        .expect("helper call should be recorded with structured metadata");
    assert_eq!(
        helper_site.arity,
        Some(2),
        "helper has 2 positional args at the call site"
    );
    assert_eq!(
        helper_site.receiver, None,
        "helper is not a method call — no receiver"
    );

    // JS `obj.method(x)` is a CallFn in tree-sitter-javascript whose
    // `function` child is a `member_expression`.  push_node now unwraps
    // that member expression and populates the structured `receiver`
    // field directly, so `qualifier` stays `None`.
    let method_site = outer
        .callees
        .iter()
        .find(|c| c.name.ends_with("method"))
        .expect("method call should be recorded");
    assert_eq!(method_site.arity, Some(1), "method has 1 positional arg");
    assert_eq!(
        method_site.receiver.as_deref(),
        Some("obj"),
        "js CallFn over member_expression should populate structured receiver"
    );
    assert_eq!(
        method_site.qualifier, None,
        "qualifier is suppressed once receiver is populated"
    );
}

/// JS `obj.method(x)` is modeled as `call_expression` whose `function`
/// child is a `member_expression`.  Kind::CallFn push_node must surface
/// the receiver identifier through `CallMeta.receiver`.
#[test]
fn local_summary_callees_js_method_receiver() {
    let src = br"
            function outer(obj, x) {
                obj.method(x);
            }
        ";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let (_key, outer) = file_cfg
        .summaries
        .iter()
        .find(|(k, _)| k.name == "outer")
        .expect("js outer summary should exist");

    let method_site = outer
        .callees
        .iter()
        .find(|c| c.name.ends_with("method"))
        .expect("js method call should be recorded");
    assert_eq!(method_site.arity, Some(1));
    assert_eq!(
        method_site.receiver.as_deref(),
        Some("obj"),
        "js CallFn over member_expression should populate structured receiver"
    );
}

/// Python `obj.method(x)` is modeled as `call` whose `function` child is
/// an `attribute`.  Kind::CallFn push_node must surface the receiver
/// identifier through `CallMeta.receiver`.
#[test]
fn local_summary_callees_python_method_receiver() {
    let src = b"
def outer(obj, x):
    obj.method(x)
";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "python", ts_lang);
    let (_key, outer) = file_cfg
        .summaries
        .iter()
        .find(|(k, _)| k.name == "outer")
        .expect("python outer summary should exist");

    let method_site = outer
        .callees
        .iter()
        .find(|c| c.name.ends_with("method"))
        .expect("python method call should be recorded");
    assert_eq!(method_site.arity, Some(1));
    assert_eq!(
        method_site.receiver.as_deref(),
        Some("obj"),
        "python CallFn over attribute should populate structured receiver"
    );
}

/// Java `obj.method(x)` IS classified as CallMethod (via
/// `method_invocation`), so the structured `receiver` field
/// should be populated directly rather than falling through to
/// the `qualifier` dotted-name fallback.
#[test]
fn local_summary_callees_java_method_receiver() {
    let src = br"
class Outer {
    void outer(Bar obj, int x) {
        obj.method(x);
    }
}
";
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "java", ts_lang);
    let (_key, outer) = file_cfg
        .summaries
        .iter()
        .find(|(k, _)| k.name == "outer")
        .expect("java outer summary should exist");

    let method_site = outer
        .callees
        .iter()
        .find(|c| c.name.ends_with("method"))
        .expect("java method call should be recorded");
    assert_eq!(method_site.arity, Some(1));
    assert_eq!(
        method_site.receiver.as_deref(),
        Some("obj"),
        "java CallMethod should populate the structured receiver field"
    );
}

/// Python keyword arguments should be captured separately from positional
/// `arg_uses` and surfaced through `CallMeta.kwargs` as `(name, uses)`.
#[test]
fn call_node_kwargs_populated_for_python() {
    let src = b"
def outer(cmd):
    subprocess.run(cmd, shell=True, check=False)
";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "python", ts_lang);
    let call_node = cfg
        .node_weights()
        .find(|n| {
            n.kind == StmtKind::Call && n.call.callee.as_deref().is_some_and(|c| c.ends_with("run"))
        })
        .expect("subprocess.run call node should exist");

    // Receiver (`subprocess`) is a separate channel on `CallMeta.receiver`;
    // `arg_uses` holds positional arguments only. Keyword args must not
    // appear in positional slots.
    assert_eq!(
        call_node.call.arg_uses.len(),
        1,
        "arg_uses should be [cmd] — receiver is separate, kwargs are not positional"
    );
    assert_eq!(call_node.call.arg_uses[0], vec!["cmd".to_string()]);
    assert_eq!(call_node.call.receiver.as_deref(), Some("subprocess"));

    let kwargs = &call_node.call.kwargs;
    assert_eq!(kwargs.len(), 2, "two keyword arguments expected");
    assert_eq!(kwargs[0].0, "shell");
    assert_eq!(kwargs[1].0, "check");
}

/// JS object-literal positional args lift their `pair` children into
/// `kwargs` so consumers like xml_config's `processEntities` /
/// `resolve_entities` opt-in detector can read them without re-walking
/// the tree-sitter AST.
#[test]
fn call_node_kwargs_lifts_javascript_object_literal_pairs() {
    let src = br"
            function outer(cmd) {
                child_process.exec(cmd, { shell: true });
            }
        ";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);
    let call_node = cfg
        .node_weights()
        .find(|n| {
            n.kind == StmtKind::Call
                && n.call
                    .callee
                    .as_deref()
                    .is_some_and(|c| c.ends_with("exec"))
        })
        .expect("child_process.exec call node should exist");
    let kwargs = &call_node.call.kwargs;
    assert!(
        kwargs
            .iter()
            .any(|(k, vs)| k == "shell" && vs.iter().any(|v| v == "true")),
        "JS object-literal `{{ shell: true }}` should surface as kwarg, got {kwargs:?}"
    );
}

/// Ordinals on callees should match `CallMeta.call_ordinal` so
/// downstream consumers can address a specific call site.
#[test]
fn local_summary_callees_have_distinct_ordinals() {
    let src = br"
            function outer() {
                a();
                a();
                b();
            }
        ";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let (_key, outer) = file_cfg
        .summaries
        .iter()
        .find(|(k, _)| k.name == "outer")
        .unwrap();

    // Dedup key is (name, arity, receiver, qualifier, ordinal), the two
    // `a()` sites have different ordinals, so both must appear.
    let a_sites: Vec<_> = outer.callees.iter().filter(|c| c.name == "a").collect();
    assert_eq!(
        a_sites.len(),
        2,
        "two a() calls should produce two entries with distinct ordinals, got: {:?}",
        a_sites
    );
    let ord0 = a_sites[0].ordinal;
    let ord1 = a_sites[1].ordinal;
    assert_ne!(ord0, ord1, "ordinals must differ across sites");
}

/// `CalleeSite.span` should carry the 1-based (line, col) of each call's
/// node span so downstream consumers (surface map, datastore/external
/// detectors) can render real coordinates instead of `line: 0`.
#[test]
fn callee_site_span_carries_line_and_column() {
    // Three calls on three different lines.  The leading newline puts
    // line 1 at the blank line; `helper(x, y);` is on line 3, etc.
    let src = b"
function outer(obj, x, y) {
    helper(x, y);
    obj.method(x);
}
";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let (_key, outer) = file_cfg
        .summaries
        .iter()
        .find(|(k, _)| k.name == "outer")
        .expect("outer summary should exist");

    let helper_site = outer
        .callees
        .iter()
        .find(|c| c.name == "helper")
        .expect("helper call should be recorded");
    let (line, col) = helper_site.span.expect("span populated at CFG-build time");
    assert_eq!(line, 3, "helper(...) sits on the 3rd source line");
    assert!(col >= 5, "indented 4 spaces — column is 1-based and > 4");

    let method_site = outer
        .callees
        .iter()
        .find(|c| c.name.ends_with("method"))
        .expect("method call should be recorded");
    let (mline, _) = method_site.span.expect("method span populated");
    assert_eq!(mline, 4, "obj.method(x) on line 4");
}

#[test]
fn nested_calls_separates_sanitized_and_sibling_operands() {
    let src =
        b"function f(name, bio) { const html = \"<p>\" + escapeHtml(name) + \"</p>\" + bio; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let tree = nested_calls_of(&cfg, "escapeHtml").expect("record for a call beside an operand");
    assert_eq!(tree.calls.len(), 1);
    assert_eq!(tree.anchor, Some(0));
    let name = occ(tree, "name");
    assert_eq!(name.len(), 1);
    assert_eq!((name[0].call, name[0].slot), (Some(0), CallSlot::Arg(0)));
    let bio = occ(tree, "bio");
    assert_eq!(bio.len(), 1);
    assert_eq!(bio[0].call, None, "`bio` sits outside every call");
    assert!(
        occ(tree, "html").is_empty(),
        "the declared name is written, not read"
    );
}

#[test]
fn nested_calls_absent_for_a_single_call_statement() {
    let src = b"function f(x) { const y = g(x); h(y.a, y); return k(x); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    for i in cfg.node_indices() {
        assert!(
            cfg[i].call.nested_calls.is_none(),
            "single-call node {:?} must not carry a record",
            cfg[i].call.callee
        );
    }
}

#[test]
fn nested_calls_records_wrapper_argument_positions_go() {
    let src = b"package main\nfunc h(w W, f string, a string, b string) { fmt.Fprintf(w, f, html.EscapeString(a), b) }\n";
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "go", ts_lang);
    let tree = nested_calls_of(&cfg, "fmt.Fprintf").expect("record for a nested call");
    let anchor = tree.anchor.expect("anchor is the Fprintf call") as usize;
    assert_eq!(tree.calls[anchor].callee, "fmt.Fprintf");
    assert_eq!(tree.calls[anchor].arity, Some(4));
    let esc = tree
        .calls
        .iter()
        .position(|c| c.callee == "html.EscapeString")
        .expect("inner call recorded");
    assert_eq!(tree.calls[esc].parent, Some(anchor as u16));
    assert_eq!(tree.calls[esc].slot, CallSlot::Arg(2));
    let a = occ(tree, "a");
    assert_eq!((a[0].call, a[0].slot), (Some(esc as u16), CallSlot::Arg(0)));
    let b = occ(tree, "b");
    assert_eq!(
        (b[0].call, b[0].slot),
        (Some(anchor as u16), CallSlot::Arg(3))
    );
}

#[test]
fn nested_calls_template_substitution_operand_is_a_sibling() {
    let src = b"function f(n, bio) { const h = `<p>${escapeHtml(n)}</p>${bio}`; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let tree = nested_calls_of(&cfg, "escapeHtml").expect("record");
    assert_eq!(occ(tree, "bio")[0].call, None);
    assert_eq!(occ(tree, "n")[0].call, Some(0));
}

#[test]
fn nested_calls_compound_assignment_reads_its_target() {
    let src = b"function f(html, n) { html += escapeHtml(n); return html; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let tree = nested_calls_of(&cfg, "escapeHtml").expect("record");
    let html = occ(tree, "html");
    assert_eq!(html.len(), 1, "`+=` reads the target");
    assert_eq!(html[0].call, None);
}

#[test]
fn nested_calls_plain_assignment_skips_member_target() {
    // `alias.data = sanitize(alias.data)`: the written target must not count
    // as an operand beside the sanitizer call.
    let src = b"function f(alias) { alias.data = DOMPurify.sanitize(alias.data) + x; }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let tree = nested_calls_of(&cfg, "DOMPurify.sanitize").expect("record");
    let data = occ(tree, "alias.data");
    assert_eq!(data.len(), 1, "only the read inside the call: {data:?}");
    assert_eq!(data[0].call, Some(0));
}

#[test]
fn nested_calls_receiver_and_member_path() {
    let src = b"function f(req, y) { const s = req.query.name.trim() + escape(y); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let tree = nested_calls_of(&cfg, "req.trim").or_else(|| {
        cfg.node_indices()
            .find_map(|i| cfg[i].call.nested_calls.as_deref())
    });
    let tree = tree.expect("record");
    let path = occ(tree, "req.query.name");
    assert_eq!(path.len(), 1);
    assert_eq!(path[0].slot, CallSlot::Receiver);
    let trim = path[0].call.expect("inside the trim call") as usize;
    assert!(tree.calls[trim].callee.ends_with("trim"));
}

#[test]
fn nested_calls_python_keyword_value_and_positions() {
    let src = b"def f(a, b):\n    subprocess.run(quote(a), shell=b)\n";
    let ts_lang = Language::from(tree_sitter_python::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "python", ts_lang);
    let tree = nested_calls_of(&cfg, "subprocess.run").expect("record");
    let anchor = tree.anchor.expect("anchor");
    assert_eq!(
        tree.calls[anchor as usize].arity,
        Some(1),
        "keyword args are not positional"
    );
    let b = occ(tree, "b");
    assert_eq!((b[0].call, b[0].slot), (Some(anchor), CallSlot::Other));
    assert!(occ(tree, "shell").is_empty(), "keyword names are not reads");
}

#[test]
fn nested_calls_rust_macro_has_no_record() {
    let src = b"fn f(a: String, b: String) { let s = format!(\"{}{}\", esc(&a), b); run(s); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "rust", ts_lang);
    for i in cfg.node_indices() {
        if cfg[i]
            .call
            .callee
            .as_deref()
            .is_some_and(|c| c.contains("format"))
        {
            assert!(cfg[i].call.nested_calls.is_none());
        }
    }
}

#[test]
fn nested_calls_marks_whole_argument_calls() {
    let src =
        b"function f(res, n, x) { res.setHeader('X', String(n)); res.send('a' + String(x)); }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _) = parse_and_build(src, "javascript", ts_lang);
    let exact = nested_calls_of(&cfg, "res.setHeader").expect("record");
    let inner = exact
        .calls
        .iter()
        .find(|c| c.callee == "String")
        .expect("inner call");
    assert!(inner.exact_arg, "String(n) is the whole argument");
    let concat = nested_calls_of(&cfg, "res.send").expect("record");
    let inner = concat
        .calls
        .iter()
        .find(|c| c.callee == "String")
        .expect("inner call");
    assert!(!inner.exact_arg, "String(x) is one operand of the argument");
}

#[test]
fn python_flask_abort_import_dead_ends_the_call() {
    let ts = || Language::from(tree_sitter_python::LANGUAGE);
    let src = b"from flask import request, abort\ndef h():\n    x = request.args.get('x')\n    if x not in A:\n        abort(400)\n    run(x)\n";
    assert_eq!(call_fallthrough_count(src, "python", ts(), "abort"), 0);

    let aliased = b"from werkzeug.exceptions import abort as deny\ndef h(x):\n    if x not in A:\n        deny(400)\n    run(x)\n";
    assert_eq!(call_fallthrough_count(aliased, "python", ts(), "deny"), 0);

    let qualified =
        b"import flask\ndef h(x):\n    if x not in A:\n        flask.abort(400)\n    run(x)\n";
    assert_eq!(
        call_fallthrough_count(qualified, "python", ts(), "flask.abort"),
        0
    );
}

#[test]
fn python_local_abort_without_framework_import_falls_through() {
    let ts = Language::from(tree_sitter_python::LANGUAGE);
    let src = b"def abort(c):\n    print(c)\ndef h(x):\n    if x not in A:\n        abort(400)\n    run(x)\n";
    assert_eq!(call_fallthrough_count(src, "python", ts, "abort"), 1);
}

#[test]
fn php_wp_die_and_namespaced_abort_dead_end() {
    let ts = || Language::from(tree_sitter_php::LANGUAGE_PHP);
    let src = b"<?php\nfunction h($c) {\n  if (!in_array($c, ['a'], true)) { wp_die('bad'); }\n  system($c);\n}\n";
    assert_eq!(call_fallthrough_count(src, "php", ts(), "wp_die"), 0);
    let ns = b"<?php\nnamespace App;\nfunction h($c) {\n  if (!in_array($c, ['a'], true)) { \\abort(403); }\n  system($c);\n}\n";
    let fc = parse_to_file_cfg(ns, "php", ts());
    let callee = fc
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .filter_map(|n| n.call.callee.clone())
        .find(|c| c.ends_with("abort"))
        .expect("abort call");
    assert_eq!(call_fallthrough_count(ns, "php", ts(), &callee), 0);
}

#[test]
fn call_arg_nesting_descent_matches_the_bottom_up_walk() {
    use crate::cfg::{call_arg_nesting_for_test, call_arg_nesting_reference};
    let cases: [(&[u8], Language); 4] = [
        (
            b"const r = rq(fs.createReadStream(p), { s: [open(q)], t: f(g(h())) });\nfoo(`a${b(c)}`);\nnew X(y(z), [w(v)]);",
            Language::from(tree_sitter_javascript::LANGUAGE),
        ),
        (
            b"x = json.load(open(p))\ny = f({'a': g(h)}, [k(m)], *args, n=o(p))\nz = sum(t(i) for i in r)\n",
            Language::from(tree_sitter_python::LANGUAGE),
        ),
        (
            b"package m\nfunc f() { a := g(h(i), []int{j(k)}, T{L: m(n)}); defer o(p(q)) }\n",
            Language::from(tree_sitter_go::LANGUAGE),
        ),
        (
            b"fn f() { let a = g(h(i), vec![j(k)], S { l: m(n) }); o(&[p(q)]); }",
            Language::from(tree_sitter_rust::LANGUAGE),
        ),
    ];
    for (src, lang) in cases {
        let mut parser = tree_sitter::Parser::new();
        parser.set_language(&lang).unwrap();
        let tree = parser.parse(src, None).unwrap();
        let root = tree.root_node();
        // Every node as the target, under every ancestor as the root.
        let mut stack = vec![root];
        let mut checked = 0;
        while let Some(n) = stack.pop() {
            let mut anc = Some(n);
            while let Some(r) = anc {
                let span = (n.start_byte(), n.end_byte());
                assert_eq!(
                    call_arg_nesting_for_test(r, span),
                    call_arg_nesting_reference(r, span),
                    "root {} target {} ({:?})",
                    r.kind(),
                    n.kind(),
                    std::str::from_utf8(&src[span.0..span.1]).unwrap_or("")
                );
                checked += 1;
                anc = r.parent();
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        assert!(checked > 50);
    }
}

#[test]
fn c_variadic_signatures_preserve_fixed_slots() {
    for (lang, grammar) in [
        ("c", tree_sitter_c::LANGUAGE),
        ("cpp", tree_sitter_cpp::LANGUAGE),
    ] {
        let src = b"void report(int, const char *line, ... /* tail */) {}
void fixed(void (*callback)(int, ...)) {}";
        let cfg = parse_to_file_cfg(src, lang, grammar.into());
        let (key, summary) = cfg
            .summaries
            .iter()
            .find(|(k, _)| k.name == "report")
            .unwrap();
        assert_eq!(key.variadic_min_arity, Some(2));
        assert_eq!(key.arity, Some(2));
        assert_eq!(summary.param_names[1], "line");
        let fixed = cfg.summaries.keys().find(|k| k.name == "fixed").unwrap();
        assert!(fixed.variadic_min_arity.is_none());
    }
}

#[test]
fn c_variadic_cpp_template_pack_is_not_a_c_ellipsis() {
    let src = br"template<class... T> void collect(T... items) {}
                 void passing(const int &number, ...) {}
                 auto reader = [](int choice, ...) { return choice; };";
    let cfg = parse_to_file_cfg(src, "cpp", tree_sitter_cpp::LANGUAGE.into());
    let key = |name| cfg.summaries.iter().find(|(k, _)| k.name == name).unwrap();
    assert!(key("collect").0.variadic_min_arity.is_none());
    assert_eq!(key("passing").1.param_names, ["number"]);
    assert!(
        cfg.summaries
            .iter()
            .any(|(k, s)| k.variadic_min_arity == Some(1) && s.param_names == ["choice"])
    );
}

#[test]
fn c_object_macro_operands_reach_the_correct_call_argument() {
    for (lang, grammar) in [
        ("c", Language::from(tree_sitter_c::LANGUAGE)),
        ("cpp", Language::from(tree_sitter_cpp::LANGUAGE)),
    ] {
        for (directives, expected) in [
            ("#define CURRENT value", "value"),
            ("# define CURRENT value", "value"),
            ("#if 1\n#define CURRENT value\n#endif", "value"),
            ("#if 0\n#define CURRENT value\n#endif", "CURRENT"),
            ("#if 0\n#else\n#define CURRENT value\n#endif", "value"),
            ("#define ACTUAL value\n#define CURRENT ACTUAL", "CURRENT"),
            ("#define CURRENT value\n#define F(X) X ## Y", "CURRENT"),
            (
                "#if STYLE\n#define CURRENT value\n#else\n#define CURRENT value\n#endif",
                "value",
            ),
            ("#if STYLE\n#define CURRENT value\n#endif", "CURRENT"),
            (
                "#if STYLE\n#define CURRENT value\n#else\n#define CURRENT other\n#endif",
                "CURRENT",
            ),
            ("#define CURRENT value\n#undef CURRENT", "CURRENT"),
            ("#define CURRENT value\n#include \"override.h\"", "CURRENT"),
            ("#define CURRENT read()", "CURRENT"),
        ] {
            let code = format!(
                "{directives}\nvoid receive(char *, char *);\nvoid demo(char *value, char *other) {{ receive(other, CURRENT); }}"
            );
            let file = parse_to_file_cfg(code.as_bytes(), lang, grammar.clone());
            let item = file
                .bodies
                .iter()
                .flat_map(|b| b.graph.node_weights())
                .find(|n| n.call.callee.as_deref() == Some("receive"))
                .unwrap();
            assert_eq!(
                item.call.arg_uses,
                vec![vec!["other".to_owned()], vec![expected.to_owned()]],
                "{lang} {directives}"
            );
        }
    }
}

#[test]
fn c_object_macro_operands_follow_preprocessor_scope_and_value_context() {
    // The markers select exact identifier tokens in the parsed source. Each
    // selected token either resolves to 'value' or retains its original name.
    let cases = [
        "int flag(void) { return /*raw*/CURRENT; }\n#define CURRENT value\nint f(int value) { return /*use*/CURRENT; }",
        "void first(void) {\n#define CURRENT value\n}\nint f(int value) { int a[] = {/*use*/CURRENT}; return a[0]; }",
        "#if MODE\n#define CURRENT value\nint f(int value) { return /*use*/CURRENT; }\n#else\nint f(int value) { return /*raw*/CURRENT; }\n#endif\nint g(int value) { return /*raw*/CURRENT; }",
        "#if MODE\n#define CURRENT value\n#elif NEXT\n#define CURRENT value\n#else\n#include \"names.h\"\n#define CURRENT value\n#endif\nint f(int value) { return /*use*/CURRENT; }",
        "#define CURRENT value\n#if 0\nint f(int value) { return /*raw*/CURRENT; }\n#endif\nint g(int value) { return /*use*/CURRENT; }",
        "#define CURRENT value\nint f(int value) { return /*use*/CURRENT; }\n#undef CURRENT\nint g(int value) { return /*raw*/CURRENT; }\n#define CURRENT value\nint h(int value) { return /*use*/CURRENT; }",
        "#define CURRENT value\nint f(int value) { return /*raw*/CURRENT; }\n# /* gap */ undef CURRENT\nint g(int value) { return /*raw*/CURRENT; }",
        "int other, CURRENT;\n#define CURRENT value\nint f(int value) { return /*raw*/CURRENT; }",
        "#define DISCARD(x) 0\n#define CURRENT value\nint f(int value) { return DISCARD(/*raw*/CURRENT) + /*use*/CURRENT; }",
        "#define CURRENT value\nint f(int value) { return (/*raw*/CURRENT)() + sizeof(/*raw*/CURRENT) + /*use*/CURRENT; }",
        "#define CURRENT value\nint f(int value) { return g(/*use*/CURRENT)(/*use*/CURRENT); }",
        "#define CURRENT value\nint f(int value) { return /*use*/CURRENT; }\n#pragma pop_macro(\"CURRENT\")\nint g(int value) { return /*raw*/CURRENT; }",
    ];
    for grammar in [
        Language::from(tree_sitter_c::LANGUAGE),
        Language::from(tree_sitter_cpp::LANGUAGE),
    ] {
        for code in cases {
            assert_c_macro_tokens(code, grammar.clone());
        }
    }
    for grammar in [
        Language::from(tree_sitter_c::LANGUAGE),
        Language::from(tree_sitter_cpp::LANGUAGE),
    ] {
        for code in [
            "#define CURRENT value\nint f(int value){return /*use*/CURRENT;}\n#undef CURRENT\n#define CURRENT stable\nint g(int stable){return CURRENT;}\n#undef CURRENT\n#define CURRENT value\nint h(int value){return /*use*/CURRENT;}",
            "#if 0\n#define CURRENT other\n#include \"unread.h\"\n#endif\n#define CURRENT value // actual replacement\nint f(int value){return /*use*/CURRENT;}",
            "#define CURRENT value\n#if (0)\n#undef CURRENT\n#endif\n#undef UNRELATED\nint f(int value){return /*use*/CURRENT;}",
            "/* literal ## in documentation */\n#define CURRENT /* replacement */ value\nint f(int value){return /*use*/CURRENT;}",
            "#define CURRENT value\nint f(int (*value)(), int (*other)(), int k){return (*/*raw*/CURRENT)() + (k ? /*raw*/CURRENT : other)();}",
            "#define DROP(x) 0\n#define OTHER DROP\n#define CURRENT value\nint f(int value){return OTHER(/*raw*/CURRENT) + /*use*/CURRENT;}",
        ] {
            assert_c_macro_tokens(code, grammar.clone());
        }
    }
    let cpp = Language::from(tree_sitter_cpp::LANGUAGE);
    assert_c_macro_tokens(
        "namespace sample {\n#define CURRENT value\n}\nint f(int value) { return other::/*raw*/CURRENT + /*use*/CURRENT; }",
        cpp.clone(),
    );
    assert_c_macro_tokens(
        "void g() { auto [other, CURRENT] = pair(); }\n#define CURRENT value\nint f(int value) { return /*raw*/CURRENT; }",
        cpp,
    );
}

fn assert_c_macro_tokens(code: &str, grammar: Language) {
    let tree = parse_tree(code.as_bytes(), grammar);
    let root = tree.root_node();
    let _scope = super::super::c_identifier_macros::FileScope::enter(root, code.as_bytes());
    for (marker, expected) in [("/*use*/", Some("value")), ("/*raw*/", None)] {
        for (offset, _) in code.match_indices(marker) {
            let start = offset + marker.len();
            let node = root
                .descendant_for_byte_range(start, start + "CURRENT".len())
                .unwrap();
            assert_eq!(node.utf8_text(code.as_bytes()).unwrap(), "CURRENT");
            assert_eq!(
                super::super::c_identifier_macros::operand(node).as_deref(),
                expected,
                "at {start} in {code}"
            );
        }
    }
}
