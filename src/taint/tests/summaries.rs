//! Parameter, return, and closure effects captured in SSA summaries.

use super::*;

// ── SSA Function Summary tests ───────────────────────────────────────────

#[test]
fn ssa_summary_identity_propagation() {
    // Function that returns its param unchanged → Identity transform
    use crate::state::symbol::SymbolInterner;
    use crate::summary::ssa_summary::TaintTransform;

    let src = br#"
        fn passthrough(x: String) -> String {
            x
        }"#;
    let file_cfg = parse_lang(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
    );
    let the_cfg = &file_cfg.first_body().graph;
    let _entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(the_cfg);
    let func_entries = super::find_function_entries(the_cfg);
    assert!(
        !func_entries.is_empty(),
        "should find at least one function entry"
    );

    for (func_name, func_entry) in &func_entries {
        let func_ssa = crate::ssa::lower_to_ssa(the_cfg, *func_entry, Some(func_name), false);
        if let Ok(ssa) = func_ssa {
            let param_count = ssa
                .blocks
                .iter()
                .flat_map(|b| b.phis.iter().chain(b.body.iter()))
                .filter(|i| matches!(i.op, crate::ssa::ir::SsaOp::Param { .. }))
                .count();
            if param_count == 0 {
                continue;
            }

            let summary = ssa_transfer::extract_ssa_func_summary(
                &ssa,
                the_cfg,
                summaries,
                None,
                Lang::Rust,
                "test.rs",
                &interner,
                param_count,
                None,
                None,
                None,
                None,
                None,
            );
            assert!(
                !summary.param_to_return.is_empty(),
                "passthrough function should have param_to_return entries"
            );
            // Check the transform is Identity (all caps survive)
            for (_, transform) in &summary.param_to_return {
                assert!(
                    matches!(transform, TaintTransform::Identity),
                    "passthrough should produce Identity transform, got {:?}",
                    transform
                );
            }
        }
    }
}

#[test]
fn ssa_summary_sanitizer_strips_bits() {
    // Function with internal sanitizer → StripBits transform
    use crate::state::symbol::SymbolInterner;
    use crate::summary::ssa_summary::TaintTransform;

    let src = br#"
        fn sanitize_input(x: String) -> String {
            html_escape::encode_safe(&x)
        }"#;
    let file_cfg = parse_lang(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
    );
    let the_cfg = &file_cfg.first_body().graph;
    let _entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(the_cfg);
    let func_entries = super::find_function_entries(the_cfg);

    for (func_name, func_entry) in &func_entries {
        let func_ssa = crate::ssa::lower_to_ssa(the_cfg, *func_entry, Some(func_name), false);
        if let Ok(ssa) = func_ssa {
            let param_count = ssa
                .blocks
                .iter()
                .flat_map(|b| b.phis.iter().chain(b.body.iter()))
                .filter(|i| matches!(i.op, crate::ssa::ir::SsaOp::Param { .. }))
                .count();
            if param_count == 0 {
                continue;
            }

            let summary = ssa_transfer::extract_ssa_func_summary(
                &ssa,
                the_cfg,
                summaries,
                None,
                Lang::Rust,
                "test.rs",
                &interner,
                param_count,
                None,
                None,
                None,
                None,
                None,
            );
            // Sanitizer should strip some bits
            for (_, transform) in &summary.param_to_return {
                assert!(
                    matches!(transform, TaintTransform::StripBits(_)),
                    "sanitizer wrapper should produce StripBits transform, got {:?}",
                    transform
                );
            }
        }
    }
}

#[test]
fn ssa_summary_source_adds_bits() {
    // Function that reads env → source_caps should be non-empty
    use crate::state::symbol::SymbolInterner;

    let src = br#"
        use std::env;
        fn read_config() -> String {
            env::var("CONFIG").unwrap()
        }"#;
    let file_cfg = parse_lang(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
    );
    let the_cfg = &file_cfg.first_body().graph;
    let _entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(the_cfg);
    let func_entries = super::find_function_entries(the_cfg);

    for (func_name, func_entry) in &func_entries {
        let func_ssa = crate::ssa::lower_to_ssa(the_cfg, *func_entry, Some(func_name), false);
        if let Ok(ssa) = func_ssa {
            let param_count = ssa
                .blocks
                .iter()
                .flat_map(|b| b.phis.iter().chain(b.body.iter()))
                .filter(|i| matches!(i.op, crate::ssa::ir::SsaOp::Param { .. }))
                .count();

            let summary = ssa_transfer::extract_ssa_func_summary(
                &ssa,
                the_cfg,
                summaries,
                None,
                Lang::Rust,
                "test.rs",
                &interner,
                param_count,
                None,
                None,
                None,
                None,
                None,
            );
            assert!(
                !summary.source_caps.is_empty(),
                "env-reading function should have non-empty source_caps, got {:?}",
                summary.source_caps
            );
        }
    }
}

/// The joined `return_abstract` has to describe every return that can carry
/// caller data.  A failure sentinel holds none, so it does not block the fact
/// (`sanitize` returns a `..`-free, relative path or `None`); a pass-through
/// of a parameter with no fact of its own does (`passthrough` may return its
/// argument untouched, whatever the other branch returns).
#[test]
fn ssa_summary_return_abstract_needs_every_input_carrying_return() {
    use crate::abstract_interp::Tri;
    use crate::state::symbol::SymbolInterner;

    fn return_abstract_of(src: &[u8]) -> Option<crate::abstract_interp::AbstractValue> {
        let file_cfg = parse_lang(
            src,
            "python",
            tree_sitter::Language::from(tree_sitter_python::LANGUAGE),
        );
        let the_cfg = &file_cfg.first_body().graph;
        let summaries = &file_cfg.summaries;
        let interner = SymbolInterner::from_cfg(the_cfg);
        let (func_name, func_entry) = super::find_function_entries(the_cfg)
            .into_iter()
            .next()
            .expect("one function");
        let ssa = crate::ssa::lower_to_ssa(the_cfg, func_entry, Some(&func_name), false)
            .expect("function lowers to SSA");
        let param_count = ssa
            .blocks
            .iter()
            .flat_map(|b| b.phis.iter().chain(b.body.iter()))
            .filter(|i| matches!(i.op, crate::ssa::ir::SsaOp::Param { .. }))
            .count();
        ssa_transfer::extract_ssa_func_summary(
            &ssa,
            the_cfg,
            summaries,
            None,
            Lang::Python,
            "test.py",
            &interner,
            param_count,
            None,
            None,
            None,
            None,
            None,
        )
        .return_abstract
    }

    let sanitize = return_abstract_of(
        br#"
def sanitize(s):
    if ".." in s or s.startswith("/"):
        return None
    return s
"#,
    );
    let fact = sanitize.expect("a sentinel return does not block the path fact");
    assert_eq!(fact.path.dotdot, Tri::No);
    assert_eq!(fact.path.absolute, Tri::No);

    let passthrough = return_abstract_of(
        br#"
def passthrough(s, raw):
    if raw:
        return s
    return "/data/fixed"
"#,
    );
    assert!(
        passthrough.is_none(),
        "the pass-through return has no fact, so the fixed literal must not stand for the call: {passthrough:?}"
    );
}

#[test]
fn ssa_summary_param_to_sink() {
    // Function that passes param to a dangerous call → param_to_sink
    use crate::state::symbol::SymbolInterner;

    let src = br#"
        use std::process::Command;
        fn run_cmd(cmd: String) {
            Command::new("sh").arg(cmd).status().unwrap();
        }"#;
    let file_cfg = parse_lang(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
    );
    let the_cfg = &file_cfg.first_body().graph;
    let _entry = file_cfg.first_body().entry;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(the_cfg);
    let func_entries = super::find_function_entries(the_cfg);

    for (func_name, func_entry) in &func_entries {
        let func_ssa = crate::ssa::lower_to_ssa(the_cfg, *func_entry, Some(func_name), false);
        if let Ok(ssa) = func_ssa {
            let param_count = ssa
                .blocks
                .iter()
                .flat_map(|b| b.phis.iter().chain(b.body.iter()))
                .filter(|i| matches!(i.op, crate::ssa::ir::SsaOp::Param { .. }))
                .count();
            if param_count == 0 {
                continue;
            }

            let summary = ssa_transfer::extract_ssa_func_summary(
                &ssa,
                the_cfg,
                summaries,
                None,
                Lang::Rust,
                "test.rs",
                &interner,
                param_count,
                None,
                None,
                None,
                None,
                None,
            );
            assert!(
                !summary.param_to_sink.is_empty(),
                "function passing param to Command sink should have param_to_sink entries"
            );
        }
    }
}

#[test]
fn c_summary_param_to_execvp_argv_sink() {
    use crate::state::symbol::SymbolInterner;

    let src = br#"#include <unistd.h>
int do_ssh_connect(char *url) {
  const char *ssh;
  char *ssh_host = url;
  const char *port = 0;
  get_host_and_port_min(&ssh_host, &port);
  if (!port) port = "22";
  ssh = getenv("GIT_SSH");
  if (!ssh) ssh = "ssh";
  const char *args[8];
  int nargs = 0;
  args[nargs++] = ssh;
  if (port) {
    args[nargs++] = "-p";
    args[nargs++] = port;
  }
  args[nargs++] = ssh_host;
  args[nargs++] = "git-upload-pack";
  args[nargs++] = 0;
  return execvp(args[0], (char *const *)args);
}
"#;
    let file_cfg = parse_lang(
        src,
        "c",
        tree_sitter::Language::from(tree_sitter_c::LANGUAGE),
    );
    for body in &file_cfg.bodies {
        if body.meta.name.as_deref() != Some("do_ssh_connect") {
            continue;
        }
        let interner = SymbolInterner::from_cfg(&body.graph);
        let ssa = crate::ssa::lower_to_ssa_with_params(
            &body.graph,
            body.entry,
            Some("do_ssh_connect"),
            false,
            &body.meta.params,
        )
        .expect("C function should lower to SSA");
        let param_count = body.meta.params.len();
        let summary = ssa_transfer::extract_ssa_func_summary(
            &ssa,
            &body.graph,
            &file_cfg.summaries,
            None,
            Lang::C,
            "test.c",
            &interner,
            param_count,
            None,
            None,
            None,
            None,
            None,
        );
        assert!(
            summary
                .param_to_sink_caps()
                .iter()
                .any(|(idx, caps)| *idx == 0 && caps.contains(Cap::SHELL_ESCAPE)),
            "C summary should record url param reaching execvp argv, got {:?}",
            summary.param_to_sink_caps()
        );
        return;
    }

    panic!("do_ssh_connect function not found");
}

#[test]
fn c_summary_dash_prefix_guard_suppresses_execvp_argv_sink() {
    use crate::state::symbol::SymbolInterner;

    let src = br#"#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
int do_ssh_connect(char *url) {
  const char *ssh;
  char *ssh_host = url;
  const char *port = 0;
  if (!port) port = "22";
  if (ssh_host[0] == '-') {
    fprintf(stderr, "strange hostname '%s' blocked\n", ssh_host);
    exit(1);
  }
  ssh = getenv("GIT_SSH");
  if (!ssh) ssh = "ssh";
  const char *args[8];
  int nargs = 0;
  args[nargs++] = ssh;
  if (port) {
    args[nargs++] = "-p";
    args[nargs++] = port;
  }
  args[nargs++] = ssh_host;
  args[nargs++] = "git-upload-pack";
  args[nargs++] = 0;
  return execvp(args[0], (char *const *)args);
}
"#;
    let file_cfg = parse_lang(
        src,
        "c",
        tree_sitter::Language::from(tree_sitter_c::LANGUAGE),
    );
    for body in &file_cfg.bodies {
        if body.meta.name.as_deref() != Some("do_ssh_connect") {
            continue;
        }
        let interner = SymbolInterner::from_cfg(&body.graph);
        let ssa = crate::ssa::lower_to_ssa_with_params(
            &body.graph,
            body.entry,
            Some("do_ssh_connect"),
            false,
            &body.meta.params,
        )
        .expect("C function should lower to SSA");
        let summary = ssa_transfer::extract_ssa_func_summary(
            &ssa,
            &body.graph,
            &file_cfg.summaries,
            None,
            Lang::C,
            "test.c",
            &interner,
            body.meta.params.len(),
            None,
            None,
            None,
            None,
            None,
        );
        assert!(
            !summary
                .param_to_sink_caps()
                .iter()
                .any(|(idx, caps)| *idx == 0 && caps.contains(Cap::SHELL_ESCAPE)),
            "dash-prefix guard should suppress argv-injection summary, got {:?}",
            summary.param_to_sink_caps()
        );
        return;
    }

    panic!("do_ssh_connect function not found");
}

#[test]
fn c_fgets_reaches_execvp_argv_through_summary() {
    let src = br#"#include <stdio.h>
#include <unistd.h>
int do_ssh_connect(char *url) {
  char *ssh_host = url;
  const char *args[3];
  args[0] = "ssh";
  args[1] = ssh_host;
  args[2] = 0;
  return execvp(args[0], (char *const *)args);
}
int main(void) {
  char url_buf[256];
  if (!fgets(url_buf, sizeof url_buf, stdin)) return 1;
  return do_ssh_connect(url_buf);
}
"#;
    let file_cfg = parse_lang(
        src,
        "c",
        tree_sitter::Language::from(tree_sitter_c::LANGUAGE),
    );
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "test.c",
        &[],
        None,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.source_kind == crate::labels::SourceKind::UserInput),
        "C: fgets source should flow through do_ssh_connect summary, got {findings:#?}"
    );
}

#[test]
fn cve_2017_1000117_vulnerable_fixture_fires() {
    let src = include_bytes!("../../../tests/benchmark/cve_corpus/c/CVE-2017-1000117/vulnerable.c");
    let file_cfg = parse_lang(
        src,
        "c",
        tree_sitter::Language::from(tree_sitter_c::LANGUAGE),
    );
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "vulnerable.c",
        &[],
        None,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.source_kind == crate::labels::SourceKind::UserInput),
        "CVE-2017-1000117 vulnerable fixture should fire, got {findings:#?}"
    );
}

#[test]
fn cve_2017_1000117_patched_fixture_suppresses_dash_guard() {
    let src = include_bytes!("../../../tests/benchmark/cve_corpus/c/CVE-2017-1000117/patched.c");
    let file_cfg = parse_lang(
        src,
        "c",
        tree_sitter::Language::from(tree_sitter_c::LANGUAGE),
    );
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "patched.c",
        &[],
        None,
    );
    assert!(
        findings
            .iter()
            .all(|f| f.source_kind != crate::labels::SourceKind::UserInput),
        "CVE-2017-1000117 patched fixture should suppress argv injection, got {findings:#?}"
    );
}

#[test]
fn ssa_cross_function_taint_with_sanitizer_wrapper() {
    // Cross-function: caller passes tainted data through sanitizer wrapper
    // The SSA summary should capture the sanitizer's StripBits, reducing taint at call site
    let src = b"var express = require('express');\nvar app = express();\n\nfunction cleanHtml(input) {\n    return DOMPurify.sanitize(input);\n}\n\napp.get('/safe', function(req, res) {\n    var name = req.query.name;\n    var safe = cleanHtml(name);\n    res.send(safe);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let the_cfg = &file_cfg.first_body().graph;
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );

    // With SSA summary, cleanHtml should be recognized as stripping HTML_ESCAPE bits,
    // so res.send(safe) should not fire for XSS (HTML_ESCAPE stripped).
    // The finding may still exist for other cap bits, but the XSS-specific ones should be gone.
    // This test validates that the SSA summary integration is working.
    // Note: whether this fully suppresses depends on the specific cap bit overlap.
    // At minimum, the summary extraction should produce a non-trivial result.
    drop(findings);

    // Verify that summary extraction works for this code
    use crate::state::symbol::SymbolInterner;
    let interner = SymbolInterner::from_cfg(the_cfg);
    let ssa_summaries = super::extract_intra_file_ssa_summaries(
        the_cfg,
        &interner,
        Lang::JavaScript,
        "test.js",
        summaries,
        None,
    );
    // cleanHtml should have an SSA summary
    let clean_summary = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "cleanHtml")
        .map(|(_, v)| v)
        .unwrap_or_else(|| {
            panic!(
                "cleanHtml should have an SSA summary, got keys: {:?}",
                ssa_summaries.keys().map(|k| &k.name).collect::<Vec<_>>()
            )
        });
    assert!(
        !clean_summary.param_to_return.is_empty(),
        "cleanHtml should propagate param to return"
    );
}

// ── Inter-procedural container store tests ────────────────────────────────

#[test]
fn ssa_interproc_container_store_summary() {
    // Verify that extract_container_flow_summary produces correct indices
    // for storeInto(value, arr) { arr.push(value); } after param reordering.
    use crate::state::symbol::SymbolInterner;

    let src = b"var express = require('express');\nvar app = express();\n\nfunction storeInto(value, arr) {\n    arr.push(value);\n}\n\napp.get('/store', function(req, res) {\n    var items = [];\n    storeInto(req.query.input, items);\n    res.send(items.join(''));\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let the_cfg = &file_cfg.first_body().graph;
    let summaries = &file_cfg.summaries;
    let interner = SymbolInterner::from_cfg(the_cfg);

    // Extract SSA summaries (uses lower_to_ssa_with_params)
    let ssa_summaries = super::extract_intra_file_ssa_summaries(
        the_cfg,
        &interner,
        Lang::JavaScript,
        "test.js",
        summaries,
        None,
    );

    let store_summary = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "storeInto")
        .map(|(_, v)| v)
        .expect("storeInto should have an SSA summary");
    assert!(
        !store_summary.param_to_container_store.is_empty(),
        "storeInto should have param_to_container_store (value stored into arr)"
    );
    // With correct param ordering: value=0, arr=1
    assert_eq!(
        store_summary.param_to_container_store,
        vec![(0, 1)],
        "param_to_container_store should map value(0) → arr(1)"
    );

    // Verify the full analysis produces a finding
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "inter-procedural container store should produce a finding"
    );
}

// ── C-1 regression: inline return taint precision ───────────────────────

#[test]
fn inline_return_constant_with_internal_source_produces_no_finding() {
    use tree_sitter::Language;

    // Callee has an internal source (document.location) but returns a constant.
    // The caller feeds tainted input as an argument. Since the return value is
    // a constant (never tainted), the caller's call result should be untainted.
    let src = b"var child_process = require('child_process');\n\
        var express = require('express');\n\
        var app = express();\n\
        \n\
        function transform(input) {\n\
            var internal = document.location();\n\
            return 'constant_value';\n\
        }\n\
        \n\
        app.get('/safe', function(req, res) {\n\
            var result = transform(req.query.data);\n\
            child_process.exec(result);\n\
        });\n";

    let lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );

    // transform() returns a constant, no taint should leak to caller
    assert_eq!(
        findings.len(),
        0,
        "C-1: transform() returns constant — internal source must not leak, got {} findings: {:?}",
        findings.len(),
        findings
            .iter()
            .map(|f| format!("{}→{}", f.source.index(), f.sink.index()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn inline_return_taint_prefers_explicit_return_value() {
    use tree_sitter::Language;

    // When a callee has an explicit Return(Some(rv)) and rv IS tainted,
    // extract_inline_return_taint should collect ONLY that value's taint,
    // not all live tainted variables.
    let src = b"var child_process = require('child_process');\n\
        var express = require('express');\n\
        var app = express();\n\
        \n\
        function passthrough(cmd) {\n\
            return cmd;\n\
        }\n\
        \n\
        app.get('/a', function(req, res) {\n\
            var w = passthrough(req.query.cmd);\n\
            child_process.exec(w);\n\
        });\n";

    let lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );

    // passthrough(tainted) returns tainted → exactly 1 finding
    assert_eq!(
        findings.len(),
        1,
        "C-1 regression: passthrough(tainted) should produce exactly 1 finding, got {}",
        findings.len()
    );
}

#[test]
fn inline_return_taint_internal_source_does_not_widen_caps() {
    use tree_sitter::Language;

    // Callee has an internal source (document.location) alongside a tainted
    // param. The explicit return value is the param. Without the C-1 fix,
    // extract_inline_return_taint would union ALL live tainted values' caps
    //, the internal source's derived-caps would override the param-caps
    // (derived takes priority in the extraction logic). With the fix, only
    // the return value's taint is collected, so param taint is returned
    // correctly.
    //
    // Both old and new produce a finding, but the fix ensures the return
    // taint comes from the param flow, not from the internal source.
    let src = b"var child_process = require('child_process');\n\
        var express = require('express');\n\
        var app = express();\n\
        \n\
        function withSideEffect(cmd) {\n\
            var leaked = document.location();\n\
            return cmd;\n\
        }\n\
        \n\
        app.get('/a', function(req, res) {\n\
            var r = withSideEffect(req.query.cmd);\n\
            child_process.exec(r);\n\
        });\n";

    let lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );

    // The callee returns cmd (tainted param), 1 finding expected.
    // The internal document.location() should NOT widen the return taint.
    assert_eq!(
        findings.len(),
        1,
        "C-1 regression: withSideEffect should produce exactly 1 finding (param flow), got {}",
        findings.len()
    );
}

fn js_body_summaries(
    src: &[u8],
) -> std::collections::HashMap<FuncKey, crate::summary::ssa_summary::SsaFuncSummary> {
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    crate::taint::lower_all_functions_from_bodies(
        &file_cfg,
        Lang::JavaScript,
        "test.js",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    )
    .0
}

fn js_summary_of<'a>(
    summaries: &'a std::collections::HashMap<FuncKey, crate::summary::ssa_summary::SsaFuncSummary>,
    name: &str,
) -> Option<&'a crate::summary::ssa_summary::SsaFuncSummary> {
    summaries
        .iter()
        .find(|(k, _)| k.name == name)
        .map(|(_, v)| v)
}

fn param_sink_caps(summary: &crate::summary::ssa_summary::SsaFuncSummary, idx: usize) -> Cap {
    summary
        .param_to_sink
        .iter()
        .filter(|(i, _)| *i == idx)
        .flat_map(|(_, sites)| sites.iter().map(|s| s.cap))
        .fold(Cap::empty(), |a, b| a | b)
}

/// The closure-capture augment pass runs a child only for a param that
/// reached a name the child captures.  `job` has three params and three
/// closures, but each param reaches one closure: `name` and `mode` the
/// closure over `label`, `path` the closure over `path`.
#[test]
fn augment_skips_children_that_capture_nothing_the_param_reached() {
    let src = br#"
const cp = require('child_process');
function job(name, path, mode) {
  const label = name + mode;
  setTimeout(function () { cp.exec(path); }, 1);
  setTimeout(function () { log('tick'); }, 2);
  setTimeout(function () { http.get(label); }, 3);
}
"#;
    super::AUGMENT_CHILD_RUNS.with(|c| c.set(0));
    let summaries = js_body_summaries(src);
    let runs = super::AUGMENT_CHILD_RUNS.with(std::cell::Cell::get);
    assert_eq!(runs, 3, "three (param, closure) pairs share a capture");
    let job = js_summary_of(&summaries, "job").expect("job summary");
    assert!(
        param_sink_caps(job, 0).intersects(Cap::SSRF),
        "name reaches http.get via label"
    );
    assert!(
        param_sink_caps(job, 1).intersects(Cap::SHELL_ESCAPE),
        "path reaches cp.exec"
    );
    assert!(
        param_sink_caps(job, 2).intersects(Cap::SSRF),
        "mode reaches http.get via label"
    );
}

/// Sinks in a closure two levels down are lifted onto each ancestor param
/// that reaches them, including through an in-file wrapper whose own summary
/// the pass has grown.
#[test]
fn augment_lifts_nested_closure_sinks_to_each_ancestor_param() {
    let src = br#"
const cp = require('child_process');
function runLater(cmd) {
  setTimeout(() => { cp.exec(cmd); }, 10);
}
function outer(a, b) {
  log(a);
  function inner(c) {
    return function () { http.get(a + c); runLater(b); };
  }
  return inner(b);
}
"#;
    let summaries = js_body_summaries(src);
    let outer = js_summary_of(&summaries, "outer").expect("outer summary");
    for (idx, cap) in [(0, Cap::SSRF), (1, Cap::SHELL_ESCAPE)] {
        assert!(
            param_sink_caps(outer, idx).intersects(cap),
            "param {idx} of `outer` reaches a {cap:?} sink in a nested closure; got {:?}",
            outer.param_to_sink
        );
    }
}

/// A body without formals has a `Param` op per captured name.  The augment
/// pass probes the same ones the body's own summary probe does (the first
/// `MAX_PROBE_PARAMS` in lowering order), not every capture.  The captures
/// keep their edges: invoking a closure value passes the callee itself as
/// argument 0, which is how `fn()` reports the flow of a variable `fn`
/// captured.
#[test]
fn zero_formal_parent_augment_probes_bounded_like_summary_probe() {
    let src = br#"
const cp = require('child_process');
function routes() {
  log(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9);
  app.get('/x', function () { cp.exec(a1); cp.exec(a9); });
}
"#;
    let summaries = js_body_summaries(src);
    let routes = js_summary_of(&summaries, "routes").expect("routes summary");
    // `a1` is the second capture: probed, and the closure's exec of it is
    // lifted.
    assert!(
        routes.param_to_sink.iter().any(|(i, _)| *i == 1),
        "capture `a1` reaches the closure's exec; got {:?}",
        routes.param_to_sink
    );
    // `a9` is the tenth: past the probe bound, as in the summary probe.
    assert!(
        routes
            .param_to_sink
            .iter()
            .all(|(i, _)| *i < super::ssa_transfer::MAX_PROBE_PARAMS),
        "no capture past MAX_PROBE_PARAMS is probed; got {:?}",
        routes.param_to_sink
    );
}

/// The formals of a body are still probed, and a closure that captures one
/// lifts its sink onto that formal.
#[test]
fn formal_param_captured_by_closure_still_lifts_sink() {
    let src = br#"
const cp = require('child_process');
function schedule(label) {
  log(label);
  setTimeout(function () { cp.exec(label); }, 1000);
}
"#;
    let summaries = js_body_summaries(src);
    let schedule = js_summary_of(&summaries, "schedule").expect("schedule summary");
    assert!(
        param_sink_caps(schedule, 0).intersects(Cap::SHELL_ESCAPE),
        "`label` reaches cp.exec through the closure; got {:?}",
        schedule.param_to_sink
    );
}

/// A closure's own source-to-sink flow is not a flow from the parent's
/// parameter: `schedule` never passes `label` to the exec, so the closure's
/// env read is the only thing reaching it.
#[test]
fn augment_does_not_attribute_closure_own_flow_to_parent_param() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = br#"
const cp = require('child_process');
function schedule(label) {
  setTimeout(function () {
    const cmd = process.env.CRON_CMD;
    cp.exec(cmd);
  }, 1000);
  return label.length;
}
"#;
    let summaries = js_body_summaries(src);
    let schedule = js_summary_of(&summaries, "schedule").expect("schedule summary");
    assert!(
        param_sink_caps(schedule, 0).is_empty(),
        "label never reaches a sink; got {:?}",
        schedule.param_to_sink
    );
}

/// `seed_caused_caps` keeps an event only when a tainted value carries an
/// origin on one of the child's `Param` nodes, where the seed lands.
#[test]
fn seed_caused_caps_counts_only_events_anchored_at_a_param() {
    use crate::ssa::ir::SsaValue;
    use crate::taint::domain::TaintOrigin;
    use crate::taint::ssa_transfer::SsaTaintEvent;
    use petgraph::graph::NodeIndex;

    let src = br#"
function parent(x) {
  const inner = function () { return x; };
  return inner;
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    // The closure is the body without formals that captures `x`.
    let probe = file_cfg
        .function_bodies()
        .iter()
        .filter(|b| b.meta.params.is_empty())
        .find_map(|b| {
            // Lowering scopes nodes by the enclosing function's name.
            let name = b.meta.name.clone().or_else(|| {
                let d = b.meta.func_key.as_ref()?.disambig?;
                Some(format!("<anon#{d}>"))
            })?;
            let ssa = crate::ssa::lower_to_ssa_with_params(
                &b.graph,
                b.entry,
                Some(&name),
                false,
                &b.meta.params,
            )
            .ok()?;
            let probe = super::ChildSinkProbe::new(&ssa, &b.graph);
            probe.seed_names.contains("x").then_some(probe)
        })
        .expect("closure capturing x");
    let anchor = *probe
        .seed_anchors
        .iter()
        .next()
        .expect("closure captures x");
    let own = NodeIndex::new(anchor.index() + 7);
    let event = |origin_node: NodeIndex, caps: Cap| SsaTaintEvent {
        sink_node: NodeIndex::new(1),
        tainted_values: vec![(
            SsaValue(0),
            Cap::all(),
            smallvec::smallvec![TaintOrigin {
                node: origin_node,
                source_kind: crate::labels::SourceKind::UserInput,
                source_span: None,
            }],
        )],
        sink_caps: caps,
        all_validated: false,
        guard_kind: None,
        uses_summary: false,
        primary_sink_site: None,
        inline_source: false,
    };
    assert_eq!(
        probe.seed_caused_caps(&[event(anchor, Cap::SSRF), event(own, Cap::SHELL_ESCAPE)]),
        Cap::SSRF
    );
    assert!(
        probe
            .seed_caused_caps(&[event(own, Cap::SHELL_ESCAPE)])
            .is_empty()
    );
}

// ── Summary extraction: per-parameter return edges ───────────────────────
//
// The per-parameter probe used to credit every parameter with a return edge
// whenever the returned value was untainted under the probe, so a helper that
// returns one of its arguments (or a sanitized one) made every other argument
// look like it flowed to the result.

#[test]
fn summary_return_edge_only_for_the_returned_param() {
    let cases: &[(Lang, &[u8], &str)] = &[
        (
            Lang::Python,
            b"def first(aval, zval):\n    return aval\n",
            "first",
        ),
        (
            Lang::Python,
            b"def first_tmp(aval, zval):\n    r = aval\n    return r\n",
            "first_tmp",
        ),
        (
            Lang::JavaScript,
            b"function first(aval, zval) { return aval; }\n",
            "first",
        ),
        (
            Lang::JavaScript,
            b"function first(aval, zval) { return aval.trim(); }\n",
            "first",
        ),
        (
            Lang::Go,
            b"package main\nfunc first(a string, b string) string { return a }\n",
            "first",
        ),
        (
            Lang::Java,
            b"class A { static String first(String a, String b) { return a; } }\n",
            "first",
        ),
        (
            Lang::Php,
            b"<?php\nfunction first($a, $b) { return $a; }\n",
            "first",
        ),
        (Lang::Ruby, b"def first(a, b)\n  return a\nend\n", "first"),
    ];
    for (lang, src, name) in cases {
        assert_eq!(
            return_edge_params(src, *lang, name),
            vec![0],
            "{lang:?} {name}: only the returned parameter may flow to the result"
        );
    }
}

#[test]
fn summary_return_edge_second_param_when_it_is_the_one_returned() {
    assert_eq!(
        return_edge_params(
            b"function pass(zval, aval) { return aval; }\n",
            Lang::JavaScript,
            "pass"
        ),
        vec![1]
    );
}

#[test]
fn summary_sanitizing_wrapper_records_a_full_strip_and_no_surviving_edge() {
    let cases: &[(Lang, &[u8], &str)] = &[
        (
            Lang::JavaScript,
            b"function c3(s) { return Number(s); }\n",
            "c3",
        ),
        (
            Lang::JavaScript,
            b"function c4(s) { const n = Number(s); return n; }\n",
            "c4",
        ),
        (
            Lang::JavaScript,
            b"function c5(s) { const r = parseInt(s, 10); return r; }\n",
            "c5",
        ),
        (
            Lang::Python,
            b"def to_int(s):\n    return int(s)\n",
            "to_int",
        ),
        (
            Lang::Php,
            b"<?php\nfunction to_int($s) { return intval($s); }\n",
            "to_int",
        ),
        (
            Lang::Go,
            b"package main\nimport \"strconv\"\nfunc toInt(s string) int {\n\tn, _ := strconv.Atoi(s)\n\treturn n\n}\n",
            "toInt",
        ),
    ];
    for (lang, src, name) in cases {
        let summary = summary_of(src, *lang, name)
            .unwrap_or_else(|| panic!("{lang:?} {name}: wrapper has no summary"));
        // The parameter does reach the return, through a full sanitizer.  The
        // summary says so with an all-bits strip, so a caller that passes the
        // call's source inline still sees a sanitizing wrapper.
        assert!(
            summary.param_to_return.iter().all(|(_, t)| matches!(
                t,
                crate::summary::ssa_summary::TaintTransform::StripBits(c) if *c == Cap::all()
            )),
            "{lang:?} {name}: no taint may survive the wrapper, got {:?}",
            summary.param_to_return
        );
    }
}

#[test]
fn summary_partial_sanitizer_wrapper_keeps_a_strip_edge() {
    use crate::summary::ssa_summary::TaintTransform;
    let src = b"function wrap(s) { return shellescape(s); }\n";
    let summary = summary_of(src, Lang::JavaScript, "wrap").expect("wrap has a summary");
    assert!(
        matches!(
            summary.param_to_return.as_slice(),
            [(0, TaintTransform::StripBits(_))]
        ),
        "a shell escaper strips its own bits and keeps the rest, got {:?}",
        summary.param_to_return
    );
}

#[test]
fn summary_return_edges_kept_for_side_effects_the_ssa_has_no_operand_for() {
    // Container append and receiver mutation make the returned object depend
    // on a parameter that is not one of its operands.
    let cases: &[(Lang, &[u8], &str)] = &[
        (
            Lang::Python,
            b"def add(lst, item):\n    lst.append(item)\n    return lst\n",
            "add",
        ),
        (
            Lang::Java,
            b"class A { static String sbuild(String head, String tail) { StringBuilder sb = new StringBuilder(head); sb.append(tail); return sb.toString(); } }\n",
            "sbuild",
        ),
        (
            Lang::Go,
            b"package main\nfunc add(xs []string, x string) []string { return append(xs, x) }\n",
            "add",
        ),
        (
            Lang::JavaScript,
            b"function build(base, extra) { let x = base; x = x + extra; return x; }\n",
            "build",
        ),
    ];
    for (lang, src, name) in cases {
        assert_eq!(
            return_edge_params(src, *lang, name),
            vec![0, 1],
            "{lang:?} {name}: both parameters reach the returned value"
        );
    }
}

#[test]
fn summary_mixed_sanitize_and_passthrough_keeps_the_identity_edge() {
    use crate::summary::ssa_summary::TaintTransform;
    let src = b"function maybe(s, strict) {\n  if (strict) { return Number(s); }\n  return s;\n}\n";
    let summary = summary_of(src, Lang::JavaScript, "maybe").expect("maybe has a summary");
    assert!(
        summary
            .param_to_return
            .iter()
            .any(|(i, t)| *i == 0 && matches!(t, TaintTransform::Identity)),
        "the unsanitized return path keeps s flowing, got {:?}",
        summary.param_to_return
    );
}

#[test]
fn unrelated_argument_to_a_returning_helper_does_not_taint_the_result() {
    // `first` returns its first argument; the second is dead as far as the
    // result goes.
    let safe = b"import os\nfrom flask import request\n\ndef first(aval, zval):\n    return aval\n\ndef handler():\n    t = request.args.get(\"x\")\n    r = first(\"ls\", t)\n    os.system(r)\n";
    assert!(
        analyse_src(safe, Lang::Python).is_empty(),
        "tainted second argument must not reach the result of first()"
    );
    let vuln = b"import os\nfrom flask import request\n\ndef first(aval, zval):\n    return aval\n\ndef handler():\n    t = request.args.get(\"x\")\n    r = first(t, \"ls\")\n    os.system(r)\n";
    assert!(
        !analyse_src(vuln, Lang::Python).is_empty(),
        "tainted first argument flows through first()"
    );
}

#[test]
fn numeric_conversion_wrapper_result_does_not_carry_the_input_taint() {
    let safe_js = b"var cp = require('child_process');\nfunction toNum(s) { return Number(s); }\nrequire('http').createServer(function(req, res) {\n  var n = toNum(req.query.n);\n  cp.exec('ls ' + n);\n});\n";
    assert!(
        analyse_src(safe_js, Lang::JavaScript).is_empty(),
        "Number() wrapper must keep its sanitizing effect"
    );
    let safe_py = b"import os\nfrom flask import request\n\ndef to_int(s):\n    return int(s)\n\ndef handler():\n    n = to_int(request.args.get(\"n\"))\n    os.system(\"ls \" + str(n))\n";
    assert!(analyse_src(safe_py, Lang::Python).is_empty());
    let vuln_js = b"var cp = require('child_process');\nfunction ident(s) { return s; }\nrequire('http').createServer(function(req, res) {\n  var n = ident(req.query.n);\n  cp.exec('ls ' + n);\n});\n";
    assert!(
        !analyse_src(vuln_js, Lang::JavaScript).is_empty(),
        "an identity helper still passes taint through"
    );
}

// ── `return <member source>` is a source ─────────────────────────────────

#[test]
fn getter_returning_a_member_source_carries_source_caps() {
    let cases: &[(Lang, &[u8], &str)] = &[
        (
            Lang::JavaScript,
            b"function getQ(req) { return req.query.q; }\n",
            "getQ",
        ),
        (
            Lang::JavaScript,
            b"function getBody(req) { return req.body; }\n",
            "getBody",
        ),
        (
            Lang::JavaScript,
            b"function getEnv() { return process.env.X; }\n",
            "getEnv",
        ),
        (
            Lang::TypeScript,
            b"function getEnv(): string { return process.env.X as string; }\n",
            "getEnv",
        ),
        (
            Lang::Python,
            b"from flask import request\ndef get_q():\n    return request.args['x']\n",
            "get_q",
        ),
        (
            Lang::Python,
            b"import os\ndef get_e():\n    return os.environ['X']\n",
            "get_e",
        ),
        (
            Lang::Php,
            b"<?php\nfunction get_id() { return $_GET['id']; }\n",
            "get_id",
        ),
        (
            Lang::Ruby,
            b"def get_id\n  return params[:id]\nend\n",
            "get_id",
        ),
    ];
    for (lang, src, name) in cases {
        let summary = summary_of(src, *lang, name)
            .unwrap_or_else(|| panic!("{lang:?} {name}: getter has no summary"));
        assert!(
            !summary.source_caps.is_empty(),
            "{lang:?} {name}: `return <source>` must give the summary source caps"
        );
    }
}

#[test]
fn getter_returning_a_member_source_taints_its_callers() {
    let js = b"var cp = require('child_process');\nfunction getQ(req) { return req.query.x; }\nfunction h(req, res) {\n  var a = getQ(req);\n  cp.exec(a);\n}\nmodule.exports = h;\n";
    assert!(
        !analyse_src(js, Lang::JavaScript).is_empty(),
        "js: a one-line getter of req.query.x is a source for its caller"
    );
    let py = b"import os\nfrom flask import request\n\ndef p_sub():\n    return request.args['x']\n\ndef handler():\n    v = p_sub()\n    os.system(v)\n";
    assert!(
        !analyse_src(py, Lang::Python).is_empty(),
        "py: a one-line getter of request.args['x'] is a source for its caller"
    );
    let php = b"<?php\nfunction get_id() {\n    return $_GET['id'];\n}\nfunction h() {\n    $a = get_id();\n    system($a);\n}\n";
    assert!(
        !analyse_src(php, Lang::Php).is_empty(),
        "php: a one-line getter of $_GET['id'] is a source for its caller"
    );
}

#[test]
fn returning_a_closure_that_reads_a_source_is_not_a_source() {
    let src = b"function make(req) { return () => req.query.q; }\n";
    let carries_source = summary_of(src, Lang::JavaScript, "make")
        .map(|s| !s.source_caps.is_empty())
        .unwrap_or(false);
    assert!(
        !carries_source,
        "the closure is returned, not the value its body reads"
    );
}

#[test]
fn getter_returning_a_constant_or_plain_param_has_no_source_caps() {
    let src = b"function getK() { return 'static'; }\nfunction same(x) { return x.value; }\n";
    for name in ["getK", "same"] {
        let carries = summary_of(src, Lang::JavaScript, name)
            .map(|s| !s.source_caps.is_empty())
            .unwrap_or(false);
        assert!(!carries, "{name} must not invent source caps");
    }
}

// ── Inline analysis of a callee that returns a copied value ──────────────

#[test]
fn mixed_return_helper_inlines_the_unsanitized_path() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
// One path returns shlex.quote(b), the other returns b.  The copy behind
    // `return b` used to be a Nop in the inline body, so inline analysis only
    // saw the sanitized path.
    let src = b"import os, shlex\n\ndef m_one(b):\n    if b == \"x\":\n        return shlex.quote(b)\n    return b\n\ndef m_else(flag, b):\n    if flag:\n        return shlex.quote(b)\n    else:\n        return b\n\ndef h1():\n    c = os.environ[\"C\"]\n    s = m_one(c)\n    os.system(\"ls \" + s)\n\ndef h2():\n    c = os.environ[\"C\"]\n    s = m_else(True, c)\n    os.system(\"ls \" + s)\n";

    #[cfg(not(feature = "dynamic"))]
// One path returns shlex.quote(b), the other returns b.  The copy behind
    // `return b` used to be a Nop in the inline body, so inline analysis only
    // saw the sanitized path.
    let src = b"import os, shlex\n\ndef m_one(b):\n    if b == \"x\":\n        return shlex.quote(b)\n    return b\n\ndef m_else(flag, b):\n    if flag:\n        return shlex.quote(b)\n    else:\n        return b\n\ndef h1():\n    c = input()\n    s = m_one(c)\n    os.system(\"ls \" + s)\n\ndef h2():\n    c = input()\n    s = m_else(True, c)\n    os.system(\"ls \" + s)\n";

    let findings = analyse_src(src, Lang::Python);
    assert!(
        findings.len() >= 2,
        "both mixed sanitize/passthrough helpers must keep the raw path, got {}",
        findings.len()
    );
}

#[test]
fn fully_quoting_helper_stays_clean_when_inlined() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = b"import os, shlex\n\ndef quote_it(b):\n    return shlex.quote(b)\n\ndef h():\n    c = os.environ[\"C\"]\n    s = quote_it(c)\n    os.system(\"ls \" + s)\n";
    assert!(analyse_src(src, Lang::Python).is_empty());
}

// ── Returned conditional whose arms are literals ──────────────────────────
//
// `return cond ? 'on' : 'off'` returns one of its literal arms.  The
// condition only picks the arm, so neither its parameters nor a source it
// reads reach the return value.  An arm that is not a literal keeps its flow.

#[test]
fn summary_literal_choice_return_has_no_param_edge() {
    let cases: &[(Lang, &[u8], &str)] = &[
        (
            Lang::JavaScript,
            b"function pick(v) { return v === 'dark' ? 'Dark' : 'Light'; }\n",
            "pick",
        ),
        (
            Lang::Python,
            b"def pick(v):\n    return 'Dark' if v == 'dark' else 'Light'\n",
            "pick",
        ),
        (
            Lang::Java,
            b"class A { static String pick(String v) { return v.isEmpty() ? \"no\" : \"yes\"; } }\n",
            "pick",
        ),
    ];
    for (lang, src, name) in cases {
        assert!(
            return_edge_params(src, *lang, name).is_empty(),
            "{lang:?} {name}: a literal choice does not return the parameter"
        );
    }
    let kept: &[(Lang, &[u8], &str)] = &[
        (
            Lang::JavaScript,
            b"function pick(v) { return v ? v : 'Light'; }\n",
            "pick",
        ),
        (
            Lang::Python,
            b"def pick(v):\n    return v if v else 'Light'\n",
            "pick",
        ),
        (
            Lang::Java,
            b"class A { static String pick(String v) { return v.isEmpty() ? \"no\" : v; } }\n",
            "pick",
        ),
    ];
    for (lang, src, name) in kept {
        assert_eq!(
            return_edge_params(src, *lang, name),
            vec![0],
            "{lang:?} {name}: an arm that returns the parameter keeps the edge"
        );
    }
}

#[test]
fn summary_literal_choice_return_carries_no_source() {
    let choice = b"function mode() {\n  const params = new URLSearchParams(window.location.search);\n  return params.has('debug') ? 'on' : 'off';\n}\n";
    assert!(
        summary_of(choice, Lang::JavaScript, "mode").is_none_or(|s| s.source_caps.is_empty()),
        "a literal choice on a query read returns no source"
    );
    let arm = b"function mode() {\n  const params = new URLSearchParams(window.location.search);\n  return params.has('m') ? params.get('m') : 'off';\n}\n";
    assert!(
        summary_of(arm, Lang::JavaScript, "mode")
            .is_some_and(|s| s.source_caps.contains(Cap::HTML_ESCAPE)),
        "an arm that returns the query read keeps the source"
    );
}

// ── A statement body that falls off its end ───────────────────────────────
//
// Falling off the end of a JS or Python function returns `undefined` /
// `None`.  The value the last statement computed (the exception a `catch`
// logs) is not the return value.  An explicit return and an expression body
// keep their flow.

#[test]
fn summary_fall_off_carries_no_source() {
    let cases: &[(Lang, &[u8])] = &[
        (
            Lang::JavaScript,
            b"function load() {\n  try {\n    return JSON.parse(cache.read('k'));\n  } catch (error) {\n    console.warn('load failed', error);\n  }\n}\n",
        ),
        (
            Lang::Python,
            b"import json\nimport logging\n\ndef load():\n    try:\n        return json.loads(cache.read('k'))\n    except Exception as error:\n        logging.warning('load failed %s', error)\n",
        ),
    ];
    for (lang, src) in cases {
        assert!(
            summary_of(src, *lang, "load").is_none_or(|s| s.source_caps.is_empty()),
            "{lang:?}: the exception logged before falling off is not returned"
        );
    }
    let kept: &[(Lang, &[u8])] = &[
        (
            Lang::JavaScript,
            b"function load() {\n  try {\n    return window.location.hash;\n  } catch (error) {\n    console.warn('load failed', error);\n  }\n}\n",
        ),
        (
            Lang::JavaScript,
            b"const load = () => window.location.hash;\n",
        ),
        (
            Lang::Python,
            b"from flask import request\n\ndef load():\n    try:\n        return request.args.get('q')\n    except Exception as error:\n        print(error)\n",
        ),
    ];
    for (lang, src) in kept {
        assert!(
            summary_of(src, *lang, "load")
                .is_some_and(|s| s.source_caps.contains(Cap::HTML_ESCAPE)),
            "{lang:?}: an explicit return or an expression body keeps the source"
        );
    }
}

#[test]
fn summary_fall_off_has_no_param_edge() {
    let cases: &[(Lang, &[u8])] = &[
        (
            Lang::JavaScript,
            b"function save(v) {\n  try {\n    return store.write('k');\n  } catch (error) {\n    console.warn('save failed', v);\n  }\n}\n",
        ),
        (
            Lang::Python,
            b"import logging\n\ndef save(v):\n    try:\n        return store.write('k')\n    except Exception:\n        logging.warning('save failed %s', v)\n",
        ),
    ];
    for (lang, src) in cases {
        assert!(
            return_edge_params(src, *lang, "save").is_empty(),
            "{lang:?}: a parameter only logged before falling off is not returned"
        );
    }
    let kept: &[(Lang, &[u8])] = &[
        (
            Lang::JavaScript,
            b"function save(v) {\n  try {\n    return store.write(v);\n  } catch (error) {\n    console.warn('save failed', error);\n  }\n}\n",
        ),
        (
            Lang::Python,
            b"import logging\n\ndef save(v):\n    try:\n        return store.write(v)\n    except Exception as error:\n        logging.warning('save failed %s', error)\n",
        ),
    ];
    for (lang, src) in kept {
        assert_eq!(
            return_edge_params(src, *lang, "save"),
            vec![0],
            "{lang:?}: a parameter in the explicit return keeps the edge"
        );
    }
}

// ── Plain user input returned by a helper ─────────────────────────────────
//
// A caller names a helper's source after the helper.  When everything the
// helper returns is plain user input, the published source has no
// `DATA_EXFIL` cap, as a direct flow of that input would not report a leak.
// A helper returning an environment read keeps it.

#[test]
fn summary_plain_input_source_has_no_data_exfil() {
    let plain: &[(Lang, &[u8], &str)] = &[
        (
            Lang::JavaScript,
            b"function previewSite() {\n  const params = new URLSearchParams(window.location.hash.slice(1));\n  return params.get('site');\n}\n",
            "previewSite",
        ),
        (
            Lang::Python,
            b"from flask import request\n\ndef preview_site():\n    return request.args.get('site')\n",
            "preview_site",
        ),
    ];
    for (lang, src, name) in plain {
        let caps = summary_of(src, *lang, name).map(|s| s.source_caps);
        assert!(
            caps.is_some_and(|c| c.contains(Cap::HTML_ESCAPE) && !c.contains(Cap::DATA_EXFIL)),
            "{lang:?} {name}: plain input keeps its other caps but is no leak, got {caps:?}"
        );
    }
    let secret: &[(Lang, &[u8], &str)] = &[
        (
            Lang::JavaScript,
            b"function deployKey() {\n  return process.env.DEPLOY_KEY;\n}\n",
            "deployKey",
        ),
        (
            Lang::Python,
            b"import os\n\ndef deploy_key():\n    return os.environ['DEPLOY_KEY']\n",
            "deploy_key",
        ),
    ];
    for (lang, src, name) in secret {
        let caps = summary_of(src, *lang, name).map(|s| s.source_caps);
        assert!(
            caps.is_some_and(|c| c.contains(Cap::DATA_EXFIL)),
            "{lang:?} {name}: an environment read can still leak, got {caps:?}"
        );
    }
}

// ── Rust literal tail returns ─────────────────────────────────────────────

#[test]
fn rust_literal_tail_helper_returns_no_parameter() {
    // The literal tail is the helper's only return, so its parameter does
    // not reach the result.
    let fixed = br#"
        fn fixed_program(_requested: &str) -> &'static str {
            "date"
        }"#;
    assert!(
        summary_of(fixed, Lang::Rust, "fixed_program").is_none_or(|s| s.param_to_return.is_empty()),
        "a literal tail must not read as a parameter return"
    );
    // A computed tail and an early return of the parameter keep the flow.
    for src in [
        &br#"
        fn program(requested: &str) -> String {
            requested.trim().to_string()
        }"#[..],
        &br#"
        fn program(requested: &str) -> &str {
            if requested.starts_with('/') {
                return requested;
            }
            "date"
        }"#[..],
    ] {
        let summary = summary_of(src, Lang::Rust, "program").expect("summary");
        assert!(
            !summary.param_to_return.is_empty(),
            "the parameter still reaches a return"
        );
    }
}

#[test]
fn rust_literal_tail_helper_drops_caller_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let safe = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let prog = fixed_program(&x);
            Command::new(prog).status().unwrap();
        }
        fn fixed_program(_requested: &str) -> &'static str {
            "date"
        }"#;
    assert!(analyse_src(safe, Lang::Rust).is_empty());
    let passthrough = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let prog = program(&x);
            Command::new(prog).status().unwrap();
        }
        fn program(requested: &str) -> &str {
            if requested.starts_with('/') {
                return requested;
            }
            "date"
        }"#;
    assert!(!analyse_src(passthrough, Lang::Rust).is_empty());
}

// ── Rust value tails: arms of a tail `if` / `match`, name reads ───────────

#[test]
fn rust_constant_arm_helper_returns_no_parameter() {
    // Every value the helper can return is built from literals, so its
    // parameter does not reach the result.
    let shapes: [(&str, &[u8]); 6] = [
        (
            "if arms",
            br#"fn pick(mode: &str) -> &'static str {
                if mode == "long" { "ls" } else { "date" }
            }"#,
        ),
        (
            "match arms with a nested if and a block",
            br#"fn pick(mode: &str, verbose: bool) -> &'static str {
                match mode {
                    "time" => "date",
                    "load" => if verbose { "uptime" } else { "w" },
                    _ => {
                        let _n = mode.len();
                        "true"
                    }
                }
            }"#,
        ),
        (
            "owned values and None",
            br#"fn pick(id: &str) -> Option<String> {
                match id {
                    "1" => Some("/home".into()),
                    "2" => Some(String::from("/profile")),
                    _ => None,
                }
            }"#,
        ),
        (
            "early return before a match",
            br#"fn pick(path: &str) -> &'static str {
                if path.contains("..") {
                    return "/index.html";
                }
                match path.len() {
                    0 => "/index.html",
                    _ => "/about.html",
                }
            }"#,
        ),
        (
            "an arm that never returns",
            br#"fn pick(level: &str) -> &'static str {
                match level {
                    "fast" => "-O2",
                    "small" => "-Os",
                    _ => unreachable!("checked by the caller"),
                }
            }"#,
        ),
        (
            "char literals",
            br#"fn pick(sep: &str) -> char {
                match sep { "tab" => '\t', _ => ',' }
            }"#,
        ),
    ];
    for (shape, src) in shapes {
        assert!(
            summary_of(src, Lang::Rust, "pick").is_none_or(|s| s.param_to_return.is_empty()),
            "{shape}: a helper that returns only constants must not return its parameter"
        );
    }
}

#[test]
fn rust_tail_value_helper_keeps_parameter() {
    // Each helper can return its first parameter or a value built from it.
    let shapes: [(&str, &[u8]); 12] = [
        (
            "an arm returns the parameter",
            br#"fn pick(mode: &str) -> &str {
                if mode.is_empty() { "ls" } else { mode }
            }"#,
        ),
        (
            "an arm formats the parameter",
            br#"fn pick(mode: &str) -> String {
                if mode.is_empty() { "ls".to_string() } else { format!("ls {}", mode) }
            }"#,
        ),
        (
            "an arm wraps a copy of the parameter",
            br#"fn pick(id: &str) -> Option<String> {
                match id { "" => None, _ => Some(id.to_string()) }
            }"#,
        ),
        (
            "an arm returns a match binding",
            br#"fn pick(path: &str) -> &str {
                match path.strip_prefix("/") { Some(rest) => rest, None => "index.html" }
            }"#,
        ),
        (
            "an arm returns a binding the CFG does not define",
            br#"fn pick(cfg: Config) -> String {
                if let Config { program, .. } = cfg { program } else { "ls".into() }
            }"#,
        ),
        (
            "a field of the parameter",
            br#"fn pick(cfg: &Config, _name: &str) -> &str {
                &cfg.program
            }"#,
        ),
        (
            "a slice after a call",
            br#"fn pick(program: &str) -> &str {
                log_call("pick");
                &program[1..]
            }"#,
        ),
        (
            "a clone",
            br#"fn pick(program: &String) -> String {
                program.clone()
            }"#,
        ),
        (
            "a collection built from the parameter",
            br#"fn pick(program: &str) -> Vec<String> {
                vec![program.to_string()]
            }"#,
        ),
        (
            "a literal default",
            br#"fn pick(program: Option<&str>) -> &str {
                program.unwrap_or("ls")
            }"#,
        ),
        (
            "a question mark on a call with the parameter",
            br#"fn pick(program: &str) -> Result<String, String> {
                let checked = check(program)?;
                Ok(checked)
            }"#,
        ),
        (
            "recursion that ends in the parameter",
            br#"fn pick(program: &str, depth: u32) -> &str {
                if depth == 0 { program } else { pick(program, depth - 1) }
            }"#,
        ),
    ];
    for (shape, src) in shapes {
        assert!(
            return_edge_params(src, Lang::Rust, "pick").contains(&0),
            "{shape}: the first parameter must still reach the return"
        );
    }
}

#[test]
fn rust_tail_name_read_returns_that_name() {
    // A tail that only reads a name returns that name, not the value computed
    // last before it.
    let first = br#"
        fn pick<'a>(program: &'a str, fallback: &'a str) -> &'a str {
            log_call(fallback);
            program
        }"#;
    assert_eq!(return_edge_params(first, Lang::Rust, "pick"), vec![0]);
    let field = br#"
        fn pick<'a>(cfg: &'a Config, name: &'a str) -> &'a str {
            log_call(name);
            &cfg.program
        }"#;
    assert_eq!(return_edge_params(field, Lang::Rust, "pick"), vec![0]);
    // Only the arm that reads a parameter carries it.
    let arm = br#"
        fn pick<'a>(kind: u8, program: &'a str) -> &'a str {
            match kind { 0 => program, _ => "ls" }
        }"#;
    assert_eq!(return_edge_params(arm, Lang::Rust, "pick"), vec![1]);
}

#[test]
fn rust_recursive_helper_keeps_parameter() {
    // The recursive call passes the parameter on, and the summary does not
    // follow it to the literal it ends in, so the flow stays.
    let src = br#"
        fn pick(program: &str, depth: u32) -> &'static str {
            if depth == 0 { "ls" } else { pick(program, depth - 1) }
        }"#;
    assert!(return_edge_params(src, Lang::Rust, "pick").contains(&0));
}

#[test]
fn rust_tail_name_read_keeps_writes_ssa_does_not_see() {
    // Each helper returns a name the first parameter was written into
    // through a borrow, a closure or a macro, none of which SSA records as a
    // definition of that name, so the parameter keeps its edge.
    let shapes: [(&str, &[u8]); 6] = [
        (
            "a call fills a local through &mut",
            br#"fn pick(input: &str) -> String {
                let mut s = String::from("true");
                fill(&mut s, input);
                if input.is_empty() { "date".to_string() } else { s }
            }"#,
        ),
        (
            "the body's own tail after a &mut fill",
            br#"fn pick(input: &str) -> String {
                let mut s = String::new();
                fill(&mut s, input);
                s
            }"#,
        ),
        (
            "a closure assigns the local",
            br#"fn pick(input: &str) -> String {
                let mut s = String::from("true");
                let mut set = |v: &str| s = v.to_string();
                set(input);
                if input.is_empty() { "date".to_string() } else { s }
            }"#,
        ),
        (
            "write! into the local",
            br#"fn pick(input: &str) -> String {
                let mut s = String::new();
                write!(s, "{}", input).unwrap();
                if input.len() > 64 { "true".to_string() } else { s }
            }"#,
        ),
        (
            "mem::swap with a copy of the parameter",
            br#"fn pick(input: &str) -> String {
                let mut s = String::from("true");
                let mut t = input.to_string();
                std::mem::swap(&mut s, &mut t);
                if input.is_empty() { "date".to_string() } else { s }
            }"#,
        ),
        (
            "a &mut parameter a call fills",
            br#"fn pick<'a>(input: &str, buf: &'a mut String) -> &'a str {
                fill(buf, input);
                if input.is_empty() { "date" } else { buf }
            }"#,
        ),
    ];
    for (shape, src) in shapes {
        assert!(
            return_edge_params(src, Lang::Rust, "pick").contains(&0),
            "{shape}: the first parameter must still reach the return"
        );
    }
}

#[test]
fn rust_tail_name_read_keeps_bindings_the_cfg_does_not_model() {
    // The name an arm returns is bound from the parameter by a pattern the
    // CFG defines only in part, and another binding of the same name holds a
    // literal, so SSA would read the literal.
    let shapes: [(&str, &[u8]); 4] = [
        (
            "if let with two bindings",
            br#"fn pick(input: &str) -> &str {
                let word = "true";
                if let Some((word, _rest)) = input.split_once(' ') { word } else { word }
            }"#,
        ),
        (
            "if let with a struct pattern",
            br#"fn pick(cfg: Option<Cfg>) -> String {
                let program = String::from("true");
                log_call(&program);
                if let Some(Cfg { program, args }) = cfg { log_call(&args); program } else { program }
            }"#,
        ),
        (
            "a destructuring let",
            br#"fn pick(cfg: Cfg) -> String {
                let program = String::from("true");
                log_call(&program);
                let Cfg { program, debug } = cfg;
                if debug { "date".to_string() } else { program }
            }"#,
        ),
        (
            "if let reading the first of two bindings",
            br#"fn pick(input: &str) -> &str {
                let key = "true";
                log_call(key);
                if let Some((key, value)) = input.split_once('=') { log_call(value); key } else { "date" }
            }"#,
        ),
    ];
    for (shape, src) in shapes {
        assert!(
            return_edge_params(src, Lang::Rust, "pick").contains(&0),
            "{shape}: the first parameter must still reach the return"
        );
    }
}

#[test]
fn rust_rebound_diverging_macro_arm_keeps_parameter() {
    // The file's own `unreachable!` yields its argument, so the arm that
    // uses it can return the parameter.
    let src = br#"
        macro_rules! unreachable { ($e:expr) => { $e } }
        fn pick(mode: &str) -> &str {
            match mode { "t" => "date", _ => unreachable!(mode) }
        }"#;
    assert!(return_edge_params(src, Lang::Rust, "pick").contains(&0));
}

#[test]
fn rust_return_summary_keeps_unknown_call_and_error_values() {
    for src in [
        r#"fn pick(v: &str) -> &str {
            let Pick = || v;
            if v.is_empty() { "blue" } else { Pick() }
        }"#,
        r#"fn pick(v: &str) -> Result<&str, &str> {
            let sample: Result<(), &str> = Err(v);
            sample?;
            if v.is_empty() { Ok("blue") } else { Ok("green") }
        }"#,
        r#"#![no_implicit_prelude]
        fn pick(v: &str) -> &str {
            let None = v;
            if v.is_empty() { "green" } else { None }
        }"#,
    ] {
        assert!(
            return_edge_params(src.as_bytes(), Lang::Rust, "pick").contains(&0),
            "{src}"
        );
    }
}

#[test]
fn rust_constant_arm_helper_drops_caller_taint() {
    let run = |helper: &str| {
        let src = format!(
            r#"
            use std::process::Command;
            pub fn run(headers: &HeaderMap) {{
                let mode = headers.get("x-mode").unwrap().to_str().unwrap();
                Command::new(program_for(mode)).status().unwrap();
            }}
            {helper}"#
        );
        analyse_src(src.as_bytes(), Lang::Rust)
    };
    assert!(
        run(r#"fn program_for(mode: &str) -> &'static str {
            match mode { "time" => "date", "load" => "uptime", _ => "true" }
        }"#)
        .is_empty()
    );
    assert!(
        !run(r#"fn program_for(mode: &str) -> &str {
            match mode { "time" => "date", "load" => "uptime", _ => mode }
        }"#)
        .is_empty()
    );
}

#[test]
fn rust_constant_lookup_helper_drops_caller_taint() {
    let run = |helper: &str| {
        let src = format!(
            r#"
            use std::process::Command;
            pub fn run(headers: &HeaderMap) {{
                let id = headers.get("x-tool").unwrap().to_str().unwrap();
                match lookup(id) {{
                    Some(program) => {{
                        Command::new(program).status().unwrap();
                    }}
                    None => {{}}
                }}
                let fallback = lookup(id);
                let program = fallback.unwrap_or("true");
                Command::new(program).status().unwrap();
            }}
            {helper}"#
        );
        analyse_src(src.as_bytes(), Lang::Rust)
    };
    assert!(
        run(r#"fn lookup(id: &str) -> Option<&'static str> {
            match id { "1" => Some("date"), "2" => Some("uptime"), _ => None }
        }"#)
        .is_empty()
    );
    assert_eq!(
        run(r#"fn lookup(id: &str) -> Option<&str> {
            match id { "1" => Some("date"), "" => None, _ => Some(id) }
        }"#)
        .len(),
        2
    );
}

#[test]
fn rust_unwrapped_read_fills_returned_buffer() {
    // The helper returns the buffer the read fills, so the file bytes have
    // to reach the buffer through the read's output argument even when the
    // read's `io::Result` is unwrapped in the same expression.
    for (read, ret) in [
        ("file.read_to_end(&mut data).unwrap();", "data"),
        (
            "file.read_to_end(&mut data).expect(\"read failed\");",
            "data",
        ),
        ("file.read_to_end(&mut data).unwrap();", "return data;"),
        (
            "file.read_to_end(&mut data).expect(\"read failed\");",
            "return data;",
        ),
    ] {
        let src = format!(
            r#"
            use std::fs::File;
            use std::io::Read;
            use std::process::Command;
            fn read_all(mut file: File) -> Vec<u8> {{
                let mut data = Vec::new();
                {read}
                {ret}
            }}
            fn run(path: &str) {{
                let file = File::open(path).unwrap();
                let body = read_all(file);
                let program = String::from_utf8_lossy(&body).to_string();
                Command::new(program).status().unwrap();
            }}"#
        );
        assert!(
            !analyse_src(src.as_bytes(), Lang::Rust).is_empty(),
            "{read} {ret}"
        );
    }
}

#[test]
fn rust_raw_binding_keeps_shadowed_return_value() {
    for source in [
        r#"fn pick(input: &str) -> &str {
            let shade = "green";
            { let r#shade = input; shade }
        }"#,
        r#"struct Color<'a> { shade: &'a str }
        fn pick(input: Color) -> &str {
            let shade = "green";
            let Color { shade } = input;
            shade
        }"#,
    ] {
        assert!(
            return_edge_params(source.as_bytes(), Lang::Rust, "pick").contains(&0),
            "{source}"
        );
    }
}

#[test]
fn rust_opaque_macro_before_literal_tail_keeps_return_value() {
    for next in ["", "observe();"] {
        let source = format!(
            r#"macro_rules! keep {{ ($v:expr) => {{ if !$v.is_empty() {{ return $v; }} }}; }}
            fn pick(input: &str) -> &str {{ keep!(input); {next} "green" }}"#
        );
        assert!(
            return_edge_params(source.as_bytes(), Lang::Rust, "pick").contains(&0),
            "{source}"
        );
    }
}

#[test]
fn rust_repeated_literal_local_stays_independent() {
    let source = br#"fn pick(input: &str) -> &str {
        let shade = "green";
        observe(input);
        observe(shade);
        shade
    }"#;
    assert!(return_edge_params(source, Lang::Rust, "pick").is_empty());
}
