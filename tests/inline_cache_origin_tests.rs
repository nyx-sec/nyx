//! Regression guard: inline-analysis cache origin attribution.
//!
//! Two call sites to the same helper function share an `ArgTaintSig`
//! (caps-only cache key) but carry different taint sources.  The engine
//! must re-attribute origins at each cache hit so the two resulting
//! findings point to distinct source lines.  An earlier implementation
//! baked in whichever caller first populated the cached
//! `VarTaint.origins`, causing the second caller's finding to
//! mis-attribute its source.
//!
//! A failure of this test implies a `taint-unsanitised-flow` finding is
//! naming the wrong source file/line, a credibility-killer for users
//! who then dismiss the tool as producing false positives.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::AnalysisMode;
use std::path::{Path, PathBuf};

fn fixture_path(name: &str) -> PathBuf {
    Path::new(env!("NYX_TEST_DATA_ROOT"))
        .join("tests")
        .join("fixtures")
        .join(name)
}

/// Source line reported on a taint finding (from `evidence.source.line`).
fn source_line_of(d: &Diag) -> Option<u32> {
    d.evidence
        .as_ref()
        .and_then(|e| e.source.as_ref())
        .map(|s| s.line)
}

/// Sink snippet (e.g. `child_process.exec`) reported on a taint finding.
fn sink_snippet_of(d: &Diag) -> Option<String> {
    d.evidence
        .as_ref()
        .and_then(|e| e.sink.as_ref())
        .and_then(|s| s.snippet.clone())
}

#[test]
fn two_call_sites_get_distinct_source_attributions() {
    let dir = fixture_path("inline_cache_origin_attribution");
    let diags = scan_fixture_dir(&dir, AnalysisMode::Full);

    // Collect taint findings; group by sink snippet so the two call sites
    // are distinguishable.  Sink-snippet grouping is deliberate: the
    // sink-line/cap-based dedup in `commands::scan::deduplicate_taint_flows`
    // merges same-sink duplicates, but the two fixture call sites land on
    // different sinks (child_process.exec vs fs.writeFileSync) and survive.
    let taint: Vec<&Diag> = diags
        .iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .collect();

    assert!(
        taint.len() >= 2,
        "expected at least 2 taint findings (one per call site), got {}.\n\
         Diagnostics:\n{:#?}",
        taint.len(),
        diags.iter().map(|d| &d.id).collect::<Vec<_>>()
    );

    let exec_finding = taint
        .iter()
        .find(|d| {
            sink_snippet_of(d)
                .unwrap_or_default()
                .contains("child_process.exec")
        })
        .expect("missing child_process.exec finding for call site 1");
    let write_finding = taint
        .iter()
        .find(|d| {
            sink_snippet_of(d)
                .unwrap_or_default()
                .contains("fs.writeFileSync")
        })
        .expect("missing fs.writeFileSync finding for call site 2");

    let exec_src = source_line_of(exec_finding).expect("exec finding missing source line");
    let write_src = source_line_of(write_finding).expect("write finding missing source line");

    #[cfg(feature = "dynamic")]
    // Lines come from app.js:
    //   16: const sourceA = process.env.USER_INPUT;   (call site 1 source)
    //   21: const sourceB = process.env.OTHER_INPUT;  (call site 2 source)
    //
    // The critical assertion is inequality, a naive cache would report
    // the FIRST-cached caller's source line on both findings (baking in
    // `VarTaint.origins` from whichever call fired first during
    // traversal).  We also pin the exact expected lines so a silent
    // shift in attribution logic doesn't quietly pass.
    assert_ne!(
        exec_src, write_src,
        "origin attribution was conflated: both findings point to the same source line {}.\n\
         exec  finding: {:#?}\n\
         write finding: {:#?}",
        exec_src, exec_finding, write_finding
    );

    #[cfg(not(feature = "dynamic"))]
    // Lines come from app.js:
    //   16: const sourceA = req.query.USER_INPUT;   (call site 1 source)
    //   21: const sourceB = req.query.OTHER_INPUT;  (call site 2 source)
    //
    // The critical assertion is inequality, a naive cache would report
    // the FIRST-cached caller's source line on both findings (baking in
    // `VarTaint.origins` from whichever call fired first during
    // traversal).  We also pin the exact expected lines so a silent
    // shift in attribution logic doesn't quietly pass.
    assert_ne!(
        exec_src, write_src,
        "origin attribution was conflated: both findings point to the same source line {}.\n\
         exec  finding: {:#?}\n\
         write finding: {:#?}",
        exec_src, exec_finding, write_finding
    );

    #[cfg(feature = "dynamic")]
    assert_eq!(
        exec_src, 16,
        "expected exec call site source at line 16 (process.env.USER_INPUT); got {}",
        exec_src
    );

    #[cfg(not(feature = "dynamic"))]
    assert_eq!(
        exec_src, 16,
        "expected exec call site source at line 16 (req.query.USER_INPUT); got {}",
        exec_src
    );

    #[cfg(feature = "dynamic")]
    assert_eq!(
        write_src, 21,
        "expected write call site source at line 21 (process.env.OTHER_INPUT); got {}",
        write_src
    );

    #[cfg(not(feature = "dynamic"))]
    assert_eq!(
        write_src, 21,
        "expected write call site source at line 21 (req.query.OTHER_INPUT); got {}",
        write_src
    );
}

#[test]
fn inline_cache_reused_note_fires_on_second_call() {
    // Observability: the `InlineCacheReused` engine note is recorded
    // on cache-hit apply.  At least one of the two call sites must
    // carry it, whichever call loses the miss/hit race.
    //
    // The note is informational only: `EngineNote::InlineCacheReused`
    // returns `false` from `lowers_confidence()`, so its presence never
    // alters finding severity.  This test guards against a silent drop
    // of the note (e.g. if the cache path refactors without preserving
    // the call to `record_engine_note`).
    let dir = fixture_path("inline_cache_origin_attribution");
    let diags = scan_fixture_dir(&dir, AnalysisMode::Full);

    let has_inline_cache_reused = diags
        .iter()
        .filter(|d| d.id.starts_with("taint-unsanitised-flow"))
        .any(|d| {
            d.evidence
                .as_ref()
                .map(|e| {
                    e.engine_notes.iter().any(|n| {
                        matches!(n, nyx_scanner::engine_notes::EngineNote::InlineCacheReused)
                    })
                })
                .unwrap_or(false)
        });

    assert!(
        has_inline_cache_reused,
        "expected at least one taint finding carrying the \
         `InlineCacheReused` engine note — either inline cache was never \
         consulted (a regression in the context-sensitive path) or the \
         note is no longer being recorded on cache-hit apply."
    );
}

#[test]
fn returned_record_reads_selected_field() {
    for extension in ["js", "ts"] {
        for (initial, write, expected) in [
            ("{log: {}, route: req.query.color}", "", true),
            (
                "{log: {}, route: 'fixed'}",
                "record.route = req.query.color;",
                true,
            ),
            (
                "{log: {}, route: 'fixed'}",
                "record.other = req.query.color;",
                false,
            ),
            (
                "{log: {}, route: 'fixed'}",
                "const alias = record; alias.route = req.query.color;",
                true,
            ),
            ("{log: {}, get route() {return req.query.color;}}", "", true),
            ("{log: {}, ...req.query}", "", true),
            ("{log: {}, ...req.query, route: 'fixed'}", "", false),
            ("{log: {}, route: 'fixed', ...req.query}", "", true),
            (
                "{log: {}, ...req.query, route: 'fixed'}",
                "record.route = req.query.color;",
                true,
            ),
            (
                "{log: {}, get route() {return req.query.color;}, route: 'fixed'}",
                "",
                false,
            ),
            (
                "{log: {}, get shade() {return req.query.color;}, route: 'fixed'}",
                "record.route = req.query.color;",
                true,
            ),
            (
                "{log: {}, get color() {return req.query.color;}, route: 'fixed'}",
                "",
                false,
            ),
            (
                "{log: {}, get route(){ return req.query.color; }, route: 'first'}",
                "const ref = record; ref.route = 'last';",
                false,
            ),
            (
                "{log: {}, ...req.query, ['route']: 'fixed'}",
                "record.color = req.query.color;",
                false,
            ),
            (
                "{log: {}, ...req.query, get route() {return req.query.color;}}",
                "",
                true,
            ),
            (
                "{log: {}, get ['route']() {return 'fixed';}}",
                "record.color = req.query.color;",
                false,
            ),
            (
                "{log: {}, color: 'fixed', get route(){return this.color;}}",
                "const alias=record; alias.color=req.query.color;",
                true,
            ),
            (
                "{log: {}, color: req.query.color, get route(){return record.color;}}",
                "record.color='final';",
                false,
            ),
            (
                "{log: {}, get route(){return 'fixed';}, ...inspect({}, req.query.color)}",
                "",
                false,
            ),
            ("adapt(req.query.color)", "observe(record);", true),
            (
                "{log: {}, route: 'fixed'}",
                "inspect(record, req.query.color);",
                false,
            ),
            (
                "{log: {}, route: 'fixed'}",
                "observe(record, req.query.color);",
                true,
            ),
            (
                "{log: {}, route: 'fixed'}",
                "observe(record, 'constant');",
                false,
            ),
        ] {
            let src = format!(
                "const app=require('express')();\nfunction factory(req) {{\n const record = {initial};\n {write}\n record.log.level='warn';\n return record;\n}}\nfunction display(req,res) {{\n const item=factory(req);\n const result=item;\n res.redirect(result.route);\n}}\napp.get('/view',display);\nfunction inspect(value, unused) {{ return value; }}"
            );
            let lines = record_redirect_lines(extension, &src);
            let reported = lines.contains(&11);
            assert_eq!(reported, expected, "{extension}: {src}\n{lines:?}");
        }
    }
}

#[test]
fn returned_record_uses_the_selected_parameter() {
    let src = r#"const app = require('express')();
function factory(value, unused) {
    const record = {log:{}, route:value, color:'fixed'};
    record.log.level='warn';
    return record;
}
function display(req,res) {
    const input = req.query.color;
    const selected = factory(input, 'fixed');
    res.redirect(selected.route);
    const constant = factory('fixed', input);
    res.redirect(constant.route);
    const sibling = factory(input, 'fixed');
    res.redirect(sibling.color);
}
app.get('/view',display);"#;
    for extension in ["js", "ts"] {
        assert_eq!(record_redirect_lines(extension, src), [10], "{extension}");
    }
}

fn record_redirect_lines(extension: &str, src: &str) -> Vec<u64> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join(format!("app.{extension}")), src).unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_nyx"))
        .arg("scan")
        .arg(dir.path())
        .args([
            "--engine-profile",
            "deep",
            "--index",
            "off",
            "--all",
            "--no-verify",
            "--quiet",
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    let mut lines: Vec<_> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| {
            finding["id"]
                .as_str()
                .is_some_and(|id| id.starts_with("taint-open-redirect"))
        })
        .filter_map(|finding| finding["line"].as_u64())
        .collect();
    lines.sort_unstable();
    lines.dedup();
    lines
}

#[test]
fn returned_record_resolves_captured_parameters_and_constant_keys() {
    for ext in ["js", "ts"] {
        for (field, input, key, expected) in [
            ("get route() {return val;}", "source", "'other'", true),
            ("get route() {return val;}", "'constant'", "'other'", false),
            ("route:'constant', [key]:val", "source", "'route'", true),
            ("route:'constant', [key]:val", "source", "'other'", false),
        ] {
            let src = format!(
                "const app=require('express')();
function build(val, key) {{
 const r={{log:{{}}, {field}}};
 r.log.level='info';
 return r;
}}
function view(req,res) {{
 const source=req.query.next;
 const row=build({input}, {key});
 res.redirect(row.route);
}}
app.get('/sample',view);"
            );
            assert_eq!(
                record_redirect_lines(ext, &src).contains(&10),
                expected,
                "{ext}: {src}"
            );
        }
    }
}

#[test]
fn returned_record_uses_callback_writes() {
    for ext in ["js", "ts"] {
        for (helper, call, expected) in [
            (
                "function update(value, color) { value.route = color; }",
                "update(record, req.query.color)",
                true,
            ),
            (
                "function update(value, color) { value.other = color; }",
                "update(record, req.query.color)",
                false,
            ),
            (
                "function update(value, color) { value.route = color; }",
                "edit?.(record, req.query.color)",
                true,
            ),
            (
                "function update(value, color) { return value; }",
                "edit?.(record, req.query.color)",
                false,
            ),
            (
                "function update(value, color, noise) { value.route = color; }",
                "edit(record, 'constant', req.query.color)",
                false,
            ),
            ("", "isNaN(record,req.query.color)", false),
            ("", "Array(record,req.query.color)", false),
            ("", "clearTimeout(record,req.query.color)", false),
            (
                "import { observe as isNaN } from 'observer';",
                "isNaN(record,req.query.color)",
                true,
            ),
            ("", "plugin?.update?.(record,req.query.color)", true),
        ] {
            let src = format!(
                "import plugin from 'plugin';\nconst app=require('express')();\n{helper}\nfunction make(req,edit) {{\n const record={{route:'fixed',log:{{}}}};\n {call};\n record.log.level='info';\n return record;\n}}\nfunction serve(req,res) {{\n const item=make(req,update);\n res.redirect(item.route);\n}}\napp.get('/scan',serve);"
            );
            let src = if call.starts_with("edit") {
                src
            } else {
                src.replace("make(req,update)", "make(req)")
            };
            assert_eq!(
                record_redirect_lines(ext, &src).contains(&12),
                expected,
                "{ext}: {src}"
            );
        }
    }
}

#[test]
fn returned_record_respects_mutation_order_and_optional_calls() {
    for ext in ["js", "ts"] {
        let src = "const app=require('express')();\nfunction fill(dst, color) {dst.route=color;}\nfunction make(color, edit) {\n const rec={route:color,other:'unused'};\n edit?.(rec,'fixed');\n return rec;\n}\nfunction serve(req,res) {\n const color=req.query.color;\n const kept=make(color,null);\n const route=kept.route;\n res.redirect(route);\n const cleared=make(color,fill);\n res.redirect(cleared.route);\n}\napp.get('/scan',serve);";
        assert_eq!(record_redirect_lines(ext, src), [12], "{ext}");
        let omitted = "const app=require('express')();
function make(req, update) {
 const rec={log:{}, route:req.query.color};
 update?.(rec, 'fixed'); rec.log.level='info';
 return rec;
}
function serve(req,res) {
 const kept=make(req);
 res.redirect(kept.route);
}
app.get('/scan',serve);";
        assert_eq!(record_redirect_lines(ext, omitted), [9], "{ext}");
    }
}

#[test]
fn returned_record_separates_named_inputs() {
    for ext in ["js", "ts"] {
        let src = "const app=require('express')();\nfunction make(first,second) {\n const rec={other:second,route:first,log:{}};\n rec.log.level='info';\n return rec;\n}\nfunction serve(req,res) {\n const raw=req.query.color;\n const dirty=make(raw,'blue');\n res.redirect(dirty.route);\n const fixed=make('blue',raw);\n res.redirect(fixed.route);\n}\napp.get('/scan',serve);";
        assert_eq!(record_redirect_lines(ext, src), [10], "{ext}");
    }
}
