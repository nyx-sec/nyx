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

    let fixture =
        std::fs::read_to_string(dir.join("app.js")).expect("read cache attribution fixture");
    for (sink, field, statement) in [
        (
            "child_process.exec",
            "req.query.first",
            "const firstInput = req.query.first;",
        ),
        (
            "fs.writeFileSync",
            "req.query.second",
            "const secondInput = req.query.second;",
        ),
    ] {
        let mut matching = taint
            .iter()
            .filter(|d| sink_snippet_of(d).is_some_and(|snippet| snippet.contains(sink)))
            .peekable();
        assert!(matching.peek().is_some(), "missing {sink} finding");
        for finding in matching {
            let source = finding
                .evidence
                .as_ref()
                .and_then(|e| e.source.as_ref())
                .expect("missing taint source");
            let source_statement = source
                .line
                .checked_sub(1)
                .and_then(|index| fixture.lines().nth(index as usize))
                .map(str::trim);
            assert_eq!(source_statement, Some(statement), "{sink} source location");
            assert_eq!(
                source.snippet.as_deref(),
                Some(field),
                "{sink} source expression"
            );
        }
    }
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

#[cfg(not(feature = "dynamic"))]
#[test]
fn indexed_request_member_names_the_read_in_the_static_report() {
    let source = "function next(req, res) {\n  const key = req.query.view;\n  /* 🦊 */ const target = req.query[key];\n  return res.redirect(target);\n}\n";
    let col = source.lines().nth(2).unwrap().find("req.query").unwrap() as u32 + 1;
    for extension in ["js", "ts"] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(format!("route.{extension}"));
        std::fs::write(&path, source).unwrap();
        let findings = scan_fixture_dir(dir.path(), AnalysisMode::Full);
        let matching: Vec<_> = findings
            .iter()
            .filter(|finding| finding.id.starts_with("taint-open-redirect") && finding.line == 4)
            .filter(|finding| {
                finding
                    .evidence
                    .as_ref()
                    .and_then(|e| e.source.as_ref())
                    .and_then(|s| s.snippet.as_deref())
                    == Some("req.query")
            })
            .collect();
        let [finding] = matching.as_slice() else {
            panic!(
                "{extension}: expected one redirect from the indexed read, got {}",
                matching.len()
            );
        };
        assert_eq!(finding.id, format!("taint-open-redirect (source 3:{col})"));
        let evidence = finding.evidence.as_ref().unwrap();
        let read = evidence.source.as_ref().unwrap();
        assert_eq!(read.snippet.as_deref(), Some("req.query"));
        assert_eq!((read.line, read.col), (3, col));
        let [first, last] = evidence.flow_steps.as_slice() else {
            panic!("{extension}: expected the member read and the redirect");
        };
        assert!(matches!(
            first.kind,
            nyx_scanner::evidence::FlowStepKind::Source
        ));
        assert_eq!(first.callee.as_deref(), Some("req.query"));
        assert_eq!(
            (first.file.as_str(), first.line, first.col),
            (read.path.as_str(), read.line, read.col)
        );
        assert!(matches!(
            last.kind,
            nyx_scanner::evidence::FlowStepKind::Sink
        ));
        assert_eq!((first.step, last.step, last.line), (1, 2, 4));
    }
}

#[cfg(all(unix, not(feature = "dynamic")))]
#[test]
fn cross_file_sink_uses_the_physical_path_in_a_package() {
    let tmp = tempfile::tempdir().expect("temporary project");
    let root = tmp.path().canonicalize().expect("project root");
    let subdir = root.join("routes::v2");
    std::fs::create_dir(&subdir).unwrap();
    let physical_sink = subdir.join("route.js");
    let caller = root.join("handler.js");
    std::fs::write(
        &physical_sink,
        "exports.forward = (res, dest) => res.redirect(dest);\n",
    )
    .unwrap();
    std::fs::write(
        &caller,
        "const links = require('./routes::v2/route');\nexports.visit = function(req, res) {\n  const next = req.query.destination;\n  links.forward(res, next);\n};\n",
    )
    .unwrap();
    for with_package in [false, true] {
        if with_package {
            std::fs::write(root.join("package.json"), r#"{"name":"@reader/links"}"#).unwrap();
        }
        let diags = scan_fixture_dir(&root, AnalysisMode::Full);
        let matching = diags.iter().any(|d| {
            let Some(evidence) = &d.evidence else {
                return false;
            };
            d.id.starts_with("taint-open-redirect")
                && Path::new(&d.path) == physical_sink
                && d.line == 1
                && evidence
                    .flow_steps
                    .last()
                    .is_some_and(|step| Path::new(&step.file) == physical_sink)
                && evidence
                    .trace_file_hashes
                    .contains_key(physical_sink.to_str().unwrap())
                && evidence
                    .source
                    .as_ref()
                    .is_some_and(|s| Path::new(&s.path) == caller && s.line == 3)
                && evidence
                    .sink
                    .as_ref()
                    .is_some_and(|s| Path::new(&s.path) == physical_sink && s.line == 1)
        });
        assert!(
            matching,
            "missing source and physical sink, package={with_package}: {diags:?}"
        );
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn recursive_property_writes_use_the_key_operand() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().canonicalize().unwrap();
    std::fs::write(root.join("package.json"), r#"{"name":"@review/records"}"#).unwrap();
    let dir = root.join("test/tools");
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("records.js");

    for (key, expected) in [("0", false), ("record.key", true)] {
        let source = format!(
            "function fold(record) {{\n  const out = {{}};\n  out[{key}] = record.title;\n  if (record.next) return fold(record.next);\n  return out;\n}}\nexports.page = function(req, res) {{ return fold(req.query); }};\n"
        );
        std::fs::write(&file, source).unwrap();
        let diags = scan_fixture_dir(&root, AnalysisMode::Full);
        let found = diags.iter().any(|d| {
            d.id.starts_with("taint-prototype-pollution")
                && d.evidence
                    .as_ref()
                    .and_then(|e| e.source.as_ref())
                    .is_some_and(|s| Path::new(&s.path) == file && s.line == 7)
        });
        assert_eq!(found, expected, "property key {key}: {diags:?}");
    }
}
