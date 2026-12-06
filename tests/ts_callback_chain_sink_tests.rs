mod common;

use common::scan_fixture_dir;
use nyx_scanner::evidence::FlowStepKind;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;

#[test]
fn outbound_url_and_callback_sink_use_their_own_arguments() {
    let source = r#"import fs = require('fs')
import type { Request, Response } from 'express'
const request = require('request')

export function fromInput(req: Request) {
  const url = req.body.imageUrl
  const stream = request
    .get(url)
    .on('error', () => {})
    .on('response', function (res: Response) {
      fs.createWriteStream(req.body.path)
    })
  return stream
}

export function fromConstant(req: Request) {
  const stream = request
    .get('https://example.org/image')
    .on('error', () => {})
    .on('response', function (res: Response) {
      fs.createWriteStream(req.body.path)
    })
  return stream
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("callback_chain.ts"), source).unwrap();
    let findings = scan_fixture_dir(dir.path(), AnalysisMode::Cfg);
    let taint_sink = |line, cap: Cap, callee| {
        findings.iter().any(|diag| {
            diag.line == line
                && diag.id.starts_with("taint-unsanitised-flow")
                && diag.evidence.as_ref().is_some_and(|evidence| {
                    evidence.sink_caps & cap.bits() != 0
                        && evidence.flow_steps.iter().any(|step| {
                            matches!(step.kind, FlowStepKind::Sink)
                                && step.callee.as_deref() == Some(callee)
                        })
                })
        })
    };

    assert!(taint_sink(7, Cap::SSRF, "request.get"), "{findings:#?}");
    assert!(
        taint_sink(11, Cap::FILE_IO, "fs.createWriteStream"),
        "{findings:#?}"
    );
    assert!(
        taint_sink(21, Cap::FILE_IO, "fs.createWriteStream"),
        "{findings:#?}"
    );
    assert!(
        findings.iter().all(|diag| {
            diag.evidence.as_ref().is_none_or(|evidence| {
                (diag.line > 7 || evidence.sink_caps & Cap::FILE_IO.bits() == 0)
                    && (diag.line < 16 || evidence.sink_caps & Cap::SSRF.bits() == 0)
            })
        }),
        "{findings:#?}"
    );
}

#[test]
fn callback_reads_point_to_the_member_that_supplied_the_value() {
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let source = r#"const app = require('express')();
function read(cb) { return cb(); }
function ignore(cb) { return '/home'; }
function handle(req, res) {
    const selected = WRAPPER(CALLBACK);
    res.redirect(selected);
}
app.get('/display', handle);
"#;
    for ext in ["js", "ts"] {
        let mut callbacks = vec![
            "() => req.query.palette",
            "(() => (req.query.palette))",
            "() => {\n        return req.query.palette;\n    }",
            "function () {\n        return req.query.palette;\n    }",
        ];
        if ext == "ts" {
            callbacks.push("(() => req.query.palette) as () => string");
        }
        for callback in callbacks {
            for wrapper in ["read", "ignore"] {
                let file = source
                    .replace("WRAPPER", wrapper)
                    .replace("CALLBACK", callback);
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join(format!("routes.{ext}")), &file).unwrap();
                let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
                let flows: Vec<_> = findings
                    .iter()
                    .filter(|d| d.id.starts_with("taint-open-redirect"))
                    .collect();
                if wrapper == "ignore" {
                    assert!(flows.is_empty(), "{ext} {callback}: {flows:?}");
                    continue;
                }
                assert_eq!(flows.len(), 1, "{ext} {callback}: {flows:?}");
                let input = flows[0].evidence.as_ref().unwrap().source.as_ref().unwrap();
                let (row, line) = file
                    .lines()
                    .enumerate()
                    .find(|(_, line)| line.contains("req.query.palette"))
                    .unwrap();
                assert_eq!(input.line as usize, row + 1, "{ext} {callback}");
                assert_eq!(
                    input.col as usize,
                    line.find("req.query.palette").unwrap() + 1,
                    "{ext} {callback}"
                );
                assert_eq!(input.snippet.as_deref(), Some("req.query.palette"));
                let sink = file
                    .lines()
                    .position(|l| l.contains("res.redirect("))
                    .unwrap()
                    + 1;
                assert_eq!((flows[0].line, flows[0].col), (sink, 5));
            }
        }
    }
}

#[test]
fn nested_invocations_keep_their_callback_results() {
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let template = r#"const app = require('express')();
function first(a, b) { return a; }
function read(cb) { return cb(); }
function handle(req, res) {
    const chosen = EXPR;
    res.redirect(chosen);
}
app.get('/display', handle);
"#;
    for ext in ["js", "ts"] {
        for expression in [
            "[1].map(() => req.query.palette)[0]",
            "first(read(() => req.query.palette), () => '/home')",
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join(format!("route.{ext}")),
                template.replace("EXPR", expression),
            )
            .unwrap();
            let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.id.starts_with("taint-open-redirect")
                        && (finding.line, finding.col) == (6, 5)),
                "{ext} {expression}: {findings:?}"
            );
        }
    }
}

#[test]
fn nested_local_callback_keeps_the_unguarded_redirect() {
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let source = r#"const app = require('express')();
function value(cb) { function invoke() { return cb(); } return invoke(); }
function route(req, res) {
  const color = value(() => req.query.palette);
  res.redirect(color);
}
app.get('/display', route);
"#;
    for ext in ["js", "ts"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(format!("route.{ext}")), source).unwrap();
        let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
        assert!(
            findings
                .iter()
                .any(|d| d.id == "cfg-unguarded-sink" && (d.line, d.col) == (5, 3)),
            "{ext}: {findings:?}"
        );
    }
}

#[test]
fn nested_response_callbacks_keep_port_and_header_inputs_separate() {
    let template = r#"const http = require('http');
const app = require('express')();
function record(port, value, writer) {
    return new Promise((resolve) => {
        const options = {hostname: '127.0.0.1', port};
        const call = http.request(options, (res) => {
            res.on('end', () => {
                CALLBACK
            });
        });
        call.end();
    });
}
function display(req, res) {
    const port = req.query.port;
    const color = req.query.color;
    record(port, 'fixed', res);
    record(1234, color, res);
    record(1234, 'fixed', res);
}
app.get('/view', display);
"#;
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for ext in ["js", "ts"] {
        for (callback, writes_header) in [
            ("resolve({headers: res.headers});", false),
            ("writer.setHeader('X-Color', value); resolve();", true),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let code = template.replace("CALLBACK", callback);
            std::fs::write(dir.path().join(format!("record.{ext}")), code).unwrap();
            let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
            let mut flows: Vec<_> = findings
                .iter()
                .filter(|finding| finding.id.starts_with("taint-"))
                .map(|finding| (finding.line, finding.evidence.as_ref().unwrap().sink_caps))
                .collect();
            flows.sort_unstable();
            let mut expected = vec![(17, Cap::SSRF.bits())];
            if writes_header {
                expected.push((18, Cap::HEADER_INJECTION.bits()));
            }
            assert_eq!(flows, expected, "{ext}: {callback}");
        }
    }
}

#[test]
fn callback_registration_reports_a_captured_destination_once() {
    let source = "const target = window.location.hash;\nfunction run(res) { register(() => res.redirect(target)); }\nrun(res);";
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for ext in ["js", "ts"] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(format!("callback.{ext}")), source).unwrap();
        let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
        let sites: Vec<_> = findings
            .iter()
            .filter(|finding| finding.id.starts_with("taint-open-redirect"))
            .map(|finding| (finding.line, finding.col))
            .collect();
        assert_eq!(sites, [(2, 36)], "{ext}");
    }
}

#[test]
fn callback_receiving_the_registered_value_keeps_its_sink() {
    let source = r#"const app = require('express')();
DEFINITION
function show(req, res) {
    const destination = req.query.destination;
    register(destination, value => {
        const next = value;
        res.redirect(next);
    });
}
app.get('/record', show);
"#;
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for ext in ["js", "ts"] {
        for definition in [
            "function register(value, cb) { const run = cb; run(value); }",
            "",
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(
                dir.path().join(format!("route.{ext}")),
                source.replace("DEFINITION", definition),
            )
            .unwrap();
            let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
            assert!(
                findings.iter().any(
                    |f| f.id.starts_with("taint-open-redirect") && (f.line == 5 || f.line == 7)
                ),
                "{ext}: {definition}: {findings:?}"
            );
        }
    }
}

#[test]
fn callback_header_reads_and_literals_leave_later_sink_inputs_visible() {
    let source = r#"const app = require('express')();
function show(req, res) {
    const key = req.query.key;
    lookup(key, (response, entry) => {
        PREFIX
        res.redirect(DESTINATION);
    });
}
app.get('/record', show);
"#;
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for ext in ["js", "ts"] {
        for prefix in [
            "note({headers: response.headers});",
            "res.redirect('/start');",
        ] {
            for (destination, expected) in [("entry", true), ("'/home'", false)] {
                let dir = tempfile::tempdir().unwrap();
                let code = source
                    .replace("PREFIX", prefix)
                    .replace("DESTINATION", destination);
                std::fs::write(dir.path().join(format!("route.{ext}")), code).unwrap();
                let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
                let mut caps: Vec<_> = findings
                    .iter()
                    .filter(|f| f.id.starts_with("taint-"))
                    .map(|f| f.evidence.as_ref().unwrap().sink_caps)
                    .collect();
                caps.sort_unstable();
                caps.dedup();
                let want = if expected {
                    vec![Cap::OPEN_REDIRECT.bits()]
                } else {
                    vec![]
                };
                assert_eq!(caps, want, "{ext} {prefix} {destination}: {findings:?}");
            }
        }
    }
}
