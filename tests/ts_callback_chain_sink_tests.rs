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
fn callback_registration_and_immediate_invocation_keep_distinct_flows() {
    let template = r#"const app = require('express')();
let client;
function adapt(value) { return {color: value}; }
function build(req) {
    const result = adapt(req.query.palette);
    result.note = 'fixed';
    return result;
}
function prepare(req, res) { client = build(req); }
app.get('/init', prepare);
function dispatch(req, res) {
    register('suite', () => {
        register('case', function () {
            observe(client);
            res.redirect(DESTINATION);
        });
    });
}
function immediate(req, res) {
    const value = (() => req.query.color)();
    res.redirect(value);
}
app.get('/display', dispatch);
app.get('/direct', immediate);
"#;
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for ext in ["js", "ts"] {
        for (destination, expected) in [("'/fixed'", vec![21]), ("client.color", vec![15, 21])] {
            let dir = tempfile::tempdir().unwrap();
            let code = template.replace("DESTINATION", destination);
            std::fs::write(dir.path().join(format!("routes.{ext}")), code).unwrap();
            let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
            let mut lines: Vec<_> = findings
                .iter()
                .filter(|finding| finding.id.starts_with("taint-open-redirect"))
                .map(|finding| finding.line)
                .collect();
            lines.sort_unstable();
            assert_eq!(lines, expected, "{ext}: {destination}");
        }
    }
}

#[test]
fn formals_shadow_same_named_globals_in_callbacks() {
    let cases = [
        (
            "function run(state, res) { register(() => res.redirect(state)); }\nrun('/fixed', res);",
            vec![],
        ),
        (
            "function run(state, res) { function nested() { register(() => res.redirect(state)); } nested(); }\nrun('/fixed', res);",
            vec![],
        ),
        (
            "function run(res) { register(() => res.redirect(state)); }\nrun(res);",
            vec![2],
        ),
        (
            "function run(state, res) { res.redirect(state); }\nrun(state, res);",
            vec![3],
        ),
    ];
    let mut config = common::test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    for ext in ["js", "ts"] {
        for (source, expected) in &cases {
            let dir = tempfile::tempdir().unwrap();
            let code = format!("const state = window.location.hash;\n{source}");
            std::fs::write(dir.path().join(format!("handler.{ext}")), code).unwrap();
            let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
            let lines: Vec<_> = findings
                .iter()
                .filter(|diag| diag.id.starts_with("taint-open-redirect"))
                .map(|diag| diag.line)
                .collect();
            assert_eq!(&lines, expected, "{ext}: {source}");
        }
    }
}
