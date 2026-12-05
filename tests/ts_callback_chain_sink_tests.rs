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
    const selected = WRAPPER(() => req.query.palette);
    res.redirect(selected);
}
app.get('/display', handle);
"#;
    for ext in ["js", "ts"] {
        for wrapper in ["read", "ignore"] {
            let file = source.replace("WRAPPER", wrapper);
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(format!("routes.{ext}")), &file).unwrap();
            let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
            let flows: Vec<_> = findings
                .iter()
                .filter(|d| d.id.starts_with("taint-open-redirect"))
                .collect();
            if wrapper == "ignore" {
                assert!(flows.is_empty(), "{ext}: {flows:?}");
                continue;
            }
            assert_eq!(flows.len(), 1, "{ext}: {flows:?}");
            let input = flows[0].evidence.as_ref().unwrap().source.as_ref().unwrap();
            assert_eq!(input.line, 5);
            let line = file.lines().nth(4).unwrap();
            assert_eq!(
                input.col as usize,
                line.find("req.query.palette").unwrap() + 1
            );
            assert_eq!(input.snippet.as_deref(), Some("req.query.palette"));
            assert_eq!(flows[0].line, 6);
        }
    }
}
