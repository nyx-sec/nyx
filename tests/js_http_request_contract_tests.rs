mod common;

use common::{scan_fixture_dir, test_config};
use nyx_scanner::commands::index::build_index;
use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;
use std::path::Path;
use std::sync::Arc;

const ROUTER: &str = r#"
const express = require('express');
const app = express();
const { forward } = require('./handler');
PARSER
app.post('/forward', forward);
"#;

const HANDLER: &str = r#"
const net = require('node:net');
function forward(req, res) {
    const value = (req.body?.input) || '';
    OTHER_READ
    const wrapper = Object.freeze({ value });
    const destination = wrapper.value;
    let hostname;
    try { hostname = new URL(String(destination)).hostname; }
    catch (err) { return res.end(); }
    if (!/^(a\.example\.invalid|b\.example\.invalid)$/.test(hostname)) return res.end();
    net.connect(443, new URL(String(destination)).hostname);
}
module.exports = { forward };
"#;

fn reports_ssrf(diags: &[Diag]) -> bool {
    diags.iter().any(|diag| {
        diag.path.ends_with("/handler.js")
            && (diag.id.starts_with("taint-") || diag.id.starts_with("cfg-unguarded-sink"))
            && diag
                .evidence
                .as_ref()
                .is_some_and(|evidence| evidence.sink_caps & Cap::SSRF.bits() != 0)
    })
}

fn write_project(root: &Path, registration: &str, other_read: &str) {
    std::fs::write(root.join("router.js"), registration).unwrap();
    std::fs::write(
        root.join("handler.js"),
        HANDLER.replace("OTHER_READ", other_read),
    )
    .unwrap();
}

#[test]
fn socket_proof_requires_a_verified_parser_on_the_imported_handler() {
    let directory = tempfile::tempdir().unwrap();
    for (registration, other_read, reported) in [
        (
            ROUTER.replace("PARSER", "app.use(express.json());"),
            "",
            false,
        ),
        (ROUTER.replace("PARSER", ""), "", true),
        (
            ROUTER.replace("PARSER", "app.use(express.json()); app.use(rewrite);"),
            "",
            true,
        ),
        (
            ROUTER.replace("PARSER", "app.use(express.json());"),
            "const other = req.body.input; rewrite(other);",
            true,
        ),
    ] {
        write_project(directory.path(), &registration, other_read);
        let diags = scan_fixture_dir(directory.path(), AnalysisMode::Full);
        assert_eq!(
            reports_ssrf(&diags),
            reported,
            "{registration}\n{other_read}"
        );
    }
}

#[test]
fn an_additional_caller_cancels_a_parsed_body_contract() {
    let directory = tempfile::tempdir().unwrap();
    write_project(
        directory.path(),
        &ROUTER.replace("PARSER", "app.use(express.json());"),
        "",
    );
    assert!(!reports_ssrf(&scan_fixture_dir(
        directory.path(),
        AnalysisMode::Full
    )));
    std::fs::write(
        directory.path().join("extra.js"),
        "const { forward } = require('./handler'); forward(inner, outer);",
    )
    .unwrap();
    assert!(reports_ssrf(&scan_fixture_dir(
        directory.path(),
        AnalysisMode::Full
    )));
}

#[test]
fn changing_only_the_router_invalidates_an_indexed_handler_contract() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("project");
    std::fs::create_dir(&root).unwrap();
    write_project(
        &root,
        &ROUTER.replace("PARSER", "app.use(express.json());"),
        "",
    );
    let database = directory.path().join("index.sqlite");
    let cfg = test_config(AnalysisMode::Full);
    build_index("ssrf", &root, &database, &cfg, false).unwrap();
    let pool = Indexer::init(&database).unwrap();
    let scan = || scan_with_index_parallel("ssrf", Arc::clone(&pool), &cfg, false, &root).unwrap();
    assert!(!reports_ssrf(&scan()));
    std::fs::write(root.join("router.js"), ROUTER.replace("PARSER", "")).unwrap();
    assert!(reports_ssrf(&scan()));
}

#[test]
fn a_mounted_koa_router_inherits_only_a_proved_parser() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    std::fs::write(
        root.join("package.json"),
        r#"{"dependencies":{"koa":"^3.0.0","koa-bodyparser":"^4.0.0","@koa/router":"^14.0.0"}}"#,
    )
    .unwrap();
    let mounted = r#"
const Koa = require('koa');
const parseBody = require('koa-bodyparser');
const Router = require('@koa/router');
const app = new Koa();
app.use(parseBody());
const parent = new Router();
parent.use(require('./child').routes());
app.use(parent.routes());
"#;
    let child = r#"
const Router = require('@koa/router');
const { forward } = require('./handler');
const router = new Router();
router.post('/forward', forward);
module.exports = router;
"#;
    let handler = HANDLER
        .replace("req, res", "ctx")
        .replace("req.body", "ctx.request.body")
        .replace("return res.end();", "return;")
        .replace("OTHER_READ", "");
    std::fs::write(root.join("router.js"), mounted).unwrap();
    std::fs::write(root.join("child.js"), child).unwrap();
    std::fs::write(root.join("handler.js"), handler).unwrap();
    assert!(!reports_ssrf(&scan_fixture_dir(root, AnalysisMode::Full)));

    std::fs::write(
        root.join("other.js"),
        "const router = require('./child.js'); app.use(router.routes());",
    )
    .unwrap();
    assert!(reports_ssrf(&scan_fixture_dir(root, AnalysisMode::Full)));
}
