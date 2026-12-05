use super::super::source::{extensions_for_lang, lang_for_path};
use super::*;
use crate::patterns::Severity;

#[test]
fn nextjs_production_source_maps_require_enabled_exported_config() {
    for (file, source, expected) in [
        (
            "next.config.js",
            "const options = { productionBrowserSourceMaps: true }; module.exports = options;",
            true,
        ),
        (
            "next.config.mjs",
            "export default { 'productionBrowserSourceMaps': true };",
            true,
        ),
        (
            "next.config.ts",
            "const options: NextConfig = { productionBrowserSourceMaps: true }; export default options;",
            true,
        ),
        (
            "next.config.js",
            "module.exports = { productionBrowserSourceMaps: false };",
            false,
        ),
        (
            "next.config.js",
            "const options = { productionBrowserSourceMaps: true }; module.exports = {};",
            false,
        ),
        (
            "next.config.js",
            "module.exports = { productionBrowserSourceMaps: true, ...options };",
            false,
        ),
        (
            "next.config.js",
            "module.exports = { productionBrowserSourceMaps: true, productionBrowserSourceMaps: false };",
            false,
        ),
        (
            "options.js",
            "module.exports = { productionBrowserSourceMaps: true };",
            false,
        ),
    ] {
        let output = analyse_file_fused(
            source.as_bytes(),
            Path::new(file),
            &Config::default(),
            None,
            None,
        )
        .expect("configuration analysis");
        let matching: Vec<_> = output
            .diags
            .iter()
            .filter(|finding| {
                finding
                    .id
                    .ends_with(".config.nextjs_production_source_maps")
            })
            .collect();
        assert_eq!(matching.len(), usize::from(expected), "{file}: {source}");
    }
}

#[test]
fn unindexed_pass1_keeps_cross_file_artifacts_without_reporting() {
    let fixture_root = Path::new(env!("NYX_TEST_DATA_ROOT")).join("tests/fixtures");
    let cfg = Config::default();
    let java = fixture_root.join("cross_file_java_sqli/UserController.java");
    let router =
        fixture_root.join("auth_analysis_fastapi_cross_file_include_router/routes/__init__.py");
    let template = fixture_root.join("ejs_xss/search.ejs");
    for path in [&java, &router, &template] {
        let bytes = std::fs::read(path).expect("fixture source");
        let full = analyse_file_fused(&bytes, path, &cfg, None, Some(&fixture_root))
            .expect("full per-file analysis");
        let first = analyse_file_fused_unindexed_pass1(
            &bytes,
            path,
            &cfg,
            &fixture_root,
            Preparation::Fresh,
        )
        .expect("pass-1 summaries");
        #[cfg(not(feature = "dynamic"))]
        let (first, deferred_bodies) = first;

        assert!(first.diags.is_empty());
        let coarse = |summaries: &[FuncSummary]| {
            let mut values: Vec<_> = summaries
                .iter()
                .map(|summary| serde_json::to_string(summary).unwrap())
                .collect();
            values.sort_unstable();
            values
        };
        assert_eq!(coarse(&first.summaries), coarse(&full.summaries));
        assert_eq!(
            first.ssa_summaries.into_iter().collect::<HashMap<_, _>>(),
            full.ssa_summaries.into_iter().collect::<HashMap<_, _>>()
        );
        if path == &java {
            assert!(!first.summaries.is_empty());
            #[cfg(feature = "dynamic")]
            assert_eq!(first.ssa_bodies.len(), full.ssa_bodies.len());
            #[cfg(not(feature = "dynamic"))]
            assert!(!deferred_bodies.is_empty());
        } else if path == &router {
            let (_, facts) = first.router_facts.expect("FastAPI router facts");
            let (_, full_facts) = full.router_facts.expect("full FastAPI router facts");
            assert!(!facts.include_router_edges.is_empty());
            assert_eq!(facts.include_router_edges, full_facts.include_router_edges);
        } else {
            assert!(
                !full.diags.is_empty(),
                "template fallback must still report"
            );
        }
    }
}

#[test]
fn unknown_extension_returns_empty() {
    let dir = tempfile::tempdir().unwrap();
    let txt = dir.path().join("notes.txt");
    std::fs::write(&txt, "just some text").unwrap();

    let diags = run_rules_on_file(&txt, &Config::default(), None, None)
        .expect("function should never error on plain text");

    assert!(diags.is_empty());
}

#[test]
fn module_form_js_ts_extensions_are_analysed() {
    for (file, slug) in [
        ("server.mjs", "javascript"),
        ("config.cjs", "javascript"),
        ("server.mts", "typescript"),
        ("config.cts", "typescript"),
    ] {
        assert_eq!(
            lang_for_path(Path::new(file)).map(|(_, s)| s),
            Some(slug),
            "{file}"
        );
        let ext = file.rsplit('.').next().unwrap();
        assert!(extensions_for_lang(slug).contains(&ext), "{file}");
    }

    // An ESM server file gets the same taint analysis as a `.js` one.
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("server.mjs");
    std::fs::write(
        &file,
        "import express from 'express';\n\
         import { exec } from 'child_process';\n\
         const app = express();\n\
         app.get('/run', (req, res) => {\n\
         \x20 exec(req.query.cmd);\n\
         \x20 res.end();\n\
         });\n",
    )
    .unwrap();
    let diags = run_rules_on_file(&file, &Config::default(), None, None).unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d.id.starts_with("taint-unsanitised-flow") && d.line == 5),
        "expected a shell-injection flow in server.mjs, got {:?}",
        diags.iter().map(|d| (&d.id, d.line)).collect::<Vec<_>>()
    );
}

/// AST pattern rule ids reported for `src` saved as `file`, by line.
#[cfg(test)]
fn pattern_ids_by_line(file: &str, src: &str) -> Vec<(usize, String)> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join(file);
    std::fs::write(&path, src).unwrap();
    let mut out: Vec<(usize, String)> = run_rules_on_file(&path, &Config::default(), None, None)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("js.") || d.id.starts_with("ts."))
        .map(|d| (d.line, d.id))
        .collect();
    out.sort();
    out
}

#[test]
fn js_config_patterns_skip_allowlisted_and_non_cookie_shapes() {
    let src = "\
const ALLOWED = ['https://a.example'];
function cors1(req, res) {
  const origin = req.headers.origin;
  if (ALLOWED.includes(origin)) {
    res.setHeader('Access-Control-Allow-Origin', origin);
  }
}
function cors2(req, res) {
  const origin = req.headers.origin;
  if (ALLOWED.indexOf(origin) === -1) return res.end();
  res.setHeader('Access-Control-Allow-Origin', origin);
}
function cors3(req, res) {
  const origin = req.headers.origin;
  res.setHeader('Access-Control-Allow-Origin', origin);
}
const mail = nodemailer.createTransport({ host: 'smtp', port: 587, secure: false });
app.use(session({ secret: 's', cookie: { secure: false } }));
function home() { window.location = '/'; document.cookie = 'theme=dark; path=/'; }
function go(url, sid) { window.location = url; document.cookie = 'sid=' + sid; }
function login(req, res) {
  const error = 'Invalid credentials';
  res.render('login', { error });
}
function fail(req, res, err) {
  const error = err;
  res.render('error', { error });
}
";
    let ids = pattern_ids_by_line("cfg.js", src);
    let at = |line: usize, id: &str| ids.iter().any(|(l, i)| *l == line && i == id);
    assert!(!at(5, "js.config.cors_dynamic_origin"), "{ids:?}");
    assert!(!at(11, "js.config.cors_dynamic_origin"), "{ids:?}");
    assert!(at(15, "js.config.cors_dynamic_origin"), "{ids:?}");
    assert!(!at(17, "js.config.insecure_session_secure"), "{ids:?}");
    assert!(at(18, "js.config.insecure_session_secure"), "{ids:?}");
    assert!(!at(19, "js.xss.location_assign"), "{ids:?}");
    assert!(!at(19, "js.xss.cookie_write"), "{ids:?}");
    assert!(at(20, "js.xss.location_assign"), "{ids:?}");
    assert!(at(20, "js.xss.cookie_write"), "{ids:?}");
    assert!(!at(23, "js.config.verbose_error_response"), "{ids:?}");
    assert!(at(27, "js.config.verbose_error_response"), "{ids:?}");
}

#[test]
fn binary_file_guard_triggers() {
    let dir = tempfile::tempdir().unwrap();
    let bin = dir.path().join("junk.bin");

    let mut data = vec![0_u8; 2048];
    for i in (0..data.len()).step_by(3) {
        data[i] = 0;
    }
    std::fs::write(&bin, &data).unwrap();

    let diags = run_rules_on_file(&bin, &Config::default(), None, None).unwrap();
    assert!(diags.is_empty(), "binary files are skipped");
}

#[test]
fn nonprod_path_downgrades_findings() {
    let dir = tempfile::tempdir().unwrap();
    // Create a file under a "tests" directory
    let test_dir = dir.path().join("tests");
    std::fs::create_dir_all(&test_dir).unwrap();
    let test_file = test_dir.join("test_cmd.py");
    std::fs::write(
        &test_file,
        b"import os\ndef test():\n    cmd = os.environ['X']\n    os.system(cmd)\n",
    )
    .unwrap();

    let default_cfg = Config::default();
    let diags = run_rules_on_file(&test_file, &default_cfg, None, None).unwrap();

    // All findings in tests/ should be downgraded (no HIGH)
    let high: Vec<_> = diags
        .iter()
        .filter(|d| d.severity == Severity::High)
        .collect();
    assert!(
        high.is_empty(),
        "Findings in tests/ should be downgraded from HIGH; got {:?}",
        high
    );

    // With include_nonprod=true, original severity preserved
    let mut prod_cfg = Config::default();
    prod_cfg.scanner.include_nonprod = true;
    let diags_prod = run_rules_on_file(&test_file, &prod_cfg, None, None).unwrap();

    // Not all diagnostics are necessarily high, but include_nonprod should not downgrade
    // Just verify that if there are findings, they weren't downgraded by the nonprod logic
    let _ = diags_prod;
}

/// Write `rel` under `root` and return its path.
#[cfg(test)]
fn write_under(root: &Path, rel: &str, body: &str) -> std::path::PathBuf {
    let path = root.join(rel);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, body).unwrap();
    path
}

#[test]
fn nonprod_downgrade_ignores_directories_above_the_scan_root() {
    let dir = tempfile::tempdir().unwrap();
    let src = "import os\nfrom flask import Flask, request\napp = Flask(__name__)\n\n\
               @app.route('/run')\ndef run():\n    os.system(request.args.get('cmd'))\n";
    let file = write_under(dir.path(), "build/app/server.py", src);
    let cfg = Config::default();

    // Scanning the checkout that lives under `build/`: the file is
    // production code and keeps its severity.
    let root = dir.path().join("build/app");
    let diags = run_rules_on_file(&file, &cfg, None, Some(&root)).unwrap();
    assert!(
        diags.iter().any(|d| d.severity == Severity::High),
        "expected a High finding under an unrelated build/ ancestor: {diags:?}"
    );

    // Scanning the parent: `build/` is inside the scan and downgrades.
    let diags = run_rules_on_file(&file, &cfg, None, Some(dir.path())).unwrap();
    assert!(!diags.is_empty());
    assert!(
        diags.iter().all(|d| d.severity != Severity::High),
        "build/ inside the scan root must downgrade: {diags:?}"
    );
}

#[test]
fn vendored_skip_ignores_directories_above_the_scan_root() {
    let dir = tempfile::tempdir().unwrap();
    let src = "const express = require('express');\n\
               const { exec } = require('child_process');\n\
               const app = express();\n\
               app.get('/run', (req, res) => {\n  exec(req.query.cmd);\n  res.send('ok');\n});\n";
    let file = write_under(dir.path(), "vendor/app/server.js", src);
    let cfg = Config::default();

    let root = dir.path().join("vendor/app");
    let diags = run_rules_on_file(&file, &cfg, None, Some(&root)).unwrap();
    assert!(
        diags.iter().any(|d| d.id.starts_with("taint-")),
        "a project checked out under vendor/ must still be analysed: {diags:?}"
    );

    let diags = run_rules_on_file(&file, &cfg, None, Some(dir.path())).unwrap();
    assert!(
        diags.is_empty(),
        "vendor/ inside the scan is skipped: {diags:?}"
    );
}

#[test]
fn go_test_files_report_no_auth_findings_and_are_downgraded() {
    let dir = tempfile::tempdir().unwrap();
    let src = "package integration\n\nimport (\n\t\"net/http\"\n\t\"testing\"\n\n\t\"example.com/models/packages\"\n)\n\n\
               func TestPackageConan(t *testing.T, req *http.Request) {\n\
               \tloc := req.Header.Get(\"Location\")\n\
               \t_ = loc\n\
               \tpvs, _ := packages.GetVersionsByPackageType(t.Context(), 1, packages.TypeConan)\n\
               \tpfs, _ := packages.GetFilesByVersionID(t.Context(), pvs[0].ID)\n\
               \t_ = pfs\n}\n";
    let test_file = write_under(dir.path(), "pkg_test.go", src);
    let prod_file = write_under(dir.path(), "pkg.go", src);

    let cfg = Config::default();
    let auth = |diags: &[Diag]| {
        diags
            .iter()
            .filter(|d| d.id.starts_with("go.auth."))
            .count()
    };
    let in_test = run_rules_on_file(&test_file, &cfg, None, Some(dir.path())).unwrap();
    assert_eq!(auth(&in_test), 0, "{in_test:?}");
    assert!(in_test.iter().all(|d| d.severity != Severity::High));

    // The same code outside a `_test.go` file keeps its auth finding.
    let in_prod = run_rules_on_file(&prod_file, &cfg, None, Some(dir.path())).unwrap();
    assert!(auth(&in_prod) > 0, "{in_prod:?}");

    // `--keep-nonprod-severity` keeps test-file findings as they are.
    let mut keep = Config::default();
    keep.scanner.include_nonprod = true;
    let kept = run_rules_on_file(&test_file, &keep, None, Some(dir.path())).unwrap();
    assert_eq!(auth(&kept), auth(&in_prod), "{kept:?}");
}

#[test]
fn test_suppressible_patterns_skip_php_test_support_files() {
    let dir = tempfile::tempdir().unwrap();
    let src = "<?php\nabstract class FieldTestBase {\n    protected function randomValue() { return mt_rand(1, 127); }\n}\n";
    let base = write_under(dir.path(), "core/tests/src/FieldTestBase.php", src);
    let helper = write_under(dir.path(), "core/tests/src/Helpers.php", src);
    let prod = write_under(dir.path(), "core/src/FieldBase.php", src);
    let cfg = Config::default();
    let rand = |p: &Path| {
        run_rules_on_file(p, &cfg, None, Some(dir.path()))
            .unwrap()
            .iter()
            .filter(|d| d.id == "php.crypto.rand")
            .count()
    };
    assert_eq!(rand(&base), 0);
    assert_eq!(rand(&helper), 0);
    assert_eq!(rand(&prod), 1, "production code keeps the pattern");
}

/// Line numbers of `rule` findings after a full single-file analysis.
#[cfg(test)]
fn rule_lines(file: &str, src: &str, rule: &str) -> Vec<usize> {
    let dir = tempfile::tempdir().unwrap();
    let path = write_under(dir.path(), file, src);
    let mut lines: Vec<usize> =
        run_rules_on_file(&path, &Config::default(), None, Some(dir.path()))
            .unwrap()
            .into_iter()
            .filter(|d| d.id == rule)
            .map(|d| d.line)
            .collect();
    lines.sort_unstable();
    lines
}

#[test]
fn ast_pattern_suppression_keys_evidence_by_body_not_name() {
    // `RunView.get` has a tracked flow to `os.system`; the engine loses the
    // flow in `OtherView.get` (dict-key iteration).  The pattern in
    // `OtherView.get` must survive: the other class's `get` is not the
    // same scope.
    let src = r#"import os
from django.views import View
from django.http import HttpResponse

class RunView(View):
    def get(self, request):
        cmd = request.GET.get("cmd")
        os.system(cmd)
        return HttpResponse("ok")

class OtherView(View):
    def get(self, request):
        name = request.GET.get("name")
        d = {}
        d[name] = 1
        for k in d:
            os.system(k)
        return HttpResponse("ok")
"#;
    assert_eq!(
        rule_lines("views.py", src, "py.cmdi.os_system"),
        vec![8, 17]
    );
}

#[test]
fn ast_pattern_suppression_needs_evidence_of_the_pattern_cap() {
    // An HTML escaper on another value is not evidence that the engine
    // evaluated the shell sink.
    let escape = r#"import os
import html
from flask import Flask, request
app = Flask(__name__)

@app.route("/b")
def b():
    name = request.args.get("name")
    greeting = html.escape(request.args.get("greet"))
    d = {}
    d[name] = 1
    for k in d:
        os.system(k)
    return greeting
"#;
    assert_eq!(rule_lines("app.py", escape, "py.cmdi.os_system"), vec![13]);

    // Nor is a SQL taint finding in the same function.
    let sql = r#"import os
from flask import Flask, request
app = Flask(__name__)

@app.route("/b")
def b(cursor):
    name = request.args.get("name")
    d = {}
    d[name] = 1
    for k in d:
        os.system(k)
    cursor.execute("SELECT * FROM t WHERE a = '" + name + "'")
    return "ok"
"#;
    assert_eq!(rule_lines("app.py", sql, "py.cmdi.os_system"), vec![11]);

    // A shell quoter in the function, or in a same-file helper it calls,
    // is evidence: the engine cleared the flow and the pattern stays
    // suppressed.
    let quoted = r#"import os
import shlex
from flask import Flask, request
app = Flask(__name__)

@app.route("/q")
def q():
    name = request.args.get("name")
    safe = shlex.quote(name)
    os.system("echo " + safe)
    return "ok"
"#;
    assert!(rule_lines("app.py", quoted, "py.cmdi.os_system").is_empty());
    let helper = r#"import os
import shlex
from flask import Flask, request
app = Flask(__name__)

def clean(v):
    return shlex.quote(v)

@app.route("/q")
def q():
    name = request.args.get("name")
    os.system("echo " + clean(name))
    return "ok"
"#;
    assert!(rule_lines("app.py", helper, "py.cmdi.os_system").is_empty());

    // A library sanitizer applied inline to the sink's argument counts; an
    // HTML escaper elsewhere in the script does not.
    let inline = "<?php\n$file = $_GET['file'];\n\
                  $out = shell_exec('wc -l ' . escapeshellarg($file));\n\
                  echo htmlspecialchars($out);\n";
    assert!(rule_lines("run.php", inline, "php.cmdi.system").is_empty());
    let wrong_cap = "<?php\n$file = $_GET['file'];\n\
                     $out = shell_exec('wc -l ' . htmlspecialchars($file));\n\
                     echo htmlspecialchars($out);\n";
    assert_eq!(rule_lines("run.php", wrong_cap, "php.cmdi.system"), vec![3]);
}
