//! Incremental pass 2: an indexed rescan reuses the pass-2 result of every
//! unit whose files and recorded cross-file reads are unchanged, and the
//! findings stay identical to a full non-indexed scan after every edit.
//!
//! Each test copies a fixture into a temp dir, keeps one index database for
//! the whole edit sequence, and after every step compares the indexed result
//! with `scan_no_index` on the same tree.  A second indexed scan per step runs
//! with verification on, which re-analyses every reused unit and counts any
//! difference from the cached result.

#[allow(dead_code)]
mod common;

use common::test_config;
use nyx_scanner::commands::incremental::{Pass2Stats, force_verify, last_pass2_stats};
use nyx_scanner::commands::scan::{Diag, scan_with_index_parallel};
use nyx_scanner::database::index::Indexer;
use nyx_scanner::utils::config::AnalysisMode;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// The pass-2 counters are process-wide, so scans in this binary run one
/// at a time.
static SERIAL: Mutex<()> = Mutex::new(());

struct Project {
    _td: tempfile::TempDir,
    root: PathBuf,
    db: PathBuf,
}

impl Project {
    fn from_fixture(name: &str) -> Self {
        let src = PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
            .join("tests/fixtures")
            .join(name);
        let p = Self::empty();
        for entry in std::fs::read_dir(&src).expect("fixture dir") {
            let path = entry.expect("entry").path();
            if path.is_file() {
                std::fs::copy(&path, p.root.join(path.file_name().unwrap())).expect("copy");
            }
        }
        p
    }

    fn empty() -> Self {
        let td = tempfile::tempdir().expect("tempdir");
        let root = td.path().join("proj");
        std::fs::create_dir(&root).expect("mkdir");
        let root = root.canonicalize().expect("canonical root");
        let db = td.path().join("index.sqlite");
        Project { _td: td, root, db }
    }

    fn write(&self, rel: &str, body: &str) {
        std::fs::write(self.root.join(rel), body).expect("write");
    }

    fn append(&self, rel: &str, tail: &str) {
        let path = self.root.join(rel);
        let mut body = std::fs::read_to_string(&path).expect("read");
        body.push_str(tail);
        std::fs::write(path, body).expect("write");
    }

    fn remove(&self, rel: &str) {
        std::fs::remove_file(self.root.join(rel)).expect("remove");
    }

    fn indexed(&self, verify: bool) -> (Vec<Diag>, Pass2Stats) {
        force_verify(verify);
        let cfg = test_config(AnalysisMode::Full);
        let pool = Indexer::init(&self.db).expect("init index");
        let diags = scan_with_index_parallel("incr", Arc::clone(&pool), &cfg, false, &self.root)
            .expect("indexed scan");
        force_verify(false);
        (diags, last_pass2_stats())
    }

    fn full(&self) -> Vec<Diag> {
        let cfg = test_config(AnalysisMode::Full);
        nyx_scanner::scan_no_index(&self.root, &cfg).expect("full scan")
    }

    /// Indexed scan, checked against a full scan and against a verifying
    /// rescan.  Returns the counters of the first indexed scan.
    fn step(&self, what: &str) -> Pass2Stats {
        let (diags, stats) = self.indexed(false);
        assert_same(&self.full(), &diags, &self.root, what);
        let (verified, vstats) = self.indexed(true);
        assert_eq!(
            vstats.verify_mismatches, 0,
            "{what}: a reused unit differs from a fresh analysis"
        );
        assert_eq!(
            vstats.units_analysed, 0,
            "{what}: a rescan with no edits must reuse every unit, got {vstats:?}"
        );
        assert_same(&diags, &verified, &self.root, what);
        stats
    }
}

/// Every finding field that comes out of pass 2, with the scan root
/// stripped so two trees could be compared.
fn canonical(diags: &[Diag], root: &Path) -> Vec<String> {
    let root = root.to_string_lossy();
    let mut out: Vec<String> = diags
        .iter()
        .map(|d| {
            serde_json::to_string(d)
                .expect("diag json")
                .replace(root.as_ref(), "<root>")
        })
        .collect();
    out.sort();
    out
}

fn assert_same(expected: &[Diag], actual: &[Diag], root: &Path, what: &str) {
    let a = canonical(expected, root);
    let b = canonical(actual, root);
    if a != b {
        let only_a: Vec<_> = a.iter().filter(|x| !b.contains(x)).collect();
        let only_b: Vec<_> = b.iter().filter(|x| !a.contains(x)).collect();
        panic!(
            "{what}: findings differ\nonly in reference ({}):\n{}\nonly in indexed ({}):\n{}",
            only_a.len(),
            only_a
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
            only_b.len(),
            only_b
                .iter()
                .map(|s| s.as_str())
                .collect::<Vec<_>>()
                .join("\n"),
        );
    }
}

fn lock() -> std::sync::MutexGuard<'static, ()> {
    SERIAL.lock().unwrap_or_else(|e| e.into_inner())
}

#[test]
fn unchanged_rescan_reuses_every_unit() {
    let _g = lock();
    for fixture in [
        "cross_file_js_sqli",
        "cross_file_ssa_sanitizer",
        "cross_file_scc_convergence",
        "auth_analysis_cross_file_caller_scope",
        "rust_module_path_resolution",
    ] {
        let p = Project::from_fixture(fixture);
        let cold = p.step(&format!("{fixture} cold"));
        assert_eq!(
            cold.units_reused, 0,
            "{fixture}: nothing to reuse on a cold scan"
        );
        assert!(
            cold.units_analysed > 0,
            "{fixture}: cold scan analyses units"
        );
    }
}

#[test]
fn unindexed_preparation_reuse_preserves_cross_file_results() {
    for (fixture, minimum_reuse) in [
        ("cross_file_java_sqli", 2),
        ("cross_file_scc_deep_cycle", 6),
    ] {
        let project = Project::from_fixture(fixture);
        let state = project._td.path().join("scanner");
        std::fs::create_dir(&state).expect("scanner state");
        let run = |enable_reuse| {
            let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_nyx"));
            command
                .args(["scan", "--index", "off", "--no-verify", "--format", "json"])
                .arg(&project.root)
                .env("HOME", &state)
                .env("XDG_CONFIG_HOME", &state)
                .env("XDG_DATA_HOME", &state)
                .env("RUST_LOG", "nyx_scanner::commands::scan=info")
                .env("NO_COLOR", "1")
                .env_remove("NYX_REUSE_PASS2_PREPARATION");
            if enable_reuse {
                command.env("NYX_REUSE_PASS2_PREPARATION", "1");
            }
            let output = command.output().expect("unindexed scan");
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(output.status.success(), "{stderr}");
            let reuse = stderr
                .lines()
                .find(|line| line.contains("pass 2 file preparations"))
                .and_then(|line| line.rsplit_once("reused: ").map(|(_, count)| count))
                .and_then(|count| count.parse::<usize>().ok())
                .expect("reuse count");
            let report: serde_json::Value =
                serde_json::from_slice(&output.stdout).expect("scan report");
            let diags: Vec<Diag> =
                serde_json::from_value(report["findings"].clone()).expect("findings");
            (diags, reuse)
        };
        let (fresh, fresh_reused) = run(false);
        let (retained, reused) = run(true);
        assert_eq!(fresh_reused, 0);
        assert!(reused >= minimum_reuse, "{fixture}: reused {reused}");
        assert_same(&fresh, &retained, &project.root, fixture);
        if fixture == "cross_file_java_sqli" {
            assert!(
                retained
                    .iter()
                    .any(|diag| diag.evidence.as_ref().is_some_and(|e| {
                        e.source
                            .as_ref()
                            .is_some_and(|s| s.path.ends_with("UserController.java"))
                            && e.sink
                                .as_ref()
                                .is_some_and(|s| s.path.ends_with("UserRepository.java"))
                    })),
                "expected the Java source-to-sink trace"
            );
        }
    }
}

#[test]
fn recursive_batch_is_reused_as_one_unit() {
    let _g = lock();
    let p = Project::from_fixture("cross_file_scc_convergence");
    let cold = p.step("scc cold");
    assert!(
        !p.full().is_empty(),
        "fixture must produce the cross-file SCC finding"
    );
    // Editing a file outside the cycle does not reopen it.
    p.write("unrelated.py", "def noop():\n    return 1\n");
    let after = p.step("scc after unrelated add");
    assert!(after.units_analysed < cold.units_analysed);
    // Editing a member re-runs the fixed-point batch.
    p.append("transform.py", "\n# trailing note\n");
    let edited = p.step("scc after member edit");
    assert!(edited.units_analysed >= 1);
}

#[test]
fn trailing_comment_reanalyses_only_the_edited_file() {
    let _g = lock();
    let p = Project::from_fixture("cross_file_js_sqli");
    p.step("cold");
    p.append("search.js", "\n// trailing note\n");
    let stats = p.step("after comment");
    assert_eq!(
        stats.units_analysed, 1,
        "the callee's summary did not change, so its caller must be reused: {stats:?}"
    );
}

#[test]
fn adding_an_unrelated_javascript_file_keeps_existing_units() {
    let _g = lock();
    let p = Project::empty();
    p.write(
        "double.js",
        "export function double(value) { return value * 2; }",
    );
    p.step("cold");
    p.write(
        "triple.js",
        "export function triple(value) { return value * 3; }",
    );
    let stats = p.step("added unrelated JS file");
    assert_eq!(stats.units_analysed, 1);
    assert_eq!(stats.units_reused, 1);
}

#[test]
fn changing_a_callee_updates_its_caller() {
    let _g = lock();
    let p = Project::from_fixture("cross_file_ssa_sanitizer");
    p.step("cold");
    let before = p.full().len();
    p.write(
        "sanitizer.py",
        "import shlex\n\ndef clean_html(data):\n    return shlex.quote(data)\n",
    );
    let stats = p.step("callee now shell-escapes");
    assert!(
        stats.units_analysed >= 2,
        "caller must be re-analysed: {stats:?}"
    );
    p.write("sanitizer.py", "def clean_html(data):\n    return data\n");
    p.step("callee now passes through");
    let _ = before;
}

#[test]
fn python_condition_helper_summary_reads_only_its_selected_argument() {
    let _guard = lock();
    let project = Project::empty();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    project.write(
        "catalog.py",
        "def available(name, note):\n    return bool(open(name))\n",
    );
    for (condition, expected) in [
        ("if not available(entry, 'memo'):", true),
        ("while available(entry, 'memo'):", true),
        ("if active and available(entry, 'memo'):", true),
        ("if available(note='memo', name=entry):", true),
        ("if available(note=entry, name='catalog'):", false),
        ("if available('catalog', entry):", false),
        ("if available('catalog', 'memo'):", false),
        ("if active:", false),
    ] {
        project.write("reader.py", &format!("from catalog import available\ndef read(active):\n    entry = input()\n    {condition}\n        return True\n"));
        let findings = nyx_scanner::scan_no_index(&project.root, &config).unwrap();
        let flows: Vec<_> = findings
            .iter()
            .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
            .collect();
        assert_eq!(
            !flows.is_empty(),
            expected && !cfg!(feature = "dynamic"),
            "{condition} {flows:?}"
        );
    }
}

#[test]
fn python_condition_helper_requires_the_imported_function_to_run() {
    let _guard = lock();
    let project = Project::empty();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    std::fs::create_dir(project.root.join("views")).unwrap();
    project.write("views/__init__.py", "");
    project.write(
        "unrelated.py",
        "def consult(name):\n    open(name)\n    return True\n",
    );
    for (definition, import, expression, expected) in [
        (
            "def consult(*, path, note):\n    open(path)\n    return True",
            "from .catalog import consult as check",
            "check(note='memo', path=entry)",
            true,
        ),
        (
            "def consult(*, path, note):\n    open(path)\n    return True",
            "from .catalog import consult as check",
            "check(note=entry, path='fixed')",
            false,
        ),
        (
            "def consult(name):\n    open(name)\n    return True",
            "from missing import consult",
            "consult(entry)",
            false,
        ),
        (
            "def consult(name):\n    open(name)\n    return True",
            "import consult",
            "consult(entry)",
            false,
        ),
        (
            "def consult(name):\n    yield open(name)",
            "from .catalog import consult",
            "consult(entry)",
            false,
        ),
        (
            "async def consult(name):\n    open(name)\n    return True",
            "from .catalog import consult",
            "consult(entry)",
            false,
        ),
        (
            "async def consult(name):\n    open(name)\n    return True",
            "from .catalog import consult",
            "await consult(entry)",
            true,
        ),
        (
            "def consult(name, enabled=True):\n    if enabled:\n        open(name)\n    return True",
            "from .catalog import consult",
            "consult(entry, False)",
            false,
        ),
        (
            "def consult(name, enabled=True):\n    if enabled:\n        open(name)\n    return True",
            "from .catalog import consult",
            "consult(entry, True)",
            true,
        ),
    ] {
        project.write("views/catalog.py", definition);
        project.write("views/reader.py", &format!("{import}\nasync def read():\n    entry = input()\n    if {expression}:\n        return True\n"));
        let findings = nyx_scanner::scan_no_index(&project.root, &config).unwrap();
        let flows: Vec<_> = findings
            .iter()
            .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
            .collect();
        assert_eq!(
            !flows.is_empty(),
            expected && !cfg!(feature = "dynamic"),
            "{import} {expression} {flows:?}"
        );
        assert!(
            flows
                .iter()
                .all(|f| Path::new(&f.path).ends_with("views/catalog.py"))
        );
    }
}

#[test]
fn python_condition_helper_resolves_its_local_declaration() {
    let _guard = lock();
    let project = Project::empty();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    project.write("reader.py", "def available(name):\n    def other():\n        yield 1\n    open(name)\n    return True\n\ndef read():\n    entry = input()\n    if available(entry):\n        return True\n");
    let findings = nyx_scanner::scan_no_index(&project.root, &config).unwrap();
    assert_eq!(
        findings
            .iter()
            .any(|f| f.id.starts_with("taint-unsanitised-flow")),
        !cfg!(feature = "dynamic")
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn python_condition_helper_refreshes_a_persisted_index() {
    let _guard = lock();
    let project = Project::empty();
    project.write(
        "catalog.py",
        "def available(name):\n    open(name)\n    return True\n",
    );
    project.write("reader.py", "from catalog import available\ndef read():\n    entry = input()\n    if available(entry):\n        return True\n");
    let (first, _) = project.indexed(false);
    assert!(
        first
            .iter()
            .any(|f| f.id.starts_with("taint-unsanitised-flow"))
    );
    {
        let conn = rusqlite::Connection::open(&project.db).unwrap();
        let rows = conn.execute("UPDATE function_summaries SET summary = json_remove(summary, '$.python_predicate_signature') WHERE name = 'available' AND json_type(summary, '$.python_predicate_signature') = 'object'", []).unwrap();
        assert_eq!(rows, 1);
        conn.execute(
            "UPDATE nyx_metadata SET value = '12' WHERE key = 'schema_version'",
            [],
        )
        .unwrap();
    }
    let (migrated, stats) = project.indexed(false);
    assert!(stats.units_analysed > 0);
    assert_same(
        &first,
        &migrated,
        &project.root,
        "prior Python predicate schema",
    );
    assert_eq!(
        project
            .step("reopened Python predicate index")
            .units_analysed,
        0
    );
}

#[test]
fn new_definition_resolves_a_previously_unresolved_call() {
    let _g = lock();
    let p = Project::empty();
    p.write(
        "app.py",
        "import os\nfrom util import run_it\n\ndef handler():\n    data = os.environ[\"INPUT\"]\n    run_it(data)\n",
    );
    p.write("other.py", "def unrelated(x):\n    return x + 1\n");
    p.step("cold, callee missing");
    let without = p.full();

    p.write(
        "util.py",
        "import subprocess\n\ndef run_it(cmd):\n    subprocess.call(cmd, shell=True)\n",
    );
    p.step("callee added");
    let with = p.full();
    assert!(
        with.len() > without.len(),
        "adding the sink-bearing callee must add a finding"
    );

    p.remove("util.py");
    p.step("callee deleted");
    assert_eq!(canonical(&p.full(), &p.root), canonical(&without, &p.root));
}

#[test]
fn settings_change_drops_the_cache() {
    let _g = lock();
    let p = Project::from_fixture("cross_file_js_sqli");
    p.step("cold");
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.enable_state_analysis = !cfg.scanner.enable_state_analysis;
    let pool = Indexer::init(&p.db).expect("init");
    scan_with_index_parallel("incr", Arc::clone(&pool), &cfg, false, &p.root).expect("scan");
    let stats = last_pass2_stats();
    assert_eq!(
        stats.units_reused, 0,
        "units from other settings must not be reused"
    );
}

#[test]
fn line_inserted_above_a_callee_reanalyses_only_its_file() {
    let _g = lock();
    let p = Project::empty();
    // A method call on an instance of another file's class is analysed by
    // inlining the callee's body, which records the body as a dependency.
    p.write(
        "util.py",
        "class Ctx:\n    def clean(self, s):\n        return s.strip()\n",
    );
    p.write(
        "app.py",
        "import os\nimport subprocess\nfrom util import Ctx\n\ndef run():\n    c = Ctx()\n    subprocess.call(c.clean(os.environ[\"X\"]), shell=True)\n",
    );
    p.step("cold");
    assert!(!p.full().is_empty(), "the flow through clean must report");
    let body = std::fs::read_to_string(p.root.join("util.py")).unwrap();
    p.write("util.py", &format!("# moved down by a line\n{body}"));
    let stats = p.step("after a line above clean");
    assert_eq!(
        stats.units_analysed, 1,
        "moving clean without changing it must not re-run its caller: {stats:?}"
    );
}

#[test]
fn line_inserted_above_a_callee_with_its_own_source_keeps_parity() {
    let _g = lock();
    let p = Project::empty();
    p.write(
        "src.py",
        "import os\n\ndef read_input():\n    return os.environ[\"INPUT\"]\n",
    );
    p.write(
        "app.py",
        "import subprocess\nfrom src import read_input\n\ndef run():\n    subprocess.call(read_input(), shell=True)\n",
    );
    p.step("cold");
    let body = std::fs::read_to_string(p.root.join("src.py")).unwrap();
    p.write("src.py", &format!("# moved down by a line\n{body}"));
    p.step("after a line above read_input");
}

#[test]
fn same_named_function_that_does_not_change_a_resolution_keeps_its_callers() {
    let _g = lock();
    let p = Project::empty();
    p.write(
        "app.py",
        "import os\nfrom util import run_it\n\ndef handler():\n    data = os.environ[\"INPUT\"]\n    run_it(data)\n",
    );
    p.write(
        "util.py",
        "import subprocess\n\ndef run_it(cmd):\n    subprocess.call(cmd, shell=True)\n",
    );
    p.step("cold");
    // Two parameters: `run_it(data)` still resolves to util.run_it.
    p.write("other.py", "def run_it(a, b):\n    return a\n");
    let stats = p.step("after a two-parameter run_it");
    assert_eq!(
        stats.units_analysed, 1,
        "only the new file is analysed: {stats:?}"
    );
}

#[test]
fn resaving_one_of_two_same_named_definitions_reanalyses_only_it() {
    let _g = lock();
    let p = Project::empty();
    p.write("a.py", "def helper(x):\n    return x\n");
    p.write("b.py", "def helper(x):\n    return x + \"!\"\n");
    p.write(
        "app.py",
        "import os\nimport subprocess\nfrom a import helper\n\ndef run():\n    subprocess.call(helper(os.environ[\"X\"]), shell=True)\n",
    );
    p.step("cold");
    for round in 0..3 {
        p.append("b.py", "\n# note\n");
        let stats = p.step(&format!("after re-saving b.py, round {round}"));
        assert_eq!(
            stats.units_analysed, 1,
            "re-saving b.py must not re-run app.py, which resolves helper the same way: {stats:?}"
        );
    }
}

#[test]
fn go_session_tracks_key_or_claim_and_sibling_store_type() {
    let _guard = lock();
    let project = Project::from_fixture("go_session_slot");
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let mut expected = Vec::new();
    for entry in std::fs::read_dir(&project.root).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_string_lossy();
        for (i, line) in std::fs::read_to_string(&path).unwrap().lines().enumerate() {
            if line.ends_with("// request-selected key")
                || line.ends_with("// unverified session claim")
            {
                expected.push((name.to_string(), i + 1));
            }
        }
    }
    expected.sort();
    assert!(!expected.is_empty());
    let check = |wanted: &[(String, usize)]| {
        let pool = Indexer::init(&project.db).unwrap();
        let indexed =
            scan_with_index_parallel("go-session", pool, &cfg, false, &project.root).unwrap();
        let full = nyx_scanner::scan_no_index(&project.root, &cfg).unwrap();
        assert_same(&full, &indexed, &project.root, "session write provenance");
        let mut actual: Vec<_> = full
            .iter()
            .filter(|d| d.id.starts_with("taint-trust-boundary"))
            .map(|d| {
                (
                    Path::new(&d.path)
                        .file_name()
                        .unwrap()
                        .to_string_lossy()
                        .into_owned(),
                    d.line,
                )
            })
            .collect();
        actual.sort();
        actual.dedup();
        assert_eq!(actual, wanted);
    };
    check(&expected);
    project.write(
        "store.go",
        "package probes\nvar browserStore = localStore{}\nvar catalog = localStore{}\n",
    );
    expected.retain(|(name, _)| name != "sibling.go");
    check(&expected);
}

#[test]
fn go_session_returned_field_keeps_its_own_provenance() {
    let _guard = lock();
    let project = Project::empty();
    for dir in ["provider", "sessionstore"] {
        std::fs::create_dir(project.root.join(dir)).unwrap();
    }
    project.write("go.mod", "module local.sample\n\ngo 1.22\n");
    project.write(
        "sessionstore/store.go",
        r#"package sessionstore
import "github.com/gorilla/sessions"
func Store(s *sessions.Session, v string) {
    s.Values[v] = "selected"
}
"#,
    );
    project.write(
        "handler.go",
        r#"package handler
import (
    "net/http"
    "github.com/gorilla/sessions"
    "local.sample/provider"
    "local.sample/sessionstore"
)
type App struct { Catalog *provider.Catalog }
func (a *App) Save(r *http.Request, s *sessions.Session) {
    input := r.FormValue("state")
    choice, err := a.Catalog.Lookup(input)
    if err != nil { return }
    sessionstore.Store(s, choice.Label)
}
"#,
    );
    let provider = r#"package provider
type Catalog struct{}
type Choice struct{ Label string; Note string }
func split(in string) (string,string) { return in,"standard" }
func (c *Catalog) Lookup(in string) (Choice,error) {
    _,label := split(in)
    return Choice{Label:label, Note:in},nil
}
"#;
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let check = |source: &str, expected: usize| {
        project.write("provider/provider.go", source);
        let indexed = scan_with_index_parallel(
            "go-record",
            Indexer::init(&project.db).unwrap(),
            &cfg,
            false,
            &project.root,
        )
        .unwrap();
        let full = nyx_scanner::scan_no_index(&project.root, &cfg).unwrap();
        assert_same(&full, &indexed, &project.root, "Go returned session field");
        assert_eq!(
            full.iter()
                .filter(|d| d.id.starts_with("taint-trust-boundary"))
                .count(),
            expected
        );
    };
    check(provider, 0);
    check(
        &provider.replace("return in,\"standard\"", "return \"standard\",in"),
        1,
    );
    check(provider, 0);

    let record = "type Choice struct{ Label string; Note string }";
    project.write(
        "provider/types.go",
        &format!("package provider\n{record}\n"),
    );
    let separate = provider.replace(record, "");
    check(&separate, 0);
    check(
        &separate.replace("return in,\"standard\"", "return \"standard\",in"),
        1,
    );
    project.write(
        "provider/types.go",
        &format!("//go:build special\n\npackage provider\n{record}\n"),
    );
    check(&separate, 1);
    project.write("provider/types.go", "package provider\n");

    check(
        &provider
            .replace("type Catalog struct{}", "type Catalog int")
            .replace("type Choice struct", "type Choice = struct"),
        0,
    );

    let branches = r#"package provider
type Choice struct {Label string; Note string}
type Catalog struct{}
func (c *Catalog) Lookup(input string) (Choice,error) {
    if len(input) > 3 { return Choice{Label:"standard"},nil }
    return c.issue(input)
}
func (c *Catalog) issue(input string) (Choice,error) {
    note := func() string { return input }
    output := Choice{Label:"standard", Note:note()}
    if input != "" { output.Note = input }
    return output,nil
}
"#;
    check(branches, 0);
    check(
        &branches.replace("output.Note = input", "output.Label = input"),
        1,
    );
    check(
        &branches.replace(
            "return Choice{Label:\"standard\"},nil",
            "return Choice{Label:input},nil",
        ),
        1,
    );
    check(
        &branches.replace(
            "return output,nil",
            "edit := &output; edit.Label = input; return output,nil",
        ),
        1,
    );

    check(
        &branches.replace(
            "return Choice{Label:\"standard\"},nil",
            "return Choice{Label:\"privileged\"},nil",
        ),
        1,
    );
    // A recovered panic returns the zero record without an explicit return.
    let recovered = r#"package provider
type Choice struct { Label string; Note string }
type Catalog struct{}
func (c *Catalog) Lookup(input string) (Choice,error) {
    defer func() { recover() }()
    if input == "" { panic("empty") }
    return Choice{Label:"available", Note:input}, nil
}
"#;
    check(recovered, 1);
    check(&recovered.replace("Label:\"available\"", "Label:\"\""), 0);

    // Go discards carriage returns in raw string literals.
    let raw = branches.replace("Label:\"standard\", Note", "Label:`ready\rset`, Note");
    check(
        &raw.replace("Label:\"standard\"", "Label:\"ready\\rset\""),
        1,
    );
    check(&raw.replace("Label:\"standard\"", "Label:\"readyset\""), 0);

    let record = "type Choice struct {Label string; Note string}";
    project.write(
        "provider/types.go",
        "package provider\ntype Choice = struct {Label string; Note string}\ntype Catalog struct{}\n",
    );
    let sibling = branches
        .replace(record, "")
        .replace("type Catalog struct{}", "");
    check(&sibling, 0);
    check(
        &sibling.replace("output.Note = input", "output.Label = input"),
        1,
    );
    project.write(
        "provider/types.go",
        "package provider\ntype Choice = struct {Label string; Note string}\ntype Catalog struct{ delegate interface{ issue(string) (Choice,error) } }\n",
    );
    check(
        &sibling.replace("return c.issue(input)", "return c.delegate.issue(input)"),
        1,
    );
    project.write("provider/types.go", "package provider\n");

    let mutable = r#"package provider
type Catalog struct{}
type Choice struct{ Label string; Note string }
func (v *Choice) Replace(in string) { v.Label = in }
func (c *Catalog) Lookup(in string) (Choice,error) {
    v := Choice{Label:"standard", Note:in}
    change := v.Replace
    change(in)
    return v,nil
}
"#;
    check(mutable, 1);

    let injectable = r#"package provider
type Choice struct{ Label string; Note string }
type Picker interface { Label(string) string }
type Catalog struct{ Picker Picker }
type Fixed struct{}
func (Fixed) Label(in string) string { return "standard" }
func New() *Catalog { return &Catalog{Picker:Fixed{}} }
func (c *Catalog) Lookup(in string) (Choice,error) {
    label := c.Picker.Label(in)
    return Choice{Label:label, Note:in},nil
}
"#;
    check(injectable, 1);

    let handler = std::fs::read_to_string(project.root.join("handler.go")).unwrap();
    let generic = provider.replace(
        "package provider",
        r#"package provider
import (
    "net/http"
    "github.com/gorilla/sessions"
    "local.sample/sessionstore"
)"#,
    ) + r#"
type Adapter[P interface{ Lookup(string) (Choice, error) }] struct { Pick P }
func (a *Adapter[Catalog]) Save(r *http.Request, s *sessions.Session) {
    var p Catalog = a.Pick
    input := r.FormValue("state")
    choice, err := p.Lookup(input)
    if err != nil { return }
    sessionstore.Store(s, choice.Label)
}
"#;
    check(&generic, 1);
    check(
        r#"package provider
type Choice struct { Label string; Note string }
type Catalog struct{}
type problem struct{}
func (*problem) Error() string { return "status" }
var marker *problem
func status[error interface{ ~*problem; Error() string }](p error) (string,error) { return "standard",nil }
func read(in string) (string,error) { return status(marker) }
func (c *Catalog) Lookup(in string) (Choice,error) {
    label,err := read(in)
    if err != nil { return Choice{Label:in},nil }
    return Choice{Label:label, Note:in},nil
}
"#,
        1,
    );

    let callback = provider.to_owned() + "func (v *Choice) Replace(in string) { v.Label = in }\n";
    project.write(
        "handler.go",
        &(handler.replace(
            "    sessionstore.Store",
            "    apply(choice.Replace, input)\n    sessionstore.Store",
        ) + "func apply(set func(string), value string) { set(value) }\n"),
    );
    check(&callback, 1);
    project.write("handler.go", &handler);

    std::fs::create_dir(project.root.join("alternate")).unwrap();
    project.write(
        "alternate/provider.go",
        &provider
            .replace("package provider", "package alternate")
            .replace("return in,\"standard\"", "return \"standard\",in"),
    );
    let interface_handler = handler
        .replace("func (a", "type Picker interface { Lookup(string) (provider.Choice, error) }\nfunc (a")
        .replace("s *sessions.Session) {",
            "s *sessions.Session, p Picker, runtime Picker) {\n    p, change := a.Catalog, true\n    if change { p = runtime }")
        .replace(":= a.Catalog.Lookup", ":= p.Lookup");
    project.write("handler.go", &interface_handler);
    check(provider, 1);

    let alternate_handler = handler.replace(
        "\"local.sample/provider\"",
        "\"local.sample/provider\"\n    \"local.sample/alternate\"",
    );
    for (param, declaration) in [
        ("v any", "switch a := v.(type) { case *Alternate:"),
        ("ch <-chan *Alternate", "select { case a := <-ch:"),
    ] {
        let scoped = alternate_handler
            .replace(
                "func (a",
                "type Alternate struct { Catalog *alternate.Catalog }\nfunc (a",
            )
            .replace(
                "s *sessions.Session) {",
                &format!("s *sessions.Session, {param}) {{\n    {declaration}"),
            )
            + "}\n";
        project.write("handler.go", &scoped);
        check(provider, 1);
    }
    project.write("handler.go", &handler);
    std::fs::create_dir(project.root.join("source")).unwrap();
    project.write(
        "source/source.go",
        &provider.replace("return in,\"standard\"", "return \"standard\",in"),
    );
    project.write(
        "handler.go",
        &handler
            .replace(
                "\"local.sample/provider\"",
                "\"local.sample/source\"\n    \"local.sample/provider\"",
            )
            .replace("type App struct", "var _ metadata.Catalog\ntype App struct"),
    );
    check(&provider.replace("package provider", "package metadata"), 1);
    project.write("handler.go", &handler);

    let alternate = provider.replace("return in,\"standard\"", "return \"standard\",in");
    project.write(
        "provider/alternate.go",
        &format!("//go:build !cgo\n\n{alternate}"),
    );
    check(
        &provider.replace("package provider", "package provider\nimport \"C\""),
        1,
    );
    check(&format!("\u{feff}//go:build cgo\n\n{provider}"), 1);
}

#[test]
fn go_decoder_helper_keeps_writes_scoped_to_serialized_fields() {
    let _guard = lock();
    let project = Project::empty();
    project.write("go.mod", "module preview.local\n\ngo 1.22\n");
    let handler = r#"package preview
import "net/http"
type Link struct { Target string; Ignored string `json:"-"`; private string }
func preview(w http.ResponseWriter, req *http.Request) {
    var next Link
    if err := fill(req, &next); err != nil { return }
    http.Redirect(w, req, next.Target, 302)
    http.Redirect(w, req, next.Ignored, 302)
    http.Redirect(w, req, next.private, 302)
}
"#;
    let helper = r#"package preview
import ("encoding/json"; "net/http")
func fill(req *http.Request, out any) error {
    reader := json.NewDecoder(req.Body)
    return reader.Decode(out)
}
"#;
    project.write("handler.go", handler);
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let check = |text: &str, lines: &[usize]| {
        project.write("helper.go", text);
        let indexed = scan_with_index_parallel(
            "decoder",
            Indexer::init(&project.db).unwrap(),
            &cfg,
            false,
            &project.root,
        )
        .unwrap();
        let full = nyx_scanner::scan_no_index(&project.root, &cfg).unwrap();
        assert_same(&full, &indexed, &project.root, "Go helper output fields");
        let mut found: Vec<_> = full
            .iter()
            .filter(|d| d.id.starts_with("taint-open-redirect"))
            .map(|d| d.line)
            .collect();
        found.sort_unstable();
        assert_eq!(found, lines);
    };
    check(helper, &[7]);
    check(&helper.replace("req.Body", "http.NoBody"), &[]);
    check(helper, &[7]);
    project.write(
        "custom.go",
        "package preview\nfunc (*Link) UnmarshalJSON([]byte) error { return nil }\n",
    );
    check(helper, &[]);
    project.remove("custom.go");
    check(helper, &[7]);
    project.write(
        "aliases.go",
        "package preview\ntype Inner = Link\ntype Outer = Inner\n",
    );
    project.write(
        "custom.go",
        "package preview\nfunc (*Outer) UnmarshalJSON([]byte) error { return nil }\n",
    );
    check(helper, &[]);
    project.write(
        "aliases.go",
        "package preview\ntype Inner struct {}\ntype Outer = Inner\n",
    );
    check(helper, &[7]);
    project.remove("aliases.go");
    project.remove("custom.go");
    let anonymous = handler
        .replace(
            "var next Link",
            "var next struct { Target Label; Ignored Frozen; private string }",
        )
        .replace("next.Target, 302", "string(next.Target), 302")
        .replace("next.Ignored, 302", "string(next.Ignored), 302")
        .replace(
            "if err := fill(req, &next); err != nil { return }",
            "_ = fill(req, &next)",
        );
    project.write("custom.go", "package preview\ntype Label string\ntype Frozen string\nfunc (*Frozen) UnmarshalJSON([]byte) error { return nil }\n");
    project.write("handler.go", &anonymous);
    check(
        &helper.replace(
            "reader := json.NewDecoder(req.Body)",
            "body := req.Body\n    reader := json.NewDecoder(body)",
        ),
        &[7],
    );
    project.write(
        "handler.go",
        &handler.replace("var next Link", "req.Body = http.NoBody\n    var next Link"),
    );
    check(helper, &[]);
}

#[test]
fn go_vendored_return_fields_follow_the_selected_provider() {
    let _guard = lock();
    let project = Project::empty();
    let dep = "vendor/depot.test/catalog/provider";
    std::fs::create_dir_all(project.root.join(dep)).unwrap();
    std::fs::create_dir(project.root.join("registry")).unwrap();
    std::fs::create_dir_all(project.root.join("vendor/github.com/gorilla/sessions")).unwrap();
    project.write(
        "vendor/github.com/gorilla/sessions/store.go",
        "package sessions\ntype Session struct { Values map[interface{}]interface{} }\n",
    );
    project.write("go.mod", "module depot.test/desk\n\ngo 1.22\n\nrequire (\n depot.test/catalog v1.0.0\n github.com/gorilla/sessions v1.2.2\n)\n");
    let manifest = "# depot.test/catalog v1.0.0\n## explicit\ndepot.test/catalog/provider\n# github.com/gorilla/sessions v1.2.2\n## explicit\ngithub.com/gorilla/sessions\n";
    project.write("vendor/modules.txt", manifest);
    project.write(
        "registry/note.go",
        r#"package registry
import "github.com/gorilla/sessions"
func Note(s *sessions.Session, value string) { s.Values[value] = "held" }
"#,
    );
    project.write("desk.go", r#"package desk
import ("net/http"; "github.com/gorilla/sessions"; "depot.test/catalog/provider"; "depot.test/desk/registry")
type Site struct { Desk *inventory.Desk }
func (h *Site) Bucket(r *http.Request, s *sessions.Session) {
    input := r.FormValue("bucket")
    record, err := h.Desk.Reserve(input)
    if err != nil { return }
    registry.Note(s, record.Bucket)
}
func (h *Site) Memo(r *http.Request, s *sessions.Session) {
    input := r.FormValue("memo")
    record, err := h.Desk.Reserve(input)
    if err != nil { return }
    registry.Note(s, record.Memo)
}
"#);
    let provider = r#"package inventory
type Desk struct{}
type Slot struct { Bucket string; Memo string }
func (*Desk) Reserve(input string) (Slot,error) { return Slot{Bucket:"common", Memo:input},nil }
"#;
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let pool = Indexer::init(&project.db).unwrap();
    let check = |code: &str, lines: &[u32]| {
        project.write(&format!("{dep}/desk.go"), code);
        let indexed =
            scan_with_index_parallel("go-vendor-fields", pool.clone(), &cfg, false, &project.root)
                .unwrap();
        let full = nyx_scanner::scan_no_index(&project.root, &cfg).unwrap();
        assert_same(&full, &indexed, &project.root, "vendored returned fields");
        let mut actual: Vec<_> = full
            .iter()
            .filter(|f| f.id.starts_with("taint-trust-boundary"))
            .map(|f| f.evidence.as_ref().unwrap().source.as_ref().unwrap().line)
            .collect();
        actual.sort_unstable();
        assert_eq!(actual, lines);
    };
    check(provider, &[11]);
    check(
        &provider.replace(
            "Bucket:\"common\", Memo:input",
            "Bucket:input, Memo:\"common\"",
        ),
        &[5],
    );
    project.write(
        "vendor/modules.txt",
        &manifest.replace("depot.test/catalog/provider\n", ""),
    );
    check(provider, &[5, 11]);
    project.write("vendor/modules.txt", manifest);
    check(provider, &[11]);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn flask_parser_follows_each_registered_blueprint_across_factory_edits() {
    let _guard = lock();
    let project = Project::empty();
    std::fs::create_dir(project.root.join("pages")).unwrap();
    project.write("pages/__init__.py", "");
    for view in ["catalog", "notes", "shared"] {
        let source = format!(
            r#"from flask import Blueprint, redirect
from flask_apispec import use_kwargs
from marshmallow import fields

bp = Blueprint("{view}", __name__)

@bp.get("/{view}")
@use_kwargs({{"name": fields.Str()}})
def {view}(name=None):
    return redirect(name)
"#
        );
        project.write(&format!("pages/{view}.py"), &source);
    }
    let factory = r#"from flask import Flask
from .catalog import bp as catalog
from .notes import bp as notes
from .shared import bp as shared

class LocalParser:
    def parse(self, *args, **kwargs):
        return {"name": "/about"}

def internal():
    app = Flask(__name__)
    SETTING
    app.register_blueprint(catalog)
    app.register_blueprint(shared)
    return app

def public():
    app = Flask(__name__)
    app.register_blueprint(notes)
    app.register_blueprint(shared)
    return app
"#;
    for (setting, expected) in [
        (
            "app.config['APISPEC_WEBARGS_PARSER'] = LocalParser()",
            vec!["notes", "shared"],
        ),
        ("pass", vec!["catalog", "notes", "shared"]),
    ] {
        project.write("pages/factory.py", &factory.replace("SETTING", setting));
        let (diagnostics, _) = project.indexed(false);
        assert_same(&project.full(), &diagnostics, &project.root, setting);
        let mut hits: Vec<_> = diagnostics
            .iter()
            .filter(|d| d.id.starts_with("taint-open-redirect"))
            .map(|d| Path::new(&d.path).file_stem().unwrap().to_str().unwrap())
            .collect();
        hits.sort_unstable();
        assert_eq!(hits, expected);
    }
    project.write(
        "pages/flask_apispec.py",
        "def use_kwargs(schema):\n    return lambda view: lambda: view(name='/about')\n",
    );
    let (shadowed, _) = project.indexed(false);
    assert_same(
        &project.full(),
        &shadowed,
        &project.root,
        "project-local parser",
    );
    assert!(
        !shadowed
            .iter()
            .any(|d| d.id.starts_with("taint-open-redirect"))
    );
}
