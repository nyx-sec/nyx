//! Phase 23 — `nyx surface` subcommand smoke tests.
//!
//! Builds a [`SurfaceMap`] against the Phase 21 Flask fixture, renders
//! it via the three text-mode formatters (text / json / dot) and asserts
//! the output matches the recorded golden file and contains the
//! expected structural markers.

use nyx_scanner::callgraph::CallGraph;
use nyx_scanner::commands::surface::{load_or_build, render_dot, render_text};
use nyx_scanner::summary::GlobalSummaries;
use nyx_scanner::surface::{
    SurfaceMap,
    build::{SurfaceBuildInputs, build_surface_map},
};
use nyx_scanner::utils::config::Config;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

const FLASK_FIXTURE: &str = "tests/dynamic_fixtures/surface/python_flask";
const GOLDEN_PATH: &str = "tests/dynamic_fixtures/surface/cli_output.golden.txt";

fn empty_call_graph() -> CallGraph {
    CallGraph {
        graph: petgraph::graph::DiGraph::new(),
        index: Default::default(),
        unresolved_not_found: vec![],
        unresolved_ambiguous: vec![],
    }
}

fn walk(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            walk(&path, out);
        } else {
            out.push(path);
        }
    }
}

fn flask_map() -> (SurfaceMap, PathBuf) {
    let dir = Path::new(FLASK_FIXTURE).to_path_buf();
    let mut files = Vec::new();
    walk(&dir, &mut files);
    let cfg = Config::default();
    let gs = GlobalSummaries::new();
    let cg = empty_call_graph();
    let inputs = SurfaceBuildInputs {
        files: &files,
        scan_root: Some(&dir),
        global_summaries: &gs,
        call_graph: &cg,
        config: &cfg,
    };
    let map = build_surface_map(&inputs);
    (map, dir)
}

#[test]
fn text_output_matches_golden_for_flask_fixture() {
    let (map, dir) = flask_map();
    // The golden file was recorded with no scan root prefix so it
    // stays valid across machines.  Pass `None` so the renderer
    // produces the same fixed header.
    let actual = render_text(&map, None);
    let actual = console::strip_ansi_codes(&actual);

    // Refresh the golden when running with UPDATE_GOLDEN=1.  Useful
    // when intentionally changing the formatter; mirrors the
    // convention used elsewhere in the test suite.
    if std::env::var("UPDATE_GOLDEN").ok().as_deref() == Some("1") {
        std::fs::write(GOLDEN_PATH, actual.as_bytes()).unwrap();
    }

    let expected = std::fs::read_to_string(GOLDEN_PATH)
        .expect("read tests/dynamic_fixtures/surface/cli_output.golden.txt");
    assert_eq!(
        actual.as_ref(),
        expected.as_str(),
        "render_text output drifted from golden; re-run with UPDATE_GOLDEN=1 if intentional.\nfixture: {}",
        dir.display()
    );
}

#[test]
fn dot_output_contains_entry_and_digraph_header() {
    let (map, _) = flask_map();
    let dot = render_dot(&map);
    assert!(dot.starts_with("digraph nyx_surface"), "{dot}");
    assert!(dot.contains("GET /users"), "DOT missing entry route: {dot}");
}

#[test]
fn json_output_round_trips_byte_identical() {
    let (mut map, _) = flask_map();
    let bytes = map.to_json().expect("canonical JSON");
    let mut rt = SurfaceMap::from_json(&bytes).expect("from_json");
    let rt_bytes = rt.to_json().expect("re-serialise");
    assert_eq!(
        bytes, rt_bytes,
        "canonical JSON must round-trip identically"
    );
}

#[test]
fn load_or_build_falls_back_to_filesystem_when_no_db() {
    let tmp = tempfile::tempdir().unwrap();
    let py = tmp.path().join("app.py");
    std::fs::write(
        &py,
        "from flask import Flask\napp = Flask(__name__)\n@app.get('/u')\ndef u(): pass\n",
    )
    .unwrap();
    let db_dir = tempfile::tempdir().unwrap();
    let cfg = Config::default();
    let (map, _cov) = load_or_build(tmp.path(), db_dir.path(), &cfg).expect("load_or_build");
    assert!(
        map.entry_points().next().is_some(),
        "expected at least one entry-point in fallback path"
    );
}

#[test]
fn text_reports_provenance_and_coverage_on_stdout() {
    let home = tempfile::tempdir().unwrap();
    let project = tempfile::tempdir().unwrap();
    std::fs::copy(
        Path::new(FLASK_FIXTURE).join("app.py"),
        project.path().join("app.py"),
    )
    .unwrap();
    let run = |subcommand, args: &[&str]| -> Output {
        let output = Command::new(env!("CARGO_BIN_EXE_nyx"))
            .env("HOME", home.path())
            .env("XDG_CONFIG_HOME", home.path().join(".config"))
            .env("XDG_DATA_HOME", home.path().join(".local/share"))
            .env("NO_COLOR", "1")
            .arg(subcommand)
            .arg(project.path())
            .args(args)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        output
    };
    for (args, source, coverage) in [
        (
            &[][..],
            "Current source (entry points only)",
            "1 file scanned · 1 supported · 1 parsed · 1 with entry points",
        ),
        (
            &["--build"][..],
            "Current source (full build)",
            "1 file scanned · 1 supported · 1 parsed · 1 with entry points",
        ),
    ] {
        let output = run("surface", args);
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains(&format!("Source     {source}")), "{stdout}");
        assert!(
            stdout.contains(&format!("Coverage   {coverage}")),
            "{stdout}"
        );
        assert!(!String::from_utf8_lossy(&output.stderr).contains("Coverage:"));
    }

    run("scan", &["--index", "rebuild", "--format", "json"]);
    let output = run("surface", &[]);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(stdout.contains("Source     Last indexed scan"), "{stdout}");
    assert!(
        stdout.contains("Coverage   Unavailable for indexed maps"),
        "{stdout}"
    );
    assert!(!String::from_utf8_lossy(&output.stderr).contains("last indexed scan"));

    let output = run("surface", &["--format", "json"]);
    let mut map = SurfaceMap::from_json(&output.stdout).expect("stdout carries canonical JSON");
    let mut expected = map.to_json().unwrap();
    expected.push(b'\n');
    assert_eq!(output.stdout, expected);
    assert!(String::from_utf8_lossy(&output.stderr).contains("last indexed scan"));
}

/// Phase 21 follow-up: the non-indexed scan path now returns the
/// SurfaceMap built during pass 2 alongside the diagnostics, so
/// consumers can avoid re-running the analysis to render the surface.
#[test]
fn scan_no_index_with_surface_map_returns_entry_points() {
    let tmp = tempfile::tempdir().unwrap();
    std::fs::write(
        tmp.path().join("app.py"),
        "from flask import Flask\napp = Flask(__name__)\n@app.get('/x')\ndef x(): pass\n",
    )
    .unwrap();
    let cfg = Config::default();
    let (_diags, map) = nyx_scanner::scan_no_index_with_surface_map(tmp.path(), &cfg)
        .expect("scan_no_index_with_surface_map should succeed");
    assert!(
        map.entry_points().next().is_some(),
        "expected at least one entry-point in returned SurfaceMap"
    );
}
