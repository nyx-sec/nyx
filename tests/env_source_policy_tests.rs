//! The environment source policy (`analysis.engine.env_sources`) is a run
//! time setting in every build flavour.
//!
//! Each language has two fixtures under `tests/fixtures/env_source_policy/`:
//! `operator_read.*` reads a variable by a literal name that no server or CI
//! runner fills, and `request_read.*` reads one a CGI server or CI runner
//! fills from a request.  Both pass the value to a command sink.  Under the
//! attacker policy both flows are reported; under the operator policy only
//! the request read is.
//!
//! `cargo_build/` is a crate whose build script and program both read a
//! variable by a computed name.  Only the operator policy exempts the read
//! in the build script, which runs under cargo, not in a deployment.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::labels::SourceKind;
use nyx_scanner::utils::analysis_options::{self, AnalysisOptions, EnvSourcePolicy};
use nyx_scanner::utils::config::AnalysisMode;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// The policy is process-wide, so scans that set it take turns.
static POLICY_LOCK: Mutex<()> = Mutex::new(());

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/env_source_policy")
}

fn scan_under(policy: EnvSourcePolicy) -> Vec<Diag> {
    let _turn = POLICY_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    analysis_options::reinstall(AnalysisOptions {
        env_sources: policy,
        ..AnalysisOptions::default()
    });
    scan_fixture_dir(&fixture_dir(), AnalysisMode::Full)
}

/// Taint findings whose file name starts with `stem`.
fn taint_flows<'a>(diags: &'a [Diag], stem: &str) -> Vec<&'a Diag> {
    diags
        .iter()
        .filter(|d| d.id.starts_with("taint-"))
        .filter(|d| {
            Path::new(&d.path)
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.starts_with(stem))
        })
        .collect()
}

const EXTENSIONS: [&str; 10] = [
    "c", "cpp", "go", "java", "js", "php", "py", "rb", "rs", "ts",
];

fn flows_by_extension(diags: &[Diag], stem: &str, ext: &str) -> usize {
    taint_flows(diags, stem)
        .into_iter()
        .filter(|d| d.path.ends_with(&format!(".{ext}")))
        .count()
}

/// Source attribution at the DOM writes in response_config.js.
fn response_origins(diags: &[Diag], line: usize) -> Vec<SourceKind> {
    taint_flows(diags, "response_config")
        .into_iter()
        .filter(|diag| diag.line == line)
        .filter_map(|diag| diag.evidence.as_ref()?.source_kind)
        .collect()
}

fn assert_response_urls(diags: &[Diag]) {
    let calls = taint_flows(diags, "response_url_calls");
    let sources = |line| {
        calls
            .iter()
            .filter(|d| d.line == line)
            .filter_map(|d| d.evidence.as_ref()?.source_kind)
            .collect::<Vec<_>>()
    };
    for site in [8, 13, 18, 40, 63] {
        assert!(
            sources(site).is_empty(),
            "unexpected source at line {site}: {:?}",
            sources(site)
        );
    }
    assert_eq!(sources(45), [SourceKind::UserInput]);
    assert!(sources(57).contains(&SourceKind::UserInput));
    for site in [23, 30, 51] {
        assert_eq!(sources(site), [SourceKind::RemoteContent], "line {site}");
    }
}

#[test]
fn attacker_policy_reports_every_environment_read() {
    let diags = scan_under(EnvSourcePolicy::Attacker);
    assert_response_urls(&diags);
    assert!(response_origins(&diags, 7).contains(&SourceKind::EnvironmentConfig));
    let mixed = response_origins(&diags, 14);
    assert!(mixed.contains(&SourceKind::EnvironmentConfig));
    assert!(mixed.contains(&SourceKind::RemoteContent));
    let imported = response_origins(&diags, 35);
    assert!(imported.contains(&SourceKind::EnvironmentConfig));
    assert!(imported.contains(&SourceKind::RemoteContent));
    for ext in EXTENSIONS {
        assert!(
            flows_by_extension(&diags, "operator_read", ext) > 0,
            "attacker policy: literal-name read in .{ext} must be reported; got {:#?}",
            taint_flows(&diags, "operator_read")
        );
        assert!(
            flows_by_extension(&diags, "request_read", ext) > 0,
            "attacker policy: request-filled read in .{ext} must be reported"
        );
    }
}

#[test]
fn operator_policy_reports_only_request_filled_reads() {
    let diags = scan_under(EnvSourcePolicy::Operator);
    assert_response_urls(&diags);
    for line in [7, 14, 21, 35] {
        assert_eq!(
            response_origins(&diags, line),
            [SourceKind::RemoteContent],
            "line {line}"
        );
    }
    assert_eq!(response_origins(&diags, 28), [SourceKind::UserInput]);
    let body_only = taint_flows(&diags, "response_config")
        .into_iter()
        .find(|diag| diag.line == 21)
        .unwrap();
    assert_eq!(
        body_only
            .evidence
            .as_ref()
            .unwrap()
            .source
            .as_ref()
            .unwrap()
            .line,
        19
    );
    for ext in EXTENSIONS {
        assert_eq!(
            flows_by_extension(&diags, "operator_read", ext),
            0,
            "operator policy: literal-name read in .{ext} is operator input; got {:#?}",
            taint_flows(&diags, "operator_read")
        );
        assert!(
            flows_by_extension(&diags, "request_read", ext) > 0,
            "operator policy: request-filled read in .{ext} must stay a source"
        );
    }
}

/// Taint findings in the `cargo_build/` crate file `rel`.
fn cargo_flows(diags: &[Diag], rel: &str) -> usize {
    diags
        .iter()
        .filter(|d| d.id.starts_with("taint-"))
        .filter(|d| Path::new(&d.path).ends_with(Path::new("cargo_build").join(rel)))
        .count()
}

#[test]
fn only_operator_policy_exempts_build_script_reads() {
    let attacker = scan_under(EnvSourcePolicy::Attacker);
    assert!(
        cargo_flows(&attacker, "build.rs") > 0,
        "attacker policy: a build script read is a source"
    );
    assert!(cargo_flows(&attacker, "src/main.rs") > 0);

    let operator = scan_under(EnvSourcePolicy::Operator);
    assert_eq!(
        cargo_flows(&operator, "build.rs"),
        0,
        "operator policy: a build script read is set by whoever runs cargo"
    );
    assert!(
        cargo_flows(&operator, "src/main.rs") > 0,
        "operator policy: a computed-name read in the program stays a source"
    );
}

#[test]
fn default_policy_is_the_build_default() {
    assert_eq!(
        AnalysisOptions::default().env_sources,
        EnvSourcePolicy::BUILD_DEFAULT
    );
    #[cfg(feature = "dynamic")]
    assert_eq!(EnvSourcePolicy::BUILD_DEFAULT, EnvSourcePolicy::Attacker);
    #[cfg(not(feature = "dynamic"))]
    assert_eq!(EnvSourcePolicy::BUILD_DEFAULT, EnvSourcePolicy::Operator);
}
