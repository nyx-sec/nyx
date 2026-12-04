//! The environment source policy (`analysis.engine.env_sources`) is a run
//! time setting in every build flavour.
//!
//! Each language has two fixtures under `tests/fixtures/env_source_policy/`:
//! `operator_read.*` reads a variable by a literal name that no server or CI
//! runner fills, and `request_read.*` reads one a CGI server or CI runner
//! fills from a request.  Both pass the value to a command sink.  Under the
//! attacker policy both flows are reported; under the operator policy only
//! the request read is.

mod common;

use common::scan_fixture_dir;
use nyx_scanner::commands::scan::Diag;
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

const EXTENSIONS: [&str; 5] = ["c", "go", "js", "py", "rb"];

fn flows_by_extension(diags: &[Diag], stem: &str, ext: &str) -> usize {
    taint_flows(diags, stem)
        .into_iter()
        .filter(|d| d.path.ends_with(&format!(".{ext}")))
        .count()
}

#[test]
fn attacker_policy_reports_every_environment_read() {
    let diags = scan_under(EnvSourcePolicy::Attacker);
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
