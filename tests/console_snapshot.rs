//! Snapshot-style tests for per-finding verification in console output.
//!
//! Each `VerifyStatus` variant must produce the correct annotation line
//! beneath the finding block when `evidence.dynamic_verdict` is set.

use console::strip_ansi_codes;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::evidence::{
    AttemptSummary, Evidence, InconclusiveReason, SpecDerivationStrategy, UnsupportedReason,
    VerifyResult, VerifyStatus,
};
use nyx_scanner::fmt::render_console;
use nyx_scanner::output::json::build_findings_json;
use nyx_scanner::patterns::{FindingCategory, Severity};
use serde_json::json;

// ── Helper ───────────────────────────────────────────────────────────────────

fn base_diag() -> Diag {
    Diag {
        path: "src/main.rs".into(),
        line: 42,
        col: 5,
        severity: Severity::High,
        id: "taint-unsanitised-flow".into(),
        category: FindingCategory::Security,
        path_validated: false,
        guard_kind: None,
        message: Some("unsanitised input flows to exec".into()),
        labels: vec![],
        confidence: None,
        evidence: None,
        rank_score: None,
        rank_reason: None,
        exposure: None,
        suppressed: false,
        suppression: None,
        triage_state: "open".to_string(),
        triage_note: String::new(),
        rollup: None,
        finding_id: String::new(),
        alternative_finding_ids: Vec::new(),
        stable_hash: 0,
    }
}

fn diag_with_verdict(status: VerifyStatus) -> Diag {
    let verdict = match status {
        VerifyStatus::Confirmed => VerifyResult {
            finding_id: "abc123".into(),
            status,
            triggered_payload: Some("sqli-tautology".into()),
            reason: None,
            inconclusive_reason: None,
            detail: None,
            attempts: vec![AttemptSummary {
                payload_label: "sqli-tautology".into(),
                exit_code: Some(0),
                timed_out: false,
                triggered: true,
                sink_hit: true,
            }],
            toolchain_match: Some("exact".into()),
            differential: None,
            replay_stable: None,
            wrong: None,
            hardening_outcome: None,
        },
        VerifyStatus::PartiallyConfirmed => VerifyResult {
            finding_id: "abc123".into(),
            status,
            triggered_payload: None,
            reason: None,
            inconclusive_reason: None,
            detail: Some(
                "sink-reachability probe fired but the oracle marker was not observed; exploit chain did not complete".into(),
            ),
            attempts: vec![AttemptSummary {
                payload_label: "sqli-tautology".into(),
                exit_code: Some(0),
                timed_out: false,
                triggered: false,
                sink_hit: true,
            }],
            toolchain_match: Some("exact".into()),
            differential: None,
            replay_stable: None,
            wrong: None,
            hardening_outcome: None,
        },
        VerifyStatus::NotConfirmed => VerifyResult {
            finding_id: "abc123".into(),
            status,
            triggered_payload: None,
            reason: None,
            inconclusive_reason: None,
            detail: None,
            attempts: vec![AttemptSummary {
                payload_label: "sqli-tautology".into(),
                exit_code: Some(0),
                timed_out: false,
                triggered: false,
                sink_hit: false,
            }],
            toolchain_match: Some("exact".into()),
            differential: None,
            replay_stable: None,
            wrong: None,
            hardening_outcome: None,
        },
        VerifyStatus::Unsupported => VerifyResult {
            finding_id: "abc123".into(),
            status,
            triggered_payload: None,
            reason: Some(UnsupportedReason::NoPayloadsForCap),
            inconclusive_reason: None,
            detail: None,
            attempts: vec![],
            toolchain_match: None,
            differential: None,
            replay_stable: None,
            wrong: None,
            hardening_outcome: None,
        },
        VerifyStatus::Inconclusive => VerifyResult {
            finding_id: "abc123".into(),
            status,
            triggered_payload: None,
            reason: None,
            inconclusive_reason: Some(InconclusiveReason::BuildFailed),
            detail: Some("build failed after 3 attempts: linker error".into()),
            attempts: vec![],
            toolchain_match: None,
            differential: None,
            replay_stable: None,
            wrong: None,
            hardening_outcome: None,
        },
    };

    let mut d = base_diag();
    d.evidence = Some(Evidence {
        dynamic_verdict: Some(verdict),
        ..Default::default()
    });
    d
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[test]
fn console_confirmed_shows_payload_id() {
    let diag = diag_with_verdict(VerifyStatus::Confirmed);
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        stripped
            .lines()
            .any(|line| line.trim() == "Verification: confirmed via sqli-tautology"),
        "expected confirmed verification, got:\n{stripped}"
    );
}

#[test]
fn console_not_confirmed_shows_annotation() {
    let diag = diag_with_verdict(VerifyStatus::NotConfirmed);
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        stripped
            .lines()
            .any(|line| line.trim() == "Verification: not confirmed"),
        "expected verification without confirmation, got:\n{stripped}"
    );
}

#[test]
fn console_partially_confirmed_shows_sink_reached() {
    let diag = diag_with_verdict(VerifyStatus::PartiallyConfirmed);
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        stripped
            .lines()
            .any(|line| line.trim() == "Verification: partially confirmed (sink reached)"),
        "expected partial verification, got:\n{stripped}"
    );
}

#[test]
fn console_unsupported_shows_reason() {
    let diag = diag_with_verdict(VerifyStatus::Unsupported);
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        stripped
            .lines()
            .any(|line| line.trim() == "Verification: unsupported (no payloads for cap)"),
        "expected unsupported verification, got:\n{stripped}"
    );
}

#[test]
fn console_inconclusive_shows_reason() {
    let diag = diag_with_verdict(VerifyStatus::Inconclusive);
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        stripped
            .lines()
            .any(|line| line.trim() == "Verification: inconclusive (build failed)"),
        "expected inconclusive verification, got:\n{stripped}"
    );
}

#[test]
fn console_summarizes_harness_derivation_failure_and_json_retains_the_hint() {
    let hint = "No source_function was available after checking flow steps, rule names, \
                function summaries, and call graph entry points for a runnable verification harness.";
    let mut diag = diag_with_verdict(VerifyStatus::Inconclusive);
    let verdict = diag
        .evidence
        .as_mut()
        .unwrap()
        .dynamic_verdict
        .as_mut()
        .unwrap();
    verdict.inconclusive_reason = Some(InconclusiveReason::SpecDerivationFailed {
        tried: vec![SpecDerivationStrategy::FromFlowSteps],
        hint: hint.into(),
    });

    let diags = &[diag];
    let output = render_console(diags, "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        stripped.lines().any(|line| line.trim()
            == "Verification: inconclusive (could not derive a verification harness)"),
        "expected a short harness derivation outcome, got:\n{stripped}"
    );
    assert!(!stripped.contains("source_function"), "{stripped}");

    let json = build_findings_json(diags, &[], None);
    assert_eq!(
        json["findings"][0]["evidence"]["dynamic_verdict"]["inconclusive_reason"],
        json!({"SpecDerivationFailed": {"tried": ["FromFlowSteps"], "hint": hint}}),
    );
}

#[test]
fn console_no_annotation_when_no_dynamic_verdict() {
    let diag = base_diag();
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        !stripped.contains("Verification:"),
        "expected no verification annotation when evidence is None:\n{stripped}"
    );
}

#[test]
fn console_no_annotation_when_evidence_has_no_verdict() {
    let mut diag = base_diag();
    diag.evidence = Some(Evidence::default());
    let output = render_console(&[diag], "proj", None, &[]);
    let stripped = strip_ansi_codes(&output);
    assert!(
        !stripped.contains("Verification:"),
        "expected no verification annotation when dynamic_verdict is None:\n{stripped}"
    );
}
