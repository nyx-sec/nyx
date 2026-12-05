use super::*;
use crate::evidence::{Confidence, Evidence};
use crate::patterns::{FindingCategory, Severity};

fn make_diag(confidence: Option<Confidence>) -> Diag {
    Diag {
        path: "a.py".into(),
        line: 1,
        col: 1,
        severity: Severity::High,
        id: "taint-unsanitised-flow".into(),
        category: FindingCategory::Security,
        path_validated: false,
        guard_kind: None,
        message: None,
        labels: vec![],
        confidence,
        evidence: Some(Evidence::default()),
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

#[test]
fn tag_unconverged_caps_confidence_and_appends_note() {
    let mut diags = vec![make_diag(Some(Confidence::High)), make_diag(None)];
    tag_unconverged_findings(
        &mut diags,
        64,
        64,
        false,
        crate::engine_notes::CapHitReason::Unknown,
    );

    assert_eq!(diags[0].confidence, Some(Confidence::Low));
    assert_eq!(diags[1].confidence, Some(Confidence::Low));
    for d in &diags {
        let ev = d.evidence.as_ref().expect("evidence populated");
        assert!(
            ev.notes
                .iter()
                .any(|n| n.starts_with(SCC_UNCONVERGED_NOTE_PREFIX)),
            "expected scc_unconverged note, got {:?}",
            ev.notes
        );
    }
}

#[test]
fn tag_unconverged_preserves_lower_than_low_confidence() {
    // Nothing is strictly below Low today, but the cap-at-Low logic
    // should still produce Low as the floor when confidence is Low.
    let mut diags = vec![make_diag(Some(Confidence::Low))];
    tag_unconverged_findings(
        &mut diags,
        10,
        64,
        false,
        crate::engine_notes::CapHitReason::Unknown,
    );
    assert_eq!(diags[0].confidence, Some(Confidence::Low));
}

#[test]
fn tag_unconverged_creates_evidence_when_missing() {
    let mut d = make_diag(None);
    d.evidence = None;
    let mut diags = vec![d];
    tag_unconverged_findings(
        &mut diags,
        7,
        64,
        false,
        crate::engine_notes::CapHitReason::Unknown,
    );

    let ev = diags[0].evidence.as_ref().expect("evidence created");
    assert!(
        ev.notes
            .iter()
            .any(|n| n.starts_with(SCC_UNCONVERGED_NOTE_PREFIX))
    );
}

#[test]
fn tag_unconverged_does_not_duplicate_notes_on_rerun() {
    let mut diags = vec![make_diag(None)];
    tag_unconverged_findings(
        &mut diags,
        64,
        64,
        false,
        crate::engine_notes::CapHitReason::Unknown,
    );
    tag_unconverged_findings(
        &mut diags,
        64,
        64,
        false,
        crate::engine_notes::CapHitReason::Unknown,
    );
    let notes = &diags[0].evidence.as_ref().unwrap().notes;
    let count = notes
        .iter()
        .filter(|n| n.starts_with(SCC_UNCONVERGED_NOTE_PREFIX))
        .count();
    assert_eq!(count, 1, "should not duplicate scc_unconverged note");
}

#[test]
fn tag_unconverged_cross_file_variant_uses_tighter_prefix() {
    // Cross-file SCC cap-hit should emit a cross-file note
    // variant while remaining a strict superset of the base
    // prefix so existing consumers still match.
    let mut diags = vec![make_diag(None)];
    tag_unconverged_findings(
        &mut diags,
        64,
        64,
        true,
        crate::engine_notes::CapHitReason::Unknown,
    );

    let ev = diags[0].evidence.as_ref().expect("evidence populated");
    // The cross-file note must also start with the base prefix so
    // callers filtering on `SCC_UNCONVERGED_NOTE_PREFIX` still see it.
    assert!(SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX.starts_with(SCC_UNCONVERGED_NOTE_PREFIX));
    assert!(
        ev.notes
            .iter()
            .any(|n| n.starts_with(SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX)),
        "expected cross-file scc_unconverged note, got {:?}",
        ev.notes
    );
}

#[test]
fn tag_unconverged_non_cross_file_does_not_use_cross_file_prefix() {
    // Sanity check: the non-cross-file variant must not emit the
    // cross-file note. Prevents accidental tag unification.
    let mut diags = vec![make_diag(None)];
    tag_unconverged_findings(
        &mut diags,
        64,
        64,
        false,
        crate::engine_notes::CapHitReason::Unknown,
    );

    let ev = diags[0].evidence.as_ref().expect("evidence populated");
    assert!(
        !ev.notes
            .iter()
            .any(|n| n.starts_with(SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX)),
        "intra-file SCC should not carry cross-file note, got {:?}",
        ev.notes
    );
}

fn key(name: &str) -> crate::symbol::FuncKey {
    crate::symbol::FuncKey::from_parts(
        crate::symbol::Lang::Go,
        "main.go",
        String::new(),
        name,
        Some(1),
        None,
        crate::symbol::FuncKind::Function,
    )
}

/// Two summaries that flip between two values every iteration repeat
/// the state from two iterations back.
#[test]
fn cycle_detector_reports_period_two_flip() {
    let mut d = SccCycleDetector::new();
    let (a, b) = (key("serveHTTP"), key("handleError"));
    // Iteration 1 moves both keys off their pre-loop values.
    assert_eq!(
        d.observe(1, [(a.clone(), 10, 11), (b.clone(), 20, 21)]),
        None
    );
    // Iteration 2 flips both to a second value.
    assert_eq!(d.observe(2, [(a.clone(), 0, 12), (b.clone(), 0, 22)]), None);
    // Iteration 3 flips back: the state after iteration 1 again.
    assert_eq!(
        d.observe(3, [(a.clone(), 0, 11), (b.clone(), 0, 21)]),
        Some(2)
    );
}

/// Returning to the values the summaries had before the loop counts.
#[test]
fn cycle_detector_reports_return_to_initial_state() {
    let mut d = SccCycleDetector::new();
    let a = key("walk");
    assert_eq!(d.observe(1, [(a.clone(), 5, 6)]), None);
    assert_eq!(d.observe(2, [(a.clone(), 0, 5)]), Some(2));
}

/// Monotone growth never revisits a state, and two keys swapping
/// values is a different state, not a repeat.
#[test]
fn cycle_detector_ignores_progress_and_swaps() {
    let mut d = SccCycleDetector::new();
    let (a, b) = (key("a"), key("b"));
    for i in 1..=8u64 {
        assert_eq!(d.observe(i as usize, [(a.clone(), i, i + 1)]), None);
    }
    let mut d = SccCycleDetector::new();
    assert_eq!(d.observe(1, [(a.clone(), 1, 2), (b.clone(), 3, 4)]), None);
    assert_eq!(d.observe(2, [(a.clone(), 0, 4), (b.clone(), 0, 2)]), None);
    assert!(d.knows(&a) && d.knows(&b) && !d.knows(&key("c")));
}

#[test]
fn summary_fingerprint_tells_values_apart() {
    use crate::summary::ssa_summary::SsaFuncSummary;
    let caps: crate::summary::CapsFingerprint = (1, 0, 4, vec![0]);
    let ssa = SsaFuncSummary::default();
    let base = summary_fingerprint(Some(&caps), Some(&ssa));
    assert_eq!(base, summary_fingerprint(Some(&caps), Some(&ssa.clone())));
    assert_ne!(base, summary_fingerprint(None, Some(&ssa)));
    assert_ne!(base, summary_fingerprint(Some(&caps), None));
    let other = SsaFuncSummary {
        source_caps: crate::labels::Cap::ENV_VAR,
        ..SsaFuncSummary::default()
    };
    assert_ne!(base, summary_fingerprint(Some(&caps), Some(&other)));
}
