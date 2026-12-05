//! Health grade for the findings in one completed scan.

use crate::commands::scan::Diag;
use crate::evidence::{Confidence, Verdict};
use crate::patterns::{FindingCategory, Severity};
use crate::server::models::{BacklogStats, FindingSummary, HealthComponent, HealthScore};
use std::path::Path;

// ── Tunables ─────────────────────────────────────────────────────────────────
//
// Calibrated for the current scanner false-positive rate. As Nyx symex
// coverage and rule precision improve, the HIGH ceilings may tighten.

/// Below this file count, we floor the size divisor at 1.0, tiny
/// repos can't claim infinite per-LOC dilution from one finding.
const FILES_FLOOR: f64 = 100.0;

/// Above this file count, no further dilution credit.  A 50MLOC
/// monorepo doesn't get a pass on a HIGH because it's "drowned" in
/// other code.
const FILES_CEILING: f64 = 50_000.0;

/// Quality lints saturate fast.  300 quality lints = max drag.
const QUALITY_DRAG_PER_FINDING: f64 = 0.05;
const QUALITY_DRAG_CAP: f64 = 15.0;

/// Earlier callers supplied an overview alongside the scan. Only `findings` and
/// `repo_files` determine the grade. New callers can use [`score_scan`] directly.
#[derive(Debug, Clone, Copy)]
pub struct HealthInputs<'a> {
    pub summary: &'a FindingSummary,
    pub findings: &'a [Diag],
    pub triage_coverage: f64,
    pub new_since_last: usize,
    pub fixed_since_last: usize,
    pub reintroduced: usize,
    pub repo_files: Option<u64>,
    pub backlog: Option<&'a BacklogStats>,
    pub has_history: bool,
    pub blanket_suppression_rate: Option<f64>,
}

pub fn compute(input: &HealthInputs<'_>) -> HealthScore {
    score_scan(input.findings, input.repo_files, Path::new(""))
}

/// Score the scan's recorded findings, using paths relative to its project root.
pub fn score_scan(findings: &[Diag], repo_files: Option<u64>, root: &Path) -> HealthScore {
    let w = aggregate_findings(findings, root);
    let divisor = size_divisor(repo_files);
    let density = density_to_base_score(w.raw_weight / divisor);
    let after_quality = (density - quality_drag(w.quality_count)).max(0.0);
    let final_score = after_quality.clamp(
        high_total_floor(w.effective_high),
        high_total_ceiling(w.effective_high),
    );

    // Round each subtotal before taking its difference so the displayed steps
    // always add up to the published integer score.
    let mut score = 100;
    let mut components = Vec::new();
    let mut add_step = |label: &str, subtotal: f64, detail: String| {
        let next = subtotal.round() as u8;
        components.push(HealthComponent {
            label: label.into(),
            adjustment: i16::from(next) - i16::from(score),
            score: next,
            weight: 1.0,
            detail,
        });
        score = next;
    };
    let mut detail = if w.raw_high + w.raw_medium + w.raw_low == 0 {
        "No security or reliability findings".to_owned()
    } else {
        format!(
            "{} high, {} medium, {} low · {:.2} weighted points",
            w.raw_high, w.raw_medium, w.raw_low, w.raw_weight
        )
    };
    if divisor > 1.0 && w.raw_weight > 0.0 {
        detail.push_str(&format!(
            " ÷ {divisor:.2} for {} scanned files",
            repo_files.unwrap_or_default()
        ));
    }
    add_step("Finding density", density, detail);
    if w.quality_count > 0 {
        add_step(
            "Quality advisories",
            after_quality,
            format!(
                "{} quality advisor{} · 0.05 points each, up to 15 points",
                w.quality_count,
                if w.quality_count == 1 { "y" } else { "ies" }
            ),
        );
    }
    if final_score.round() != after_quality.round() {
        let bound = if final_score > after_quality {
            "minimum"
        } else {
            "maximum"
        };
        add_step(
            "High-severity limit",
            final_score,
            format!(
                "High severity · {} reported · {} after weighting · {bound} score {final_score:.0}",
                w.raw_high, w.effective_high
            ),
        );
    }
    HealthScore {
        score,
        grade: grade_for(score).into(),
        components,
    }
}

#[derive(Default)]
struct WeightedAggregate {
    raw_weight: f64,
    quality_count: usize,
    effective_high: usize,
    raw_high: usize,
    raw_medium: usize,
    raw_low: usize,
}

fn aggregate_findings(findings: &[Diag], root: &Path) -> WeightedAggregate {
    let mut agg = WeightedAggregate::default();
    // All credibility factors have at most four decimal places in combination.
    // Accumulate exact units so reordering findings cannot move a grade boundary.
    const SCALE: f64 = 20_000.0;
    let mut high_units = 0.0;
    let mut weight_units = 0.0;
    for f in findings {
        if f.category == FindingCategory::Quality
            || f.id.contains(".quality.")
            || f.id.starts_with("quality.")
        {
            agg.quality_count += 1;
            continue;
        }
        let credibility =
            (confidence_factor(f.confidence) * verdict_factor(f) * context_factor(f, root))
                .min(1.2);
        let units = (credibility * SCALE).round();
        weight_units += severity_base(f.severity) * units;
        match f.severity {
            Severity::High => {
                agg.raw_high += 1;
                high_units += units;
            }
            Severity::Medium => agg.raw_medium += 1,
            Severity::Low => agg.raw_low += 1,
        }
    }
    agg.raw_weight = weight_units / SCALE;
    agg.effective_high = (high_units / SCALE).round() as usize;
    agg
}

fn severity_base(s: Severity) -> f64 {
    match s {
        Severity::High => 10.0,
        Severity::Medium => 3.0,
        Severity::Low => 0.5,
    }
}

fn confidence_factor(c: Option<Confidence>) -> f64 {
    match c {
        Some(Confidence::High) => 1.0,
        Some(Confidence::Medium) => 0.6,
        Some(Confidence::Low) => 0.3,
        None => 0.5,
    }
}

/// `verdict_factor` is the heart of the FP protection.  An AST-only
/// finding (no taint flow → no symex even attempted) gets the
/// `NotAttempted` baseline of 1.0.  A taint finding that symex
/// confirmed gets 1.2 (a credibility boost).  A taint finding that
/// symex proved infeasible gets 0.1 (near-suppress).
fn verdict_factor(f: &Diag) -> f64 {
    let Some(ev) = f.evidence.as_ref() else {
        return 1.0;
    };
    let Some(sv) = ev.symbolic.as_ref() else {
        return 1.0;
    };
    match sv.verdict {
        Verdict::Confirmed => 1.2,
        Verdict::NotAttempted => 1.0,
        Verdict::Inconclusive => 0.7,
        Verdict::Infeasible => 0.1,
    }
}

/// Cross-file flow → 1.15.  Intra-file taint flow → 1.0.  AST-only
/// (no flow_steps) → 0.75.  Test path → 0.3 regardless of the others
/// (returns the *minimum* factor so test paths always win over
/// cross-file boosts).
fn context_factor(f: &Diag, root: &Path) -> f64 {
    let path = Path::new(&f.path);
    let relative = path.strip_prefix(root).unwrap_or(path);
    if is_test_path(&relative.to_string_lossy()) {
        return 0.3;
    }
    let Some(ev) = f.evidence.as_ref() else {
        return 0.75; // No evidence at all, pattern match
    };
    if ev.flow_steps.is_empty() {
        return 0.75;
    }
    if ev.flow_steps.iter().any(|s| s.is_cross_file) || ev.uses_summary {
        return 1.15;
    }
    1.0
}

fn is_test_path(path: &str) -> bool {
    let p = path.replace('\\', "/").to_ascii_lowercase();
    p.split('/').any(|part| matches!(part, "test" | "tests" | "spec" | "__tests__" | "testdata"))
        // Filename suffix conventions.
        || p.ends_with("_test.go")
        || p.ends_with("_spec.rb")
        || p.ends_with(".test.ts")
        || p.ends_with(".test.js")
        || p.ends_with(".spec.ts")
        || p.ends_with(".spec.js")
        || file_basename(&p)
            .map(|b| b.starts_with("test_") && b.ends_with(".py"))
            .unwrap_or(false)
}

fn file_basename(path: &str) -> Option<&str> {
    path.rsplit('/').next()
}

// ── Density math ─────────────────────────────────────────────────────────────

fn size_divisor(repo_files: Option<u64>) -> f64 {
    let f = match repo_files {
        Some(n) => (n as f64).clamp(FILES_FLOOR, FILES_CEILING),
        None => FILES_FLOOR,
    };
    (f / FILES_FLOOR).sqrt()
}

fn density_to_base_score(density_weight: f64) -> f64 {
    if density_weight <= 0.0 {
        return 100.0;
    }
    let raw = 100.0 - 22.0 * (1.0 + density_weight / 4.0).log10();
    raw.clamp(0.0, 100.0)
}

fn quality_drag(quality_count: usize) -> f64 {
    (quality_count as f64 * QUALITY_DRAG_PER_FINDING).min(QUALITY_DRAG_CAP)
}

// ── HIGH guardrails, calibrated for v0.5.0 FP rate ──────────────────────────

/// Final-score ceiling keyed on *effective* HIGH count (credibility-
/// weighted, not raw).  See module docstring for the rationale.
fn high_total_ceiling(effective_high: usize) -> f64 {
    match effective_high {
        0 => 100.0,
        1 => 85.0,     // 1 credible HIGH → max B
        2 => 78.0,     // 2 → max C+
        3..=5 => 68.0, // 3-5 → max D+
        6..=10 => 58.0,
        _ => 45.0,
    }
}

/// Final-score floor keyed on *effective* HIGH count.  Zero HIGH never
/// grades below C.  This is the structural promise that the score
/// isn't an automated F-machine.
fn high_total_floor(effective_high: usize) -> f64 {
    if effective_high == 0 { 70.0 } else { 0.0 }
}

fn grade_for(score: u8) -> &'static str {
    match score {
        90..=100 => "A",
        80..=89 => "B",
        70..=79 => "C",
        60..=69 => "D",
        _ => "F",
    }
}

// ── Tests ────────────────────────────────────────────────────────────────────

#[cfg(test)]
mod tests {
    use super::*;
    use crate::patterns::{FindingCategory, Severity};

    fn diag(severity: Severity, id: &str, conf: Option<Confidence>) -> Diag {
        Diag {
            path: "src/lib.rs".into(),
            line: 1,
            col: 1,
            severity,
            id: id.into(),
            category: FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: Vec::new(),
            confidence: conf,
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

    fn diag_in(path: &str, severity: Severity, conf: Option<Confidence>) -> Diag {
        let mut d = diag(severity, "rs.taint.x", conf);
        d.path = path.into();
        d
    }

    fn summary_of(findings: &[Diag]) -> FindingSummary {
        let mut s = FindingSummary {
            total: findings.len(),
            ..Default::default()
        };
        for d in findings {
            *s.by_severity
                .entry(d.severity.as_db_str().to_string())
                .or_insert(0) += 1;
        }
        s
    }

    fn first_scan<'a>(
        summary: &'a FindingSummary,
        findings: &'a [Diag],
        triage: f64,
        files: u64,
    ) -> HealthInputs<'a> {
        HealthInputs {
            summary,
            findings,
            triage_coverage: triage,
            new_since_last: 0,
            fixed_since_last: 0,
            reintroduced: 0,
            repo_files: Some(files),
            backlog: None,
            has_history: false,
            blanket_suppression_rate: None,
        }
    }

    // ── Foundational behaviour ───────────────────────────────────────

    #[test]
    fn clean_repo_first_scan_grades_a() {
        let findings: Vec<Diag> = vec![];
        let s = summary_of(&findings);
        let h = compute(&first_scan(&s, &findings, 0.0, 100));
        assert_eq!(h.grade, "A");
        assert!(h.score >= 95, "clean first-scan ≥95, got {}", h.score);
    }

    #[test]
    fn no_high_repo_never_grades_below_c() {
        // 0 HIGH, lots of mediums + quality.
        let mut findings: Vec<Diag> = (0..200)
            .map(|_| diag(Severity::Medium, "rs.taint.foo", Some(Confidence::High)))
            .collect();
        findings.extend(
            (0..2000).map(|_| diag(Severity::Low, "rs.quality.unwrap", Some(Confidence::High))),
        );
        let s = summary_of(&findings);
        let h = compute(&first_scan(&s, &findings, 0.0, 200));
        assert!(h.score >= 70, "0 HIGH must grade ≥C (70), got {}", h.score);
    }

    #[test]
    fn quality_lints_alone_grade_at_least_b() {
        // 1000 quality lints, no security findings.  Drag caps at 15
        // so base ~100−15=85.  Should grade at worst B-.
        let findings: Vec<Diag> = (0..1000)
            .map(|_| diag(Severity::Low, "rs.quality.unwrap", Some(Confidence::High)))
            .collect();
        let s = summary_of(&findings);
        let h = compute(&first_scan(&s, &findings, 0.0, 100));
        assert!(h.score >= 80, "1000 quality lints → ≥B, got {}", h.score);
    }

    #[test]
    fn one_high_caps_at_b() {
        let findings = vec![diag(Severity::High, "rs.taint.x", Some(Confidence::High))];
        let s = summary_of(&findings);
        let h = compute(&first_scan(&s, &findings, 0.0, 100));
        assert!(h.score <= 89, "1 HIGH must not grade A, got {}", h.score);
        assert_ne!(h.grade, "A");
    }

    #[test]
    fn many_confirmed_high_grades_f() {
        // 8 HIGHs all symex-Confirmed → effective_high ≈ 9.6 → F band.
        let findings: Vec<Diag> = (0..8)
            .map(|_| {
                let mut d = diag(Severity::High, "rs.taint.x", Some(Confidence::High));
                let ev = crate::evidence::Evidence {
                    symbolic: Some(crate::evidence::SymbolicVerdict {
                        verdict: crate::evidence::Verdict::Confirmed,
                        constraints_checked: 0,
                        paths_explored: 0,
                        witness: None,
                        interproc_call_chains: Vec::new(),
                        cutoff_notes: Vec::new(),
                    }),
                    ..Default::default()
                };
                d.evidence = Some(ev);
                d
            })
            .collect();
        let s = summary_of(&findings);
        let h = compute(&first_scan(&s, &findings, 0.0, 1000));
        assert_eq!(h.grade, "F");
    }

    #[test]
    fn low_credibility_high_does_not_count_as_full() {
        // 5 raw HIGHs, all Low confidence, all NotAttempted (no
        // evidence).  Each has credibility ≈ 0.3 × 1.0 × 0.75 = 0.225.
        // Sum = 1.125 → effective_high = 1.  Ceiling 85.
        let findings: Vec<Diag> = (0..5)
            .map(|_| {
                let mut d = diag(Severity::High, "rs.taint.x", Some(Confidence::Low));
                // Force AST-only: no evidence at all.
                d.evidence = None;
                d
            })
            .collect();
        let s = summary_of(&findings);
        let h = compute(&first_scan(&s, &findings, 0.0, 100));
        // The score reflects credibility, should NOT crater to F.
        assert!(
            h.score >= 60,
            "low-credibility HIGHs shouldn't crater to F, got {}",
            h.score
        );
    }

    #[test]
    fn test_path_findings_are_discounted() {
        let in_test = vec![diag_in(
            "src/feature/__tests__/handler.test.ts",
            Severity::High,
            Some(Confidence::High),
        )];
        let in_prod = vec![diag_in(
            "src/feature/handler.ts",
            Severity::High,
            Some(Confidence::High),
        )];
        let st = summary_of(&in_test);
        let sp = summary_of(&in_prod);

        let h_test = compute(&first_scan(&st, &in_test, 0.0, 50));
        let h_prod = compute(&first_scan(&sp, &in_prod, 0.0, 50));
        assert!(
            h_test.score > h_prod.score,
            "test-path HIGH ({}) should grade better than prod HIGH ({})",
            h_test.score,
            h_prod.score
        );
    }

    #[test]
    fn density_dampens_for_large_repos_but_caps() {
        let findings: Vec<Diag> = (0..3)
            .map(|_| diag(Severity::Medium, "rs.taint.x", Some(Confidence::High)))
            .collect();
        let s = summary_of(&findings);
        let small = compute(&first_scan(&s, &findings, 0.0, 100));
        let mid = compute(&first_scan(&s, &findings, 0.0, 5000));
        let big = compute(&first_scan(&s, &findings, 0.0, 50_000));
        let huge = compute(&first_scan(&s, &findings, 0.0, 500_000));
        assert!(
            small.score <= mid.score,
            "small {} mid {}",
            small.score,
            mid.score
        );
        assert!(
            mid.score <= big.score,
            "mid {} big {}",
            mid.score,
            big.score
        );
        assert!(
            (big.score as i32 - huge.score as i32).abs() <= 1,
            "size cap broken: big {} huge {}",
            big.score,
            huge.score
        );
    }

    #[test]
    fn displayed_steps_reconcile_to_the_grade() {
        let high = diag(Severity::High, "rs.security.x", Some(Confidence::High));
        let quality = Diag {
            category: FindingCategory::Quality,
            ..diag(Severity::High, "advisory", None)
        };
        let mut findings = vec![high; 3];
        findings.extend(vec![quality; 40]);
        let result = score_scan(&findings, None, Path::new(""));
        assert_eq!(result.score, 78);
        assert_eq!(result.components.len(), 3);
        let mut subtotal = 100;
        for step in &result.components {
            subtotal += step.adjustment;
            assert_eq!(subtotal, i16::from(step.score));
        }
        assert_eq!(subtotal, i16::from(result.score));
        assert_eq!(result.components[1].adjustment, -2);
        assert_eq!(result.components[2].label, "High-severity limit");
    }

    #[test]
    fn paths_are_scored_relative_to_the_scan_root() {
        let grade = |path| {
            score_scan(
                &[diag_in(path, Severity::High, Some(Confidence::High))],
                None,
                Path::new("/tmp/tests/project"),
            )
            .score
        };
        assert_eq!(grade("/tmp/tests/project/src/app.rs"), grade("src/app.rs"));
        assert!(grade("tests/app.rs") > grade("src/app.rs"));
        assert_eq!(grade(r"tests\app.rs"), grade("tests/app.rs"));
    }

    #[test]
    fn grade_thresholds() {
        assert_eq!(grade_for(100), "A");
        assert_eq!(grade_for(90), "A");
        assert_eq!(grade_for(89), "B");
        assert_eq!(grade_for(80), "B");
        assert_eq!(grade_for(79), "C");
        assert_eq!(grade_for(70), "C");
        assert_eq!(grade_for(69), "D");
        assert_eq!(grade_for(60), "D");
        assert_eq!(grade_for(59), "F");
        assert_eq!(grade_for(0), "F");
    }
}
