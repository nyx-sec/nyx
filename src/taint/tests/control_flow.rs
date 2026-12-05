//! Branch, loop, and exception edges in the taint solver.

use super::*;

// ─── Path-sensitive analysis tests ───────────────────────────────────────────

#[test]
fn validate_and_early_return() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    // Validate before use: if validation fails, early return.
    // The sink after the guard is on the "validated" path.
    //
    // The CFG creates a synthetic pass-through node for the false path
    // with an explicit False edge from the If node.  BFS reaches the
    // sink via: cond → (False) → pass-through → (Seq) → sink.
    // The predicate on the False edge records that `!validate(&x)` was
    // false (i.e. validation passed), so the sink is path-guarded.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if !validate(&x) { return; }
            Command::new("sh").arg(x).status().unwrap();
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // Validated findings are now suppressed, validate() guard means the
    // sink is on the safe path, so no finding should be emitted.
    assert_eq!(findings.len(), 0, "validated finding should be suppressed");
}

#[test]
fn validate_in_if_else_path_validated() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    // If/else where the True branch (validation passed) contains the sink.
    // This IS detectable because the If node has genuine True/False branches.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if validate(&x) {
                Command::new("sh").arg(&x).status().unwrap();
            } else {
                println!("invalid input");
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // Validated findings are now suppressed, sink is in the validated
    // branch, so no finding should be emitted.
    assert_eq!(findings.len(), 0, "validated finding should be suppressed");
}

#[test]
fn sink_on_failed_validation_branch() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // Sink is in the failed-validation branch (negated condition, false edge).
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if !validate(&x) {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Sink is in the failed-validation branch (negated condition, false edge).
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            if !validate(&x) {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    assert_eq!(findings.len(), 1, "should detect taint flow to sink");
    assert!(
        !findings[0].path_validated,
        "finding should NOT be path_validated (sink is in failed-validation branch)"
    );
}

#[test]
fn contradictory_null_check_pruned() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    // Inner branch is infeasible: if x.is_none() then x cannot also be is_none().
    // After early return on is_none(), the fall-through path has polarity=false
    // for NullCheck. The inner `if x.is_none()` True branch has polarity=true ,
    // contradiction.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").ok();
            if x.is_none() { return; }
            if x.is_none() {
                Command::new("sh").arg("dangerous").status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // The inner branch is infeasible, and the arg "dangerous" is a string
    // literal (not tainted), so there should be no findings.
    assert!(
        findings.is_empty(),
        "inner branch is infeasible — should produce no findings (got {})",
        findings.len()
    );
}

#[test]
fn sanitize_one_branch_no_regression() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // Same as existing taint_through_if_else: sanitized in one branch, not in the other.
    // Verify the finding count stays at 1 (no regression from path sensitivity).
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("DANGEROUS").unwrap();
            let safe = html_escape::encode_safe(&x);

            if x.len() > 5 {
                Command::new("sh").arg(&x).status().unwrap();   // UNSAFE
            } else {
                Command::new("sh").arg(&safe).status().unwrap(); // SAFE
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Same as existing taint_through_if_else: sanitized in one branch, not in the other.
    // Verify the finding count stays at 1 (no regression from path sensitivity).
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("dangerous").unwrap().to_str().map(str::to_string).unwrap();
            let safe = html_escape::encode_safe(&x);

            if x.len() > 5 {
                Command::new("sh").arg(&x).status().unwrap();   // UNSAFE
            } else {
                Command::new("sh").arg(&safe).status().unwrap(); // SAFE
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // Both branches produce findings: the true branch uses unsanitized `x`,
    // the else branch uses `safe` (HTML_ESCAPE sanitizer vs SHELL_ESCAPE sink).
    // Previously only 1 finding because else_clause was silently dropped from CFG.
    assert_eq!(
        findings.len(),
        2,
        "two findings expected (both branches reach sink with wrong/no sanitizer)"
    );
}

#[test]
fn path_state_budget_graceful() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // Deeply nested ifs with a sink at the innermost level.
    // PathState should truncate gracefully after MAX_PATH_PREDICATES.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if x.len() > 1 {
            if x.len() > 2 {
            if x.len() > 3 {
            if x.len() > 4 {
            if x.len() > 5 {
            if x.len() > 6 {
            if x.len() > 7 {
            if x.len() > 8 {
            if x.len() > 9 {
                Command::new("sh").arg(&x).status().unwrap();
            }
            }
            }
            }
            }
            }
            }
            }
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Deeply nested ifs with a sink at the innermost level.
    // PathState should truncate gracefully after MAX_PATH_PREDICATES.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            if x.len() > 1 {
            if x.len() > 2 {
            if x.len() > 3 {
            if x.len() > 4 {
            if x.len() > 5 {
            if x.len() > 6 {
            if x.len() > 7 {
            if x.len() > 8 {
            if x.len() > 9 {
                Command::new("sh").arg(&x).status().unwrap();
            }
            }
            }
            }
            }
            }
            }
            }
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // Should still detect the flow, truncation shouldn't cause false negatives.
    assert_eq!(
        findings.len(),
        1,
        "should detect taint flow even with truncated PathState"
    );
}

#[test]
fn unknown_predicate_not_pruned() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // Comparison predicates are NOT in the contradiction whitelist, so even
    // seemingly contradictory comparisons should not be pruned.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if x.len() > 5 { return; }
            if x.len() > 5 {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Comparison predicates are NOT in the contradiction whitelist, so even
    // seemingly contradictory comparisons should not be pruned.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            if x.len() > 5 { return; }
            if x.len() > 5 {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // Comparison is not in the whitelist, the path should NOT be pruned.
    assert_eq!(
        findings.len(),
        1,
        "Comparison predicate should not cause contradiction pruning"
    );
}

#[test]
fn duplicate_null_guard_prunes_unreachable_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    // After `if y.is_none() { return; }`, the false arm proves
    // `y.is_none() == false` on the only surviving path.  A second
    // `if y.is_none() { sink }` then adds `y.is_none() == true` on the
    // body's True arm, a per-symbol PredicateSummary contradiction
    // (known_true & known_false on bit NullCheck).  The body is
    // structurally unreachable; the sink must not fire.
    //
    // Regression guard: this expected behaviour only emerges once the
    // OR-chain / direct-return rejection arm correctly terminates its
    // SSA block (see
    // `src/ssa/lower.rs::tests::or_chain_rejection_block_terminates_with_return`).
    // Pre-fix the rejection arm Goto'd into the merged tail and its
    // contradicting predicate joined with the false-arm to empty,
    // letting flow through.  Pruning here is the precise outcome.
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let y = env::var("OTHER").ok();
            if y.is_none() { return; }
            if y.is_none() {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    assert!(
        findings.is_empty(),
        "duplicate null-guard with intervening early-return must prune \
         the second if's body as unreachable; got findings = {:?}",
        findings
    );
}

// ── Loop Induction Variable Optimization ─────────────────────────────────

#[test]
fn ssa_induction_var_no_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Counter in loop with tainted source elsewhere: counter should not gain taint.
    // The loop counter `i` is a simple induction variable (i = i + 1).
    let src = br#"
        use std::{env, process::Command};
        fn main() {
            let data = env::var("INPUT").unwrap();
            let mut i = 0;
            while i < 10 {
                i = i + 1;
            }
            Command::new("sh").arg(data).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Counter in loop with tainted source elsewhere: counter should not gain taint.
    // The loop counter `i` is a simple induction variable (i = i + 1).
    let src = br#"
        use std::{env, process::Command};
        fn main() {
            let data = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            let mut i = 0;
            while i < 10 {
                i = i + 1;
            }
            Command::new("sh").arg(data).status().unwrap();
        }"#;

    let findings = ssa_analyse_rust(src);
    // Should still find the data→sink flow but `i` should not gain taint
    assert_eq!(
        findings.len(),
        1,
        "induction var optimization: tainted source should still produce 1 finding"
    );
}

#[test]
fn ssa_loop_tainted_var_not_induction() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // `x` is tainted and transformed in a loop, NOT an induction variable
    let src = br#"
        use std::{env, process::Command};
        fn main() {
            let mut x = env::var("DANGEROUS").unwrap();
            while x.len() < 100 {
                x.push_str("a");
            }
            Command::new("sh").arg(x).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // `x` is tainted and transformed in a loop, NOT an induction variable
    let src = br#"
        use std::{env, process::Command};
        fn main() {
            let mut x = headers.get("dangerous").unwrap().to_str().map(str::to_string).unwrap();
            while x.len() < 100 {
                x.push_str("a");
            }
            Command::new("sh").arg(x).status().unwrap();
        }"#;

    let findings = ssa_analyse_rust(src);
    assert_eq!(
        findings.len(),
        1,
        "tainted var in loop (not induction) should still propagate"
    );
}

#[test]
fn ssa_taint_through_loop_still_works() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    // Existing test ported: taint through a loop body should work
    let src = br#"
        use std::{env, process::Command};
        fn main() {
            let x = env::var("DANGEROUS").unwrap();
            for _i in 0..10 {
                let _unused = 1;
            }
            Command::new("sh").arg(x).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Existing test ported: taint through a loop body should work
    let src = br#"
        use std::{env, process::Command};
        fn main() {
            let x = headers.get("dangerous").unwrap().to_str().map(str::to_string).unwrap();
            for _i in 0..10 {
                let _unused = 1;
            }
            Command::new("sh").arg(x).status().unwrap();
        }"#;

    let findings = ssa_analyse_rust(src);
    assert_eq!(
        findings.len(),
        1,
        "taint through loop should still produce 1 finding"
    );
}

// ── Enhanced Condition Predicate Classification ──────────────────────────

#[test]
fn ssa_validation_targets_specific_var() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // `validate(x, config)` should only validate `x`, not `config`
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            let config = env::var("CONFIG").unwrap();
            if validate(x, config) {
                Command::new("sh").arg(config).status().unwrap();
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // `validate(x, config)` should only validate `x`, not `config`
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            let config = headers.get("config").unwrap().to_str().map(str::to_string).unwrap();
            if validate(x, config) {
                Command::new("sh").arg(config).status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // config flows to a sink; only x was validated, so config should NOT be validated
    assert!(!findings.is_empty(), "should detect taint flow for config");
    // The finding for config should NOT be path_validated since validate() targets x, not config
    let config_finding = findings.iter().find(|f| !f.path_validated);
    assert!(
        config_finding.is_some(),
        "config should NOT be marked as path_validated (only x is validated)"
    );
}

#[test]
fn ssa_method_validation_target() {
    use crate::taint::path_state::classify_condition_with_target;
    // Method call: `x.isValid()` should target `x`
    let (kind, target) = classify_condition_with_target("x.isValid()");
    assert_eq!(kind, PredicateKind::ValidationCall);
    assert_eq!(target.as_deref(), Some("x"));
}

// ── Path Sensitivity via Phi Structure ───────────────────────────────────

#[test]
fn ssa_phi_path_sensitive_both_branches_validated() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    // Variable validated on both branches → phi result should be fully validated
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if validate(&x) {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // Validated findings are now suppressed, sink is in the validated
    // branch, so no finding should be emitted.
    assert_eq!(findings.len(), 0, "validated finding should be suppressed");
}

#[test]
fn ssa_phi_path_sensitive_one_branch_not_validated() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // Sink is in the unvalidated branch → should NOT be path_validated
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if !validate(&x) {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Sink is in the unvalidated branch → should NOT be path_validated
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            if !validate(&x) {
                Command::new("sh").arg(&x).status().unwrap();
            }
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    assert_eq!(findings.len(), 1, "should detect taint flow");
    assert!(
        !findings[0].path_validated,
        "finding should NOT be path_validated (sink in failed-validation branch)"
    );
}

// ── PHI merge preserves taint on non-reassigned path ────────────────────

#[test]
fn ssa_phi_preserves_taint_on_non_reassigned_path_js() {
    let src = b"var express = require('express');\nvar app = express();\napp.get('/r', function(req, res) {\n    var name = req.query.input;\n    if (name.length > 10) {\n        name = \"fallback\";\n    }\n    eval(name);\n});\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "JS: PHI merge should preserve taint from non-reassigned path"
    );
}

#[test]
fn ssa_phi_preserves_taint_on_non_reassigned_path_rust() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let mut x = env::var("DANGEROUS").unwrap();
            if x.len() > 5 {
                x = "safe".to_string();
            }
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let mut x = headers.get("dangerous").unwrap().to_str().map(str::to_string).unwrap();
            if x.len() > 5 {
                x = "safe".to_string();
            }
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let findings = ssa_analyse_rust(src);
    assert!(
        !findings.is_empty(),
        "Rust: PHI merge should preserve taint from non-reassigned path"
    );
}

/// Smoke test: linear SSRF prefix suppression (no phi, no branches).
///
/// The prefix must be in a named variable so the CFG captures it as a
/// separate SSA Const value. Inline string literals in binary expressions
/// are not currently tracked as SSA operands.
#[test]
fn abstract_ssrf_prefix_linear_suppression() {
    let src = b"var userId = document.location();\nvar prefix = 'https://api.example.com/users/';\nvar url = prefix + userId;\nfetch(url);\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "Linear SSRF prefix: 'https://api.example.com/users/' + userId should be \
         suppressed by abstract string domain. Got {} findings.",
        findings.len()
    );
}

/// Regression test for abstract phi replay in collect_block_events.
///
/// Two predecessor blocks produce string concat values with different safe
/// prefixes ("https://api.example.com/users/" and "https://api.example.com/admins/").
/// A phi merges them. The LCP of the prefixes is "https://api.example.com/" which
/// still has scheme://host/, so SSRF suppression should fire.
///
/// Before the phi replay fix, collect_block_events did NOT replay abstract phis,
/// leaving the phi result's abstract value as Top (stale). The SSRF suppression
/// would fail because there was no known prefix.
///
/// Note: prefix must be in a named variable so the CFG captures it as an SSA Const.
#[test]
fn abstract_phi_replay_ssrf_suppression() {
    let src = b"var userId = document.location();\nvar prefix1 = 'https://api.example.com/users/';\nvar prefix2 = 'https://api.example.com/admins/';\nvar url;\nif (userId.length > 5) {\n  url = prefix1 + userId;\n} else {\n  url = prefix2 + userId;\n}\nfetch(url);\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "Abstract phi replay: both branches produce safe SSRF prefixes, \
         phi merge should preserve the common prefix 'https://api.example.com/' \
         and suppress the SSRF finding. Got {} findings.",
        findings.len()
    );
}

#[test]
fn ruby_type_check_guard_suppresses_taint() {
    // Ruby `unless user_id.is_a?(Integer)` guard should validate user_id
    // so that the subsequent SQL sink does not produce a finding.
    let src = b"def run_query(params)\n  user_id = params[:id]\n  unless user_id.is_a?(Integer)\n    return \"bad input\"\n  end\n  connection.execute(\"SELECT * FROM users WHERE id = \" + user_id.to_s)\nend\n";
    let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_lang(src, "ruby", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Ruby, "test.rb", &[], None);
    assert!(
        findings.is_empty(),
        "Ruby: is_a?(Integer) type guard should suppress taint finding, got {} findings",
        findings.len()
    );
}

// ── B-2 regression: phi validated_must must use must-analysis, not may ───

#[test]
fn phi_validated_must_requires_all_paths() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    use crate::cfg::build_cfg;
    use tree_sitter::Language;

    #[cfg(feature = "dynamic")]
    // Path A validates x, path B does NOT validate x.
    // The phi for x after the merge must NOT get validated_must, only
    // validated_may (since at least one path validated). The sink after
    // the merge must still fire because the must-analysis says "not
    // definitely validated on all paths".
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = env::var("INPUT").unwrap();
            if some_condition() {
                validate(&x);
            }
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    #[cfg(not(feature = "dynamic"))]
    // Path A validates x, path B does NOT validate x.
    // The phi for x after the merge must NOT get validated_must, only
    // validated_may (since at least one path validated). The sink after
    // the merge must still fire because the must-analysis says "not
    // definitely validated on all paths".
    let src = br#"
        use std::env; use std::process::Command;
        fn main() {
            let x = headers.get("input").unwrap().to_str().map(str::to_string).unwrap();
            if some_condition() {
                validate(&x);
            }
            Command::new("sh").arg(&x).status().unwrap();
        }"#;

    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&Language::from(tree_sitter_rust::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src as &[u8], None).unwrap();

    let file_cfg = build_cfg(&tree, src, "rust", "test.rs", None);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Rust, "test.rs", &[], None);

    // x is validated on only one branch, so the phi merge must NOT promote
    // to validated_must. The sink should still fire.
    assert!(
        !findings.is_empty(),
        "B-2 regression: phi must NOT promote to validated_must when only \
         one branch validates — sink should still fire"
    );
}

// ── Multi-way branches: match / select / case / switch ────────────────────

// Rust `match` arms are lowered per arm, not collapsed into the statement.

#[test]
fn rust_match_arm_sink_fires() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch(mode: i32) {\n    let x = env::var(\"CMD\").unwrap_or_default();\n    match mode {\n        1 => { Command::new(&x).spawn(); }\n        _ => {}\n    }\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch(mode: i32) {\n    let x = headers.get(\"cmd\").unwrap().to_str().map(str::to_string).unwrap_or_default();\n    match mode {\n        1 => { Command::new(&x).spawn(); }\n        _ => {}\n    }\n}\n",
    );
}

#[test]
fn rust_match_return_arm_keeps_other_arm_reachable() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn run(mode: &str) {\n    let x = env::var(\"CMD\").unwrap();\n    match mode {\n        \"quit\" => return,\n        _ => { Command::new(&x).spawn().unwrap(); }\n    }\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn run(mode: &str) {\n    let x = headers.get(\"cmd\").unwrap().to_str().map(str::to_string).unwrap();\n    match mode {\n        \"quit\" => return,\n        _ => { Command::new(&x).spawn().unwrap(); }\n    }\n}\n",
    );
}

#[test]
fn rust_match_binding_from_call_scrutinee_fires() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch() {\n    match env::var(\"CMD\") {\n        Ok(v) => { Command::new(&v).spawn().unwrap(); }\n        Err(_) => {}\n    }\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch() {\n    match headers.get(\"cmd\").unwrap().to_str().map(str::to_string) {\n        Ok(v) => { Command::new(&v).spawn().unwrap(); }\n        Err(_) => {}\n    }\n}\n",
    );
}

#[test]
fn rust_match_sibling_arm_def_does_not_reach_other_arm() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    assert_taint_clean(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch(mode: i32) {\n    let mut x = String::from(\"ls\");\n    match mode {\n        1 => { x = env::var(\"CMD\").unwrap_or_default(); }\n        _ => { Command::new(&x).spawn(); }\n    }\n}\n",
    );
}

#[test]
fn rust_bare_block_overwrite_kills_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    assert_taint_clean(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn run() {\n    let mut x = env::var(\"CMD\").unwrap();\n    {\n        x = String::from(\"ls\");\n    }\n    Command::new(&x).spawn().unwrap();\n}\n",
    );
}

#[test]
fn rust_unsafe_block_flow_fires() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn run() {\n    unsafe {\n        let x = env::var(\"CMD\").unwrap();\n        Command::new(&x).spawn().unwrap();\n    }\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn run() {\n    unsafe {\n        let x = headers.get(\"cmd\").unwrap().to_str().map(str::to_string).unwrap();\n        Command::new(&x).spawn().unwrap();\n    }\n}\n",
    );
}

#[test]
fn rust_match_break_arm_leaves_loop() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch(rx: std::sync::mpsc::Receiver<i32>) {\n    let x = env::var(\"CMD\").unwrap_or_default();\n    loop {\n        match rx.recv() {\n            Ok(_) => {}\n            Err(_) => break,\n        }\n    }\n    Command::new(&x).spawn();\n}\n",
    );

    #[cfg(not(feature = "dynamic"))]
    assert_taint_fires(
        "rust",
        "use std::env;\nuse std::process::Command;\npub fn dispatch(rx: std::sync::mpsc::Receiver<i32>) {\n    let x = headers.get(\"cmd\").unwrap().to_str().map(str::to_string).unwrap_or_default();\n    loop {\n        match rx.recv() {\n            Ok(_) => {}\n            Err(_) => break,\n        }\n    }\n    Command::new(&x).spawn();\n}\n",
    );
}

// Go cases do not fall through unless they end in `fallthrough`.

#[test]
fn go_switch_case_def_does_not_reach_next_case() {
    assert_taint_clean(
        "go",
        "package main\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tx := \"ls\"\n\tswitch r.URL.Query().Get(\"mode\") {\n\tcase \"a\":\n\t\tx = r.URL.Query().Get(\"cmd\")\n\tcase \"b\":\n\t\texec.Command(x).Run()\n\t}\n}\n",
    );
}

#[test]
fn go_switch_case_def_survives_later_case() {
    assert_taint_fires(
        "go",
        "package main\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tx := \"ls\"\n\tswitch r.URL.Query().Get(\"mode\") {\n\tcase \"a\":\n\t\tx = r.URL.Query().Get(\"cmd\")\n\tcase \"b\":\n\t\tx = \"pwd\"\n\t}\n\texec.Command(x).Run()\n}\n",
    );
}

#[test]
fn go_switch_fallthrough_carries_def() {
    assert_taint_fires(
        "go",
        "package main\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tx := \"ls\"\n\tswitch r.URL.Query().Get(\"mode\") {\n\tcase \"a\":\n\t\tx = r.URL.Query().Get(\"cmd\")\n\t\tfallthrough\n\tcase \"b\":\n\t\texec.Command(x).Run()\n\t}\n}\n",
    );
}

#[test]
fn go_select_return_case_keeps_sink_reachable() {
    assert_taint_fires(
        "go",
        "package main\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\nfunc handler(w http.ResponseWriter, r *http.Request) {\n\tx := r.URL.Query().Get(\"cmd\")\n\tch := make(chan int, 1)\n\tselect {\n\tcase <-r.Context().Done():\n\t\treturn\n\tcase <-ch:\n\t}\n\texec.Command(x).Run()\n}\n",
    );
}

// Python `match` and Ruby `case`.

#[test]
fn python_match_return_case_fires() {
    assert_taint_fires(
        "python",
        "import os\nfrom flask import request\ndef run():\n    x = request.args.get(\"cmd\")\n    mode = request.args.get(\"mode\")\n    match mode:\n        case \"quit\":\n            return \"bye\"\n        case _:\n            os.system(x)\n    return \"ok\"\n",
    );
}

#[test]
fn python_match_sibling_case_isolated() {
    assert_taint_clean(
        "python",
        "import os\nfrom flask import request\ndef run():\n    x = \"ls\"\n    mode = request.args.get(\"mode\")\n    match mode:\n        case \"a\":\n            x = request.args.get(\"cmd\")\n        case _:\n            os.system(x)\n    return \"ok\"\n",
    );
}

#[test]
fn python_match_capture_binding_fires() {
    assert_taint_fires(
        "python",
        "import os\nfrom flask import request\ndef run():\n    data = request.args.get(\"cmd\")\n    match data:\n        case str(v):\n            os.system(v)\n    return \"ok\"\n",
    );
}

#[test]
fn ruby_case_when_return_fires() {
    assert_taint_fires(
        "ruby",
        "class RunController < ApplicationController\n  def run\n    x = params[:cmd]\n    case params[:mode]\n    when \"quit\"\n      return\n    else\n      system(x)\n    end\n  end\nend\n",
    );
}

#[test]
fn ruby_case_when_sibling_isolated() {
    assert_taint_clean(
        "ruby",
        "class RunController < ApplicationController\n  def run\n    x = \"ls\"\n    case params[:mode]\n    when \"a\"\n      x = params[:cmd]\n    else\n      system(x)\n    end\n  end\nend\n",
    );
}

#[test]
fn ruby_case_when_kill_in_one_arm_keeps_other() {
    assert_taint_fires(
        "ruby",
        "class RunController < ApplicationController\n  def run\n    x = params[:cmd]\n    case params[:mode]\n    when \"safe\"\n      x = \"ls\"\n    else\n      system(x)\n    end\n  end\nend\n",
    );
}

// Java arrow switch and default detection.

#[test]
fn java_arrow_switch_sink_fires() {
    assert_taint_fires(
        "java",
        "import javax.servlet.http.*;\npublic class Run extends HttpServlet {\n    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n        String x = req.getParameter(\"cmd\");\n        String mode = req.getParameter(\"mode\");\n        switch (mode) {\n            case \"a\" -> Runtime.getRuntime().exec(x);\n            default -> System.out.println(\"no\");\n        }\n    }\n}\n",
    );
}

#[test]
fn java_arrow_switch_reassign_all_arms_clean() {
    assert_taint_clean(
        "java",
        "import javax.servlet.http.*;\npublic class S extends HttpServlet {\n    public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n        String cmd = req.getParameter(\"cmd\");\n        String mode = req.getParameter(\"mode\");\n        switch (mode) {\n            case \"a\" -> cmd = \"ls\";\n            default -> cmd = \"ps\";\n        }\n        Runtime.getRuntime().exec(cmd);\n    }\n}\n",
    );
}

#[test]
fn java_colon_switch_default_has_no_phantom_path() {
    assert_taint_clean(
        "java",
        "import javax.servlet.http.*;\npublic class S extends HttpServlet {\n    public void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n        String cmd = req.getParameter(\"cmd\");\n        String mode = req.getParameter(\"mode\");\n        switch (mode) {\n            case \"a\":\n                cmd = \"ls\";\n                break;\n            default:\n                cmd = \"ps\";\n        }\n        Runtime.getRuntime().exec(cmd);\n    }\n}\n",
    );
}

// A call in the scrutinee is analysed like any other call.

#[test]
fn java_switch_call_scrutinee_sink_fires() {
    assert_taint_fires(
        "java",
        "import javax.servlet.http.*;\npublic class Run extends HttpServlet {\n    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n        String x = req.getParameter(\"cmd\");\n        switch (Runtime.getRuntime().exec(x).waitFor()) {\n            case 0: resp.getWriter().write(\"ok\"); break;\n            default: resp.getWriter().write(\"bad\");\n        }\n    }\n}\n",
    );
}

#[test]
fn js_switch_call_discriminant_sink_fires() {
    assert_taint_fires(
        "javascript",
        "const { execSync } = require('child_process');\nfunction h(req, res) {\n  const x = req.query.cmd;\n  switch (execSync(x).toString()) {\n    case 'a':\n      res.send('a');\n      break;\n    default:\n      res.send('b');\n  }\n}\n",
    );
}

#[test]
fn python_match_source_member_subject_binding_fires() {
    assert_taint_fires(
        "python",
        "import os\nfrom flask import request\ndef run():\n    match request.args.get(\"cmd\"):\n        case str(cmd):\n            os.system(cmd)\n    return \"ok\"\n",
    );
}

#[test]
fn python_match_source_attribute_subject_binding_fires() {
    assert_taint_fires(
        "python",
        "import os\nfrom flask import request\ndef run():\n    match request.json:\n        case {\"cmd\": cmd}:\n            os.system(cmd)\n    return \"ok\"\n",
    );
}

#[test]
fn python_flask_request_keys_flow_through_loop_binding() {
    let src = r#"
from flask import request, Request as IncomingRequest
import flask as web

def selected_form_key():
    name = "default"
    for key in request.form.keys():
        if "selected" in request.form.getlist(key):
            name = key
            break
    return open(name)

def typed_query_key(incoming: IncomingRequest):
    for key in incoming.args.keys():
        return open(key)

def aliased_values_key():
    values = web.request.values
    for key in (values.keys()):
        return open(key)
"#;
    assert_eq!(lang_taint_sink_lines(src, "python"), [11, 15, 20]);
}

#[test]
fn python_flask_request_keys_require_request_identity_and_empty_arguments() {
    let src = r#"
from flask import request

def local_mapping():
    fields = {"fixed": "value"}
    for key in fields.keys():
        open(key)

def shadowed_import(request):
    for key in request.form.keys():
        open(key)

def rebound_import():
    request = get_local_settings()
    for key in request.form.keys():
        open(key)

def unsupported_arity():
    for key in request.form.keys(multi=True):
        open(key)

def constant_sink():
    for key in request.form.keys():
        if "selected" in request.form.getlist(key):
            open("default")
"#;
    assert_taint_clean("python", src);
}

// ── Branch and loop headers carry their condition only ─────────────────
//
// A sink call in an `if` / loop body is its own node.  The header must not
// pick it up, or the tainted condition variable is reported as flowing into
// that sink at the header line (a duplicate of the body finding, or a false
// positive when the body call's arguments are constant or guarded).

#[test]
fn header_body_gated_sink_with_constant_args_is_clean() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let cases: &[(&str, &str)] = &[
        (
            "javascript",
            "function h(req, res, db) {\n  const flag = req.query.f;\n  if (flag === \"yes\") {\n    db.query(\"SELECT 1\");\n  }\n}\n",
        ),
        (
            "javascript",
            "async function h(req, res) {\n  const token = req.headers.authorization;\n  if (token) {\n    fetch(\"https://auth.internal/verify\", { method: \"POST\" });\n  }\n}\n",
        ),
        (
            "javascript",
            "const cp = require('child_process');\nfunction h(req, res) {\n  const flag = req.query.f;\n  do {\n    cp.exec(\"ls\");\n  } while (flag);\n}\n",
        ),
        (
            "python",
            "from flask import request\nclass R:\n    def h(self):\n        flag = request.args.get(\"f\")\n        if flag:\n            self.cursor.execute(\"select 1\")\n",
        ),
        (
            "python",
            "from flask import request\nimport requests\ndef h():\n    items = request.args.getlist(\"f\")\n    for it in items:\n        requests.post(\"https://api.example.com/x\", data=\"const\")\n",
        ),
        (
            "rust",
            "use std::env;\nfn main() {\n    let name = env::var(\"NAME\").unwrap_or_default();\n    loop {\n        std::process::Command::new(\"ls\").status().unwrap();\n        println!(\"{}\", name);\n        break;\n    }\n}\n",
        ),
    ];
    for (slug, src) in cases {
        assert_taint_clean(slug, src);
    }
}

/// An allowlist guard on the header applies to the body call; the header
/// itself must not re-check the body's sink before the guard narrows.
#[test]
fn header_guard_applies_to_body_sink() {
    assert_taint_clean(
        "python",
        "import subprocess\nfrom flask import request\nALLOWED = {\"ls\", \"pwd\"}\ndef h():\n    cmd = request.args.get(\"c\")\n    if cmd in ALLOWED:\n        subprocess.run(cmd, shell=True)\n",
    );
}

/// A real flow into the body sink is reported once, at the body line.
#[test]
fn header_body_sink_reported_at_body_line_only() {
    let js = "const { exec } = require('child_process');\nfunction h(req, res) {\n  const n = req.query.n;\n  if (n) {\n    exec('ls ' + n);\n  }\n}\n";
    assert_eq!(lang_taint_sink_lines(js, "javascript"), vec![5]);
    let py = "import subprocess\nfrom flask import request\ndef h():\n    cmd = request.args.get(\"c\")\n    while cmd:\n        subprocess.run(cmd, shell=True)\n        break\n";
    assert_eq!(lang_taint_sink_lines(py, "python"), vec![6]);
}

/// A sink call that IS the condition is still checked at the header.
#[test]
fn header_condition_sink_call_fires() {
    let cases: &[(&str, &str)] = &[
        (
            "python",
            "import os\nfrom flask import request\ndef h():\n    cmd = request.args.get(\"c\")\n    if os.system(cmd):\n        print(\"x\")\n",
        ),
        (
            "python",
            "import os\nfrom flask import request\ndef h():\n    cmd = request.args.get(\"c\")\n    if cmd == \"a\":\n        pass\n    elif os.system(cmd):\n        print(\"x\")\n",
        ),
        (
            "ruby",
            "class C < ApplicationController\n  def run\n    cmd = params[:cmd]\n    if system(cmd)\n      render plain: \"ok\"\n    end\n  end\nend\n",
        ),
        (
            "c",
            "#include <stdio.h>\n#include <stdlib.h>\nvoid f(void) {\n    char buf[100];\n    if (!fgets(buf, 100, stdin)) return;\n    system(buf);\n}\n",
        ),
        (
            "c",
            "#include <stdio.h>\n#include <stdlib.h>\nvoid f(void) {\n    char buf[100];\n    while (fgets(buf, 100, stdin)) {\n        system(buf);\n    }\n}\n",
        ),
        (
            "c",
            "#include <stdio.h>\n#include <stdlib.h>\nvoid f(void) {\n    char buf[100];\n    do {\n        puts(\"x\");\n    } while (!fgets(buf, 100, stdin));\n    system(buf);\n}\n",
        ),
        (
            "c",
            "#include <stdio.h>\n#include <stdlib.h>\nvoid f(void) {\n    char buf[100];\n    for (; fgets(buf, 100, stdin); ) {\n        system(buf);\n    }\n}\n",
        ),
    ];
    for (slug, src) in cases {
        assert_taint_fires(slug, src);
    }
}

/// A for-each header classifies on its iterable: Go `range` over a
/// request accessor taints the loop binding.
#[test]
fn go_range_over_source_call_taints_binding() {
    assert_taint_fires(
        "go",
        "package main\n\nimport (\n\t\"net/http\"\n\t\"os/exec\"\n)\n\nfunc h(w http.ResponseWriter, r *http.Request) {\n\tfor _, v := range r.URL.Query()[\"c\"] {\n\t\texec.Command(\"sh\", \"-c\", v).Run()\n\t}\n}\n",
    );
}

// ── Sinks in a finally / ensure clause that every path returns through ──
//
// `build_sub` ends a path at `return`, so a clause the try body always
// returns through had no predecessor: its sinks were never analysed (and read
// as unreachable).  The clause now runs on the return path.

#[test]
fn finally_sink_after_return_fires() {
    let cases: &[(&str, &str)] = &[
        (
            "javascript",
            "const cp = require('child_process');\nfunction h(req, res) {\n  try {\n    return res.send('ok');\n  } finally {\n    cp.exec(req.query.cmd);\n  }\n}\n",
        ),
        (
            "python",
            "import os\nfrom flask import request\ndef h():\n    cmd = request.args.get('cmd')\n    try:\n        return 'ok'\n    finally:\n        os.system(cmd)\n",
        ),
        (
            "php",
            "<?php\nfunction h() {\n    $cmd = $_GET['cmd'];\n    try {\n        return 'ok';\n    } finally {\n        system($cmd);\n    }\n}\n",
        ),
        (
            "ruby",
            "class C < ApplicationController\n  def h\n    cmd = params[:cmd]\n    begin\n      return 1\n    ensure\n      system(cmd)\n    end\n  end\nend\n",
        ),
        // Method-level ensure, no `begin`.
        (
            "ruby",
            "class C < ApplicationController\n  def h\n    cmd = params[:cmd]\n    return 1\n  ensure\n    system(cmd)\n  end\nend\n",
        ),
        (
            "java",
            "import javax.servlet.http.*;\npublic class C extends HttpServlet {\n  protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n    String v = req.getParameter(\"y\");\n    try {\n      return;\n    } finally {\n      Runtime.getRuntime().exec(v);\n    }\n  }\n}\n",
        ),
        // Return in a catch handler as well.
        (
            "python",
            "import os\nfrom flask import request\ndef h():\n    cmd = request.args.get('cmd')\n    try:\n        return 'ok'\n    except Exception:\n        return 'err'\n    finally:\n        os.system(cmd)\n",
        ),
        // Some paths return, one falls out.
        (
            "javascript",
            "const cp = require('child_process');\nfunction h(req, x) {\n  try {\n    if (x) { return 1; }\n    log();\n  } finally {\n    cp.exec(req.query.cmd);\n  }\n}\n",
        ),
    ];
    for (slug, src) in cases {
        assert_taint_fires(slug, src);
    }
}

#[test]
fn finally_sink_after_return_with_constant_argument_is_clean() {
    assert_taint_clean(
        "python",
        "import os\nfrom flask import request\ndef h():\n    cmd = request.args.get('cmd')\n    try:\n        return 'ok'\n    finally:\n        os.system('ls')\n",
    );
    assert_taint_clean(
        "javascript",
        "const cp = require('child_process');\nfunction h(req, res) {\n  const c = req.query.c;\n  try {\n    return res.send('ok');\n  } finally {\n    cp.exec('ls');\n  }\n}\n",
    );
}

/// The inner and the outer clause both run on the return path.
#[test]
fn nested_finally_sinks_after_return_both_fire() {
    let src = "const cp = require('child_process');\nfunction h(req) {\n  try {\n    try {\n      return 1;\n    } finally {\n      cp.exec('inner ' + req.query.a);\n    }\n  } finally {\n    cp.exec('outer ' + req.query.b);\n  }\n}\n";
    assert_eq!(lang_taint_sink_lines(src, "javascript"), vec![7, 10]);
}

/// Returning a tainted value through a finally clause still taints the
/// caller: the original return block keeps its return value.
#[test]
fn return_value_through_finally_still_taints_caller() {
    assert_taint_fires(
        "java",
        "import javax.servlet.http.*;\npublic class C extends HttpServlet {\n  String p(HttpServletRequest r) {\n    try {\n      return r.getParameter(\"x\");\n    } finally {\n      System.out.println(\"log\");\n    }\n  }\n  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n    String v = p(req);\n    Runtime.getRuntime().exec(v);\n  }\n}\n",
    );
}

/// A tainted value defined in the try body reaches a sink in the clause on
/// the return path.
#[test]
fn try_body_definition_reaches_finally_sink_on_return_path() {
    assert_taint_fires(
        "javascript",
        "const cp = require('child_process');\nfunction h(req) {\n  let v = 'ls';\n  try {\n    v = req.query.cmd;\n    return 1;\n  } finally {\n    cp.exec(v);\n  }\n}\n",
    );
}

// ── Catch handlers read the definitions live where the try body can raise ──
//
// Exception edges are stripped before SSA renaming, so a handler used to be
// seeded with the definition closest to the entry.  A variable set before
// the try and reassigned inside it then read as its pre-try value in the
// handler whenever an earlier branch put the try body in a later block.

#[test]
fn catch_handler_sees_try_body_assignment_after_a_branch() {
    let cases: &[(&str, &str)] = &[
        (
            "javascript",
            "const { exec } = require('child_process');\nfunction h(req, res) {\n  let cmd = 'ls';\n  if (req.query.v) { console.log('v'); }\n  try {\n    cmd = req.query.cmd;\n    doSomething();\n  } catch (e) {\n    exec(cmd);\n  }\n}\n",
        ),
        (
            "python",
            "import os\nfrom flask import request\ndef h():\n    path = '/tmp/default'\n    if request.args.get('v'):\n        print('v')\n    try:\n        path = request.args.get('path')\n        validate(path)\n    except Exception:\n        os.system('rm ' + path)\n",
        ),
        (
            "java",
            "import javax.servlet.http.*;\npublic class A extends HttpServlet {\n  protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws Exception {\n    String cmd = \"ls\";\n    if (req.getHeader(\"x\") != null) { resp.setStatus(200); }\n    try {\n      cmd = req.getParameter(\"cmd\");\n      check(cmd);\n    } catch (Exception e) {\n      Runtime.getRuntime().exec(cmd);\n    }\n  }\n  void check(String s) throws Exception {}\n}\n",
        ),
        (
            "php",
            "<?php\nfunction h() {\n    $cmd = 'ls';\n    if ($_GET['v']) { echo 'v'; }\n    try {\n        $cmd = $_GET['cmd'];\n        doSomething();\n    } catch (Exception $e) {\n        system($cmd);\n    }\n}\n",
        ),
        (
            "ruby",
            "class C < ApplicationController\n  def h\n    cmd = 'ls'\n    if params[:v]\n      puts 'v'\n    end\n    begin\n      cmd = params[:cmd]\n      work()\n    rescue StandardError => e\n      system(cmd)\n    end\n  end\nend\n",
        ),
        // The default-then-override idiom with the override behind a branch.
        (
            "javascript",
            "const { exec } = require('child_process');\nfunction h(req, res) {\n  let cmd = 'ls';\n  try {\n    if (req.query.cmd) { cmd = req.query.cmd; }\n    doSomething();\n  } catch (e) {\n    exec(cmd);\n  }\n}\n",
        ),
        // The value is live at the call that raises, ahead of the reassignment.
        (
            "javascript",
            "const { exec } = require('child_process');\nfunction h(req) {\n  let x = req.query.x;\n  try {\n    work();\n    x = 'safe';\n  } catch (e) {\n    exec(x);\n  }\n}\n",
        ),
    ];
    for (slug, src) in cases {
        assert_taint_fires(slug, src);
    }
}

/// A definition that does not reach the handler stays out of it.
#[test]
fn catch_handler_does_not_see_unrelated_constants() {
    let cases: &[(&str, &str)] = &[
        // Constant everywhere.
        (
            "javascript",
            "const { exec } = require('child_process');\nfunction h(req) {\n  let cmd = 'ls';\n  if (req.query.v) { console.log('v'); }\n  try {\n    cmd = 'pwd';\n    work();\n  } catch (e) {\n    exec(cmd);\n  }\n}\n",
        ),
        // The tainted value is overwritten before anything can raise.
        (
            "javascript",
            "const { exec } = require('child_process');\nfunction h(req) {\n  let cmd = req.query.cmd;\n  cmd = 'ls';\n  try {\n    work();\n  } catch (e) {\n    exec(cmd);\n  }\n}\n",
        ),
        // Sanitised before the try.
        (
            "python",
            "import os, shlex\nfrom flask import request\ndef h():\n    p = shlex.quote(request.args.get('p'))\n    try:\n        validate(p)\n    except Exception:\n        os.system('rm ' + p)\n",
        ),
    ];
    for (slug, src) in cases {
        assert_taint_clean(slug, src);
    }
}

/// A handler inside another handler sees the outer handler's locals.
#[test]
fn nested_catch_handler_sees_outer_handler_local() {
    assert_taint_fires(
        "javascript",
        "const { exec } = require('child_process');\nfunction h(req, res) {\n  try {\n    risky();\n  } catch (e) {\n    const c = req.query.c;\n    try {\n      other();\n    } catch (e2) {\n      exec(c);\n    }\n  }\n}\n",
    );
}

// ── Counted loops and the entry constraint environment ──────────────────
//
// `for (...; i < n; i++)` leaves `i` a constant `0` in SSA (`i++` is not a
// definition), so its phi has a constant fact and an `Unknown` type fact.
// Seeding both used to mark the entry environment unsatisfiable, and phi
// operands reached through goto edges from the entry block were skipped, so
// taint accumulated across such a loop never reached the sink after it.

#[test]
fn counted_loop_accumulator_keeps_taint_js() {
    let src = b"var cp = require('child_process');\nvar app = require('express')();\napp.get('/run', function(req, res) {\n  var cmd = req.query.cmd;\n  for (var i = 0; i < 3; i++) {\n    cmd = cmd + ' --retry';\n  }\n  cp.exec(cmd);\n});\n";
    assert!(unvalidated_count(&analyse_src(src, Lang::JavaScript)) > 0);
}

#[test]
fn counted_loop_accumulator_of_a_copy_keeps_taint_js() {
    let src = b"var cp = require('child_process');\nvar app = require('express')();\napp.get('/run', function(req, res) {\n  var data = req.query.cmd;\n  var cmd = data;\n  for (var i = 0; i < 3; i++) {\n    cmd = cmd + ' --retry';\n  }\n  cp.exec(cmd);\n});\n";
    assert!(unvalidated_count(&analyse_src(src, Lang::JavaScript)) > 0);
}

/// Taint findings for a Rust function that reads `input` from a file, binds
/// `cmd` with the given statements and runs it.
fn rust_value_if_findings(binding: &str) -> Vec<Finding> {
    let src = format!(
        "use std::process::Command;\n\
         fn run(verbose: bool, quiet: bool) {{\n    \
         let input = std::fs::read_to_string(\"in.txt\").unwrap();\n    \
         {binding}\n    \
         Command::new(cmd).output().unwrap();\n}}\n"
    );
    lang_taint_run(&src, "rust").1
}

#[test]
fn rust_if_value_arm_tail_carries_taint() {
    // The binding takes its value from the arm tails, so request data in
    // any one arm reaches the sink.
    let bindings = [
        r#"let cmd = if verbose { input.as_str() } else { "date" };"#,
        r#"let cmd = if input.len() > 3 { input.clone() } else { String::from("date") };"#,
        r#"let cmd = if verbose {
            let t = input.trim().to_string();
            println!("{}", t);
            t
        } else {
            "date".to_string()
        };"#,
        r#"let cmd = if verbose {
            if quiet { "id".to_string() } else { input.clone() }
        } else {
            "date".to_string()
        };"#,
        r#"let cmd = if verbose { "id" } else if quiet { input.as_str() } else { "date" };"#,
        r#"let cmd = if let Some(v) = input.lines().next() { v } else { "date" };"#,
        r#"let cmd = if verbose { input.clone() } else { return; };"#,
        r#"let cmd = if verbose { input.clone() } else { panic!("no command") };"#,
        r#"let alias = &input;
        let cmd = if verbose { alias.as_str() } else { "date" };"#,
        r#"let mut cmd = String::new();
        cmd = if verbose { input.clone() } else { "date".to_string() };"#,
    ];
    for binding in bindings {
        let findings = rust_value_if_findings(binding);
        assert!(!findings.is_empty(), "{binding}\nmust be reported");
        // The flow starts at the read, not at the phi joining the arms.
        for f in &findings {
            assert_eq!(
                f.flow_steps.first().map(|s| s.cfg_node),
                Some(f.source),
                "{binding}\nflow must start at the source"
            );
        }
    }
}

#[test]
fn rust_if_value_with_literal_arms_replaces_tainted_binding() {
    // The second `cmd` is one of two literals: the tainted first binding
    // does not reach the sink.
    let findings = rust_value_if_findings(
        r#"let cmd = input.clone();
        let cmd = if cmd.trim() == "long" { "ls" } else { "date" };"#,
    );
    assert!(
        findings.is_empty(),
        "literal arms must not be reported, got {findings:?}"
    );
}

#[test]
fn rust_match_value_arm_tail_carries_taint() {
    // The binding takes its value from the arm tails, and a pattern binding
    // takes it from the scrutinee, so the read reaches the sink through any
    // of them.
    let bindings = [
        r#"let cmd = match verbose { true => input.clone(), false => "date".to_string() };"#,
        r#"let cmd = match input.trim() { "x" => "id".to_string(), other => other.to_string() };"#,
        r#"let cmd = match Some(input.clone()) { Some(v) => v, None => "date".to_string() };"#,
        r#"let r: Result<String, String> = if quiet { Ok(input.clone()) } else { Err(input.clone()) };
        let cmd = match r { Ok(v) | Err(v) => v };"#,
        r#"let cmd = match input.clone() { c @ _ => c };"#,
        r#"let cmd = match (verbose, input.clone()) { (true, c) => c, _ => "date".to_string() };"#,
        r#"let w: Option<Result<String, ()>> = Some(Ok(input.clone()));
        let cmd = match w { Some(Ok(ref v)) => v.clone(), _ => "date".to_string() };"#,
        r#"let cmd = match verbose {
            true => {
                let t = input.trim().to_string();
                println!("{}", t);
                t
            }
            false => return,
        };"#,
        r#"let cmd = match verbose {
            true => match quiet { true => "id".to_string(), false => input.clone() },
            false => if quiet { input.clone() } else { "date".to_string() },
        };"#,
        r#"let alias = &input;
        let cmd = match verbose { true => alias.clone(), false => panic!("no command") };"#,
        r#"let mut cmd = String::new();
        cmd = match verbose { true => "date".to_string(), false => input.clone() };"#,
    ];
    for binding in bindings {
        let findings = rust_value_if_findings(binding);
        assert!(!findings.is_empty(), "{binding}\nmust be reported");
    }
}

#[test]
fn rust_match_value_with_literal_arms_replaces_tainted_binding() {
    // The second `cmd` is one of two literals picked by the tainted first
    // binding, which does not reach the sink.
    let findings = rust_value_if_findings(
        r#"let cmd = input.clone();
        let cmd = match cmd.trim() { "long" => "ls", _ => "date" };"#,
    );
    assert!(
        findings.is_empty(),
        "literal arms must not be reported, got {findings:?}"
    );
}

#[test]
fn rust_guard_on_an_arm_value_covers_the_bound_copy() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    // The arm copies `s` into `cmd`, so a guard on `s` covers the value the
    // sink reads through `cmd`, before or after the binding.  `{v}` is the
    // guarded name.
    let guards = [
        r#"if !{v}.chars().all(|c| c.is_ascii_alphanumeric()) { return; }"#,
        r#"if !["ls", "date"].contains(&{v}) { return; }"#,
        r#"if {v}.contains(';') || {v}.contains('|') || {v}.contains('&') || {v}.contains('$') { return; }"#,
    ];
    let binds = [
        "let cmd = if verbose { s } else { return; };",
        "let cmd = match verbose { true => s, false => return };",
    ];
    for guard in guards {
        let on_s = guard.replace("{v}", "s");
        let on_t = guard.replace("{v}", "t");
        for bind in binds {
            for binding in [
                format!("let s = input.trim();\n{bind}\n{on_s}"),
                format!("let s = input.trim();\n{on_s}\n{bind}"),
            ] {
                let findings = rust_value_if_findings(&binding);
                assert_eq!(
                    unvalidated_count(&findings),
                    0,
                    "{binding}\nmust not be reported, got {findings:?}"
                );
            }
            // Another arm can bring unchecked data, and a guard on another
            // name says nothing about `s`.
            for binding in [
                format!(
                    "let s = input.trim();\n{}\n{on_s}",
                    "let cmd = if verbose { s } else { input.as_str() };"
                ),
                format!("let s = input.trim();\nlet t = input.as_str();\n{bind}\n{on_t}"),
            ] {
                let findings = rust_value_if_findings(&binding);
                assert!(
                    unvalidated_count(&findings) > 0,
                    "{binding}\nmust be reported"
                );
            }
        }
    }
}

/// Taint findings for a Rust function that joins an environment value under
/// a base directory, binds `canonical` with the given statements, applies
/// `check` and reads the file.
fn rust_canonical_read_findings(binding: &str, check: &str) -> Vec<Finding> {
    let src = format!(
        "use std::path::Path;\n\
         fn read() {{\n    \
         let user = std::env::var(\"P\").unwrap();\n    \
         let base = Path::new(\"/var/data\");\n    \
         let full = base.join(&user);\n    \
         {binding}\n    \
         {check}\n    \
         let _ = std::fs::read_to_string(&canonical);\n}}\n"
    );
    lang_taint_run(&src, "rust").1
}

#[test]
fn rust_prefix_guard_on_a_copy_of_a_canonical_path_holds() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    // The guard tests the bound name that the sink reads, so the
    // canonicalized and prefix-checked value is safe even though the arm
    // value it was copied from was never checked.
    let guard = "if !canonical.starts_with(base) { return; }";
    let bindings = [
        "let canonical = match full.canonicalize() { Ok(p) => p, Err(_) => return };",
        "let canonical = match full.canonicalize() { Ok(p) => { log(&p); p } Err(e) => panic!(\"{e}\") };",
    ];
    for binding in bindings {
        let findings = rust_canonical_read_findings(binding, guard);
        assert!(
            findings.is_empty(),
            "{binding}\nmust not be reported, got {findings:?}"
        );
        // Without the guard, or with the guard on the joined path that was
        // never canonicalized, the read stays reported.
        for check in ["", "if !full.starts_with(base) { return; }"] {
            assert!(
                !rust_canonical_read_findings(binding, check).is_empty(),
                "{binding}\n{check}\nmust be reported"
            );
        }
    }
}
