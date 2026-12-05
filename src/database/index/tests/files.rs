use super::summaries::make_test_ssa_summary;
use crate::database::index;

#[test]
fn indexer_should_scan_and_upsert_logic() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let file = td.path().join("sample.rs");
    std::fs::write(&file, "fn main() {}").unwrap();

    let pool = index::Indexer::init(&db).unwrap();
    let idx = index::Indexer::from_pool("proj", &pool).unwrap();

    // first time: nothing in DB → must scan
    assert!(idx.should_scan(&file).unwrap());

    // after upsert: no changes → should *not* scan
    idx.upsert_file(&file).unwrap();
    assert!(!idx.should_scan(&file).unwrap());

    // modify contents
    std::thread::sleep(std::time::Duration::from_millis(25)); // ensure mtime tick
    std::fs::write(&file, "fn main() { /* changed */ }").unwrap();
    assert!(idx.should_scan(&file).unwrap());
}

#[test]
fn replace_issues_and_query_back() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let file = td.path().join("code.go");
    std::fs::write(&file, "package main").unwrap();

    let pool = index::Indexer::init(&db).unwrap();
    let mut idx = index::Indexer::from_pool("proj", &pool).unwrap();
    let fid = idx.upsert_file(&file).unwrap();

    let issues = [
        index::IssueRow {
            rule_id: "X1",
            severity: "High",
            line: 3,
            col: 7,
        },
        index::IssueRow {
            rule_id: "X2",
            severity: "Low",
            line: 4,
            col: 1,
        },
    ];
    idx.replace_issues(fid, issues.clone()).unwrap();

    let stored = idx.get_issues_from_file(&file).unwrap();
    assert_eq!(stored.len(), 2);
    assert!(
        stored
            .iter()
            .any(|d| d.id == "X1" && d.severity == crate::patterns::Severity::High)
    );
    assert!(
        stored
            .iter()
            .any(|d| d.id == "X2" && d.severity == crate::patterns::Severity::Low)
    );
}

#[test]
fn get_issues_from_file_recomputes_category_from_rule_id() {
    // Regression for the hardcoded `category = Security` bug: cached rows
    // must reconstruct the finding category from the rule id, otherwise a
    // quality finding (correctly dropped/rolled-up on the cold scan)
    // resurfaces as an ungrouped Security finding on every warm scan.
    use crate::patterns::FindingCategory;

    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let file = td.path().join("lib.rs");
    std::fs::write(&file, "fn main() {}").unwrap();

    let pool = index::Indexer::init(&db).unwrap();
    let mut idx = index::Indexer::from_pool("proj", &pool).unwrap();
    let fid = idx.upsert_file(&file).unwrap();

    let issues = [
        // Tier-A quality AST pattern -> must come back as Quality.
        index::IssueRow {
            rule_id: "rs.quality.unwrap",
            severity: "Low",
            line: 1,
            col: 1,
        },
        // May-analysis resource leak -> Reliability.
        index::IssueRow {
            rule_id: "cfg-resource-leak",
            severity: "Medium",
            line: 2,
            col: 1,
        },
        // Must-analysis resource leak -> Security (CWE-401 exhaustion).
        index::IssueRow {
            rule_id: "state-resource-leak",
            severity: "Medium",
            line: 4,
            col: 1,
        },
        // Taint-style id (not in any AST registry) -> Security fallback.
        index::IssueRow {
            rule_id: "taint-sql-injection",
            severity: "High",
            line: 3,
            col: 1,
        },
    ];
    idx.replace_issues(fid, issues).unwrap();

    let stored = idx.get_issues_from_file(&file).unwrap();
    let cat = |id: &str| {
        stored
            .iter()
            .find(|d| d.id == id)
            .unwrap_or_else(|| panic!("missing {id}"))
            .category
    };
    assert_eq!(
        cat("rs.quality.unwrap"),
        FindingCategory::Quality,
        "quality AST pattern must not be resurrected as Security on warm scans"
    );
    assert_eq!(cat("cfg-resource-leak"), FindingCategory::Reliability);
    assert_eq!(
        cat("state-resource-leak"),
        FindingCategory::Security,
        "a must-leak is resource exhaustion, and the warm path must not \
         demote it back to Reliability"
    );
    assert_eq!(cat("taint-sql-injection"), FindingCategory::Security);
}

#[test]
#[cfg(not(feature = "dynamic"))]
fn reported_as_quality_rules_keep_their_category_warm() {
    // Warm scans rebuild the category from the rule id; it must match the
    // cold path for the security rules reported as Quality and for the
    // same-named rules that stay Security.
    use crate::patterns::FindingCategory::{Quality, Security};

    let cases = [
        ("js.auth.missing_ownership_check", Security),
        ("go.auth.missing_ownership_check", Security),
        ("rs.auth.missing_ownership_check", Security),
        ("rs.auth.missing_ownership_check.taint", Security),
        ("py.auth.missing_ownership_check", Security),
        ("rb.auth.missing_ownership_check", Security),
        ("rs.memory.narrow_cast", Quality),
        ("rs.memory.transmute", Security),
        ("java.reflection.method_invoke", Quality),
        ("java.reflection.class_forname", Security),
    ];

    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let file = td.path().join("lib.rs");
    std::fs::write(&file, "fn main() {}").unwrap();
    let pool = index::Indexer::init(&db).unwrap();
    let mut idx = index::Indexer::from_pool("proj", &pool).unwrap();
    let fid = idx.upsert_file(&file).unwrap();
    let issues: Vec<index::IssueRow> = cases
        .iter()
        .enumerate()
        .map(|(i, (rule_id, _))| index::IssueRow {
            rule_id,
            severity: "High",
            line: i as i64 + 1,
            col: 1,
        })
        .collect();
    idx.replace_issues(fid, issues).unwrap();

    let stored = idx.get_issues_from_file(&file).unwrap();
    for (rule_id, want) in cases {
        let d = stored
            .iter()
            .find(|d| d.id == rule_id)
            .unwrap_or_else(|| panic!("missing {rule_id}"));
        assert_eq!(d.category, want, "{rule_id}");
    }
}

#[test]
fn multiple_projects_isolated() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");

    let pool = index::Indexer::init(&db).unwrap();

    // Populate two different projects
    let f1 = td.path().join("proj1_file.py");
    let f2 = td.path().join("proj2_file.py");
    std::fs::write(&f1, "p1").unwrap();
    std::fs::write(&f2, "p2").unwrap();

    let mut idx1 = index::Indexer::from_pool("project_a", &pool).unwrap();
    idx1.upsert_file(&f1).unwrap();
    let hash1 = index::Indexer::digest_bytes(b"p1");
    let sums1 = vec![(
        "func_a".to_string(),
        0_usize,
        "python".to_string(),
        "".to_string(),
        String::new(),
        None,
        crate::symbol::FuncKind::Function,
        false,
        make_test_ssa_summary(),
    )];
    idx1.replace_ssa_summaries_for_file(&f1, &hash1, &sums1)
        .unwrap();

    let mut idx2 = index::Indexer::from_pool("project_b", &pool).unwrap();
    idx2.upsert_file(&f2).unwrap();
    let hash2 = index::Indexer::digest_bytes(b"p2");
    let sums2 = vec![(
        "func_b".to_string(),
        0_usize,
        "python".to_string(),
        "".to_string(),
        String::new(),
        None,
        crate::symbol::FuncKind::Function,
        false,
        make_test_ssa_summary(),
    )];
    idx2.replace_ssa_summaries_for_file(&f2, &hash2, &sums2)
        .unwrap();

    // Each project sees only its own summaries
    assert_eq!(idx1.load_all_ssa_summaries().unwrap().len(), 1);
    assert_eq!(idx1.load_all_ssa_summaries().unwrap()[0].1, "func_a");

    assert_eq!(idx2.load_all_ssa_summaries().unwrap().len(), 1);
    assert_eq!(idx2.load_all_ssa_summaries().unwrap()[0].1, "func_b");

    // Files are project-scoped too (get_files queries by its argument)
    assert_eq!(idx1.get_files("project_a").unwrap().len(), 1);
    assert_eq!(idx2.get_files("project_b").unwrap().len(), 1);
    // Cross-project: project_a should have no project_b files
    assert_eq!(idx1.get_files("nonexistent_project").unwrap().len(), 0);
}
