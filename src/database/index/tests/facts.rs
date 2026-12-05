use crate::database::index;

#[test]
fn cross_package_imports_round_trip_via_replace_all_for_file() {
    use crate::symbol::{FuncKey, FuncKind, Lang};
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let f = td.path().join("caller.ts");
    std::fs::write(&f, "import { escape } from '@scope/util';").unwrap();

    let pool = index::Indexer::init(&db).unwrap();
    let mut idx = index::Indexer::from_pool("proj", &pool).unwrap();
    let hash = index::Indexer::digest_bytes(b"caller content");

    let mut imports: std::collections::HashMap<String, FuncKey> = std::collections::HashMap::new();
    imports.insert(
        "escape".to_string(),
        FuncKey::from_parts(
            Lang::TypeScript,
            "packages/util/src/escape.ts",
            String::new(),
            "escape",
            None,
            None,
            FuncKind::Function,
        ),
    );

    idx.replace_all_for_file(
        &f,
        &hash,
        &[],
        &[],
        &[],
        &[],
        Some(("caller.ts", &imports)),
        &[],
        None,
    )
    .unwrap();

    let loaded = idx.load_all_cross_package_imports().unwrap();
    assert_eq!(loaded.len(), 1);
    let (fp, ns, map) = &loaded[0];
    assert_eq!(fp, &f.to_string_lossy().to_string());
    assert_eq!(ns, "caller.ts");
    assert_eq!(map.len(), 1);
    let key = map
        .get("escape")
        .expect("escape binding survives round-trip");
    assert_eq!(key.namespace, "packages/util/src/escape.ts");
    assert_eq!(key.name, "escape");
    assert_eq!(key.lang, Lang::TypeScript);

    // Empty input on rescan should drop the row.
    idx.replace_all_for_file(&f, &hash, &[], &[], &[], &[], None, &[], None)
        .unwrap();
    assert!(idx.load_all_cross_package_imports().unwrap().is_empty());
}

/// Persisted caller-scope edges must rebuild the SAME accumulator that folding
/// the in-memory edges directly produces.
///
/// This is the property the indexed path depends on: it never stores a folded
/// `CalleeCallerAcc`, only the raw per-file edges, and rebuilds the fold on
/// every scan.  If the round trip were lossy in either direction, an indexed
/// scan would lift route auth onto a helper the non-indexed scan refuses to
/// lift (silencing a real finding) or vice versa.
#[test]
fn caller_scope_edges_round_trip_and_reproduce_the_fold() {
    use crate::auth_analysis::caller_scope::CallerScopeEdge;
    use crate::auth_analysis::model::{AuthCheck, AuthCheckKind};
    use crate::auth_analysis::persist::CallerScopeEdgeRow;
    use crate::symbol::Lang;

    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let f = td.path().join("routes.py");
    std::fs::write(&f, "def route(): return helper()").unwrap();

    let pool = index::Indexer::init(&db).unwrap();
    let mut idx = index::Indexer::from_pool("proj", &pool).unwrap();
    let hash = index::Indexer::digest_bytes(b"routes content");

    let route_check = AuthCheck {
        kind: AuthCheckKind::Ownership,
        callee: "requires_access_dag".into(),
        subjects: vec![],
        span: (0, 10),
        line: 1,
        args: vec![],
        condition_text: None,
        is_route_level: true,
        dominates_body: false,
    };
    // One authorized caller and one unauthorized caller of the same leaf: the
    // AND in `all_authorized` must refuse the lift.
    let edges = vec![
        CallerScopeEdge {
            lang: Lang::Python,
            callee_leaf: "fetch_row".into(),
            caller_authorized: true,
            route_checks: vec![route_check.clone()],
        },
        CallerScopeEdge {
            lang: Lang::Python,
            callee_leaf: "purge_row".into(),
            caller_authorized: true,
            route_checks: vec![route_check],
        },
        CallerScopeEdge {
            lang: Lang::Python,
            callee_leaf: "purge_row".into(),
            caller_authorized: false,
            route_checks: vec![],
        },
    ];

    let rows: Vec<CallerScopeEdgeRow> = edges.iter().map(CallerScopeEdgeRow::from).collect();
    idx.replace_all_for_file(&f, &hash, &[], &[], &[], &[], None, &rows, None)
        .unwrap();

    // Fold the in-memory edges (what `--index off` does)...
    let mut direct = crate::summary::GlobalSummaries::new();
    for e in edges {
        direct.fold_caller_scope_edge(e);
    }
    // ...and the reloaded ones (what `--index auto` does).
    let mut reloaded = crate::summary::GlobalSummaries::new();
    for row in idx.load_all_caller_scope_edges().unwrap() {
        reloaded.fold_caller_scope_edge(row.into());
    }

    for leaf in ["fetch_row", "purge_row"] {
        let a = direct.resolve_caller_scope(Lang::Python, leaf);
        let b = reloaded.resolve_caller_scope(Lang::Python, leaf);
        assert_eq!(
            a.map(|acc| acc.should_lift()),
            b.map(|acc| acc.should_lift()),
            "lift decision for {leaf} must not depend on the scan path"
        );
    }
    assert_eq!(
        reloaded
            .resolve_caller_scope(Lang::Python, "fetch_row")
            .map(|acc| acc.should_lift()),
        Some(true),
        "single authorized caller lifts"
    );
    assert_eq!(
        reloaded
            .resolve_caller_scope(Lang::Python, "purge_row")
            .map(|acc| acc.should_lift()),
        Some(false),
        "one unauthorized caller must refuse the lift"
    );

    // Emptied input on rescan clears the rows, so a file that lost its route
    // handler stops contributing its authorized edges.
    idx.replace_all_for_file(&f, &hash, &[], &[], &[], &[], None, &[], None)
        .unwrap();
    assert!(idx.load_all_caller_scope_edges().unwrap().is_empty());
}
