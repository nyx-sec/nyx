use crate::database::index;

#[test]
fn pass2_metrics_migrate_old_runs_and_round_trip_new_counts() {
    use crate::commands::incremental::Pass2Stats;
    use crate::server::progress::ScanMetrics;

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("scans.sqlite");
    {
        let pool = index::Indexer::init(&path).unwrap();
        pool.get()
            .unwrap()
            .execute_batch(
                "ALTER TABLE scan_metrics DROP COLUMN pass2_units_reused;
             ALTER TABLE scan_metrics DROP COLUMN pass2_units_analyzed;
             INSERT INTO scans(id, status, scan_root) VALUES ('old', 'completed', '.'),
                                                             ('new', 'completed', '.');
             INSERT INTO scan_metrics VALUES ('old', 0, 0, 0, 7, 0);",
            )
            .unwrap();
    }

    let pool = index::Indexer::init(&path).unwrap();
    let idx = index::Indexer::from_pool("_scans", &pool).unwrap();
    let old = idx.get_scan_metrics("old").unwrap().unwrap();
    assert_eq!(old.summaries_reused, 7);
    assert_eq!(old.pass2_units_reused, None);
    assert_eq!(old.pass2_units_analyzed, None);

    let metrics = ScanMetrics::new();
    metrics
        .pass2
        .set(Pass2Stats {
            units_reused: 4,
            units_analysed: 0,
            ..Default::default()
        })
        .unwrap();
    idx.insert_scan_metrics("new", &metrics.snapshot()).unwrap();
    let saved = idx.get_scan_metrics("new").unwrap().unwrap();
    assert_eq!(saved.pass2_units_reused, Some(4));
    assert_eq!(saved.pass2_units_analyzed, Some(0));
}

#[test]
fn clear_preserves_scan_history_tables() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");

    let pool = index::Indexer::init(&db).unwrap();
    let idx = index::Indexer::from_pool("_scans", &pool).unwrap();
    idx.insert_scan(&index::ScanRecord {
        id: "scan-1".to_string(),
        status: "completed".to_string(),
        scan_root: td.path().display().to_string(),
        started_at: Some("2026-03-25T12:00:00Z".to_string()),
        finished_at: Some("2026-03-25T12:00:01Z".to_string()),
        duration_secs: Some(1.0),
        engine_version: Some("test".to_string()),
        languages: None,
        files_scanned: Some(1),
        files_skipped: Some(0),
        finding_count: Some(0),
        findings_json: Some("[]".to_string()),
        timing_json: None,
        error: None,
    })
    .unwrap();

    let proj_idx = index::Indexer::from_pool("proj", &pool).unwrap();
    proj_idx.clear().unwrap();

    let summaries = idx.list_scan_metadata_for_root(td.path(), 10).unwrap();
    assert_eq!(summaries.len(), 1);
    assert_eq!(summaries[0].finding_count, Some(0));
    assert!(summaries[0].findings_json.is_none());
    let snapshots = idx.list_scans_for_root(td.path(), 10).unwrap();
    assert_eq!(snapshots[0].findings_json.as_deref(), Some("[]"));

    let loaded = idx
        .get_scan("scan-1")
        .unwrap()
        .expect("scan history should survive index clears");
    assert_eq!(loaded.status, "completed");
}
