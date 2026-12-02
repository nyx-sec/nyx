use crate::database::index;

#[test]
fn index_write_queue_serializes_parallel_writes() {
    let td = tempfile::tempdir().unwrap();
    let db = td.path().join("nyx.sqlite");
    let pool = index::Indexer::init(&db).unwrap();
    let project = "proj";
    let writer =
        index::IndexWriteQueue::start_with_capacity(project, std::sync::Arc::clone(&pool), 2);
    let tx = writer.sender();

    let mut handles = Vec::new();
    for i in 0..16 {
        let path = td.path().join(format!("file_{i}.rs"));
        let source = format!("fn f_{i}() {{}}\n");
        std::fs::write(&path, &source).unwrap();
        let hash = index::Indexer::digest_bytes(source.as_bytes());
        let tx = tx.clone();
        handles.push(std::thread::spawn(move || {
            tx.enqueue(move |idx| {
                let file_id = idx.upsert_file_with_hash(&path, &hash)?;
                let issue_rows = [(String::from("test-rule"), String::from("LOW"), 1_i64, 0_i64)];
                idx.replace_issues(
                    file_id,
                    issue_rows
                        .iter()
                        .map(|(rule_id, severity, line, col)| index::IssueRow {
                            rule_id: rule_id.as_str(),
                            severity: severity.as_str(),
                            line: *line,
                            col: *col,
                        }),
                )?;
                Ok(())
            })
            .unwrap();
        }));
    }

    for handle in handles {
        handle.join().unwrap();
    }
    drop(tx);
    writer.finish("test").unwrap();

    let idx = index::Indexer::from_pool(project, &pool).unwrap();
    let files = idx.get_files(project).unwrap();
    assert_eq!(files.len(), 16);
    for path in files {
        assert_eq!(idx.get_issues_from_file(&path).unwrap().len(), 1);
    }
}
