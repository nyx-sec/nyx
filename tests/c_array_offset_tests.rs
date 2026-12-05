use nyx_scanner::{scan_no_index, utils::Config};
use std::{collections::BTreeSet, fs};

#[test]
fn reports_indexed_writes_before_a_local_array() {
    let dir = tempfile::tempdir().unwrap();
    for file in ["rows.c", "columns.cpp"] {
        let code = r#"
void record_rows(int choice, unsigned char *caller) {
    unsigned char cells[32];
    unsigned char *cursor = cells - 2;
    for (int n = 0; n < 4; ++n) cursor[n] = 0; // before

    unsigned char *one_based = cells - 1;
    for (int n = 1; n < 4; ++n) one_based[n] = 0;

    unsigned char *inside = cells + 5;
    unsigned char *back = inside - 3;
    for (int n = 0; n < 3; ++n) back[n] = 0;

    unsigned char *incoming = caller - 2;
    for (int n = 0; n < 2; ++n) incoming[n] = 0;

    unsigned char *joined;
    if (choice) joined = cells - 3;
    else joined = cells;
    for (int n = 0; n < 2; ++n) joined[n] = 0;
}
"#;
        fs::write(dir.path().join(file), code).unwrap();
    }
    let mut cfg = Config::default();
    cfg.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &cfg).unwrap();
    let found: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.id == "cfg-buffer-underwrite")
        .map(|f| {
            (
                std::path::Path::new(&f.path)
                    .file_name()
                    .unwrap()
                    .to_owned(),
                f.line,
            )
        })
        .collect();
    let expected = ["rows.c", "columns.cpp"]
        .into_iter()
        .map(|file| (std::ffi::OsString::from(file), 5))
        .collect();
    assert_eq!(found, expected);
}
