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

#[test]
fn checks_converted_loop_entry_and_macro_effects() {
    let dir = tempfile::tempdir().unwrap();
    let fixture = r#"
#include <stdint.h>
#define advance() (p = origin + 4)
#define strlen(x) break
void empty(void) {
    char origin[16];
    char *p = origin - 2;
    for (int i = 0; i < (uint8_t)256; ++i) p[i] = 1;
}
void adjusted(void) {
    char origin[16];
    char *p = origin - 2;
    advance();
    for (int i = 0; i < 4; ++i) p[i] = 1;
}
void exited(void) {
    char origin[16];
    char *p = origin - 2;
    for (int i = 0; i < 4; ++i) { strlen(origin); p[i] = 1; }
}
void wrapped(void) {
    char origin[16];
    char *p = origin - 6;
    for (uint8_t i = 260; i < 8; ++i) p[i] = 1;
}
void counted(void) {
    char origin[16];
    char *p = origin - 2;
    for (int i = 0; i < sizeof(origin) / sizeof(*origin); ++i) p[i] = 1;
}
void local_bound(void) {
    char origin[16];
    char *p = (char *)(origin - 1);
    int end = 3;
    for (int i = 0; i < end; ++i) p[i] = 1;
}
void changed_units(void) {
    int origin[16];
    char *p = (char *)(origin + 2) - 2;
    int end = 3;
    for (int i = 0; i < end; ++i) p[i] = 1;
}
"#;
    for ext in ["c", "cpp"] {
        fs::write(dir.path().join(format!("entries.{ext}")), fixture).unwrap();
    }
    let mut config = Config::default();
    config.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &config).unwrap();
    let actual: BTreeSet<_> = findings
        .iter()
        .filter(|f| f.id == "cfg-buffer-underwrite")
        .map(|f| {
            (
                std::path::Path::new(&f.path)
                    .extension()
                    .unwrap()
                    .to_owned(),
                f.line,
                f.message.clone().expect("underwrite finding has a message"),
            )
        })
        .collect();
    let expected: BTreeSet<_> = ["c", "cpp"]
        .into_iter()
        .flat_map(|ext| {
            [(24, "2 elements"), (29, "2 elements"), (35, "1 element")].map(|(line, distance)| {
                (std::ffi::OsString::from(ext), line,
                 format!("The first indexed write through `p` is at least {distance} before its array"))
            })
        })
        .collect();
    assert_eq!(actual, expected);
}
