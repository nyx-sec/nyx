use nyx_scanner::{labels::Cap, scan_no_index, utils::Config};
use std::fs;

#[test]
fn c_variadic_calls_bind_only_fixed_arguments() {
    for (ext, split) in [("c", false), ("c", true), ("cpp", false), ("cpp", true)] {
        for (args, expected) in [
            ("record, 7", true),
            ("record", true),
            ("\"status\", record", false),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let caller = format!(
                r#"#include <stdio.h>
void report(const char *, ...);
void submit(FILE *src) {{
    char record[40];
    fgets(record, sizeof record, src);
    report({args});
}}
"#
            );
            let wrapper = r#"#include <stdio.h>
void report(const char *path, ...) {
    FILE *f = fopen(path, "r");
    if (f) fclose(f);
}
"#;
            let path = dir.path().join(format!("submit.{ext}"));
            if split {
                fs::write(path, caller).unwrap();
                fs::write(dir.path().join(format!("report.{ext}")), wrapper).unwrap();
            } else {
                fs::write(path, caller + wrapper).unwrap();
            }
            let mut cfg = Config::default();
            cfg.scanner.verify = false;
            let findings = scan_no_index(dir.path(), &cfg).unwrap();
            let path_flow = findings.iter().any(|f| {
                f.id.starts_with("taint-")
                    && f.evidence
                        .as_ref()
                        .is_some_and(|e| e.sink_caps & Cap::FILE_IO.bits() != 0)
            });
            assert_eq!(path_flow, expected, "{ext} split={split} args={args}");
        }
    }
}
