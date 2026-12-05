mod common;

use common::scan_fixture_dir;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn rust_string_mutation_changes_later_reads_of_the_receiver() {
    let cases = [
        (
            "append",
            "let mut out = String::new(); out.push_str(&part); std::fs::read(out);",
            true,
        ),
        (
            "keep_old",
            "let mut out: String = part; out.push_str(\"/leaf\"); std::fs::read(out);",
            true,
        ),
        (
            "clear",
            "let mut out: String = part; out.clear(); std::fs::read(out);",
            false,
        ),
        (
            "saved_copy",
            "let mut out: String = part; let saved = out.clone(); out.clear(); std::fs::read(saved);",
            true,
        ),
        (
            "distinct",
            "let mut out: String = part; let mut separate = String::new(); separate.clear(); std::fs::read(out);",
            true,
        ),
        (
            "prior",
            "let mut out = String::new(); std::fs::read(&out); out.push_str(&part);",
            false,
        ),
        (
            "local_type",
            "struct Buffer; impl Buffer { fn push_str(&mut self, _: &str) {} } let mut out = Buffer; out.push_str(&part); std::fs::read(\"fixed\");",
            false,
        ),
    ];
    let dir = tempfile::tempdir().unwrap();
    let mut expected = BTreeSet::new();
    for (name, body, detected) in cases {
        let file = format!("{name}.rs");
        let source = format!(
            "fn view(r: &local::WebRequest, reply: &mut local::WebResponse) {{ let part: String = r.param(\"input\"); {body} }}"
        );
        std::fs::write(dir.path().join(&file), source).unwrap();
        if detected {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| d.id.starts_with("taint-"))
        .map(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .unwrap()
                .to_string_lossy()
                .into_owned()
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(actual, expected);
}
