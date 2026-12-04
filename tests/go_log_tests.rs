use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::{collections::BTreeSet, path::Path};

#[test]
fn go_log_reports_only_unescaped_record_values() {
    let dir = Path::new(env!("NYX_TEST_DATA_ROOT")).join("tests/fixtures/log_records/go");
    let mut expected = BTreeSet::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        let file = entry.unwrap().path();
        let source = std::fs::read_to_string(&file).unwrap();
        let name = file.file_name().unwrap().to_string_lossy();
        for (idx, line) in source.lines().enumerate() {
            if line.ends_with("// record") {
                expected.insert((name.to_string(), idx + 1));
            }
        }
    }
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    config.scanner.verify = false;
    config.scanner.read_vcsignore = false;
    config.scanner.include_nonprod = true;
    let found: BTreeSet<_> = nyx_scanner::scan_no_index(&dir, &config)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("taint-log-injection"))
        .map(|d| {
            (
                Path::new(&d.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                d.line as usize,
            )
        })
        .collect();
    assert_eq!(found, expected);
}
