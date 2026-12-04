use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::{collections::BTreeSet, path::Path};

#[test]
fn go_log_reports_only_unescaped_record_values() {
    let dir = Path::new(env!("NYX_TEST_DATA_ROOT")).join("tests/fixtures/log_records/go");
    let source = std::fs::read_to_string(dir.join("record.go")).unwrap();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, s)| s.ends_with("// record").then_some(i + 1))
        .collect();
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    config.scanner.verify = false;
    config.scanner.read_vcsignore = false;
    config.scanner.include_nonprod = true;
    let found: BTreeSet<_> = nyx_scanner::scan_no_index(&dir, &config)
        .unwrap()
        .into_iter()
        .filter(|d| d.id.starts_with("taint-log-injection"))
        .map(|d| d.line as usize)
        .collect();
    assert_eq!(found, expected);
}
