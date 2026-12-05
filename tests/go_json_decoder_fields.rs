mod common;

use common::test_config;
use nyx_scanner::{scan_no_index, utils::config::AnalysisMode};

#[test]
fn anonymous_decode_fields_keep_their_lexical_owner() {
    let code = r#"package desk
import ("encoding/json"; "net/http"; "os"; "strings")
func browse(req *http.Request) {
    var ( form, spare struct { Name string; Key string `json:"-"`; hidden string } )
    json.NewDecoder(req.Body).Decode(&form)
    os.Open(form.Name) // report
    os.Open(form.Key)
    os.Open(form.hidden)
    os.Open(spare.Name)
    { var form struct { Name string }; os.Open(form.Name) }
    os.Open(form.Name) // report
    form.Name = "index"
    os.Open(form.Name)
}
func other() {
    var form struct { Name string }
    json.NewDecoder(strings.NewReader("{}")).Decode(&form)
    os.Open(form.Name)
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("desk.go"), code).unwrap();
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &cfg).unwrap();
    let mut lines: Vec<_> = findings
        .iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
        .map(|f| f.line)
        .collect();
    lines.sort_unstable();
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter(|(_, text)| text.ends_with("// report"))
        .map(|(index, _)| index + 1)
        .collect();
    assert_eq!(lines, expected);
}
