mod common;

use common::test_config;
use nyx_scanner::{scan_no_index, utils::config::AnalysisMode};

#[test]
fn anonymous_decode_fields_keep_their_lexical_owner() {
    let code = r#"package desk
import (json "encoding/json"; "net/http"; "os"; "strings")
func browse(req *http.Request) {
    var ( form, spare struct { Name string; Key string `json:"-"`; hidden string } )
    json.NewDecoder(req.Body).Decode(&form) // body1
    os.Open(form.Name) // report body1
    os.Open(form.Key)
    os.Open(form.hidden)
    os.Open(spare.Name)
    { var form struct { Name string }; os.Open(form.Name) }
    os.Open(form.Name) // report body1
    form.Name = "index"
    os.Open(form.Name)
}
type localDecoder struct{}
func (localDecoder) Decode(any) {}
func selectFields(req *http.Request, clear bool) {
    var a, b struct {
        Name string `json:"same"`
        Alt string `json:"same"`
        File string `json:"extra,omitempty"`
    }
    json.NewDecoder(req.Body).Decode(&a) // body2
    os.Open(a.Name)
    os.Open(a.Alt)
    if clear { a = b }
    os.Open(a.File) // report body2
    a = b
    os.Open(a.File)
    dec := json.NewDecoder(req.Body) // body3
    dec.Decode(&a)
    os.Open(a.File) // report body3
    var local localDecoder
    local.Decode(&b)
    os.Open(b.File)
}
func rotate(req *http.Request) {
    var a, b struct { File string `json:"clé"`; Alt string }
    json.NewDecoder(req.Body).Decode(&a) // body4
    a.Alt = "known"
    a.File = a.File + ".txt"
    os.Open(a.File) // report body4
    a, b = b, a
    os.Open(a.File)
    os.Open(b.File) // report body4
    os.Open(b.Alt)
    b = struct { File string `json:"clé"`; Alt string }{File: b.File}
    os.Open(b.File) // report body4
    os.Open(b.Alt)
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
        .map(|f| {
            (
                f.line,
                f.evidence.as_ref().unwrap().source.as_ref().unwrap().line as usize,
            )
        })
        .collect();
    lines.sort_unstable();
    let expected: Vec<_> = code
        .lines()
        .enumerate()
        .filter_map(|(i, line)| {
            let (_, source) = line.split_once("// report ")?;
            let marker = format!("// {source}");
            let source_line = code.lines().position(|s| s.ends_with(&marker)).unwrap();
            Some((i + 1, source_line + 1))
        })
        .collect();
    assert_eq!(lines, expected);
}
