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

#[test]
fn decoded_fields_reach_only_the_matching_method_and_slice_contents() {
    let sources = r#"package inbox
import ("encoding/json"; "net/http"; "os"; "strings"; desk "example.test/desk")
type Store struct { service *desk.Store }
func (*Store) Note(w http.ResponseWriter, value string) { w.Header().Set("X-Note", value) }
func (*Store) Show(w http.ResponseWriter, value string) {}
func (h *Store) Quiet(w http.ResponseWriter, r *http.Request) {
    var p struct { Value string }
    json.NewDecoder(r.Body).Decode(&p)
    h.service.Note(w, p.Value)
    writeJSON(w, p.Value)
}
func (h *Store) Direct(w http.ResponseWriter, r *http.Request) {
    var p struct { Value string }
    json.NewDecoder(r.Body).Decode(&p) // header
    h.Note(w, p.Value)
}
func (h *Store) Cross(w http.ResponseWriter, r *http.Request) {
    var p struct { Value string }
    json.NewDecoder(r.Body).Decode(&p) // header
    h.service.Show(w, p.Value)
}
func Empty(r *http.Request) {
    var p struct { Value string }
    json.NewDecoder(r.Body).Decode(&p)
    items := make([]string, 0, len(p.Value))
    os.Open(strings.Join(items, ""))
}
func Filled(r *http.Request) {
    var p struct { Value string }
    json.NewDecoder(r.Body).Decode(&p) // file
    items := make([]string, 0, len(p.Value))
    items = append(items, p.Value)
    os.Open(items[0])
}
"#;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("desk")).unwrap();
    std::fs::write(root.join("go.mod"), "module example.test\n").unwrap();
    std::fs::write(root.join("handlers.go"), sources).unwrap();
    std::fs::write(
        root.join("headers.go"),
        r#"package inbox
import ("net/http"; "encoding/json")
func writeJSON(w http.ResponseWriter, body string) {
    w.Header().Set("Content-Type", "application/json")
    json.NewEncoder(w).Encode(body)
}"#,
    )
    .unwrap();
    std::fs::write(
        root.join("desk/service.go"),
        r#"package inbox
import "net/http"
type Store struct{}
func (*Store) Note(w http.ResponseWriter, value string) {}
func (*Store) Show(w http.ResponseWriter, value string) { w.Header().Set("X-Note",value) }
"#,
    )
    .unwrap();
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let mut actual: Vec<_> = scan_no_index(root, &cfg)
        .unwrap()
        .into_iter()
        .filter(|f| f.id.starts_with("taint-"))
        .map(|f| {
            let source = f.evidence.unwrap().source.unwrap();
            assert!(source.path.ends_with("handlers.go"));
            (
                source.line as usize,
                f.id.split_whitespace().next().unwrap().to_owned(),
            )
        })
        .collect();
    actual.sort_unstable();
    let expected: Vec<_> = sources
        .lines()
        .enumerate()
        .filter_map(|(i, text)| {
            let id = if text.ends_with("// header") {
                "taint-header-injection"
            } else if text.ends_with("// file") {
                "taint-unsanitised-flow"
            } else {
                return None;
            };
            Some((i + 1, id.to_owned()))
        })
        .collect();
    assert_eq!(actual, expected);
}
