mod common;

use common::test_config;
use nyx_scanner::{scan_no_index, utils::config::AnalysisMode};
use std::collections::BTreeSet;

#[test]
fn http_reader_body_origins() {
    let source = r#"package inbox
import ("io"; "encoding/json"; "net/http"; "strings")

type envelope struct { Body io.Reader }
type localClient struct{}
func (*localClient) Do(*http.Request) (*envelope, error) { return nil, nil }

func response(r *http.Response) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func outbound(client *http.Client, incoming *http.Request) {
    r, _ := client.Do(incoming)
    if r == nil { return }
    defer r.Body.Close()
    data, _ := io.ReadAll(io.LimitReader(r.Body, 80))
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func outboundFactory(incoming *http.Request) {
    r, _ := transport().Do(incoming)
    data, _ := io.ReadAll(io.LimitReader(r.Body, 80))
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
func independent(r *http.Response, incoming *http.Request) {
    data, _ := io.ReadAll(io.MultiReader(r.Body,
        incoming.Body))
    var fields map[string]any
    json.Unmarshal(data, &fields) // mixed
}
func inbound(r *http.Request) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func overwritten(r *http.Response, req *http.Request) {
    r.Body = req.Body
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func escaped(r *http.Response, req *http.Request) {
    alias := r
    alias.Body = req.Body
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func nested(r *http.Response, req *http.Request) {
    { r := req
      data, _ := io.ReadAll(r.Body)
      var fields map[string]any
      json.Unmarshal(data, &fields) // report
    }
}
func mixedOutput(r *http.Response, req *http.Request) {
    data, _ := io.ReadAll(io.MultiReader(r.Body, strings.NewReader(req.FormValue("entry"))))
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func lookalike(c *localClient, incoming *http.Request) {
    r, _ := c.Do(incoming)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func shadowFactory(incoming *http.Request) {
    transport := func() *localClient { return &localClient{} }
    r, _ := transport().Do(incoming)
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields) // report
}
func literal() {
    data, _ := io.ReadAll(io.LimitReader(strings.NewReader("{}"), 80))
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("read.go"), source).unwrap();
    std::fs::write(
        dir.path().join("transport.go"),
        r#"package inbox
import web "net/http"
func transport() *web.Client { return web.DefaultClient }
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("consumer.go"),
        r#"package inbox
import ("io"; "encoding/json"; web "net/http")
func aliased(r *web.Response) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("other.go"),
        r#"package inbox
import ("io"; "encoding/json"; http "example.test/http")
func foreign(r *http.Response) {
    data, _ := io.ReadAll(r.Body)
    var fields map[string]any
    json.Unmarshal(data, &fields)
}
"#,
    )
    .unwrap();

    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &config).unwrap();
    let flows: Vec<_> = findings
        .iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
        .collect();
    let expected: BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter(|(_, l)| l.ends_with("// report") || l.ends_with("// mixed"))
        .map(|(i, _)| i + 1)
        .collect();
    let reported: BTreeSet<_> = flows
        .iter()
        .filter(|f| f.path.ends_with("read.go"))
        .map(|f| f.line)
        .collect();
    assert_eq!(reported, expected);
    assert!(!flows.iter().any(|f| f.path.ends_with("consumer.go")));
    assert!(flows.iter().any(|f| f.path.ends_with("other.go")));
    let mixed = source
        .lines()
        .position(|l| l.ends_with("// mixed"))
        .unwrap()
        + 1;
    let reader = source
        .lines()
        .position(|l| l.contains("incoming.Body"))
        .unwrap()
        + 1;
    let reference = source.lines().nth(reader - 1).unwrap();
    let expected_col = reference.find("incoming.Body").unwrap() + 1;
    for finding in flows
        .iter()
        .filter(|f| f.path.ends_with("read.go") && f.line == mixed)
    {
        let origin = finding.evidence.as_ref().unwrap().source.as_ref().unwrap();
        assert_eq!(
            (origin.line as usize, origin.col as usize),
            (reader, expected_col)
        );
        assert_eq!(origin.snippet.as_deref(), Some("incoming.Body"));
    }
}
