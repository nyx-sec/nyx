mod common;

use common::scan_fixture_dir;
use nyx_scanner::labels::Cap;
use nyx_scanner::utils::config::AnalysisMode;
use std::collections::BTreeSet;

#[test]
fn go_websocket_dial_tracks_only_the_destination() {
    let dir = tempfile::tempdir().unwrap();
    let gorilla = "github.com/gorilla/websocket";
    let xnet = "golang.org/x/net/websocket";
    let coder = "github.com/coder/websocket";
    let nhooyr = "nhooyr.io/websocket";
    std::fs::write(dir.path().join("local.go"),
        "package trace\nimport \"net/http\"\ntype localDialer struct{}\nfunc (localDialer) Dial(string, http.Header) {}"
    ).unwrap();
    let cases = [
        (
            "allocated",
            gorilla,
            "",
            "d := new(ws.Dialer); d.Dial(value, nil)",
            true,
        ),
        (
            "wrapped",
            gorilla,
            "",
            "consume(ws.DefaultDialer.Dial(value, nil))",
            true,
        ),
        (
            "fixed_wrapped",
            gorilla,
            "",
            "consume(ws.DefaultDialer.Dial(\"wss://example.invalid\", http.Header{\"X-Trace\": {value}}))",
            false,
        ),
        (
            "default",
            gorilla,
            "",
            "_, _, _ = ws.DefaultDialer.Dial(value, nil)",
            true,
        ),
        (
            "built",
            gorilla,
            "",
            "d := &ws.Dialer{}; d.DialContext(r.Context(), value, nil)",
            true,
        ),
        (
            "formal",
            gorilla,
            ", dialer *ws.Dialer",
            "dialer.Dial(value, nil)",
            true,
        ),
        (
            "field",
            gorilla,
            ", client struct{ dialer *ws.Dialer }",
            "client.dialer.Dial(value, nil)",
            true,
        ),
        (
            "copy",
            gorilla,
            "",
            "d := ws.DefaultDialer; d.Dial(value, nil)",
            true,
        ),
        (
            "dereferenced",
            gorilla,
            "",
            "d := *ws.DefaultDialer; d.Dial(value, nil)",
            true,
        ),
        (
            "parenthesized",
            gorilla,
            "",
            "(ws.DefaultDialer).DialContext(r.Context(), value, nil)",
            true,
        ),
        (
            "signature_scope",
            gorilla,
            ", d localDialer",
            "var _ func(d *ws.Dialer); d.Dial(value, nil)",
            false,
        ),
        (
            "nested_inline",
            gorilla,
            "",
            "consume(ws.DefaultDialer.Dial(r.FormValue(\"route\"), nil))",
            true,
        ),
        (
            "nested_siblings",
            gorilla,
            "",
            "pair(result(ws.DefaultDialer.Dial(\"wss://example.invalid\", nil)), result(ws.DefaultDialer.Dial(value, nil)))",
            true,
        ),
        (
            "fixed_siblings",
            gorilla,
            "",
            "pair(result(ws.DefaultDialer.Dial(\"wss://example.invalid\", http.Header{\"X-Tag\": {value}})), value)",
            false,
        ),
        (
            "method_expression",
            gorilla,
            "",
            "(*ws.Dialer).Dial(ws.DefaultDialer, value, nil)",
            true,
        ),
        (
            "method_alias",
            gorilla,
            "",
            "type Outbound = *ws.Dialer; Outbound.DialContext(ws.DefaultDialer, r.Context(), value, nil)",
            true,
        ),
        (
            "fixed_method_alias",
            gorilla,
            "",
            "type Outbound = *ws.Dialer; Outbound.DialContext(ws.DefaultDialer, r.Context(), \"wss://example.invalid\", http.Header{\"X-Route\": {value}})",
            false,
        ),
        (
            "origin",
            xnet,
            "",
            "ws.Dial(value, \"chat\", \"https://example.invalid\")",
            true,
        ),
        (
            "options",
            coder,
            "",
            "ws.Dial(r.Context(), value, nil)",
            true,
        ),
        (
            "legacy",
            nhooyr,
            "",
            "ws.Dial(r.Context(), value, nil)",
            true,
        ),
        (
            "inline",
            coder,
            "",
            "ws.Dial(r.Context(), r.FormValue(\"dest\"), nil)",
            true,
        ),
        (
            "header",
            gorilla,
            "",
            "ws.DefaultDialer.Dial(\"wss://example.invalid\", http.Header{\"X-Trace\": {value}})",
            false,
        ),
        (
            "protocol",
            xnet,
            "",
            "ws.Dial(\"wss://example.invalid\", value, value)",
            false,
        ),
        (
            "option",
            coder,
            "",
            "ws.Dial(r.Context(), \"wss://example.invalid\", &ws.DialOptions{Subprotocols: []string{value}})",
            false,
        ),
        (
            "foreign",
            "example.org/websocket",
            "",
            "ws.Dial(r.Context(), value, nil)",
            false,
        ),
        (
            "foreign_type",
            "example.org/websocket",
            ", dialer *ws.Dialer",
            "dialer.Dial(value, nil)",
            false,
        ),
        (
            "shadow",
            coder,
            ", ws localDialer",
            "ws.Dial(value, nil)",
            false,
        ),
        (
            "inner",
            gorilla,
            ", dialer *ws.Dialer",
            "{ var dialer localDialer; dialer.Dial(value, nil) }",
            false,
        ),
    ];
    let mut expected = BTreeSet::new();
    for (name, import, params, call, reports) in cases {
        let file = format!("{name}.go");
        let decl = match name {
            "wrapped" => "func consume(*ws.Conn, *http.Response, error) {}",
            "nested_siblings" => {
                "func pair(string,string) {}\nfunc result(*ws.Conn, *http.Response, error) string { return \"\" }"
            }
            "shadow" => "type options = ws.DialOptions",
            _ => "",
        };
        let read = if matches!(name, "inline" | "nested_inline") {
            ""
        } else {
            "value := r.FormValue(\"dest\")"
        };
        let source = format!(
            "package trace\nimport ws \"{import}\"\nimport \"net/http\"\n{decl}\nfunc handle_{name}(r *http.Request{params}) {{\n{read}\n{call}\n}}"
        );
        std::fs::write(dir.path().join(&file), source).unwrap();
        if reports {
            expected.insert(file);
        }
    }
    let actual = scan_fixture_dir(dir.path(), AnalysisMode::Full)
        .into_iter()
        .filter(|d| {
            d.evidence
                .as_ref()
                .is_some_and(|e| e.sink_caps & Cap::SSRF.bits() != 0)
        })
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

#[test]
fn go_websocket_dial_uses_lexical_types_and_preserves_other_sinks() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("generic.go"),
        r#"package typed
import "net/http"
import ws "github.com/gorilla/websocket"
type Port = ws.Dialer
func inspect[Port interface { Dial(string, http.Header) }](r *http.Request, d Port) {
    value := r.FormValue("route")
    d.Dial(value, nil)
}
"#,
    )
    .unwrap();
    std::fs::write(
        dir.path().join("mixed.go"),
        r#"package typed
import "net/http"
import "os"
import ws "github.com/gorilla/websocket"
func status(*ws.Conn, *http.Response, error) string { return "" }
func fileStatus([]byte, error) string { return "" }
func checkBoth(string, string) {}
func inspectBoth(r *http.Request) {
    route := r.FormValue("route")
    path := r.FormValue("name")
    checkBoth(status(ws.DefaultDialer.Dial(route, nil)), fileStatus(os.ReadFile(path)))
}
"#,
    )
    .unwrap();
    let mut mixed = 0;
    for diagnostic in scan_fixture_dir(dir.path(), AnalysisMode::Full) {
        let Some(evidence) = diagnostic.evidence else {
            continue;
        };
        if diagnostic.path.ends_with("generic.go") {
            assert_eq!(evidence.sink_caps & Cap::SSRF.bits(), 0);
        } else if diagnostic.path.ends_with("mixed.go") {
            mixed |= evidence.sink_caps;
        }
    }
    let wanted = (Cap::SSRF | Cap::FILE_IO).bits();
    assert_eq!(mixed & wanted, wanted);
}
