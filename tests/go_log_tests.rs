use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::{collections::BTreeSet, path::Path};

fn config() -> Config {
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    config.scanner.verify = false;
    config.scanner.read_vcsignore = false;
    config.scanner.include_nonprod = true;
    config
}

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
    let config = config();
    let findings = nyx_scanner::scan_no_index(&dir, &config).unwrap();
    assert!(
        findings
            .iter()
            .all(|d| !(d.path.ends_with("fixed_result.go") && d.id == "cfg-unguarded-sink"))
    );
    let found: BTreeSet<_> = findings
        .into_iter()
        .filter(|d| d.id.starts_with("taint-log-injection"))
        .map(|d| {
            (
                Path::new(&d.path)
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned(),
                d.line,
            )
        })
        .collect();
    assert_eq!(found, expected);
}

#[test]
fn go_log_builtin_proofs_follow_sibling_declarations() {
    use nyx_scanner::{commands::scan::scan_with_index_parallel, database::index::Indexer};

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("project");
    std::fs::create_dir(&root).unwrap();
    let source = root.join("record.go");
    std::fs::write(
        &source,
        r#"package records
import ("log"; "net/http")
func quoted(v string) { log.Printf("%q", v) }
func record(r *http.Request) {
    v := string(r.FormValue("topic"))
    quoted(v)
    size := len(v)
    log.Printf("%d", size)
}
"#,
    )
    .unwrap();
    let sibling = root.join("scalar.go");
    let harmless = "package records\n";
    let shadowed = r#"package records
import "fmt"
type string []byte
func (s string) Format(out fmt.State, verb rune) { out.Write(s) }
func len(s string) string { return s }
"#;
    let config = config();
    let index = Indexer::init(&dir.path().join("snapshot.sqlite")).unwrap();
    let count = |ds: Vec<nyx_scanner::commands::scan::Diag>| {
        ds.into_iter()
            .filter(|d| d.id.starts_with("taint-log-injection"))
            .count()
    };
    for (declarations, expected) in [(harmless, 0), (shadowed, 2), (harmless, 0)] {
        std::fs::write(&sibling, declarations).unwrap();
        let fresh = nyx_scanner::scan_no_index(&root, &config).unwrap();
        let indexed =
            scan_with_index_parallel("go-records", index.clone(), &config, false, &root).unwrap();
        assert_eq!(count(fresh), expected);
        assert_eq!(count(indexed), expected);
    }
}

#[test]
fn private_template_cache_requires_a_closed_package() {
    let dir = tempfile::tempdir().unwrap();
    let record = dir.path().join("record.go");
    std::fs::write(
        &record,
        r#"package records
import ("bytes"; "log"; "net/http"; "text/template")
var label = template.Must(template.New("label").Parse("{{.Title}}"))
func view() *template.Template { return label }
func report(r *http.Request) {
    row := &struct {Title string}{}
    row.Title = r.FormValue("title")
    if err := view().Execute(new(bytes.Buffer), row); err != nil { log.Print(err) }
}
"#,
    )
    .unwrap();
    let count = || {
        nyx_scanner::scan_no_index(dir.path(), &config())
            .unwrap()
            .iter()
            .filter(|d| d.id.starts_with("taint-log-injection"))
            .count()
    };
    assert_eq!(count(), 0);
    std::fs::write(dir.path().join("callbacks.go"), r#"package records
import ("errors"; "text/template")
func init() {
    label.Funcs(template.FuncMap{"check": func(s string) (string,error) { return "",errors.New(s) }})
    template.Must(label.Parse("{{check .Title}}"))
}
"#).unwrap();
    assert_eq!(count(), 1);
}

#[test]
fn private_template_writer_must_resolve_at_every_use() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("record.go");
    let template = r#"package records
import ("bytes"; "errors"; "io"; "log"; "net/http"; "text/template")
type echo struct{}
func (echo) Write(b []byte) (int,error) { return 0,errors.New(string(b)) }
func render(_ int, out io.Writer, r *http.Request) {
    row := &struct{ Title string }{r.FormValue("title")}
    tmpl := template.Must(template.New("label").Parse("{{.Title}}"))
    BEFORE
    if err := tmpl.Execute(out, row); err != nil { log.Print(err) }
}
func handle(r *http.Request) { render(0, new(bytes.Buffer), r) }
"#;
    for (setup, extra, exported, expected) in [
        ("", "", false, 0),
        (
            "",
            "func next(r *http.Request) { render(0, echo{}, r) }",
            false,
            1,
        ),
        ("", "var indirect = render", false, 1),
        ("out = echo{}", "", false, 1),
        ("p := &out; *p = echo{}", "", false, 1),
        ("", "", true, 1),
    ] {
        let mut source = template.replace("BEFORE", setup);
        source.push_str(extra);
        if exported {
            source = source.replace("render(", "Render(");
        }
        std::fs::write(&path, source).unwrap();
        let count = nyx_scanner::scan_no_index(dir.path(), &config())
            .unwrap()
            .iter()
            .filter(|d| d.id.starts_with("taint-log-injection"))
            .count();
        assert_eq!(count, expected, "{setup} {extra} exported={exported}");
    }
}
