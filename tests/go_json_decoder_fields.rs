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

#[test]
fn vendored_receivers_follow_the_importing_module_and_its_manifest() {
    use nyx_scanner::{commands::scan::scan_with_index_parallel, database::index::Indexer};
    use std::{collections::BTreeSet, fs, path::Path};

    let caller = r#"package api
import ("encoding/json"; "net/http"; remote "library.test/records/service")
type Store struct { remote *remote.Store }
func (*Store) Show(w http.ResponseWriter, s string) {}
func (*Store) Quiet(w http.ResponseWriter, s string) {}
func (s *Store) First(w http.ResponseWriter, r *http.Request) {
    var form struct{ Name string }
    json.NewDecoder(r.Body).Decode(&form)
    s.remote.Show(w, form.Name)
}
func (s *Store) Second(w http.ResponseWriter, r *http.Request) {
    var form struct{ Name string }
    json.NewDecoder(r.Body).Decode(&form)
    s.remote.Quiet(w, form.Name)
}
"#;
    let manifest =
        "# library.test/records v1.0.0\n## explicit; go 1.22\nlibrary.test/records/service\n";
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path().join("project");
    let module = |name| {
        format!("module company.test/{name}\n\ngo 1.22\n\nrequire library.test/records v1.0.0\n")
    };
    for (name, sink, safe) in [("first", "Show", "Quiet"), ("second", "Quiet", "Show")] {
        let dir = root.join(name);
        let dep = dir.join("vendor/library.test/records/service");
        fs::create_dir_all(&dep).unwrap();
        fs::write(dir.join("go.mod"), module(name)).unwrap();
        fs::write(dir.join("vendor/modules.txt"), manifest).unwrap();
        fs::write(dir.join("handlers.go"), caller).unwrap();
        fs::write(dep.join("store.go"), format!(
            "package service\nimport \"net/http\"\ntype Store struct{{}}\nfunc (*Store) {sink}(w http.ResponseWriter, value string) {{ w.Header().Set(\"X-Name\", value) }}\nfunc (*Store) {safe}(w http.ResponseWriter, value string) {{}}\n"
        )).unwrap();
    }
    let pool = Indexer::init(&temp.path().join("issues.sqlite")).unwrap();
    let mut config = test_config(AnalysisMode::Full);
    config.scanner.verify = false;
    let verify = |expected: &[(&str, usize)]| {
        let expected: BTreeSet<_> = expected
            .iter()
            .map(|(name, line)| {
                (
                    format!("{name}/handlers.go"),
                    *line,
                    format!("{name}/vendor/library.test/records/service/store.go"),
                    4,
                )
            })
            .collect();
        for findings in [
            scan_no_index(&root, &config).unwrap(),
            scan_with_index_parallel("vendor", pool.clone(), &config, false, &root).unwrap(),
        ] {
            let actual: BTreeSet<_> = findings
                .into_iter()
                .filter(|f| f.id.starts_with("taint-header-injection"))
                .map(|f| {
                    let source = f.evidence.unwrap().source.unwrap();
                    let relative = |p: &str| {
                        Path::new(p)
                            .strip_prefix(&root)
                            .unwrap()
                            .to_string_lossy()
                            .replace('\\', "/")
                    };
                    (
                        relative(&source.path),
                        source.line as usize,
                        relative(&f.path),
                        f.line,
                    )
                })
                .collect();
            assert_eq!(actual, expected);
        }
    };
    let both = [("first", 8), ("second", 13)];
    verify(&both);
    let first = root.join("first");
    let first_manifest = first.join("vendor/modules.txt");
    fs::write(
        first.join("go.mod"),
        module("first").replace("go 1.22", "go 1.13"),
    )
    .unwrap();
    verify(&[("second", 13)]);
    fs::write(
        first.join("go.mod"),
        module("first").replace("go 1.22", "go 1.14"),
    )
    .unwrap();
    verify(&both);

    // An explicitly bound qualifier can also be the basename of an unrelated
    // import. Its package clause gives that import a different local name.
    let decoy = first.join("vendor/library.test/records/remote");
    fs::create_dir_all(&decoy).unwrap();
    fs::write(decoy.join("store.go"), "package records\nimport \"net/http\"\ntype Store struct{}\nfunc (*Store) Show(w http.ResponseWriter, s string) {}\nfunc (*Store) Quiet(w http.ResponseWriter, s string) { w.Header().Set(\"X-Name\", s) }\n").unwrap();
    fs::write(
        &first_manifest,
        format!("{manifest}library.test/records/remote\n"),
    )
    .unwrap();
    let imports = r#"remote "library.test/records/service"; "library.test/records/remote""#;
    let both_imports = caller.replace(r#"remote "library.test/records/service""#, imports);
    fs::write(
        first.join("handlers.go"),
        format!("{both_imports}var _ records.Store\n"),
    )
    .unwrap();
    verify(&both);
    fs::write(
        first.join("handlers.go"),
        caller
            .replace(
                r#"remote "library.test/records/service""#,
                r#""library.test/records/service""#,
            )
            .replace("remote.Store", "ledger.Store"),
    )
    .unwrap();
    let store = first.join("vendor/library.test/records/service/store.go");
    let original = fs::read_to_string(&store).unwrap();
    fs::write(
        &store,
        original.replace("package service", "package ledger"),
    )
    .unwrap();
    verify(&both);
    fs::write(&store, original).unwrap();
    fs::write(first.join("handlers.go"), caller).unwrap();
    fs::write(
        &first_manifest,
        "# library.test/other v1.0.0\nlibrary.test/records/service\n",
    )
    .unwrap();
    verify(&[("second", 13)]);
    fs::write(&first_manifest, manifest).unwrap();
    verify(&both);
    fs::write(
        root.join("go.work"),
        "go 1.22\nuse (\n ./first\n ./second\n)\n",
    )
    .unwrap();
    verify(&[]);
    fs::remove_file(root.join("go.work")).unwrap();
    fs::write(root.join("second/go.mod"), module("first")).unwrap();
    verify(&[]);
    fs::write(root.join("second/go.mod"), module("second")).unwrap();
    fs::write(
        &first_manifest,
        format!("{manifest}{}", "# comment\n".repeat(8192)),
    )
    .unwrap();
    verify(&[("second", 13)]);

    #[cfg(unix)]
    {
        let nested = first.join("addon");
        let dep = nested.join("vendor/library.test/records/service");
        fs::create_dir_all(&dep).unwrap();
        fs::write(&first_manifest, manifest).unwrap();
        fs::write(nested.join("vendor/modules.txt"), manifest).unwrap();
        fs::copy(
            root.join("second/vendor/library.test/records/service/store.go"),
            dep.join("store.go"),
        )
        .unwrap();
        fs::write(nested.join("handlers.go"), caller).unwrap();
        let linked = nested.join("go.mod");
        fs::write(root.join("addon.mod"), module("addon")).unwrap();
        std::os::unix::fs::symlink("../../addon.mod", &linked).unwrap();
        verify(&[("first", 8), ("first/addon", 13), ("second", 13)]);

        fs::write(temp.path().join("outside.mod"), module("outside")).unwrap();
        fs::remove_file(&linked).unwrap();
        std::os::unix::fs::symlink("../../../outside.mod", linked).unwrap();
        verify(&both);
    }
}

#[test]
fn decoded_fields_written_to_hashes_and_responses_keep_distinct_sinks() {
    let code = r#"package notes
import ("encoding/json"; digest "crypto/sha256"; "crypto/sha512"; streams "io"; "fmt"; "net/http")
type producer struct { New func() streams.Writer }
func output(w http.ResponseWriter, x string) string { streams.WriteString(w,x); return x }
func chooseWriter(a,b streams.Writer) streams.Writer { return b }
func store(w http.ResponseWriter, r *http.Request, choose bool) {
    var form struct { Text string }
    json.NewDecoder(r.Body).Decode(&form)
    h := digest.New()
    streams.WriteString(h, form.Text) // digest
    fmt.Fprint(sha512.New384(), form.Text) // digest
    streams.WriteString(w, form.Text) // response
    var target streams.Writer = digest.New()
    if choose { target = w }
    streams.WriteString(target, form.Text) // response
    digest := producer{New:func() streams.Writer { return w }}
    h2 := digest.New()
    streams.WriteString(h2, form.Text) // response
    other := sha512.New()
    streams.WriteString(chooseWriter(other,w), form.Text) // response
    inside := sha512.New()
    streams.WriteString(inside, output(w, form.Text)) // nested
}
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("notes.go"), code).unwrap();
    let mut cfg = test_config(AnalysisMode::Full);
    cfg.scanner.verify = false;
    let findings = scan_no_index(dir.path(), &cfg).unwrap();
    let reported: std::collections::BTreeSet<_> = findings
        .iter()
        .filter(|f| f.id.starts_with("taint-unsanitised-flow"))
        .map(|f| f.line)
        .collect();
    for (index, line) in code.lines().enumerate() {
        if line.ends_with("// digest") || line.ends_with("// response") {
            assert_eq!(
                reported.contains(&(index + 1)),
                line.ends_with("// response"),
                "{line}: {reported:?}"
            );
        }
    }
    let nested = code.lines().position(|l| l.ends_with("// nested")).unwrap() + 1;
    let output = code
        .lines()
        .position(|l| l.starts_with("func output"))
        .unwrap()
        + 1;
    assert!(
        reported.contains(&nested) || reported.contains(&output),
        "nested response write: {reported:?}"
    );
}
