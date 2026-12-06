use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::collections::BTreeSet;

#[test]
fn report_raw_form_strings_only_at_writable_append_logs() {
    let root = tempfile::tempdir().unwrap();
    let cases = [
        ("raw", "printer.Fprintf(out, \"label=%s\\n\", value)", true),
        (
            "dynamic_format",
            "printer.Fprintf(out, \"label=\" + value + \"\\n\")",
            true,
        ),
        (
            "direct",
            "io.WriteString(out, req.PostFormValue(\"alias\"))",
            true,
        ),
        ("aliased_request", "printer.Fprintln(out, value)", true),
        (
            "two_files",
            "printer.Fprintln(out, value)\n printer.Fprintln(second, value)",
            true,
        ),
        ("unformatted", "printer.Fprintln(out, value)", true),
        (
            "quoted",
            "printer.Fprintf(out, \"label=%q\\n\", value)",
            false,
        ),
        ("fixed", "printer.Fprintln(out, \"fixed\")", false),
        (
            "literal_percent",
            "printer.Fprintf(out, \"%%s %q\", value)",
            false,
        ),
        (
            "fixed_lookup",
            "printer.Fprintln(out, map[string]string{value: \"fixed\"}[value])",
            false,
        ),
        (
            "normalized",
            "printer.Fprintln(out, strconv.Quote(value))",
            false,
        ),
        (
            "rebound_payload",
            "value = \"fixed\"\n printer.Fprintln(out, value)",
            false,
        ),
        (
            "swapped_writer",
            "out = files.Stderr\n printer.Fprintln(out, value)",
            false,
        ),
        (
            "closed",
            "out.Close()\n printer.Fprintln(out, value)",
            false,
        ),
        (
            "escaped",
            "saved := out\n saved.Close()\n printer.Fprintln(out, value)",
            false,
        ),
        (
            "other_destination",
            "printer.Fprintln(files.Stderr, value)",
            false,
        ),
        ("default_logger", "log.Printf(\"label=%s\", value)", false),
        (
            "validated",
            "if value != \"fixed\" { return }\n printer.Fprintln(out, value)",
            false,
        ),
        (
            "closed_argument",
            "printer.Fprintln(out, out.Close(), value)",
            false,
        ),
        (
            "checked_argument",
            "printer.Fprintln(out, mustBeFixed(value), value)",
            false,
        ),
        (
            "checked_alias",
            "copy := value\n mustBeFixed(copy)\n printer.Fprintln(out, value)",
            false,
        ),
        (
            "index_check",
            "rows := map[string][]int{\"fixed\": {1}}\n _ = rows[value][0]\n printer.Fprintln(out, value)",
            false,
        ),
        ("outbound_request", "printer.Fprintln(out, value)", false),
        ("forwarded", "printer.Fprintln(out, value)", true),
        ("readonly", "printer.Fprintln(out, value)", false),
        ("truncate", "printer.Fprintln(out, value)", false),
        ("other_file", "printer.Fprintln(out, value)", false),
        ("request_modified", "printer.Fprintln(out, value)", false),
        (
            "formatter_shadow",
            "printer := custom{}\n printer.Fprintf(out, \"%s\", value)",
            false,
        ),
    ];
    let mut expected = BTreeSet::new();
    for (name, write, reported) in cases {
        let dir = root.path().join(name);
        std::fs::create_dir(&dir).unwrap();
        let mode = match name {
            "readonly" => "files.O_RDONLY | files.O_APPEND",
            "truncate" => "files.O_WRONLY | files.O_TRUNC",
            _ => "files.O_APPEND | files.O_WRONLY",
        };
        let path = if name == "other_file" {
            "report.txt"
        } else {
            "audit.log"
        };
        let prepare = if name == "request_modified" {
            "req.Form = url.Values{\"name\": {\"fixed\"}}"
        } else {
            ""
        };
        let mut imports = vec!["\"net/http\"", "files \"os\""];
        if write.contains("printer.") {
            imports.push("printer \"fmt\"");
        }
        if write.contains("strconv.") {
            imports.push("\"strconv\"");
        }
        if write.contains("io.") {
            imports.push("\"io\"");
        }
        if write.contains("log.Printf") {
            imports.push("\"log\"");
        }
        if !prepare.is_empty() {
            imports.push("\"net/url\"");
        }
        let custom = if name == "formatter_shadow" {
            "type custom struct{}\nfunc (custom) Fprintf(*files.File, string, string) {}".into()
        } else {
            String::new()
        };
        if name == "formatter_shadow" {
            imports.retain(|i| !i.contains("fmt"));
        }
        let helper = if write.contains("mustBeFixed") {
            "func mustBeFixed(s string) string { if s != \"fixed\" {panic(\"invalid\")}; return s }"
        } else {
            ""
        };
        let (params, caller) = match name {
            "outbound_request" => ("req *http.Request", "func replay(){Store(&http.Request{})}"),
            "forwarded" => (
                "req *http.Request",
                "func Handler(w http.ResponseWriter, r *http.Request){Store(r)}",
            ),
            _ => ("_ http.ResponseWriter, req *http.Request", ""),
        };
        let open_check = if name == "two_files" {
            "_ = err\n second, _ := files.OpenFile(\"other.log\", files.O_APPEND|files.O_WRONLY, 0600)"
        } else {
            "if err != nil { return }"
        };
        let source = format!(
            "package audit\nimport (\n{}\n)\n{custom}\n{helper}\n{caller}\nfunc Store({params}) {{\n {prepare}\n value := req.FormValue(\"name\")\n _ = value\n out, err := files.OpenFile(\"{path}\", {mode}, 0600)\n {open_check}\n defer out.Close()\n {write}\n}}\n",
            imports.join("\n")
        );
        let source = if name == "aliased_request" {
            source
                .replace("\"net/http\"", "web \"net/http\"")
                .replace("http.", "web.")
        } else {
            source
        };
        let file = dir.join("write.go");
        std::fs::write(&file, &source).unwrap();
        if reported {
            for operation in write.lines() {
                let line = source
                    .lines()
                    .position(|line| line.trim() == operation.trim())
                    .unwrap()
                    + 1;
                expected.insert((file.clone(), line));
            }
        }
    }
    let mut config = Config::default();
    config.scanner.mode = AnalysisMode::Full;
    config.scanner.verify = false;
    config.scanner.read_vcsignore = false;
    config.scanner.include_nonprod = true;
    let findings = nyx_scanner::scan_no_index(root.path(), &config).unwrap();
    let actual: BTreeSet<_> = findings
        .into_iter()
        .filter(|d| d.id.starts_with("taint-log-injection"))
        .map(|d| (std::path::PathBuf::from(d.path), d.line))
        .collect();
    assert_eq!(actual, expected);
}
