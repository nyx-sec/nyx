//! Phase 06 integration tests for `Cap::SSTI`.
//!
//! Fixtures under `tests/fixtures/ssti/<lang>/`:
//!
//! * `unsafe_*` — taint flows from a request source into a template
//!   compile / from_string / render call as the template *source* arg.
//!   Must produce >=1 `taint-template-injection` finding.
//! * `safe_*_constant` — template source is a literal; variables at
//!   render time may carry user input but do not activate SSTI.  Must
//!   produce 0 findings.

mod common;

use common::count_by_prefix;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::path::{Path, PathBuf};

const RULE_PREFIX: &str = "taint-template-injection";

fn fixture_dir(lang: &str) -> PathBuf {
    PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
        .join("tests")
        .join("fixtures")
        .join("ssti")
        .join(lang)
}

fn test_config() -> Config {
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Full;
    cfg.scanner.verify = false;
    cfg.scanner.read_vcsignore = false;
    cfg.scanner.require_git_to_read_vcsignore = false;
    cfg.scanner.enable_state_analysis = true;
    cfg.scanner.enable_auth_analysis = true;
    cfg.scanner.include_nonprod = true;
    cfg.performance.worker_threads = Some(1);
    cfg.performance.batch_size = 64;
    cfg.performance.channel_multiplier = 1;
    cfg
}

fn scan_dir(path: &Path) -> Vec<Diag> {
    nyx_scanner::scan_no_index(path, &test_config()).expect("scan_no_index should succeed")
}

fn diags_for_file(dir: &Path, file_suffix: &str) -> Vec<Diag> {
    scan_dir(dir)
        .into_iter()
        .filter(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .and_then(|s| s.to_str())
                == Some(file_suffix)
        })
        .collect()
}

fn assert_unsafe(lang: &str, file_suffix: &str) {
    let dir = fixture_dir(lang);
    let diags = diags_for_file(&dir, file_suffix);
    let count = count_by_prefix(&diags, RULE_PREFIX);
    assert!(
        count >= 1,
        "{lang}/{file_suffix}: expected >=1 {RULE_PREFIX} finding, got {count}.\n\
         All diags: {:#?}",
        diags
            .iter()
            .map(|d| format!(
                "{}:{} [{}] {}",
                d.path,
                d.line,
                d.severity.as_db_str(),
                d.id
            ))
            .collect::<Vec<_>>(),
    );
}

fn assert_clean(lang: &str, file_suffix: &str) {
    let dir = fixture_dir(lang);
    let diags = diags_for_file(&dir, file_suffix);
    let matching: Vec<_> = diags
        .iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .collect();
    assert!(
        matching.is_empty(),
        "{lang}/{file_suffix}: expected 0 {RULE_PREFIX} findings, got {}:\n{:#?}",
        matching.len(),
        matching
            .iter()
            .map(|d| format!("{}:{} {}", d.path, d.line, d.id))
            .collect::<Vec<_>>(),
    );
}

#[test]
fn javascript_handlebars_compile_with_tainted_source_fires() {
    assert_unsafe("javascript", "unsafe_handlebars_compile.js");
}

#[test]
fn javascript_handlebars_constant_source_does_not_fire() {
    assert_clean("javascript", "safe_handlebars_constant.js");
}

#[test]
fn typescript_handlebars_compile_with_tainted_source_fires() {
    assert_unsafe("typescript", "unsafe_handlebars_compile.ts");
}

#[test]
fn typescript_handlebars_constant_source_does_not_fire() {
    assert_clean("typescript", "safe_handlebars_constant.ts");
}

#[test]
fn python_jinja_template_with_tainted_source_fires() {
    assert_unsafe("python", "unsafe_jinja_template.py");
}

#[test]
fn python_jinja_constant_source_does_not_fire() {
    assert_clean("python", "safe_jinja_constant.py");
}

#[test]
fn python_jinja_compile_expression_with_tainted_source_fires() {
    assert_unsafe("python", "unsafe_jinja_compile_expression.py");
}

#[test]
fn python_render_template_with_tainted_var_does_not_fire() {
    assert_clean("python", "safe_render_template_var.py");
}

#[test]
fn python_mako_lookup_get_template_with_tainted_name_fires() {
    // Mako TemplateLookup.get_template loader-path pattern.  Tainted
    // `name` selects which file becomes the rendered template — arbitrary
    // template execution modeled as SSTI on the loader-path arg.
    assert_unsafe("python", "unsafe_mako_lookup_get_template.py");
}

#[test]
fn python_mako_lookup_constant_name_does_not_fire() {
    assert_clean("python", "safe_mako_lookup_constant.py");
}

#[test]
fn python_jinja_get_template_with_tainted_name_fires() {
    // Jinja2 Environment.get_template loader-path pattern.
    assert_unsafe("python", "unsafe_jinja_get_template.py");
}

#[test]
fn javascript_nunjucks_render_string_tainted_source_fires() {
    assert_unsafe("javascript", "unsafe_nunjucks_render_string.js");
}

#[test]
fn javascript_nunjucks_render_string_const_template_does_not_fire() {
    assert_clean("javascript", "safe_nunjucks_render_string.js");
}

#[test]
fn typescript_nunjucks_render_string_tainted_source_fires() {
    assert_unsafe("typescript", "unsafe_nunjucks_render_string.ts");
}

#[test]
fn typescript_nunjucks_render_string_const_template_does_not_fire() {
    assert_clean("typescript", "safe_nunjucks_render_string.ts");
}

#[test]
fn php_twig_create_template_with_tainted_source_fires() {
    assert_unsafe("php", "unsafe_twig_create_template.php");
}

#[test]
fn php_twig_constant_source_does_not_fire() {
    assert_clean("php", "safe_twig_constant.php");
}

#[test]
fn php_twig_render_with_tainted_var_does_not_fire() {
    assert_clean("php", "safe_twig_template_var.php");
}

#[test]
fn php_smarty_string_prefix_with_tainted_source_fires() {
    assert_unsafe("php", "unsafe_smarty_string_fetch.php");
}

#[test]
fn php_smarty_file_fetch_with_tainted_var_does_not_fire() {
    assert_clean("php", "safe_smarty_file_fetch.php");
}

#[test]
fn java_freemarker_with_tainted_template_source_fires() {
    assert_unsafe("java", "UnsafeFreemarkerTemplate.java");
}

#[test]
fn java_freemarker_constant_template_does_not_fire() {
    assert_clean("java", "SafeFreemarkerConstant.java");
}

#[test]
fn java_freemarker_template_process_with_tainted_source_fires() {
    assert_unsafe("java", "UnsafeFreemarkerProcess.java");
}

#[test]
fn ruby_erb_new_with_tainted_source_fires() {
    assert_unsafe("ruby", "unsafe_erb_new.rb");
}

#[test]
fn ruby_erb_constant_source_does_not_fire() {
    assert_clean("ruby", "safe_erb_constant.rb");
}

#[test]
fn ruby_render_template_with_tainted_var_does_not_fire() {
    assert_clean("ruby", "safe_erb_template_var.rb");
}

#[test]
fn go_text_template_parse_with_tainted_source_fires() {
    assert_unsafe("go", "unsafe_template_parse.go");
}

#[test]
fn go_template_constant_source_does_not_fire() {
    assert_clean("go", "safe_template_constant.go");
}

#[test]
fn go_template_parse_files_with_tainted_var_does_not_fire() {
    assert_clean("go", "safe_template_parsefiles.go");
}

#[test]
fn go_aliased_template_parse_with_tainted_source_fires() {
    assert_unsafe("go", "unsafe_template_parse_alias.go");
}

#[test]
fn go_aliased_template_constant_source_does_not_fire() {
    assert_clean("go", "safe_template_alias_constant.go");
}

#[test]
fn go_local_shadowing_template_alias_does_not_fire() {
    assert_clean("go", "safe_template_alias_shadowed.go");
}

#[test]
fn go_template_builder_chain_with_tainted_source_fires() {
    assert_unsafe("go", "unsafe_template_builder_chain.go");
}

#[test]
fn go_template_builder_chain_tainted_name_constant_source_does_not_fire() {
    assert_clean("go", "safe_template_builder_chain_constant.go");
}

#[test]
fn go_template_second_chain_in_statement_fires() {
    assert_unsafe("go", "unsafe_template_second_chain.go");
}

#[test]
fn go_local_shadowing_template_chain_does_not_fire() {
    assert_clean("go", "safe_template_local_shadow_chain.go");
}

#[test]
fn go_template_parse_files_with_tainted_path_fires() {
    assert_unsafe("go", "unsafe_template_parsefiles_path.go");
}

#[test]
fn go_template_must_parse_glob_with_tainted_pattern_fires() {
    assert_unsafe("go", "unsafe_template_parseglob_must.go");
}

#[test]
fn go_template_parse_files_after_allowlist_does_not_fire() {
    assert_clean("go", "safe_template_parsefiles_allowlist.go");
}

#[test]
fn go_template_parse_files_after_filepath_base_does_not_fire() {
    assert_clean("go", "safe_template_parsefiles_base.go");
}

#[test]
fn go_pongo2_from_string_with_tainted_source_fires() {
    assert_unsafe("go", "unsafe_pongo2_from_string.go");
}

#[test]
fn go_raymond_render_with_tainted_source_fires() {
    assert_unsafe("go", "unsafe_raymond_render.go");
}

#[test]
fn go_raymond_render_with_tainted_context_does_not_fire() {
    assert_clean("go", "safe_raymond_render_context.go");
}

#[test]
fn go_template_inline_source_on_execute_receiver_fires() {
    assert_unsafe("go", "unsafe_template_must_execute_inline.go");
}

/// A request value elsewhere in a template statement is not the template's
/// source, so neither the taint rule nor the structural sink rule reports it.
fn assert_clean_with_structural(lang: &str, file_suffix: &str) {
    assert_clean(lang, file_suffix);
    let diags = diags_for_file(&fixture_dir(lang), file_suffix);
    assert_eq!(
        count_by_prefix(&diags, "cfg-unguarded-sink"),
        0,
        "{lang}/{file_suffix}: {:#?}",
        diags.iter().map(|d| &d.id).collect::<Vec<_>>()
    );
}

#[test]
fn go_template_inline_source_as_execute_data_does_not_fire() {
    assert_clean_with_structural("go", "safe_template_execute_inline_data.go");
}

#[test]
fn go_template_inline_source_as_template_name_does_not_fire() {
    assert_clean_with_structural("go", "safe_template_must_inline_name.go");
}

#[test]
fn go_template_inline_source_as_delims_does_not_fire() {
    assert_clean_with_structural("go", "safe_template_delims_inline_source.go");
}

#[test]
fn go_raymond_render_in_request_body_keeps_ssrf() {
    assert_clean("go", "safe_raymond_render_request_body.go");
    let diags = diags_for_file(&fixture_dir("go"), "safe_raymond_render_request_body.go");
    assert!(
        count_by_prefix(&diags, "taint-unsanitised-flow") >= 1,
        "the request URL must still be reported: {:#?}",
        diags.iter().map(|d| &d.id).collect::<Vec<_>>()
    );
}

#[test]
fn go_nested_template_and_file_sinks_keep_their_own_sources() {
    let diags = diags_for_file(&fixture_dir("go"), "mixed_template_and_file_calls.go");
    let lines = |id: &str| {
        let mut found: Vec<_> = diags
            .iter()
            .filter(|d| d.id.starts_with(id))
            .map(|d| d.line)
            .collect();
        found.sort_unstable();
        found
    };
    assert_eq!(lines("taint-template-injection"), vec![13, 17, 25, 25]);
    assert_eq!(lines("taint-unsanitised-flow"), vec![13, 21]);
}

#[test]
fn go_text_template_response_renders_only_the_selected_data() {
    let cases = [
        (
            "direct",
            "text/template",
            "{{.Message}}",
            "text/html",
            "Message",
            "view.Execute(out, model)",
            true,
        ),
        (
            "named",
            "text/template",
            "{{ .Message }}",
            "text/html; charset=UTF-8",
            "Message",
            "view.ExecuteTemplate(out, \"card\", model)",
            true,
        ),
        (
            "html",
            "html/template",
            "{{.Message}}",
            "text/html",
            "Message",
            "view.Execute(out, model)",
            false,
        ),
        (
            "plain",
            "text/template",
            "{{.Message}}",
            "text/plain",
            "Message",
            "view.Execute(out, model)",
            false,
        ),
        (
            "fixed",
            "text/template",
            "Daily news",
            "text/html",
            "Message",
            "view.Execute(out, model)",
            false,
        ),
        (
            "escaped",
            "text/template",
            "{{html .Message}}",
            "text/html",
            "Message",
            "view.Execute(out, model)",
            false,
        ),
        (
            "other",
            "text/template",
            "{{.Title}}",
            "text/html",
            "Message",
            "view.Execute(out, model)",
            false,
        ),
        (
            "different template",
            "text/template",
            "{{.Message}}",
            "text/html",
            "Message",
            "view.ExecuteTemplate(out, \"other\", model)",
            false,
        ),
    ];
    for (label, pkg, template, mime, field, write, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let code = format!(
            "package web\nimport (\n h \"net/http\"\n t \"{pkg}\"\n)\nfunc show(out h.ResponseWriter, request *h.Request) {{\n text := request.FormValue(\"message\")\n view, err := t.New(\"card\").Parse(`<p>{template}</p>`)\n if err != nil {{ h.Error(out,err.Error(),500); return }}\n model := struct{{ {field} string }}{{{field}:text}}\n out.Header().Set(\"Content-Type\", \"{mime}\")\n {write}\n}}\n"
        );
        std::fs::write(dir.path().join("page.go"), code).unwrap();
        let findings = nyx_scanner::scan_no_index(dir.path(), &test_config()).unwrap();
        let hits: Vec<_> = findings
            .iter()
            .filter(|d| d.line == 12 && d.id.starts_with("taint-unsanitised-flow"))
            .collect();
        assert_eq!(hits.len(), usize::from(expected), "{label}: {findings:?}");
        if let Some(finding) = hits.first() {
            let evidence = finding.evidence.as_ref().unwrap();
            let source = evidence.source.as_ref().unwrap();
            let sink = evidence.sink.as_ref().unwrap();
            let last = evidence.flow_steps.last().unwrap();
            assert_eq!((source.line, source.col), (7, 10), "{label}");
            assert_eq!((sink.line, sink.col), (12, 2), "{label}");
            assert_eq!(
                (&last.file, last.line, last.col),
                (&sink.path, sink.line, sink.col)
            );
            assert_eq!(source.path, sink.path);
        }
    }
}

#[test]
fn go_text_template_response_requires_raw_text_and_effective_headers() {
    let source = r#"package report
import "net/http"
import t "text/template"
func render(w http.ResponseWriter, r *http.Request) {
 text := r.FormValue("q")
 view := t.Must(t.New("report").Parse(`Answer: {{.Body}}`))
 model := struct{ Body string }{text}
 w.Header().Set("Content-Type", "text/html")
 view.Execute(w, model)
}
"#;
    let cases = [
        ("ordinary field", "", "", true),
        ("query", "r.FormValue", "r.URL.Query().Get", true),
        ("scalar", "struct{ Body string }{text}", "text", true),
        ("prefix", "{text}", r#"{"> " + text}"#, true),
        ("additional read", " model :=", " _ = text\n model :=", true),
        (
            "blank",
            "struct{ Body string }",
            "struct{ _ string }",
            false,
        ),
        (
            "lookup",
            "{text}",
            r#"{map[string]string{"blue": "sky"}[text]}"#,
            false,
        ),
        ("conversion", "{text}", "{string(text)}", false),
        ("operator setting", "r.FormValue", "os.Getenv", false),
        ("invalid action", "{{.Body}}", "{{\u{a0}.Body}}", false),
        ("deferred header", "w.Header()", "defer w.Header()", false),
        ("different mime", "text/html", "\u{a0}text/html", false),
        (
            "earlier commit",
            " w.Header()",
            " w.WriteHeader(204)\n w.Header()",
            false,
        ),
        (
            "exiting guard",
            " w.Header()",
            " if r.Method == \"HEAD\" {w.WriteHeader(204); return}\n w.Header()",
            true,
        ),
        (
            "branch can break",
            " w.Header()",
            " for {if r.Method != \"\" {w.WriteHeader(204); if r.Method == \"HEAD\" {break}; return}; return}\n w.Header()",
            false,
        ),
        (
            "HEAD only",
            " w.Header()",
            " if r.Method != \"HEAD\" {return}\n w.Header()",
            false,
        ),
        (
            "backward jump",
            " w.Header()",
            " goto commit\nbody: {w.Header()",
            false,
        ),
        (
            "request already edited",
            " text :=",
            " r.Form.Set(\"q\", \"fixed\")\n text :=",
            false,
        ),
    ];
    for (label, from, to, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let mut code = source.replacen(from, to, 1);
        match label {
            "scalar" | "blank" => code = code.replace("{{.Body}}", "{{.}}"),
            "conversion" => std::fs::write(
                dir.path().join("types.go"),
                "package report\ntype string = []byte\n",
            )
            .unwrap(),
            "operator setting" => code = code.replace("import t", "import \"os\"\nimport t"),
            "backward jump" => {
                code = code.replace(
                    "Execute(w, model)",
                    "Execute(w, model)}; return\ncommit: w.WriteHeader(204); goto body",
                )
            }
            _ => {}
        }
        std::fs::write(dir.path().join("report.go"), code).unwrap();
        let findings = scan_dir(dir.path());
        let hits = count_by_prefix(&findings, "taint-unsanitised-flow");
        assert_eq!(hits, usize::from(expected), "{label}: {findings:?}");
    }
}

#[test]
fn dot_compiles_source_text_from_the_imported_namespace() {
    let cases = [
        (
            "const views = require('dot');",
            "views.template(text)({})",
            true,
        ),
        (
            "import views = require('dot');",
            "views.compile(text)({})",
            true,
        ),
        (
            "import * as views from 'dot';",
            "views.template(text)",
            true,
        ),
        (
            "import views from 'dot';",
            "views.compile('fixed')({name:text})",
            false,
        ),
        (
            "import views from 'dot';",
            "views.template('fixed', {name:text})",
            false,
        ),
        ("import views from './views';", "views.compile(text)", false),
        (
            "import type views from 'dot';",
            "views.compile(text)",
            false,
        ),
        (
            "const views = require('dot'); views.template = value => value;",
            "views.template(text)",
            false,
        ),
        (
            "import views from 'dot';",
            "((views) => views.compile(text))(local)",
            false,
        ),
        (
            r#"import views from "'dot'";"#,
            "views.compile(text)",
            false,
        ),
        (
            r"import views from 'dot'; vi\u0065ws.compile = value => value;",
            "views.compile(text)",
            false,
        ),
        (
            "import views from 'dot';",
            "true ? 'fixed' : views.compile(text)",
            false,
        ),
        (
            "import views from 'dot';",
            "req.body.option && views.compile(text)",
            true,
        ),
        (
            "import views from 'dot'; views.compile();",
            "views.compile(text)",
            true,
        ),
        (
            "import {default as views} from 'dot';",
            "views.compile(text)",
            true,
        ),
        (
            "import views from 'dot';",
            "views.template('fixed')({name:req.body.message})",
            false,
        ),
        (
            "import views from 'dot';",
            "views.template(configured())({name:req.body.message})",
            false,
        ),
        (
            "import views from 'dot';",
            "views.template(({get text(){return 'fixed'}}).text)",
            false,
        ),
        (
            "import views from 'dot';",
            "views.template(({get text(){return text}}).text)",
            true,
        ),
        (
            "import views from 'dot';",
            "views.template({name:'fixed', ignored:req.body.message}.name)",
            false,
        ),
        (
            "import views from 'dot';",
            "views.template({name:'fixed', name:text}.name)",
            true,
        ),
    ];
    for (binding, expression, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let source = format!(
            "{binding}\nexport function handler(req, res) {{\n const text = req.body.message;\n return {expression};\n}}"
        );
        std::fs::write(dir.path().join("view.ts"), source).unwrap();
        let findings = scan_dir(dir.path());
        let hits: Vec<_> = findings
            .iter()
            .filter(|d| d.id.starts_with(RULE_PREFIX))
            .collect();
        assert_eq!(
            hits.len(),
            usize::from(expected),
            "{binding} {expression}: {findings:?}"
        );
        assert!(hits.iter().all(|d| d.line == 4));
    }
}
