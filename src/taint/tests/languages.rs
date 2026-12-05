//! Source and sink classification across language grammars.

use super::*;

#[test]
fn js_source_to_sink() {
    let src = b"function main() {\n  let x = document.location();\n  eval(x);\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::JavaScript,
        "test.js",
        &[],
        None,
    );
    assert_eq!(
        findings.len(),
        1,
        "JS: source->sink should produce 1 finding"
    );
}

#[test]
fn ts_source_to_sink() {
    let src = b"function main() {\n  let x = document.location();\n  eval(x);\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_lang(src, "typescript", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::TypeScript,
        "test.ts",
        &[],
        None,
    );
    assert_eq!(
        findings.len(),
        1,
        "TS: source->sink should produce 1 finding"
    );
}

/// Behaviour-based path-confinement (CVE-2026-39365, Vite).  A helper whose
/// name is NOT a recognised validator (`isWithinBaseDir` — no
/// `is_valid`/`is_safe`/`validate`/`verify` prefix) but whose body returns a
/// constant-prefix containment check is recognised by behaviour: gating the
/// read on `if (!isWithinBaseDir(p))` narrows the FILE_IO taint on the
/// surviving branch so the read is safe.
#[test]
fn ts_behaviour_path_confinement_helper_narrows_file_io() {
    let src = br#"import fs from 'node:fs'
import path from 'node:path'
const baseDir = '/srv/assets'
const normalizePath = (id) => id.replace(/\\/g, '/')
const isWithinBaseDir = (id) => normalizePath(id).startsWith(`${baseDir}/`)
export function readAsset(req) {
  const p = path.resolve(baseDir, req.query.f)
  if (!isWithinBaseDir(p)) { return }
  const map = JSON.parse(fs.readFileSync(p, 'utf-8'))
  return map
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_lang(src, "typescript", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::TypeScript,
        "test.ts",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "behaviour-based confinement helper must narrow the gated FILE_IO read; got {findings:?}"
    );
}

/// Precision guard for behaviour-based path-confinement: the confinement
/// helper is DEFINED but never used to gate the read, so the FILE_IO flow
/// must still fire.  Recognition alone must not suppress an unguarded sink.
#[test]
fn ts_confinement_helper_unused_still_fires() {
    let src = br#"import fs from 'node:fs'
import path from 'node:path'
const baseDir = '/srv/assets'
const normalizePath = (id) => id.replace(/\\/g, '/')
const isWithinBaseDir = (id) => normalizePath(id).startsWith(`${baseDir}/`)
export function readAsset(req) {
  const p = path.resolve(baseDir, req.query.f)
  const map = JSON.parse(fs.readFileSync(p, 'utf-8'))
  return map
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_lang(src, "typescript", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::TypeScript,
        "test.ts",
        &[],
        None,
    );
    assert_eq!(
        findings.len(),
        1,
        "confinement helper defined-but-unused must not suppress the read; got {findings:?}"
    );
}

/// Pins the summary-extraction invariant: the helper's `SsaFuncSummary`
/// records its sole parameter (index 0) in `confines_path_params`.
#[test]
fn ssa_summary_records_path_confining_predicate_param() {
    let src = br#"const baseDir = '/srv/assets'
const normalizePath = (id) => id.replace(/\\/g, '/')
const isWithinBaseDir = (id) => normalizePath(id).startsWith(`${baseDir}/`)
"#;
    let lang = tree_sitter::Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let file_cfg = parse_lang(src, "typescript", lang);
    let (ssa_summaries, _) = crate::taint::lower_all_functions_from_bodies(
        &file_cfg,
        Lang::TypeScript,
        "test.ts",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );
    let helper = ssa_summaries
        .iter()
        .find(|(k, _)| k.name == "isWithinBaseDir")
        .map(|(_, v)| v)
        .expect("isWithinBaseDir summary must exist");
    assert_eq!(
        helper.confines_path_params.as_slice(),
        &[0],
        "isWithinBaseDir confines its sole param (index 0)"
    );
}

#[test]
fn python_source_to_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = b"def main():\n    x = os.getenv(\"SECRET\")\n    os.system(x)\n";

    #[cfg(not(feature = "dynamic"))]
    let src = b"def main():\n    x = input()\n    os.system(x)\n";

    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let file_cfg = parse_lang(src, "python", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Python,
        "test.py",
        &[],
        None,
    );
    assert_eq!(
        findings.len(),
        1,
        "Python: source->sink should produce 1 finding"
    );
}

#[test]
fn go_source_to_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src =
        b"package main\n\nfunc main() {\n\tx := os.Getenv(\"SECRET\")\n\texec.Command(x)\n}\n";

    #[cfg(not(feature = "dynamic"))]
    let src =
        b"package main\n\nfunc main() {\n\tx := r.FormValue(\"SECRET\")\n\texec.Command(x)\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_lang(src, "go", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Go, "test.go", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "Go: source->sink should produce 1 finding"
    );
}

/// CVE-2026-21859 (Mailpit) regression: an SSRF allowlist guard
/// `if !InArray(uri, links) { return }` must narrow the taint on the
/// surviving branch even when the guarded value reaches the sink through an
/// elided container index (`uri := parts[1]` lowers to a pure copy).  Two
/// engine capabilities combine: (1) the camelCase `InArray(value, list)` free
/// function is recognised as a value-first membership AllowlistCheck, and
/// (2) the sink's `all_validated` gate is copy-alias-aware, so the value
/// surfacing under the copy-source name (`parts`) is still treated as
/// validated.
#[test]
fn go_inarray_allowlist_narrows_ssrf_through_split_copy() {
    let src = br#"package main
import ("encoding/base64"; "net/http"; "strings")
var stored = map[string][]string{}
func getAssets(id string) ([]string, error) { return stored[id], nil }
func InArray(k string, arr []string) bool {
	for _, v := range arr {
		if strings.EqualFold(v, k) {
			return true
		}
	}
	return false
}
func ProxyHandler(w http.ResponseWriter, r *http.Request) {
	encoded := r.URL.Query().Get("data")
	decoded, _ := base64.StdEncoding.DecodeString(encoded)
	parts := strings.SplitN(string(decoded), ":", 2)
	id := parts[0]
	uri := parts[1]
	links, _ := getAssets(id)
	if !InArray(uri, links) {
		return
	}
	resp, _ := http.Get(uri)
	_ = resp
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_lang(src, "go", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Go,
        "test.go",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "InArray allowlist guard must narrow the SSRF flow through the split/copy-derived uri; got {findings:?}"
    );
}

/// Precision guard for the above: with NO allowlist guard (only a scheme-prefix
/// predicate, exactly the Mailpit vulnerable shape), the SSRF flow must still
/// fire.  Recognising `InArray` as an allowlist must not suppress an unguarded
/// outbound request.
#[test]
fn go_ssrf_fires_without_allowlist_guard() {
    let src = br#"package main
import ("net/http"; "regexp")
var linkRe = regexp.MustCompile(`(?i)^https?://`)
func ProxyHandler(w http.ResponseWriter, r *http.Request) {
	uri := r.URL.Query().Get("url")
	if !linkRe.MatchString(uri) {
		return
	}
	resp, _ := http.Get(uri)
	_ = resp
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_lang(src, "go", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Go,
        "test.go",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "unguarded SSRF (scheme-prefix predicate only) must still fire; got {findings:?}"
    );
}

#[test]
fn java_source_to_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"class Main {\n  void main() {\n    String x = System.getenv(\"SECRET\");\n    Runtime.exec(x);\n  }\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"class Main {\n  void main() {\n    String x = request.getParameter(\"SECRET\");\n    Runtime.exec(x);\n  }\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(
        &file_cfg,
        summaries,
        None,
        Lang::Java,
        "test.java",
        &[],
        None,
    );
    assert_eq!(
        findings.len(),
        1,
        "Java: source->sink should produce 1 finding"
    );
}

/// CVE-2021-21234: an assert-guard containment check
/// `Assert.isTrue(<param-derived>.getCanonicalPath().startsWith(<fixed base>))`
/// confines its path argument for FILE_IO, so a downstream (interprocedural)
/// file read gated behind the guard call does not fire.  Pins the
/// `asserts_path_confined_params` summary field + `apply_call_post_confinement`
/// consumer.
#[test]
fn java_assert_startswith_confinement_suppresses_file_io() {
    let src = br#"class LV {
  private String baseDir = "/var/data";
  void doGet(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) throws Exception {
    String name = req.getParameter("name");
    confine(name);
    read(name, resp.getOutputStream());
  }
  private void confine(String name) throws java.io.IOException {
    String canonical = new java.io.File(baseDir, name).getCanonicalPath();
    String base = new java.io.File(baseDir).getCanonicalPath();
    org.springframework.util.Assert.isTrue(canonical.startsWith(base), "outside base");
  }
  private void read(String name, java.io.OutputStream out) throws java.io.IOException {
    new java.io.FileInputStream(new java.io.File(baseDir, name)).transferTo(out);
  }
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Java,
        "test.java",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "Java: assert-guard startsWith containment should confine the read, got {findings:#?}"
    );
}

/// Recall counterpart: a blocklist assertion `Assert.doesNotContain(name, "..")`
/// is NOT a prefix-containment confinement (it is bypassable), so the same
/// interprocedural read must still fire.  Pins that the recogniser keys on the
/// `startsWith` containment predicate, not on any `Assert.*` call.
#[test]
fn java_assert_does_not_contain_still_fires() {
    let src = br#"class LV {
  private String baseDir = "/var/data";
  void doGet(javax.servlet.http.HttpServletRequest req, javax.servlet.http.HttpServletResponse resp) throws Exception {
    String name = req.getParameter("name");
    org.springframework.util.Assert.doesNotContain(name, "..");
    read(name, resp.getOutputStream());
  }
  private void read(String name, java.io.OutputStream out) throws java.io.IOException {
    new java.io.FileInputStream(new java.io.File(baseDir, name)).transferTo(out);
  }
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Java,
        "test.java",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "Java: doesNotContain blocklist must not confine the read"
    );
}

/// CVE-2026-53956 (rattler): a `?`-guarded, path-safety-named `Result`
/// rejection guard (`ensure_safe_path_component(&segment)?`) confines its
/// argument for FILE_IO, so the downstream `path.join(segment)` -> `fs::write`
/// does not fire.  Pins the `result_reject_guard_params` summary field +
/// `apply_path_validator_confinement` consumer.
#[test]
fn rust_path_component_guard_confines_file_io() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    let src = br#"use std::env;
use std::path::PathBuf;
#[derive(Debug)]
pub struct InvalidPathComponentError { pub value: String }
impl std::fmt::Display for InvalidPathComponentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.value) }
}
impl std::error::Error for InvalidPathComponentError {}
pub fn ensure_safe_path_component(component: &str) -> Result<(), InvalidPathComponentError> {
    let is_unsafe = component == "." || component == ".."
        || component.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0'));
    if is_unsafe { Err(InvalidPathComponentError { value: component.to_string() }) } else { Ok(()) }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cache_root = PathBuf::from("/tmp/pkgs");
    let build = env::var("PKG_BUILD").unwrap_or_default();
    let segment = format!("demo-1.0-{}", build);
    ensure_safe_path_component(&segment)?;
    let cache_path = cache_root.join(segment);
    std::fs::write(cache_path.join("payload"), b"x")?;
    Ok(())
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_rust::LANGUAGE);
    let file_cfg = parse_lang(src, "rust", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Rust,
        "test.rs",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "Rust: ensure_safe_path_component guard should confine the write, got {findings:#?}"
    );
}

/// Recall guard: the same path-safety validator is DEFINED but never called on
/// the flow, so the tainted build string still reaches `fs::write` and the flow
/// must still fire.  Pins that defining a path-safety guard does not suppress —
/// confinement is applied only at an actual guarded call site.
#[test]
fn rust_path_validator_defined_unused_still_fires() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = br#"use std::env;
use std::path::PathBuf;
#[derive(Debug)]
pub struct InvalidPathComponentError { pub value: String }
impl std::fmt::Display for InvalidPathComponentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.value) }
}
impl std::error::Error for InvalidPathComponentError {}
pub fn ensure_safe_path_component(component: &str) -> Result<(), InvalidPathComponentError> {
    let is_unsafe = component == "." || component == ".."
        || component.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0'));
    if is_unsafe { Err(InvalidPathComponentError { value: component.to_string() }) } else { Ok(()) }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cache_root = PathBuf::from("/tmp/pkgs");
    let build = env::var("PKG_BUILD").unwrap_or_default();
    let segment = format!("demo-1.0-{}", build);
    let cache_path = cache_root.join(segment);
    std::fs::write(cache_path.join("payload"), b"x")?;
    Ok(())
}
"#;

    #[cfg(not(feature = "dynamic"))]
let src = br#"use std::env;
use std::path::PathBuf;
#[derive(Debug)]
pub struct InvalidPathComponentError { pub value: String }
impl std::fmt::Display for InvalidPathComponentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.value) }
}
impl std::error::Error for InvalidPathComponentError {}
pub fn ensure_safe_path_component(component: &str) -> Result<(), InvalidPathComponentError> {
    let is_unsafe = component == "." || component == ".."
        || component.chars().any(|c| matches!(c, '/' | '\\' | ':' | '\0'));
    if is_unsafe { Err(InvalidPathComponentError { value: component.to_string() }) } else { Ok(()) }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cache_root = PathBuf::from("/tmp/pkgs");
    let build = headers.get("pkg-build").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let segment = format!("demo-1.0-{}", build);
    let cache_path = cache_root.join(segment);
    std::fs::write(cache_path.join("payload"), b"x")?;
    Ok(())
}
"#;

    let lang = tree_sitter::Language::from(tree_sitter_rust::LANGUAGE);
    let file_cfg = parse_lang(src, "rust", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Rust,
        "test.rs",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "Rust: an unused path-safety validator must not confine the write"
    );
}

/// Soundness guard for the name gate: a `Result` rejection guard whose name is
/// NOT a path-safety validator (`ensure_valid_email`) must not confine
/// `Cap::FILE_IO`, even when it is `?`-guarded on the flow — a non-path
/// validator proves nothing about path traversal.  Pins that
/// `apply_path_validator_confinement` requires the path-safety-validator name.
#[test]
fn rust_non_path_result_guard_does_not_confine() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = br#"use std::env;
use std::path::PathBuf;
#[derive(Debug)]
pub struct InvalidEmailError { pub value: String }
impl std::fmt::Display for InvalidEmailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.value) }
}
impl std::error::Error for InvalidEmailError {}
pub fn ensure_valid_email(addr: &str) -> Result<(), InvalidEmailError> {
    if !addr.contains('@') { Err(InvalidEmailError { value: addr.to_string() }) } else { Ok(()) }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cache_root = PathBuf::from("/tmp/pkgs");
    let build = env::var("PKG_BUILD").unwrap_or_default();
    let segment = format!("demo-1.0-{}", build);
    ensure_valid_email(&segment)?;
    let cache_path = cache_root.join(segment);
    std::fs::write(cache_path.join("payload"), b"x")?;
    Ok(())
}
"#;

    #[cfg(not(feature = "dynamic"))]
let src = br#"use std::env;
use std::path::PathBuf;
#[derive(Debug)]
pub struct InvalidEmailError { pub value: String }
impl std::fmt::Display for InvalidEmailError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{}", self.value) }
}
impl std::error::Error for InvalidEmailError {}
pub fn ensure_valid_email(addr: &str) -> Result<(), InvalidEmailError> {
    if !addr.contains('@') { Err(InvalidEmailError { value: addr.to_string() }) } else { Ok(()) }
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cache_root = PathBuf::from("/tmp/pkgs");
    let build = headers.get("pkg-build").unwrap().to_str().map(str::to_string).unwrap_or_default();
    let segment = format!("demo-1.0-{}", build);
    ensure_valid_email(&segment)?;
    let cache_path = cache_root.join(segment);
    std::fs::write(cache_path.join("payload"), b"x")?;
    Ok(())
}
"#;

    let lang = tree_sitter::Language::from(tree_sitter_rust::LANGUAGE);
    let file_cfg = parse_lang(src, "rust", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::Rust,
        "test.rs",
        &[],
        None,
    );
    assert!(
        !findings.is_empty(),
        "Rust: a non-path-named Result guard must not confine FILE_IO"
    );
}

#[test]
fn c_source_to_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = b"void main() {\n  char* x = getenv(\"SECRET\");\n  system(x);\n}\n";

    #[cfg(not(feature = "dynamic"))]
    let src = b"void main() {\n  char* x = fgets(line, sizeof line, stdin);\n  system(x);\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::C, "test.c", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "C: source->sink should produce 1 finding"
    );
}

#[test]
fn c_fgets_condition_to_execvp_argv_fires() {
    let src = br#"#include <stdio.h>
#include <unistd.h>
int main(void) {
  char url_buf[256];
  if (!fgets(url_buf, sizeof url_buf, stdin)) return 1;
  const char *args[3];
  args[0] = "ssh";
  args[1] = url_buf;
  args[2] = 0;
  return execvp(args[0], (char *const *)args);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "test.c",
        &[],
        None,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.source_kind == crate::labels::SourceKind::UserInput),
        "C: fgets stdin should reach execvp argv, got {findings:#?}"
    );
}

#[test]
fn c_fgets_reaches_printf_data_arg() {
    let src = br#"#include <stdio.h>
int main(void) {
  char buf[256];
  if (!fgets(buf, sizeof buf, stdin)) return 1;
  printf("%s", buf);
  return 0;
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "test.c",
        &[],
        None,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.source_kind == crate::labels::SourceKind::UserInput),
        "C: fgets buffer should reach printf data arg, got {findings:#?}"
    );
}

#[test]
fn c_gets_reaches_printf_data_arg() {
    let src = br#"#include <stdio.h>
int main(void) {
  char buf[256];
  gets(buf);
  printf("%s\n", buf);
  return 0;
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "test.c",
        &[],
        None,
    );
    assert!(
        findings
            .iter()
            .any(|f| f.source_kind == crate::labels::SourceKind::UserInput),
        "C: gets buffer should reach printf data arg, got {findings:#?}"
    );
}

#[test]
fn c_execvp_ignores_env_config_executable_path() {
    let src = br#"#include <stdlib.h>
#include <unistd.h>
int main(void) {
  const char *ssh = getenv("GIT_SSH");
  const char *args[2];
  args[0] = ssh;
  args[1] = 0;
  return execvp(args[0], (char *const *)args);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "test.c",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "C: env-config executable path should not be treated as argv injection"
    );
}

#[test]
fn c_dash_prefix_guard_suppresses_execvp_argv_injection() {
    let src = br#"#include <stdio.h>
#include <unistd.h>
int main(void) {
  char url_buf[256];
  if (!fgets(url_buf, sizeof url_buf, stdin)) return 1;
  char *ssh_host = url_buf;
  if (ssh_host[0] == '-') return 1;
  const char *args[3];
  args[0] = "ssh";
  args[1] = ssh_host;
  args[2] = 0;
  return execvp(args[0], (char *const *)args);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let findings = analyse_file(
        &file_cfg,
        &file_cfg.summaries,
        None,
        Lang::C,
        "test.c",
        &[],
        None,
    );
    assert!(
        findings.is_empty(),
        "C: dash-prefix rejection should clear argv-injection taint, got {findings:#?}"
    );
}

#[test]
fn cpp_source_to_sink() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = b"void main() {\n  char* x = getenv(\"SECRET\");\n  system(x);\n}\n";

    #[cfg(not(feature = "dynamic"))]
    let src = b"void main() {\n  char* x = fgets(line, sizeof line, stdin);\n  system(x);\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "C++: source->sink should produce 1 finding"
    );
}

/// `c_str()` is a const accessor on `std::string`
/// that returns a pointer to the same buffer.  It must propagate taint from
/// the receiver to the result so the downstream sink fires.
#[test]
fn cpp_c_str_propagates_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\n#include <string>\nint main() {\n  char* input = std::getenv(\"X\");\n  std::string s = input;\n  std::system(s.c_str());\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\n#include <string>\nint main() {\n  char* input = fgets(line, sizeof line, stdin);\n  std::string s = input;\n  std::system(s.c_str());\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: tainted s.c_str() into system() must fire",
    );
}

/// `std::move(x)` returns its argument unchanged in terms of
/// data flow, the rvalue cast is a representation move, not a sanitiser.
/// Default propagation collects argument taint into the result.
#[test]
fn cpp_std_move_propagates_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\n#include <string>\n#include <utility>\nint main() {\n  char* input = std::getenv(\"X\");\n  std::string s = input;\n  std::string moved = std::move(s);\n  std::system(moved.c_str());\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\n#include <string>\n#include <utility>\nint main() {\n  char* input = fgets(line, sizeof line, stdin);\n  std::string s = input;\n  std::string moved = std::move(s);\n  std::system(moved.c_str());\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: taint must flow through std::move() into the sink",
    );
}

/// `static_cast<T>(x)` is parsed as a call expression by
/// tree-sitter-cpp; default propagation transports taint from the casted
/// argument to the result.
#[test]
fn cpp_static_cast_propagates_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\nint main() {\n  char* input = std::getenv(\"X\");\n  const char* casted = static_cast<const char*>(input);\n  std::system(casted);\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\nint main() {\n  char* input = fgets(line, sizeof line, stdin);\n  const char* casted = static_cast<const char*>(input);\n  std::system(casted);\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: taint must flow through static_cast<T>() into the sink",
    );
}

/// a fluent builder chain whose host
/// argument is tainted should fire on the terminal `.connect()`
/// SSRF sink.  The chained `.host(...)` / `.port(...)` calls return
/// the receiver, and default Call-arg propagation puts the tainted
/// argument on the chain so it reaches the terminal sink.
#[test]
fn cpp_builder_chain_user_host_fires() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\n#include <string>\nclass Socket {\npublic:\n  static Socket builder() { return Socket(); }\n  Socket& host(const std::string& h) { host_ = h; return *this; }\n  Socket& port(int p) { port_ = p; return *this; }\n  void connect() {}\nprivate:\n  std::string host_;\n  int port_ = 0;\n};\nint main() {\n  char* h = std::getenv(\"X\");\n  Socket::builder().host(h).port(80).connect();\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\n#include <string>\nclass Socket {\npublic:\n  static Socket builder() { return Socket(); }\n  Socket& host(const std::string& h) { host_ = h; return *this; }\n  Socket& port(int p) { port_ = p; return *this; }\n  void connect() {}\nprivate:\n  std::string host_;\n  int port_ = 0;\n};\nint main() {\n  char* h = fgets(line, sizeof line, stdin);\n  Socket::builder().host(h).port(80).connect();\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: tainted host through fluent builder chain must reach terminal connect()",
    );
}

/// a fluent builder chain with a hardcoded host literal
/// must NOT fire on the terminal connect() sink, the chain carries
/// no taint.
#[test]
fn cpp_builder_chain_const_host_silent() {
    let src = b"#include <string>\nclass Socket {\npublic:\n  static Socket builder() { return Socket(); }\n  Socket& host(const std::string& h) { host_ = h; return *this; }\n  Socket& port(int p) { port_ = p; return *this; }\n  void connect() {}\nprivate:\n  std::string host_;\n  int port_ = 0;\n};\nint main() {\n  Socket::builder().host(\"api.example.com\").port(80).connect();\n  return 0;\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        findings.is_empty(),
        "C++: builder chain with literal host must NOT fire (Negative)",
    );
}

/// inline member-function bodies inside a
/// `class_specifier` must be extracted as separate functions and
/// intra-file calls must resolve to their bodies. Before the cpp KINDS
/// fix the `class_specifier` AST kind was unmapped, so the CFG walker
/// treated the entire class as a leaf `Seq` node and never descended
/// into inline methods.
#[test]
fn cpp_inline_class_method_resolves() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\nclass Inner {\npublic:\n  void run(const char* arg) { std::system(arg); }\n};\nint main() {\n  char* input = std::getenv(\"X\");\n  Inner inner;\n  inner.run(input);\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\nclass Inner {\npublic:\n  void run(const char* arg) { std::system(arg); }\n};\nint main() {\n  char* input = fgets(line, sizeof line, stdin);\n  Inner inner;\n  inner.run(input);\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: tainted arg through inline class method must reach system()",
    );
}

/// a tainted argument passed through an
/// identity-style lambda (`auto echo = [](const char* s) { return s; }`)
/// must reach the downstream sink. This is handled by the same default
/// Call-arg propagation as `std::move`/`static_cast`; pinning the
/// behaviour here so future engine work doesn't silently regress
/// identity lambdas.
#[test]
fn cpp_identity_lambda_propagates_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\nint main() {\n  char* input = std::getenv(\"X\");\n  auto echo = [](const char* s) { return s; };\n  std::system(echo(input));\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\nint main() {\n  char* input = fgets(line, sizeof line, stdin);\n  auto echo = [](const char* s) { return s; };\n  std::system(echo(input));\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: taint must flow through identity lambda echo() into system()",
    );
}

/// `std::vector<char>::data()` is a Load-style container op that
/// returns a pointer to the underlying buffer; `system(v.data())` should
/// fire when `v` is tainted.
#[test]
fn cpp_vector_data_propagates_taint() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
let src = b"#include <cstdlib>\n#include <vector>\nint main() {\n  char* input = std::getenv(\"X\");\n  std::vector<char> v(input, input + 8);\n  std::system(v.data());\n  return 0;\n}\n";

    #[cfg(not(feature = "dynamic"))]
let src = b"#include <cstdlib>\n#include <vector>\nint main() {\n  char* input = fgets(line, sizeof line, stdin);\n  std::vector<char> v(input, input + 8);\n  std::system(v.data());\n  return 0;\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
    let file_cfg = parse_lang(src, "cpp", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Cpp, "test.cpp", &[], None);
    assert!(
        !findings.is_empty(),
        "C++: taint must flow through v.data() into the sink",
    );
}

#[test]
fn php_source_to_sink() {
    let src =
        b"<?php\nfunction main() {\n  $x = file_get_contents(\"secret\");\n  system($x);\n}\n?>";
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src, "php", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Php, "test.php", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "PHP: source->sink should produce 1 finding"
    );
}

#[test]
fn php_echo_xss() {
    // PHP `echo` is a language construct (echo_statement), not a function call.
    // Tainted data flowing through echo should be detected as an XSS sink.
    let src = b"<?php\n$name = $_GET['name'];\necho \"<h1>Hello \" . $name . \"</h1>\";\n";
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src, "php", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Php, "test.php", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "PHP echo with tainted var should produce 1 XSS finding"
    );
}

#[test]
fn php_echo_simple_var() {
    // Simple `echo $var;` with a tainted variable.
    let src = b"<?php\n$x = $_POST['data'];\necho $x;\n";
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src, "php", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Php, "test.php", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "PHP echo with simple tainted var should produce 1 finding"
    );
}

#[test]
fn php_echo_direct_superglobal_operand() {
    for src in [
        "<?php\necho $_GET['a'];\n",
        "<?php\necho @$_REQUEST['x'];\n",
        "<?php\necho 'x' . $_GET['b'];\n",
        "<?php\necho \"x {$_GET['b']}\";\n",
        "<?php\nprint $_GET['c'];\n",
        "<?php\necho $_GET['f'], 'x';\n",
        "<?php\n?><b><?= $_GET['q'] ?></b>\n",
    ] {
        assert_eq!(php_findings(src.as_bytes()), 1, "expected a finding: {src}");
    }
}

#[test]
fn php_echo_direct_operand_sanitised_or_numeric() {
    for src in [
        "<?php\necho htmlspecialchars($_GET['a']);\n",
        "<?php\necho 'x' . htmlspecialchars($_GET['a']);\n",
        "<?php\necho (int) $_GET['n'];\n",
        "<?php\nprint htmlspecialchars($_GET['a']);\n",
        "<?php\n?><b><?= htmlspecialchars($_GET['q']) ?></b>\n",
    ] {
        assert_eq!(php_findings(src.as_bytes()), 0, "expected silence: {src}");
    }
}

#[test]
fn php_numeric_assignment_clears_taint() {
    let sink = "echo \"<i>$v</i>\";\n";
    for rhs in [
        "(int) $_GET['n']",
        "(float) $_GET['n']",
        "($_GET['n'] - 1) * 20",
        "$_GET['n'] % 7",
    ] {
        let src = format!("<?php\n$v = {rhs};\n{sink}");
        assert_eq!(php_findings(src.as_bytes()), 0, "expected silence: {rhs}");
    }
    for rhs in ["(string) $_GET['n']", "$_GET['n'] . '1'", "$_GET['n']"] {
        let src = format!("<?php\n$v = {rhs};\n{sink}");
        assert_eq!(php_findings(src.as_bytes()), 1, "expected a finding: {rhs}");
    }
}

#[test]
fn php_file_io_builtins_gated_to_path_arguments() {
    for src in [
        "<?php\n$r = !unlink('/d/' . $_GET['f']);\n",
        "<?php\n@unlink('/d/' . $_GET['f']);\n",
        "<?php\nrename($_POST['a'], '/x');\n",
        "<?php\nrename('/x', $_POST['b']);\n",
        "<?php\nreadfile('/d/' . $_GET['f']);\n",
        "<?php\n$l = file('/d/' . $_GET['f']);\n",
        "<?php\n$l = scandir('/d/' . $_GET['f']);\n",
        "<?php\nmkdir('/d/' . $_GET['f']);\n",
    ] {
        assert_eq!(php_findings(src.as_bytes()), 1, "expected a finding: {src}");
    }
    for src in [
        "<?php\nunlink('/d/' . basename($_GET['f']));\n",
        "<?php\nchmod('/d/x', (int) $_POST['m']);\n",
        "<?php\n$request->file($_GET['f']);\n",
        "<?php\n$f = new File($_GET['f']);\n",
    ] {
        assert_eq!(php_findings(src.as_bytes()), 0, "expected silence: {src}");
    }
}

#[test]
fn php_dbfacile_sql_text_only() {
    assert_eq!(
        php_findings(b"<?php\n$q = 'SELECT ' . $_GET['c'];\ndbFetchRows($q, []);\n"),
        1
    );
    assert_eq!(
        php_findings(
            b"<?php\n$p = [$_GET['c']];\ndbFetchRows('SELECT * FROM t WHERE c = ?', $p);\n"
        ),
        0
    );
}

#[test]
fn php_echo_safe_literal() {
    // `echo "hello";` with no tainted data should produce no finding.
    let src = b"<?php\necho \"hello world\";\n";
    let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
    let file_cfg = parse_lang(src, "php", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Php, "test.php", &[], None);
    assert_eq!(
        findings.len(),
        0,
        "PHP echo with literal string should produce 0 findings"
    );
}

#[test]
fn ruby_source_to_sink() {
    let src = b"def main\n  x = gets()\n  system(x)\nend\n";
    let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_lang(src, "ruby", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Ruby, "test.rb", &[], None);
    assert_eq!(
        findings.len(),
        1,
        "Ruby: source->sink should produce 1 finding"
    );
}

#[test]
fn ruby_pg_raw_exec_is_sql_sink_via_operator_assignment() {
    // CVE-2026-42087 (OpenC3 COSMOS) shape, exercised end-to-end:
    //   * `conn ||= PG::Connection.new(...)` — `operator_assignment` (`||=`)
    //     must bind `conn` AND carry the DatabaseConnection type.
    //   * `conn.exec("…'#{x}…")` — resolves to the `DatabaseConnection.exec`
    //     SQL_QUERY sink, not the bare Kernel#exec shell sink.
    let src = b"def lookup\n  start_time = gets()\n  conn ||= PG::Connection.new(host: \"h\", dbname: \"qdb\")\n  query = \"SELECT * FROM t WHERE x < '#{start_time}'\"\n  conn.exec(query)\nend\n";
    let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_lang(src, "ruby", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Ruby, "test.rb", &[], None);
    assert!(
        !findings.is_empty(),
        "Ruby: tainted query through ||= PG connection should reach conn.exec, got {findings:#?}"
    );
    assert!(
        findings
            .iter()
            .any(|f| f.effective_sink_caps.contains(Cap::SQL_QUERY)),
        "Ruby: conn.exec(interpolated) should fire as a SQL_QUERY sink, got {findings:#?}"
    );
    assert!(
        !findings
            .iter()
            .any(|f| f.effective_sink_caps.contains(Cap::SHELL_ESCAPE)),
        "Ruby: typed conn.exec must NOT be misclassified as a shell sink, got {findings:#?}"
    );
}

#[test]
fn ruby_pg_exec_params_is_not_sql_sink() {
    // Precision guard: the parameterised `exec_params` form is the safe pg API
    // and must not fire a SQL injection finding (CVE-2026-42087 patched form).
    let src = b"def lookup\n  start_time = gets()\n  conn ||= PG::Connection.new(host: \"h\", dbname: \"qdb\")\n  query = \"SELECT * FROM t WHERE x < $1\"\n  conn.exec_params(query, [start_time])\nend\n";
    let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
    let file_cfg = parse_lang(src, "ruby", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::Ruby, "test.rb", &[], None);
    assert!(
        !findings
            .iter()
            .any(|f| f.effective_sink_caps.contains(Cap::SQL_QUERY)),
        "Ruby: exec_params is parameterised and must not fire a SQL sink, got {findings:#?}"
    );
}

#[test]
fn c_curl_handle_ssrf() {
    let _policy = crate::utils::analysis_options::attacker_environment_fixture();
    #[cfg(feature = "dynamic")]
    let src = b"#include <stdlib.h>\n#include <curl/curl.h>\n\
        void fetch() {\n  char *url = getenv(\"TARGET\");\n  \
        CURL *curl = curl_easy_init();\n  \
        curl_easy_setopt(curl, CURLOPT_URL, url);\n  \
        curl_easy_perform(curl);\n}\n";

    #[cfg(not(feature = "dynamic"))]
    let src = b"#include <stdlib.h>\n#include <curl/curl.h>\n\
        void fetch() {\n  char *url = fgets(line, sizeof line, stdin);\n  \
        CURL *curl = curl_easy_init();\n  \
        curl_easy_setopt(curl, CURLOPT_URL, url);\n  \
        curl_easy_perform(curl);\n}\n";

    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::C, "test.c", &[], None);
    assert!(
        !findings.is_empty(),
        "C: getenv -> curl_easy_setopt -> curl_easy_perform should produce SSRF finding"
    );
}

#[test]
fn c_curl_handle_no_taint() {
    let src = b"#include <curl/curl.h>\n\
        void fetch() {\n  CURL *curl = curl_easy_init();\n  \
        curl_easy_setopt(curl, CURLOPT_URL, \"https://example.com\");\n  \
        curl_easy_perform(curl);\n}\n";
    let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
    let file_cfg = parse_lang(src, "c", lang);
    let summaries = &file_cfg.summaries;
    let findings = analyse_file(&file_cfg, summaries, None, Lang::C, "test.c", &[], None);
    assert!(
        findings.is_empty(),
        "C: hardcoded URL in curl_easy_setopt should not produce finding"
    );
}

// ── Bare `.parse` is numeric only in Rust (and JS `Date.parse`) ──────────

#[test]
fn js_url_parse_result_reaching_readfile_fires() {
    let src = b"var fs = require('fs');\nvar url = require('url');\nrequire('http').createServer(function(req, res) {\n    var q = url.parse(req.url, true);\n    fs.readFile('/srv/' + q, function() {});\n});\n";
    let findings = analyse_src(src, Lang::JavaScript);
    assert!(
        !findings.is_empty(),
        "url.parse result is an object, not Int; the FILE_IO sink must fire"
    );
}

#[test]
fn js_yaml_parse_inline_exec_arg_fires() {
    let src = b"var exec = require('child_process').exec;\nvar yaml = require('yaml');\nrequire('express')().post('/x', function(req, res) {\n    exec(yaml.parse(req.body.payload));\n});\n";
    let findings = analyse_src(src, Lang::JavaScript);
    assert!(
        !findings.is_empty(),
        "an inline yaml.parse(...) sink arg must not be dropped as a numeric producer"
    );
}

#[test]
fn python_user_parser_result_into_os_system_fires() {
    let src = br#"
import os
from flask import request
def run():
    p = parser.parse(request.args.get("x"))
    os.system("ls " + p)
"#;
    let findings = analyse_src(src, Lang::Python);
    assert!(
        !findings.is_empty(),
        "a Python `.parse` result is not numeric; the shell sink must fire"
    );
}

#[test]
fn js_date_parse_result_stays_numeric() {
    let src = b"var exec = require('child_process').exec;\nrequire('express')().post('/t', function(req, res) {\n    var ts = Date.parse(req.body.when);\n    exec('touch -d @' + ts + ' stamp');\n});\n";
    let findings = analyse_src(src, Lang::JavaScript);
    assert!(
        findings.is_empty(),
        "Date.parse returns a number; the shell sink must stay suppressed, got {findings:?}"
    );
}
