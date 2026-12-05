//! Phase 05 integration tests for `Cap::OPEN_REDIRECT`.
//!
//! Each supported language has three fixtures under
//! `tests/fixtures/open_redirect/<lang>/`:
//!
//! * `unsafe_redirect.*` — taint flows from a request source into a
//!   redirect API.  Must produce >=1 `taint-open-redirect` finding.
//! * `safe_redirect.*` — same flow routed through a developer-named
//!   `validateRedirectUrl` / `validate_redirect_url` allowlist.  Must
//!   produce 0 findings.
//! * `safe_relative_redirect.*` — same flow routed through an
//!   `ensureRelativeUrl` / `ensure_relative_url` helper that enforces a
//!   leading `/` and rejects scheme-prefixed values (relative-only path).
//!   Must produce 0 findings.

mod common;

use common::count_by_prefix;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::path::{Path, PathBuf};

const RULE_PREFIX: &str = "taint-open-redirect";

fn fixture_dir(lang: &str) -> PathBuf {
    PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
        .join("tests")
        .join("fixtures")
        .join("open_redirect")
        .join(lang)
}

fn test_config() -> Config {
    let mut cfg = Config::default();
    cfg.scanner.mode = AnalysisMode::Full;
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

/// No taint finding of any kind, not just an open-redirect one: a redirect
/// that is guarded for open redirect must not resurface as another cap.
fn assert_no_taint(lang: &str, file_suffix: &str) {
    let dir = fixture_dir(lang);
    let diags = diags_for_file(&dir, file_suffix);
    let taint: Vec<_> = diags
        .iter()
        .filter(|d| d.id.starts_with("taint-"))
        .collect();
    assert!(
        taint.is_empty(),
        "{lang}/{file_suffix}: expected no taint findings, got {}:\n{:#?}",
        taint.len(),
        taint
            .iter()
            .map(|d| format!("{}:{} {}", d.path, d.line, d.id))
            .collect::<Vec<_>>(),
    );
}

#[test]
fn javascript_redirect_with_tainted_url_fires() {
    assert_unsafe("javascript", "unsafe_redirect.js");
}

#[test]
fn javascript_validate_url_sanitizes() {
    assert_clean("javascript", "safe_redirect.js");
}

#[test]
fn javascript_relative_only_sanitizes() {
    assert_clean("javascript", "safe_relative_redirect.js");
}

#[test]
fn javascript_host_allowlist_sanitizes() {
    // `new URL(target).host === ALLOWED_HOST` is recognised by
    // PredicateKind::HostAllowlistValidated which clears Cap::OPEN_REDIRECT
    // on the validated branch.
    assert_clean("javascript", "safe_host_allowlist_redirect.js");
}

#[test]
fn typescript_redirect_with_tainted_url_fires() {
    assert_unsafe("typescript", "unsafe_redirect.ts");
}

#[test]
fn typescript_validate_url_sanitizes() {
    assert_clean("typescript", "safe_redirect.ts");
}

#[test]
fn typescript_relative_only_sanitizes() {
    assert_clean("typescript", "safe_relative_redirect.ts");
}

#[test]
fn typescript_host_allowlist_sanitizes() {
    assert_clean("typescript", "safe_host_allowlist_redirect.ts");
}

#[test]
fn python_redirect_with_tainted_url_fires() {
    assert_unsafe("python", "unsafe_redirect.py");
}

#[test]
fn python_validate_url_sanitizes() {
    assert_clean("python", "safe_redirect.py");
    assert_no_taint("python", "safe_redirect.py");
}

#[test]
fn python_relative_only_sanitizes() {
    assert_clean("python", "safe_relative_redirect.py");
    assert_no_taint("python", "safe_relative_redirect.py");
}

#[test]
fn python_host_allowlist_sanitizes() {
    assert_clean("python", "safe_host_allowlist_redirect.py");
    assert_no_taint("python", "safe_host_allowlist_redirect.py");
}

#[test]
fn python_startswith_guard_sanitizes() {
    assert_clean("python", "safe_startswith_redirect.py");
    assert_no_taint("python", "safe_startswith_redirect.py");
}

#[test]
fn python_redirect_requires_https_and_authority_on_every_path() {
    let source = r#"
import flask
from urllib.parse import urlparse as parse_location

def guarded():
    target = flask.request.args.get('target')
    try:
        parsed = parse_location(target)
        if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
            return 'rejected'
    except ValueError:
        return 'invalid'
    return flask.redirect(target)

def guarded_without_catch():
    target = flask.request.args.get('target')
    parsed = parse_location(target)
    if parsed.scheme != 'https' or parsed.netloc != 'approved.example':
        return 'rejected'
    flask.redirect(target)
    return flask.redirect(flask.request.args.get('other'))  # redirect finding

def scheme_only():
    target = flask.request.args.get('target')
    parsed = parse_location(target)
    if parsed.scheme != 'https':
        return 'rejected'
    return flask.redirect(target)  # redirect finding

def host_only():
    target = flask.request.args.get('target')
    parsed = parse_location(target)
    if parsed.netloc not in ['approved.example']:
        return 'rejected'
    return flask.redirect(target)  # redirect finding

def rebound():
    target = flask.request.args.get('target')
    parsed = parse_location(target)
    if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
        return 'rejected'
    target = flask.request.args.get('other')
    return flask.redirect(target)  # redirect finding

def different_value():
    target = flask.request.args.get('target')
    checked = flask.request.args.get('checked')
    parsed = parse_location(checked)
    if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
        return 'rejected'
    return flask.redirect(target)  # redirect finding

def shadowed_parser(parse_location):
    target = flask.request.args.get('target')
    parsed = parse_location(target)
    if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
        return 'rejected'
    return flask.redirect(target)  # redirect finding

def exception_bypass():
    target = flask.request.args.get('target')
    try:
        parsed = parse_location(target)
        if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
            return 'rejected'
    except ValueError:
        pass
    return flask.redirect(target)  # redirect finding

def unsafe_scheme_check():
    target = flask.request.args.get('target')
    parsed = parse_location(target)
    if parsed.netloc not in ['approved.example'] and parsed.scheme != 'https':
        return 'rejected'
    return flask.redirect(target)  # redirect finding

def bypassed_guard(enabled):
    target = flask.request.args.get('target')
    if enabled:
        parsed = parse_location(target)
        if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
            return 'rejected'
        return flask.redirect(target)
    return flask.redirect(target)  # redirect finding
"#;
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("checked_redirects.py"), source).unwrap();
    let reported: std::collections::BTreeSet<_> = scan_dir(dir.path())
        .into_iter()
        .filter(|diag| diag.id.starts_with(RULE_PREFIX))
        .map(|diag| diag.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# redirect finding").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected);
}

#[test]
fn python_redirect_keeps_findings_when_a_parser_attribute_is_written() {
    for mutation in [
        "urllib.parse.urlparse, unused = parser, None",
        "setattr(urllib.parse, 'urlparse', parser)",
        "set_attribute = setattr; set_attribute(urllib.parse, 'urlparse', parser)",
        "setattr(*(urllib.parse, 'urlparse', parser))",
        "urllib.parse.__dict__['urlparse'] = parser",
        "namespace = vars(urllib.parse); namespace['urlparse'] = parser",
        "urllib.parse.urlsplit = parser",
    ] {
        let source = format!(
            r#"
import flask
import urllib.parse

def handler(parser):
    {mutation}
    target = flask.request.args.get('target')
    parsed = urllib.parse.urlparse(target)
    if parsed.netloc not in ['approved.example'] or parsed.scheme != 'https':
        return 'rejected'
    return flask.redirect(target)
"#
        );
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("parser_override.py"), source).unwrap();
        assert_eq!(
            count_by_prefix(&scan_dir(dir.path()), RULE_PREFIX),
            1,
            "{mutation}"
        );
    }
}

#[test]
fn python_redirect_is_not_reported_as_ssrf() {
    // A redirect makes no server-side request: the unsafe fixture must
    // surface as an open redirect only, never under the SSRF cap as well.
    let diags = diags_for_file(&fixture_dir("python"), "unsafe_redirect.py");
    assert!(
        diags
            .iter()
            .all(|d| d.id.starts_with(RULE_PREFIX) || !d.id.starts_with("taint-")),
        "{:#?}",
        diags
            .iter()
            .map(|d| (d.line, d.id.clone()))
            .collect::<Vec<_>>()
    );
}

#[test]
fn java_send_redirect_with_tainted_url_fires() {
    assert_unsafe("java", "UnsafeRedirect.java");
}

#[test]
fn java_validate_url_sanitizes() {
    assert_clean("java", "SafeRedirect.java");
}

#[test]
fn java_relative_only_sanitizes() {
    assert_clean("java", "SafeRelativeRedirect.java");
}

#[test]
fn java_spring_mvc_redirect_prefix_with_tainted_url_fires() {
    // Spring MVC controller-return shape: `return "redirect:" + url` is
    // matched structurally at CFG construction by emitting a synthetic
    // `__spring_redirect__` Sink(OPEN_REDIRECT) call before the Return.
    assert_unsafe("java", "UnsafeSpringRedirect.java");
}

#[test]
fn java_inline_relative_check_sanitizes() {
    // Inline `startsWith("/") && !startsWith("//")` guard with no named
    // helper: once the path has seen both facts OPEN_REDIRECT is stripped,
    // so `res.sendRedirect(target)` is not flagged.
    assert_clean("java", "SafeInlineRelative.java");
}

#[test]
fn java_inline_slash_only_check_fires() {
    // `startsWith("/")` alone still accepts protocol-relative `//host`.
    assert_unsafe("java", "UnsafeInlineSlashOnly.java");
}

#[test]
fn javascript_inline_slash_only_check_fires() {
    assert_unsafe("javascript", "unsafe_inline_slash_only.js");
}

#[test]
fn javascript_inline_relative_checks_sanitize() {
    // `&&` form, early-return `||` form, and the reversed clause order.
    assert_clean("javascript", "safe_inline_relative.js");
}

#[test]
fn python_inline_slash_only_check_fires() {
    assert_unsafe("python", "unsafe_inline_slash_only.py");
}

#[test]
fn python_inline_relative_checks_sanitize() {
    assert_clean("python", "safe_inline_relative.py");
}

#[test]
fn javascript_same_origin_path_prefix_sanitizes() {
    // Template, concatenation, `res.redirect(status, url)` and a
    // template bound to a variable, all with a fixed `/users/` prefix.
    assert_clean("javascript", "safe_path_prefix_redirect.js");
}

#[test]
fn javascript_bare_slash_prefix_fires() {
    // `'/' + next` with `next = "/evil.example"` is protocol-relative.
    assert_unsafe("javascript", "unsafe_bare_slash_prefix.js");
}

#[test]
fn javascript_status_code_is_not_the_target() {
    // `res.redirect(303, next)`: the literal status must not count as a
    // constant redirect target.
    assert_unsafe("javascript", "unsafe_status_redirect.js");
}

#[test]
fn ruby_bare_slash_interpolation_fires() {
    assert_unsafe("ruby", "unsafe_bare_slash_interp.rb");
}

#[test]
fn ruby_same_origin_path_prefix_sanitizes() {
    assert_clean("ruby", "safe_path_prefix_redirect.rb");
}

#[test]
fn python_same_origin_fstring_prefix_sanitizes() {
    assert_clean("python", "safe_path_prefix_redirect.py");
}

#[test]
fn php_header_location_with_tainted_url_fires() {
    assert_unsafe("php", "unsafe_redirect.php");
}

#[test]
fn php_validate_redirect_url_sanitizes() {
    assert_clean("php", "safe_redirect.php");
}

#[test]
fn php_relative_only_sanitizes() {
    assert_clean("php", "safe_relative_redirect.php");
}

#[test]
fn ruby_redirect_to_with_tainted_url_fires() {
    assert_unsafe("ruby", "unsafe_redirect.rb");
}

#[test]
fn ruby_validate_redirect_url_sanitizes() {
    assert_clean("ruby", "safe_redirect.rb");
}

#[test]
fn ruby_relative_only_sanitizes() {
    assert_clean("ruby", "safe_relative_redirect.rb");
}

#[test]
fn go_http_redirect_with_tainted_url_fires() {
    assert_unsafe("go", "unsafe_redirect.go");
}

#[test]
fn go_validate_redirect_url_sanitizes() {
    assert_clean("go", "safe_redirect.go");
}

#[test]
fn go_relative_only_sanitizes() {
    assert_clean("go", "safe_relative_redirect.go");
}

#[test]
fn rust_axum_redirect_to_with_tainted_url_fires() {
    assert_unsafe("rust", "unsafe_redirect.rs");
}

#[test]
fn rust_validate_redirect_url_sanitizes() {
    assert_clean("rust", "safe_redirect.rs");
}

#[test]
fn rust_relative_only_sanitizes() {
    assert_clean("rust", "safe_relative_redirect.rs");
}

#[test]
fn rust_host_allowlist_multi_statement_sanitizes() {
    // Multi-statement form: `let parsed = Url::parse(x)?` followed by a
    // separate `if parsed.host_str() == Some(ALLOWED)` check.  Recognised
    // by PredicateKind::HostAllowlistValidated via the `.host_str()`
    // accessor probe (no parse call needed in the condition text).
    assert_clean("rust", "safe_host_allowlist_redirect.rs");
}

#[test]
fn go_host_allowlist_multi_statement_sanitizes() {
    // Multi-statement form: `parsed, err := url.Parse(x)` followed by a
    // separate `if parsed.Host == allowedHost` check.  Recognised by
    // PredicateKind::HostAllowlistValidated via the case-sensitive
    // capital-`H` `.Host` accessor probe.
    assert_clean("go", "safe_host_allowlist_redirect.go");
}

#[test]
fn rust_actix_location_header_with_tainted_url_fires() {
    assert_unsafe("rust", "unsafe_actix_location.rs");
}

#[test]
fn rust_actix_content_type_header_clean() {
    assert_clean("rust", "safe_actix_content_type.rs");
}

#[test]
fn rust_actix_location_header_chained_finish_fires() {
    assert_unsafe("rust", "unsafe_actix_location_chained.rs");
}

#[test]
fn go_location_response_status() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        (
            "found",
            r#"w.Header().Set("Location", value); w.WriteHeader(web.StatusFound)"#,
            true,
            true,
        ),
        (
            "alias",
            r#"out := w; status := web.StatusTemporaryRedirect; out.Header().Add(`lOcAtIoN`, value); w.WriteHeader(status)"#,
            true,
            true,
        ),
        (
            "guard",
            r#"if value == "" { web.Error(w, "missing", 400); return }; w.Header().Set("Location", value); w.WriteHeader(303)"#,
            true,
            true,
        ),
        (
            "headers_before_and_after",
            r#"w.Header().Set("Vary", "Origin"); w.Header().Set("Location", value); w.Header().Set("Cache-Control", "no-cache"); w.WriteHeader(302)"#,
            true,
            true,
        ),
        (
            "replace",
            r#"w.Header().Set("Location", "/fixed"); w.Header().Set("Location", value); w.WriteHeader(302)"#,
            true,
            true,
        ),
        (
            "duplicate",
            r#"w.Header().Set("Location", "/fixed"); w.Header().Add("location", value); w.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "deleted_first",
            r#"w.Header().Set("Location", "/fixed"); w.Header().Del("Location"); w.Header().Add("location", value); w.WriteHeader(302)"#,
            true,
            true,
        ),
        (
            "hints",
            r#"w.WriteHeader(web.StatusEarlyHints); w.Header().Set("Location", value); w.WriteHeader(302)"#,
            true,
            true,
        ),
        (
            "switching",
            r#"w.WriteHeader(web.StatusSwitchingProtocols); w.Header().Set("Location", value); w.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "header_alias",
            r#"header := w.Header(); copy := header; copy.Set("Location", value); w.WriteHeader(302)"#,
            true,
            true,
        ),
        (
            "map_overwrite",
            r#"header := w.Header(); w.Header().Set("Location", value); header["Location"] = []string{"/fixed"}; w.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "arm",
            r#"if value != "" { w.Header().Set("Location", value); w.WriteHeader(302) }"#,
            true,
            true,
        ),
        (
            "nested_source",
            r#"w.Header().Set("Location", r.FormValue("/choices/"+value)); w.WriteHeader(302)"#,
            true,
            true,
        ),
        (
            "created",
            r#"w.Header().Set("Location", value); w.WriteHeader(web.StatusCreated)"#,
            false,
            true,
        ),
        (
            "ok",
            r#"w.Header().Set("Location", value); w.WriteHeader(200)"#,
            false,
            true,
        ),
        (
            "cache",
            r#"w.Header().Set("Location", value); w.WriteHeader(304)"#,
            false,
            true,
        ),
        (
            "late",
            r#"w.WriteHeader(200); w.Header().Set("Location", value); w.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "written",
            r#"out := w; out.Write(nil); w.Header().Set("Location", value); w.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "closure",
            r#"func() { if value != "" { w.WriteHeader(201); return } }(); w.Header().Set("Location", value); w.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "mutated",
            r#"code := 303; code++; w.Header().Set("Location", value); w.WriteHeader(code)"#,
            false,
            true,
        ),
        (
            "request",
            r#"r.Header.Set("Location", value); w.WriteHeader(302)"#,
            false,
            false,
        ),
        (
            "other",
            r#"w.Header().Set("X-Bookmark", value); w.WriteHeader(301)"#,
            false,
            true,
        ),
        (
            "key",
            r#"w.Header().Set(value, "/home"); w.WriteHeader(301)"#,
            false,
            false,
        ),
        (
            "custom",
            r#"custom.Header().Set("Location", value); custom.WriteHeader(307)"#,
            false,
            true,
        ),
        (
            "different",
            r#"w.Header().Set("Location", value); other.WriteHeader(302)"#,
            false,
            true,
        ),
        (
            "fixed",
            r#"w.Header().Set("Location", "/articles/"+value); w.WriteHeader(308)"#,
            false,
            true,
        ),
        (
            "local",
            r#"dest := "https://example.org/items/"+value; w.Header().Set("Location", dest); w.WriteHeader(302)"#,
            false,
            true,
        ),
    ];
    for (name, body, _, _) in &cases {
        let src = format!(
            r#"package handlers
import web "net/http"
func route_{name}(w web.ResponseWriter, r *web.Request, other web.ResponseWriter, custom interface {{ Header() web.Header; WriteHeader(int) }}) {{
    value := r.FormValue("bookmark")
    {body}
}}
"#
        );
        std::fs::write(dir.path().join(format!("{name}.go")), src).unwrap();
    }
    let findings = scan_dir(dir.path());
    for (name, _, redirect, header) in cases {
        let file = format!("{name}.go");
        for (prefix, expected) in [(RULE_PREFIX, redirect), ("taint-header-injection", header)] {
            let reported = findings
                .iter()
                .any(|d| Path::new(&d.path).ends_with(&file) && d.id.starts_with(prefix));
            assert_eq!(reported, expected, "{file} {prefix}");
        }
    }
}

#[test]
fn go_location_request_url_copy() {
    let dir = tempfile::tempdir().unwrap();
    let cases = [
        ("clean", "copied.Path = path.Clean(p)", false),
        ("clean_helper", "copied.Path = tidy(p)", false),
        ("raw_path", "copied.Path = p", true),
        (
            "host",
            r#"copied.Path = tidy(p); copied.Host = r.FormValue("site")"#,
            true,
        ),
        (
            "scheme",
            r#"copied.Path = tidy(p); copied.Scheme = r.FormValue("scheme")"#,
            true,
        ),
        ("unchecked_return", "copied.Path = partlyClean(p)", true),
    ];
    for (name, body, _) in cases {
        let source = format!(
            r#"package routes
import ("net/http"; "path")
func tidy(p string) string {{
    if p == "" {{ return "/" }}
    out := path.Clean(p)
    if p[len(p)-1] == '/' && out != "/" {{ out += "/" }}
    return out
}}
func partlyClean(p string) string {{
    if len(p) < 12 {{ return p }}
    return path.Clean(p)
}}
func route_{name}(w http.ResponseWriter, r *http.Request) {{
    p := r.URL.Path
    copied := *r.URL
    {body}
    location := copied.String()
    w.Header().Set("Location", location)
    w.WriteHeader(302)
}}
"#
        );
        std::fs::write(dir.path().join(format!("{name}.go")), source).unwrap();
    }
    let findings = scan_dir(dir.path());
    for (name, _, redirect) in cases {
        let file = format!("{name}.go");
        for (prefix, expected) in [(RULE_PREFIX, redirect), ("taint-header-injection", true)] {
            let reported = findings
                .iter()
                .any(|d| Path::new(&d.path).ends_with(&file) && d.id.starts_with(prefix));
            assert_eq!(reported, expected, "{file} {prefix}");
        }
    }
}

#[test]
fn go_forwarded_returns_use_the_callees_value() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("routes.go"),
        r#"package site
import "net/http"
func fixed(input string) string { return "/help" }
func echo(input string) string { return input }
func forwardFixed(input string) string { return fixed(input) }
func forwardEcho(input string) string { return (echo(input)) }
func compound(input string) string { return input + fixed(input) }
func page(w http.ResponseWriter,r *http.Request) {
    user:=r.URL.Query().Get("target")
    a:=forwardFixed(user)
    http.Redirect(w,r,a,http.StatusFound)
    b:=forwardEcho(user)
    http.Redirect(w,r,b,http.StatusFound)
    c:=compound(user)
    http.Redirect(w,r,c,http.StatusFound)
}
"#,
    )
    .unwrap();
    let found =
        common::scan_fixture_dir(dir.path(), nyx_scanner::utils::config::AnalysisMode::Full)
            .into_iter()
            .filter(|d| d.id.starts_with("taint-open-redirect"))
            .map(|d| d.line)
            .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(found, [13, 15].into_iter().collect());
}

#[test]
fn go_forwarded_returns_prove_the_callee_before_dropping_inputs() {
    let cases = [
        (
            "parameter",
            r#"func choose(x string) string { return "/help" }
func copyValue(x string) string { return x }
func route(x string, choose func(string) string) string { return choose(x) }"#,
            "route(raw, copyValue)",
            true,
        ),
        (
            "local",
            r#"func choose(x string) string { return "/help" }
func route(x string) string {
    choose := func(v string) string { return v }
    return choose(x)
}"#,
            "route(raw)",
            true,
        ),
        (
            "deferred",
            r#"func choose(x string) (out string) {
    defer func() { out = x }()
    return "/help"
}
func route(x string) string { return choose(x) }"#,
            "route(raw)",
            true,
        ),
        (
            "deferred forwarder",
            r#"func leaf(x string) string { return "/help" }
func route(x string) (out string) {
    defer func() { out = x }()
    return leaf(x)
}"#,
            "route(raw)",
            true,
        ),
        (
            "variadic chain",
            r#"func leaf(values ...string) (string) { return "/help" }
func forward(x string) string { return leaf("/docs", x) }
func route(x string) string { return forward(x) }"#,
            "route(raw)",
            false,
        ),
    ];
    for (name, helpers, call, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let source = format!(
            r#"package site
import "net/http"
{helpers}
func page(w http.ResponseWriter, r *http.Request) {{
    raw := r.URL.Query().Get("target")
    destination := {call}
    http.Redirect(w, r, destination, http.StatusFound)
}}"#
        );
        let sink = source
            .lines()
            .position(|line| line.contains("http.Redirect"))
            .unwrap()
            + 1;
        std::fs::write(dir.path().join("routes.go"), source).unwrap();
        let found =
            common::scan_fixture_dir(dir.path(), nyx_scanner::utils::config::AnalysisMode::Full);
        assert_eq!(
            found
                .iter()
                .any(|d| d.id.starts_with("taint-open-redirect") && d.line == sink),
            expected,
            "{name}"
        );
    }
}

#[test]
fn go_multiple_results_preserve_the_selected_return_position() {
    let cases = [
        (
            "left",
            "return \"/local\", input",
            "chosen, _ := pair(raw)",
            false,
        ),
        (
            "right",
            "return input, \"/local\"",
            "_, chosen := pair(raw)",
            false,
        ),
        (
            "input_left",
            "return input, \"/local\"",
            "chosen, _ := pair(raw)",
            true,
        ),
        (
            "input_right",
            "return \"/local\", input",
            "_, chosen := pair(raw)",
            true,
        ),
        (
            "branch",
            "if input != \"\" { return \"/ok\", input }; return input, \"/end\"",
            "chosen, _ := pair(raw)",
            true,
        ),
        (
            "mixed",
            "return \"/one\", input",
            "fixed, chosen := pair(raw); w.Header().Set(\"X-Result\", fixed)",
            true,
        ),
        (
            "overwritten",
            "return \"/local\", input",
            "chosen, _ := pair(raw); chosen = raw",
            true,
        ),
        (
            "shadowed",
            "return \"/local\", input",
            "pair := func(s string)(string,string){return s,\"/local\"}; chosen,_:=pair(raw)",
            true,
        ),
    ];
    for (label, body, binding, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let code = format!(
            "package view\nimport \"net/http\"\nfunc pair(input string)(string,string) {{ {body} }}\nfunc read(w http.ResponseWriter,r *http.Request) {{\n raw:=r.FormValue(\"target\")\n {binding}\n http.Redirect(w,r,chosen,302)\n}}"
        );
        std::fs::write(dir.path().join("view.go"), code).unwrap();
        let mut config = nyx_scanner::utils::config::Config::default();
        config.scanner.verify = false;
        config.scanner.mode = nyx_scanner::utils::config::AnalysisMode::Full;
        let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
        let sources: Vec<_> = findings
            .iter()
            .filter(|f| f.line == 7 && f.id.starts_with("taint-open-redirect"))
            .filter_map(|f| f.evidence.as_ref()?.source.as_ref())
            .map(|s| s.line)
            .collect();
        assert_eq!(sources, if expected { vec![5] } else { vec![] }, "{label}");
    }
}

#[test]
fn go_fixed_tuple_results_require_an_unambiguous_local() {
    let cases = [
        ("two_live", "t,u:=pair(raw); _=t", "u", true),
        ("two_fixed_first", "t,u:=pair(raw); _=u", "t", false),
        (
            "plain_assignment",
            "var t string; t,_=pair(raw)",
            "t",
            false,
        ),
        ("reversed", "t,u:=pair(raw); t,u=u,t; _=u", "t", true),
        ("copied_sibling", "t,u:=pair(raw); a,b:=t,u; _=a", "b", true),
        ("pointer", "t,_:=pair(raw); p:=&t; *p=raw", "t", true),
        (
            "preceding_pointer",
            "t:=raw; p:=&t; t,_=pair(raw); *p=raw",
            "t",
            true,
        ),
        ("output", "t,_:=pair(raw); set(&t,raw)", "t", true),
        (
            "captured_write",
            "t,_:=pair(raw); set:=func(){t=raw}; set()",
            "t",
            true,
        ),
        ("block", "t:=raw; {t,u:=pair(raw); _,_=t,u}", "t", true),
        (
            "initializer",
            "t:=raw; if t,u:=pair(raw); len(u)>0 {_=t}",
            "t",
            true,
        ),
        ("branch", "t:=raw; if len(raw)>0 {t,_=pair(raw)}", "t", true),
        (
            "jump",
            "t:=raw; if len(raw)>0 {goto done}; t,_=pair(raw); done:",
            "t",
            true,
        ),
    ];
    for (name, setup, value, expected) in cases {
        let dir = tempfile::tempdir().unwrap();
        let code = format!(
            "package view\nimport \"net/http\"\nfunc pair(v string)(string,string){{return \"/fixed\",v}}\nfunc set(p *string,s string){{*p=s}}\nfunc page(w http.ResponseWriter,r *http.Request){{\nraw:=r.FormValue(\"key\")\n{setup}\nhttp.Redirect(w,r,{value},302)\n}}"
        );
        let path = dir.path().join("view.go");
        std::fs::write(&path, code).unwrap();
        let mut config = nyx_scanner::utils::config::Config::default();
        config.scanner.verify = false;
        config.scanner.mode = nyx_scanner::utils::config::AnalysisMode::Full;
        let findings = nyx_scanner::scan_no_index(dir.path(), &config).unwrap();
        let flows: Vec<_> = findings
            .iter()
            .filter(|f| f.id.starts_with("taint-open-redirect"))
            .map(|f| {
                let evidence = f.evidence.as_ref().unwrap();
                let source = evidence.source.as_ref().unwrap();
                let sink = evidence.sink.as_ref().unwrap();
                assert_eq!(source.path, sink.path, "{name}");
                assert!(
                    std::path::Path::new(&source.path).ends_with("view.go"),
                    "{name}"
                );
                (source.line, source.col, sink.line, sink.col)
            })
            .collect();
        assert_eq!(
            flows,
            if expected { vec![(6, 6, 8, 1)] } else { vec![] },
            "{name}"
        );
    }
}
