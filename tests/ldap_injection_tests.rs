//! Phase 02 integration tests for `Cap::LDAP_INJECTION`.
//!
//! Each supported language has three fixtures under
//! `tests/fixtures/ldap_injection/<lang>/`:
//!
//! * `unsafe_ldap_search.*` — taint flows from a request / env source into
//!   an LDAP search/query API.  Must produce at least one
//!   `taint-ldap-injection` finding at HIGH severity.
//! * `safe_ldap_search.*` — same data flow, but routed through the
//!   language-specific LDAP-filter escape sanitizer.  Must produce zero
//!   `taint-ldap-injection` findings.
//! * `baseline_constant_ldap.*` — filter is a literal constant.  Must
//!   produce zero `taint-ldap-injection` findings.
//!
//! The Java fixture additionally relies on type-qualified resolution
//! rewriting `ctx.search` → `LdapClient.search` via the new
//! `TypeKind::LdapClient` declared-type mapping (constraint solver).
//! JS/TS, Python, Ruby, and Go fixtures rely on the same mechanism keyed
//! off the constructor (`ldap.createClient` / `ldap.initialize` /
//! `Net::LDAP.new` / `ldap.DialURL`).

mod common;

use common::count_by_prefix;
use nyx_scanner::commands::scan::Diag;
use nyx_scanner::utils::config::{AnalysisMode, Config};
use std::path::{Path, PathBuf};

const RULE_PREFIX: &str = "taint-ldap-injection";

fn ldap_fixture_dir(lang: &str) -> PathBuf {
    PathBuf::from(env!("NYX_TEST_DATA_ROOT"))
        .join("tests")
        .join("fixtures")
        .join("ldap_injection")
        .join(lang)
}

/// Test-local config override: enable `include_nonprod` so fixtures under
/// `tests/fixtures/...` (which `is_nonprod_path` would otherwise classify
/// as nonprod and downgrade by one severity tier) report their actual
/// registry severity.  Mirrors `common::test_config` in every other respect.
fn ldap_test_config() -> Config {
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
    let cfg = ldap_test_config();
    nyx_scanner::scan_no_index(path, &cfg).expect("scan_no_index should succeed")
}

fn diags_for_file(dir: &Path, file_suffix: &str) -> Vec<Diag> {
    let all = scan_dir(dir);
    // Match on the trailing path component, not a substring suffix; otherwise
    // `unsafe_ldap_search.php` would be picked up by `safe_ldap_search.php`'s
    // `ends_with` filter and the safe-fixture clean assertion would
    // accidentally see findings from its sibling.
    all.into_iter()
        .filter(|d| {
            std::path::Path::new(&d.path)
                .file_name()
                .and_then(|s| s.to_str())
                == Some(file_suffix)
        })
        .collect()
}

fn assert_unsafe(lang: &str, file_suffix: &str) {
    assert_unsafe_with_count(lang, file_suffix, 1);
}

fn assert_unsafe_with_count(lang: &str, file_suffix: &str, expected: usize) {
    let dir = ldap_fixture_dir(lang);
    let diags = diags_for_file(&dir, file_suffix);
    let count = count_by_prefix(&diags, RULE_PREFIX);
    assert_eq!(
        count,
        expected,
        "{lang}/{file_suffix}: expected exactly {expected} {RULE_PREFIX} finding(s), got {count}.\n\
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
    let high = diags
        .iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX) && d.severity.as_db_str() == "HIGH")
        .count();
    assert_eq!(
        high,
        expected,
        "{lang}/{file_suffix}: expected exactly {expected} HIGH-severity {RULE_PREFIX} finding(s), got {high}.\n\
         All matching: {:#?}",
        diags
            .iter()
            .filter(|d| d.id.starts_with(RULE_PREFIX))
            .map(|d| format!("{}:{} [{}]", d.path, d.line, d.severity.as_db_str()))
            .collect::<Vec<_>>(),
    );
}

fn assert_clean(lang: &str, file_suffix: &str) {
    let dir = ldap_fixture_dir(lang);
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

// ── Java ─────────────────────────────────────────────────────────────────

#[test]
fn java_dir_context_search_with_tainted_filter_fires() {
    assert_unsafe("java", "UnsafeLdapSearch.java");
}

#[test]
fn java_filter_encode_sanitizes() {
    assert_clean("java", "SafeLdapSearch.java");
}

#[test]
fn java_baseline_constant_filter_does_not_fire() {
    assert_clean("java", "BaselineConstantLdap.java");
}

// ── Python ───────────────────────────────────────────────────────────────

#[test]
fn python_search_s_with_tainted_filter_fires() {
    assert_unsafe("python", "unsafe_ldap_search.py");
}

#[test]
fn python_escape_filter_chars_sanitizes() {
    assert_clean("python", "safe_ldap_search.py");
}

#[test]
fn python_baseline_constant_filter_does_not_fire() {
    assert_clean("python", "baseline_constant_ldap.py");
}

#[test]
fn python_search_reads_the_selected_dict_value() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from flask import request
from ldap3 import Connection

def search():
    provided = request.args.get('name')
    values = {}
    values['fixed'] = 'example'
    values['provided'] = provided
    name = values['provided']
    name = values['fixed']
    client = Connection('directory.example.invalid')
    client.search('ou=people', f'(cn={name})')
    name = values['provided']
    client.search('ou=people', f'(cn={name})')  # LDAP finding
"#;
    std::fs::write(dir.path().join("dict_lookup.py"), source).unwrap();
    let reported: std::collections::BTreeSet<_> = scan_dir(dir.path())
        .into_iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| d.line)
        .collect();
    let expected = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# LDAP finding").then_some(i + 1))
        .collect();
    assert_eq!(reported, expected);
}

#[test]
fn python_search_recovers_ldap_receiver_from_factory_returns() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("services")).unwrap();
    std::fs::write(root.join("services/__init__.py"), "").unwrap();
    std::fs::write(
        root.join("services/directory.py"),
        r#"
from ldap3 import Connection as DirectoryConnection

def make_connection():
    dial = DirectoryConnection
    client = dial('directory.example.invalid')
    client.bind()
    return client
"#,
    )
    .unwrap();
    std::fs::write(
        root.join("services/catalog.py"),
        "def make_connection():\n    return Catalog()\n",
    )
    .unwrap();
    let callers = r#"
import ldap3 as ldap_api
import services.directory
import services.catalog
from services.directory import make_connection as imported_connection
from flask import request
from ldap3.utils.conv import escape_filter_chars

def direct_factory():
    return ldap_api.Connection('directory.example.invalid')

def named_factory(flag):
    if flag:
        client = ldap_api.Connection('primary.example.invalid')
    else:
        client = ldap_api.Connection('replica.example.invalid')
    alias = client
    return alias

def factory_with_argument(endpoint):
    return ldap_api.Connection(endpoint)

def mixed_factory(flag):
    if flag:
        return ldap_api.Connection('directory.example.invalid')
    return Catalog()

def falling_through_factory(flag):
    if flag:
        return ldap_api.Connection('directory.example.invalid')

def unrelated_factory():
    client = ldap_api.Connection('directory.example.invalid')
    return [client]

def shadowed_factory(ldap_api):
    return ldap_api.Connection('directory.example.invalid')

def recognized_searches():
    value = request.args.get('name')
    client = direct_factory()
    client.search('ou=users', value)  # expect LDAP
    client = named_factory(request.args.get('replica'))
    client.search('ou=users', value)  # expect LDAP
    client = imported_connection()
    client.search('ou=users', value)  # expect LDAP
    client = services.directory.make_connection()
    client.search('ou=users', value)  # expect LDAP
    direct_factory().search('ou=users', value)  # expect LDAP
    services.directory.make_connection().search('ou=users', value)  # expect LDAP
    imported_connection().search('ou=users', search_filter=value)  # expect LDAP

def returned_search():
    value = request.args.get('name')
    return direct_factory().search('ou=users', value)  # expect LDAP

def other_searches(catalog, choice):
    value = request.args.get('name')
    services.catalog.make_connection().search('ou=users', value)
    catalog.search('ou=users', value)
    client = mixed_factory(choice)
    client.search('ou=users', value)
    client = falling_through_factory(choice)
    client.search('ou=users', value)
    client = unrelated_factory()
    client.search('ou=users', value)
    client = shadowed_factory(catalog)
    client.search('ou=users', value)

def safe_searches():
    client = direct_factory()
    client.search('ou=users', '(uid=alice)')
    escaped = escape_filter_chars(request.args.get('name'))
    client.search('ou=users', escaped)
    direct_factory().search('ou=users', escaped)
    endpoint = request.args.get('endpoint')
    safe_filter = '(uid=alice)'
    factory_with_argument(endpoint).search('ou=users', safe_filter)
    factory_with_argument(endpoint).search('ou=users', escape_filter_chars(endpoint))
    factory_with_argument(endpoint).search('ou=users', search_filter=escape_filter_chars(endpoint))
"#;
    std::fs::write(root.join("routes.py"), callers).unwrap();

    let expected: Vec<_> = callers
        .lines()
        .enumerate()
        .filter(|(_, line)| line.ends_with("# expect LDAP"))
        .map(|(i, _)| i + 1)
        .collect();
    let mut actual: Vec<_> = scan_dir(root)
        .into_iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| {
            assert!(d.path.ends_with("routes.py"), "unexpected finding: {d:?}");
            d.line
        })
        .collect();
    actual.sort_unstable();
    assert_eq!(actual, expected);
}

#[test]
fn python_search_resolves_package_relative_factories_exactly() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir_all(root.join("services/nested")).unwrap();
    let factory = r#"from ldap3 import Connection

def make_connection():
    return Connection('directory.example.invalid')
"#;
    let decoy = "def make_connection():\n    return Catalog()\n";
    for (path, source) in [
        ("directory.py", decoy),
        ("services/__init__.py", factory),
        ("services/directory.py", factory),
        ("services/nested/__init__.py", ""),
        ("services/nested/catalog.py", decoy),
    ] {
        std::fs::write(root.join(path), source).unwrap();
    }
    let callers = r#"from ..directory import make_connection as sibling_factory
from .. import make_connection as package_factory
from .. import directory
from .catalog import make_connection as decoy_factory
from flask import request

def search():
    query = request.args.get('query')
    client = sibling_factory()
    client.search('ou=users', query)  # LDAP finding
    package_factory().search('ou=users', query)  # LDAP finding
    directory.make_connection().search('ou=users', query)  # LDAP finding
    decoy_factory().search('ou=users', query)
"#;
    std::fs::write(root.join("services/nested/routes.py"), callers).unwrap();
    let expected: std::collections::BTreeSet<_> = callers
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# LDAP finding").then_some(i + 1))
        .collect();
    let reported: std::collections::BTreeSet<_> = scan_dir(root)
        .into_iter()
        .filter(|d| d.id.starts_with(RULE_PREFIX))
        .map(|d| {
            assert!(d.path.ends_with("routes.py"), "unexpected finding: {d:?}");
            d.line
        })
        .collect();
    assert_eq!(reported, expected);
}

// ── PHP ──────────────────────────────────────────────────────────────────

#[test]
fn php_ldap_search_with_tainted_filter_fires() {
    assert_unsafe("php", "unsafe_ldap_search.php");
}

#[test]
fn php_ldap_escape_sanitizes() {
    assert_clean("php", "safe_ldap_search.php");
}

#[test]
fn php_baseline_constant_filter_does_not_fire() {
    assert_clean("php", "baseline_constant_ldap.php");
}

// ── JavaScript ───────────────────────────────────────────────────────────

#[test]
fn javascript_ldapjs_search_with_tainted_filter_fires() {
    assert_unsafe("javascript", "unsafe_ldap_search.js");
}

#[test]
fn javascript_ldap_escape_sanitizes() {
    assert_clean("javascript", "safe_ldap_search.js");
}

#[test]
fn javascript_baseline_constant_filter_does_not_fire() {
    assert_clean("javascript", "baseline_constant_ldap.js");
}

// ── TypeScript ───────────────────────────────────────────────────────────

#[test]
fn typescript_ldapjs_search_with_tainted_filter_fires() {
    assert_unsafe("typescript", "unsafe_ldap_search.ts");
}

#[test]
fn typescript_ldap_escape_sanitizes() {
    assert_clean("typescript", "safe_ldap_search.ts");
}

#[test]
fn typescript_baseline_constant_filter_does_not_fire() {
    assert_clean("typescript", "baseline_constant_ldap.ts");
}

// ── C ───────────────────────────────────────────────────────────────────

#[test]
fn c_ldap_search_ext_s_with_tainted_filter_fires() {
    assert_unsafe("c", "unsafe_ldap_search.c");
}

#[test]
fn c_sanitize_helper_clears_cap() {
    assert_clean("c", "safe_ldap_search.c");
}

#[test]
fn c_baseline_constant_filter_does_not_fire() {
    assert_clean("c", "baseline_constant_ldap.c");
}

// ── C++ ─────────────────────────────────────────────────────────────────

#[test]
fn cpp_ldap_search_ext_s_with_tainted_filter_fires() {
    assert_unsafe("cpp", "unsafe_ldap_search.cpp");
}

#[test]
fn cpp_sanitize_helper_clears_cap() {
    assert_clean("cpp", "safe_ldap_search.cpp");
}

#[test]
fn cpp_baseline_constant_filter_does_not_fire() {
    assert_clean("cpp", "baseline_constant_ldap.cpp");
}

// ── Ruby ────────────────────────────────────────────────────────────────

#[test]
fn ruby_net_ldap_search_with_tainted_filter_fires() {
    assert_unsafe("ruby", "unsafe_ldap_search.rb");
}

#[test]
fn ruby_filter_escape_sanitizes() {
    assert_clean("ruby", "safe_ldap_search.rb");
}

#[test]
fn ruby_baseline_constant_filter_does_not_fire() {
    assert_clean("ruby", "baseline_constant_ldap.rb");
}

// ── Go ──────────────────────────────────────────────────────────────────

#[test]
fn go_ldap_search_request_with_tainted_filter_fires() {
    // The fixture has two sink emission points along one flow:
    //   ldap.NewSearchRequest(..., filter, ...)  ── construction-site sink
    //   conn.Search(req)                          ── execute-site sink
    // The execute-site fires via type-qualified resolution
    // (`LdapClient.Search`) once the receiver `conn` is bound from
    // `ldap.DialURL(...)`.  Both are real sink events on the same flow.
    assert_unsafe_with_count("go", "unsafe_ldap_search.go", 2);
}

#[test]
fn go_escape_filter_sanitizes() {
    assert_clean("go", "safe_ldap_search.go");
}

#[test]
fn go_baseline_constant_filter_does_not_fire() {
    assert_clean("go", "baseline_constant_ldap.go");
}

#[test]
fn go_modify_request_with_tainted_dn_fires() {
    assert_unsafe("go", "unsafe_ldap_modify_dn.go");
}

#[test]
fn go_escape_dn_sanitizes() {
    assert_clean("go", "safe_ldap_escaped_dn.go");
}

#[test]
fn go_modify_request_attribute_value_is_not_a_dn() {
    assert_clean("go", "safe_ldap_modify_values.go");
}

#[test]
fn go_bind_with_tainted_dn_fires() {
    assert_unsafe("go", "unsafe_ldap_bind_dn.go");
}

#[test]
fn go_bind_password_is_not_a_dn() {
    assert_clean("go", "safe_ldap_bind_password.go");
}

#[test]
fn go_escape_dn_does_not_protect_a_filter() {
    assert_unsafe("go", "unsafe_ldap_filter_escaped_dn.go");
}

#[test]
fn go_escape_filter_does_not_protect_a_dn() {
    assert_unsafe("go", "unsafe_ldap_dn_escaped_filter.go");
}

#[test]
fn go_nested_request_non_dn_args_are_not_payload() {
    assert_clean("go", "safe_ldap_nested_requests.go");
}

#[test]
fn go_nested_request_with_tainted_dn_fires() {
    assert_unsafe("go", "unsafe_ldap_nested_dn.go");
}

#[test]
fn python_search_checks_the_filter_for_each_receiver_type() {
    let dir = tempfile::tempdir().unwrap();
    let source = r#"
from flask import request
from ldap import initialize
from ldap3 import Connection

def make_ldap3():
    return Connection('directory.example.invalid')

def make_python_ldap():
    return initialize('ldap://directory.example.invalid')

async def make_coroutine():
    client = Connection('directory.example.invalid')
    return client

def test_search():
    value = request.args.get('filter')
    client = make_ldap3()
    client.search(value, '(cn=fixed)')
    client.search('ou=people', '(cn=fixed)', value)
    client.search('ou=people', value)  # LDAP finding
    client.search(search_base='ou=people', search_filter=value)  # LDAP finding
    make_ldap3().search('ou=people', search_filter=request.args.get('filter'))  # LDAP finding
    old = make_python_ldap()
    old.search(value, 2, '(cn=fixed)')
    old.search('ou=people', 2, value)  # LDAP finding
    old.search('ou=people', 2, filterstr=value)  # LDAP finding
    make_python_ldap().search('ou=people', 2, filterstr=value)  # LDAP finding
    make_coroutine().search('ou=people', value)
"#;
    std::fs::write(dir.path().join("arguments.py"), source).unwrap();
    let expected: std::collections::BTreeSet<_> = source
        .lines()
        .enumerate()
        .filter_map(|(i, line)| line.ends_with("# LDAP finding").then_some(i + 1))
        .collect();
    for constraint_solving in [true, false] {
        let mut config = ldap_test_config();
        config.analysis.engine.constraint_solving = constraint_solving;
        let reported = nyx_scanner::scan_no_index(dir.path(), &config)
            .unwrap()
            .into_iter()
            .filter(|diag| diag.id.starts_with(RULE_PREFIX))
            .map(|diag| diag.line)
            .collect();
        assert_eq!(
            expected, reported,
            "constraint solving {constraint_solving}"
        );
    }
}
