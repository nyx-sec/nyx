//! Path classification for source admission and finding policy.

use std::path::Path;

/// The part of `path` that names the file inside the scan, for the
/// path-shape classifiers ([`is_test_file`], [`is_nonprod_path`],
/// [`is_vendored_asset_path`]).  Directories above the scan root say
/// nothing about the code: a checkout under `/opt/build/repo` or
/// `~/test/app` is not build or test code.
///
/// * `path` under `scan_root`: the remainder after the root.
/// * `path` equal to `scan_root` (single-file scan), or no scan root
///   (single-file API): the file name alone.
/// * `path` outside `scan_root`: `path` unchanged.
pub(super) fn scan_relative_path<'p>(path: &'p Path, scan_root: Option<&Path>) -> &'p Path {
    let file_name_only = || path.file_name().map(Path::new).unwrap_or(path);
    match scan_root.map(|root| path.strip_prefix(root)) {
        Some(Ok(rel)) if !rel.as_os_str().is_empty() => rel,
        Some(Ok(_)) | None => file_name_only(),
        Some(Err(_)) => path,
    }
}

/// Check if a file path indicates a test file. Matches filename-based
/// conventions across the languages the engine supports, plus the
/// `__tests__` directory convention used by JS/TS tooling.
///
/// Directory-only checks (`test/`, `tests/`, `fixtures/`, `spec/`) are
/// intentionally excluded: some real codebases ship production modules
/// under such directories (django apps with a `tests` submodule next to
/// production code in the same package).  Severity downgrade for those
/// directories lives in [`is_nonprod_path`].
pub(crate) fn is_test_file(path: &Path) -> bool {
    // Filename-suffix conventions that are unambiguous markers of a test
    // module.  Each entry must end with a `.<ext>` suffix so PHP
    // `*Test.php` does not match a class file named `MyContestTest.php`
    // — the engine's recogniser matches on the filename, not class
    // declarations.
    static TEST_SUFFIXES: &[&str] = &[
        // JS / TS
        ".test.js",
        ".test.ts",
        ".test.jsx",
        ".test.tsx",
        ".test.mjs",
        ".test.cjs",
        ".spec.js",
        ".spec.ts",
        ".spec.jsx",
        ".spec.tsx",
        ".spec.mjs",
        ".spec.cjs",
        // Python (`pytest` and `unittest` conventions)
        "_test.py",
        "_tests.py",
        // Java (JUnit / TestNG)
        "Test.java",
        "Tests.java",
        "IT.java",
        // PHP (PHPUnit)
        "Test.php",
        // Ruby (RSpec / Minitest)
        "_spec.rb",
        "_test.rb",
        // Go
        "_test.go",
        // Rust (uncommon but used by some crates)
        "_test.rs",
        "_tests.rs",
        // C / C++ (varies; cover the common shapes)
        "_test.c",
        "_test.cc",
        "_test.cpp",
        "_test.cxx",
        "_test.h",
        "_test.hpp",
    ];

    // Filename-prefix conventions for languages whose convention puts
    // the `test_` marker at the start instead of the end.
    static TEST_PREFIXES: &[&str] = &[
        // Python (`pytest`)
        "test_",
        // C / C++ test runners
    ];

    // Exact filenames that are always test infrastructure.
    static TEST_EXACT: &[&str] = &[
        // Pytest fixture entry point (always a test helper, never prod)
        "conftest.py",
    ];

    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        for suffix in TEST_SUFFIXES {
            if name.ends_with(suffix) {
                return true;
            }
        }
        for prefix in TEST_PREFIXES {
            if name.starts_with(prefix)
                && (name.ends_with(".py")
                    || name.ends_with(".c")
                    || name.ends_with(".cc")
                    || name.ends_with(".cpp")
                    || name.ends_with(".cxx"))
            {
                return true;
            }
        }
        if TEST_EXACT.contains(&name) {
            return true;
        }
    }

    // `__tests__` is specific enough (React/Jest convention) to match on
    // directory.  Other test directories (`tests/`, `test/`, `spec/`)
    // overlap with production paths in some real codebases (e.g.
    // django apps that ship a `tests` submodule alongside production
    // code under the same package), so the broad directory check stays
    // in [`is_nonprod_path`] for severity downgrade only.
    for component in path.components() {
        if let std::path::Component::Normal(c) = component
            && c == "__tests__"
        {
            return true;
        }
    }

    false
}

/// Detect bundled or minified third-party assets that the engine should not
/// analyse.  These files are produced by build tooling, ship verbatim from
/// upstream packages, and can never be remediated by the codebase author, so
/// any finding raised against them is signal-less noise.
///
/// Triggers (any one is sufficient):
///   * Filename ends in `.min.js`, `.min.css`, `.bundle.js`, `.umd.js`,
///     `.umd.min.js`, `.iife.js`, `.iife.min.js`, or `.bundled.js`.
///   * Path component `bower_components` (legacy front-end package dir).
///   * Path component `vendor` AND filename has a front-end asset extension
///     (`.js`, `.mjs`, `.cjs`, `.jsx`, `.ts`, `.tsx`, `.css`).  Restricted to
///     web assets so Go module vendoring (`vendor/<pkg>/*.go`) is not
///     suppressed.
///
/// The check is conservative: it skips files only when the evidence is
/// unambiguous.  Hand-authored vendored plugins that lack a `.min` suffix and
/// live outside `vendor/` (e.g. `webapp/.../scripts/jquery-ui-plugin.js`) are
/// still parsed; their findings flow through `is_nonprod_path` for severity
/// downgrade instead.
pub(crate) fn is_vendored_asset_path(path: &Path) -> bool {
    if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
        let lower: String = name.to_ascii_lowercase();
        const SUFFIXES: &[&str] = &[
            ".min.js",
            ".min.css",
            ".bundle.js",
            ".bundled.js",
            ".umd.js",
            ".umd.min.js",
            ".iife.js",
            ".iife.min.js",
        ];
        if SUFFIXES.iter().any(|s| lower.ends_with(s)) {
            return true;
        }
    }

    let mut has_vendor_component = false;
    for component in path.components() {
        if let std::path::Component::Normal(c) = component
            && let Some(s) = c.to_str()
        {
            if s.eq_ignore_ascii_case("bower_components") {
                return true;
            }
            if s.eq_ignore_ascii_case("vendor") || s.eq_ignore_ascii_case("vendors") {
                has_vendor_component = true;
            }
        }
    }

    if has_vendor_component && let Some(ext) = path.extension().and_then(|e| e.to_str()) {
        let ext_lower: String = ext.to_ascii_lowercase();
        const FRONT_END_EXTS: &[&str] = &[
            "js", "mjs", "cjs", "jsx", "ts", "tsx", "css", "scss", "less",
        ];
        if FRONT_END_EXTS.iter().any(|e| *e == ext_lower) {
            return true;
        }
    }

    false
}

/// Pattern IDs that are noise-prone in test files (fixture credentials,
/// non-crypto randomness, plain HTTP in test harnesses).
pub(super) fn is_test_suppressible_pattern(id: &str) -> bool {
    // Suffix-match so a single rule covers the per-language prefixes
    // (`js.`, `ts.`, `go.`, `php.`, `py.`, `rb.`, `java.`).  Each entry
    // is a class of finding that is informational at best in a test
    // module: hardcoded test API tokens, weak hashes used for fast
    // deterministic test data, insecure RNG used for fixture seeding.
    id.ends_with(".secrets.hardcoded_secret")
        || id.ends_with(".secrets.hardcoded_key")
        || id.ends_with(".crypto.hardcoded_key")
        || id.ends_with(".crypto.math_random")
        || id.ends_with(".crypto.insecure_random")
        || id.ends_with(".crypto.weak_digest")
        || id.ends_with(".crypto.weak_algorithm")
        || id.ends_with(".crypto.weak_cipher")
        || id == crate::patterns::go_cipher::STATIC_IV.id
        || id.ends_with(".crypto.md5")
        || id.ends_with(".crypto.sha1")
        || id.ends_with(".crypto.rand")
        || id.ends_with(".transport.fetch_http")
        // Tests craft unsigned and forged tokens on purpose.
        || crate::patterns::go_jwt::is_rule(id)
        // Test cookies go to recorders and client jars, never a browser.
        || crate::patterns::go_cookie::is_rule(id)
}

/// Directory components of `path` (the file name itself excluded).
fn dir_components(path: &Path) -> impl Iterator<Item = &str> {
    path.parent()
        .into_iter()
        .flat_map(|p| p.components())
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => s.to_str(),
            _ => None,
        })
}

/// RSpec / Jasmine and Cucumber test trees.
///
/// * `spec/` holds RSpec specs and their `spec/support` helpers in Ruby,
///   and Jasmine specs in JS/TS.  Other languages ship production
///   packages named `spec` (Go OCI and OpenAPI spec code), so the
///   directory only counts for Ruby and JS/TS files.
/// * Cucumber keeps Ruby step definitions and hooks under
///   `features/step_definitions` and `features/support`.  A bare
///   `features/` is a common production layout in JS/TS
///   (`app/javascript/mastodon/features/`), so only those two
///   subdirectories count.
fn is_spec_tree_path(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let ruby = ext == "rb";
    let js_ts = matches!(
        ext.as_str(),
        "js" | "jsx" | "mjs" | "cjs" | "ts" | "tsx" | "mts" | "cts"
    );
    if !(ruby || js_ts) {
        return false;
    }
    let dirs: Vec<&str> = dir_components(path).collect();
    if dirs.contains(&"spec") {
        return true;
    }
    ruby && dirs
        .windows(2)
        .any(|w| w[0] == "features" && matches!(w[1], "step_definitions" | "support"))
}

/// JS/TS test modules: `*.test.ts`, `*.spec.js`, spec trees and files under
/// a `test`, `tests`, `__tests__` or `e2e` directory (factories, fixtures,
/// page objects).  Unlike Python, where a `tests` package can sit next to
/// production code, a JS/TS tree with such a directory is test-only.
pub(super) fn is_js_test_module_path(path: &Path) -> bool {
    is_test_file(path)
        || is_spec_tree_path(path)
        || dir_components(path).any(|d| matches!(d, "test" | "tests" | "__tests__" | "e2e"))
}

/// Test-support code that is not itself a test module: helpers under
/// test directories and PHPUnit base classes, traits and helpers
/// (`FieldTestBase.php`, `TestFileCreationTrait.php`, `GLPITestCase.php`).
///
/// Only used to skip [`is_test_suppressible_pattern`] rules, which are
/// informational in test code.  Severity downgrade goes through
/// [`is_nonprod_path`].
pub(super) fn is_test_support_path(path: &Path) -> bool {
    static TEST_SUPPORT_DIRS: &[&str] = &[
        "tests",
        "test",
        "__tests__",
        "testing",
        "fixtures",
        "__fixtures__",
        "js_tests",
    ];
    static PHP_TEST_SUPPORT_SUFFIXES: &[&str] = &[
        "TestBase.php",
        "TestCase.php",
        "TestTrait.php",
        "TestHelper.php",
    ];

    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && PHP_TEST_SUPPORT_SUFFIXES.iter().any(|s| name.ends_with(s))
    {
        return true;
    }
    dir_components(path).any(|d| TEST_SUPPORT_DIRS.contains(&d)) || is_spec_tree_path(path)
}

/// Check if a file path belongs to a non-production context (tests, vendor,
/// benchmarks, etc.).  Used to downgrade severity for findings in paths that
/// are unlikely to represent attack surface.  `path` must be relative to the
/// scan root (see [`scan_relative_path`]).
///
/// Test modules count by file name ([`is_test_file`]: `_test.go`,
/// `_spec.rb`, `*.test.ts`, ...) as well as by directory, so the policy
/// does not depend on where a project keeps its tests.
pub(super) fn is_nonprod_path(path: &Path) -> bool {
    static NONPROD_DIRS: &[&str] = &[
        "tests",
        "test",
        "__tests__",
        "benches",
        "benchmarks",
        "examples",
        "build",
        "scripts",
        "docs",
        "js_tests",
        "fixtures",
        "vendor",
    ];
    static NONPROD_FILES: &[&str] = &["build.rs"];

    if let Some(name) = path.file_name().and_then(|n| n.to_str())
        && (NONPROD_FILES.contains(&name) || name.ends_with(".min.js"))
    {
        return true;
    }

    for component in path.components() {
        if let std::path::Component::Normal(c) = component
            && let Some(s) = c.to_str()
            && NONPROD_DIRS.contains(&s)
        {
            return true;
        }
    }

    is_test_file(path) || is_spec_tree_path(path)
}

/// Whether a Rust file only runs under cargo on the developer's or CI's
/// machine: a Cargo build script (`build.rs` next to the package's
/// `Cargo.toml`) or a file whose inner attributes include `#![cfg(test)]`,
/// which the compiler leaves out of every non-test build.  Environment
/// variables such code reads (`OUT_DIR`, `CARGO_MANIFEST_DIR`, a test
/// database URL) are set by whoever runs cargo, so they are not a deployment
/// input.  `path` is the file on disk; `root` its syntax tree.
pub(super) fn rust_cargo_build_or_test_only_file(
    root: tree_sitter::Node<'_>,
    bytes: &[u8],
    path: &Path,
) -> bool {
    if path.file_name().is_some_and(|n| n == "build.rs")
        && path
            .parent()
            .is_some_and(|dir| dir.join("Cargo.toml").is_file())
    {
        return true;
    }
    // Inner attributes come before the first item; comments may sit
    // between them.
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        match child.kind() {
            "inner_attribute_item" => {
                let text = child.utf8_text(bytes).unwrap_or_default();
                let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
                if compact == "#![cfg(test)]" {
                    return true;
                }
            }
            "line_comment" | "block_comment" => {}
            _ => return false,
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn js_test_module_paths_skip_auth_findings() {
        for path in [
            "e2e/tests/admin/members.test.ts",
            "ghost/core/test/e2e-api/admin/recommendations.test.js",
            "server/test/factories.ts",
            "tests/api/settings.test.api.ts",
            "src/__tests__/helpers.js",
            "e2e/helpers/pages/admin.ts",
            "spec/support/helpers.js",
        ] {
            assert!(is_js_test_module_path(Path::new(path)), "{path}");
        }
        for path in [
            "server/routes/members.ts",
            "src/testing_utils.js",
            "apps/portal/src/components/Latest.js",
            "server/contest/handler.js",
        ] {
            assert!(!is_js_test_module_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn nonprod_path_detection() {
        // Test that is_nonprod_path recognises common non-production paths
        assert!(is_nonprod_path(Path::new("project/tests/test_main.py")));
        assert!(is_nonprod_path(Path::new("src/__tests__/foo.js")));
        assert!(is_nonprod_path(Path::new("benches/bench.rs")));
        assert!(is_nonprod_path(Path::new("vendor/lib/foo.py")));
        assert!(is_nonprod_path(Path::new("src/build.rs")));
        assert!(is_nonprod_path(Path::new("dist/app.min.js")));
        assert!(is_nonprod_path(Path::new("examples/demo.py")));
        assert!(is_nonprod_path(Path::new("fixtures/data.json")));

        // Should NOT match production paths
        assert!(!is_nonprod_path(Path::new("src/main.rs")));
        assert!(!is_nonprod_path(Path::new("lib/handler.py")));
        assert!(!is_nonprod_path(Path::new("app/views.py")));

        // Test modules count by file name, wherever they live.
        assert!(is_nonprod_path(Path::new("pkg/api/conan_test.go")));
        assert!(is_nonprod_path(Path::new("app/models/user_spec.rb")));
        assert!(is_nonprod_path(Path::new("src/widget.test.ts")));

        // RSpec and Jasmine `spec/` trees, Cucumber step definitions and hooks.
        assert!(is_nonprod_path(Path::new("spec/models/user_spec.rb")));
        assert!(is_nonprod_path(Path::new("spec/support/helper.rb")));
        assert!(is_nonprod_path(Path::new("spec/helpers/render.js")));
        assert!(is_nonprod_path(Path::new(
            "features/step_definitions/login_steps.rb"
        )));
        assert!(is_nonprod_path(Path::new("features/support/env.rb")));

        // `spec` is production code outside Ruby and JS/TS, and `features/` is a
        // common JS/TS layout.
        assert!(!is_nonprod_path(Path::new("pkg/spec/manifest.go")));
        assert!(!is_nonprod_path(Path::new("web_src/js/features/repo.ts")));
        assert!(!is_nonprod_path(Path::new(
            "app/javascript/mastodon/features/status/index.tsx"
        )));
        assert!(!is_nonprod_path(Path::new("features/support/env.ts")));
        assert!(!is_nonprod_path(Path::new("app/models/spec.rb")));
    }

    #[test]
    fn path_classification_is_relative_to_the_scan_root() {
        let root = Path::new("/opt/build/repo");
        let file = Path::new("/opt/build/repo/app/server.py");
        assert_eq!(
            scan_relative_path(file, Some(root)),
            Path::new("app/server.py")
        );
        // Directories above the scan root do not make the file non-production.
        assert!(is_nonprod_path(file));
        assert!(!is_nonprod_path(scan_relative_path(file, Some(root))));

        // A single-file scan (root is the file) and the single-file API (no
        // root) classify on the file name.
        assert_eq!(scan_relative_path(file, Some(file)), Path::new("server.py"));
        assert_eq!(scan_relative_path(file, None), Path::new("server.py"));
        let go_test = Path::new("/home/u/test/pkg/conan_test.go");
        assert!(is_nonprod_path(scan_relative_path(go_test, None)));

        // A path outside the root is classified as given.
        assert_eq!(
            scan_relative_path(Path::new("/elsewhere/tests/x.py"), Some(root)),
            Path::new("/elsewhere/tests/x.py")
        );
    }

    #[test]
    fn test_support_paths_cover_helpers_outside_test_modules() {
        assert!(is_test_support_path(Path::new(
            "core/tests/src/FieldTestBase.php"
        )));
        assert!(is_test_support_path(Path::new("src/FieldTestBase.php")));
        assert!(is_test_support_path(Path::new("inc/GLPITestCase.php")));
        assert!(is_test_support_path(Path::new("src/UploadTestTrait.php")));
        assert!(is_test_support_path(Path::new("src/ApiTestHelper.php")));
        assert!(is_test_support_path(Path::new(
            "lib/sqlalchemy/testing/util.py"
        )));
        assert!(is_test_support_path(Path::new("spec/support/helper.rb")));
        assert!(is_test_support_path(Path::new("src/__fixtures__/seed.ts")));

        assert!(!is_test_support_path(Path::new("src/Field.php")));
        assert!(!is_test_support_path(Path::new("src/Contest.php")));
        assert!(!is_test_support_path(Path::new("app/views.py")));
        assert!(!is_test_support_path(Path::new("pkg/spec/manifest.go")));
    }

    #[test]
    fn test_file_detection_covers_all_supported_languages() {
        // JS / TS — the existing surface, kept as a regression guard.
        assert!(is_test_file(Path::new("src/foo.test.js")));
        assert!(is_test_file(Path::new("src/foo.test.ts")));
        assert!(is_test_file(Path::new("src/foo.spec.tsx")));
        assert!(is_test_file(Path::new("src/foo.test.mjs")));
        assert!(is_test_file(Path::new("src/__tests__/Component.jsx")));

        // Python.
        assert!(is_test_file(Path::new("tests/test_login.py")));
        assert!(is_test_file(Path::new("project/views_test.py")));
        assert!(is_test_file(Path::new("project/tests/conftest.py")));
        assert!(is_test_file(Path::new("project/foo_tests.py")));

        // Java (JUnit / TestNG).
        assert!(is_test_file(Path::new("src/UserTest.java")));
        assert!(is_test_file(Path::new("src/UserTests.java")));
        assert!(is_test_file(Path::new("src/UserIT.java")));

        // PHP (PHPUnit).
        assert!(is_test_file(Path::new(
            "tests/unit/Gis/GisVisualizationTest.php"
        )));

        // Ruby (RSpec / Minitest).
        assert!(is_test_file(Path::new("spec/widget_spec.rb")));
        assert!(is_test_file(Path::new("test/widget_test.rb")));

        // Go.
        assert!(is_test_file(Path::new("pkg/auth/login_test.go")));

        // Rust (uncommon but valid).
        assert!(is_test_file(Path::new("src/parser_test.rs")));

        // C / C++.
        assert!(is_test_file(Path::new("src/auth_test.c")));
        assert!(is_test_file(Path::new("src/auth_test.cpp")));
        assert!(is_test_file(Path::new("tests/test_main.cc")));

        // Production paths must NOT match.
        assert!(!is_test_file(Path::new("src/main.rs")));
        assert!(!is_test_file(Path::new("src/UserController.java")));
        assert!(!is_test_file(Path::new("app/views.py")));
        assert!(!is_test_file(Path::new("pkg/auth/login.go")));
        assert!(!is_test_file(Path::new("src/handler.go")));
        assert!(!is_test_file(Path::new("src/Foo.php")));
        assert!(!is_test_file(Path::new("src/Controllers/Operations.php")));
    }

    #[test]
    fn test_suppressible_pattern_covers_cross_language_noise() {
        // JS / TS — pre-existing surface, kept as a regression guard.
        assert!(is_test_suppressible_pattern("js.crypto.math_random"));
        assert!(is_test_suppressible_pattern("ts.crypto.math_random"));
        assert!(is_test_suppressible_pattern("js.secrets.hardcoded_secret"));
        assert!(is_test_suppressible_pattern("ts.transport.fetch_http"));

        // Cross-language extensions added so weak crypto / hardcoded test
        // tokens / insecure RNG used as fixture seeds do not surface as
        // findings inside test modules.
        assert!(is_test_suppressible_pattern("php.crypto.md5"));
        assert!(is_test_suppressible_pattern("php.crypto.sha1"));
        assert!(is_test_suppressible_pattern("php.crypto.rand"));
        assert!(is_test_suppressible_pattern("py.crypto.md5"));
        assert!(is_test_suppressible_pattern("py.crypto.sha1"));
        assert!(is_test_suppressible_pattern("rb.crypto.md5"));
        assert!(is_test_suppressible_pattern("go.crypto.md5"));
        assert!(is_test_suppressible_pattern("go.crypto.sha1"));
        assert!(is_test_suppressible_pattern("go.crypto.weak_cipher"));
        assert!(is_test_suppressible_pattern("go.secrets.hardcoded_key"));
        assert!(is_test_suppressible_pattern("java.crypto.weak_digest"));
        assert!(is_test_suppressible_pattern("java.crypto.insecure_random"));

        // Other security-relevant patterns must NOT be suppressed in tests:
        // they capture real attack surface that test fixtures themselves can
        // demonstrate (deserialization, command injection, taint flows).
        assert!(!is_test_suppressible_pattern("php.deser.unserialize"));
        assert!(!is_test_suppressible_pattern("py.deser.pickle_loads"));
        assert!(!is_test_suppressible_pattern("php.cmdi.system"));
        assert!(!is_test_suppressible_pattern("taint-unsanitised-flow"));
        assert!(!is_test_suppressible_pattern("cfg-unguarded-sink"));
    }

    #[test]
    fn vendored_asset_path_detection() {
        // Minified bundle filename markers always trigger.
        assert!(is_vendored_asset_path(Path::new(
            "src/main/webapp/scripts/jquery-ui.custom.min.js"
        )));
        assert!(is_vendored_asset_path(Path::new("core/assets/htmx.min.js")));
        assert!(is_vendored_asset_path(Path::new("public/app.bundle.js")));
        assert!(is_vendored_asset_path(Path::new(
            "dist/transliteration.umd.min.js"
        )));
        assert!(is_vendored_asset_path(Path::new("dist/lib.iife.js")));
        assert!(is_vendored_asset_path(Path::new("css/site.min.css")));

        // Path-component triggers: bower_components is unambiguous.
        assert!(is_vendored_asset_path(Path::new(
            "bower_components/lodash/lodash.js"
        )));

        // `vendor/` triggers only for front-end asset extensions, so Go module
        // vendoring under `vendor/` keeps being scanned.
        assert!(is_vendored_asset_path(Path::new(
            "core/assets/vendor/jquery/jquery.js"
        )));
        assert!(is_vendored_asset_path(Path::new("src/vendors/foo/lib.css")));
        assert!(!is_vendored_asset_path(Path::new(
            "vendor/github.com/foo/bar/lib.go"
        )));
        assert!(!is_vendored_asset_path(Path::new(
            "vendor/github.com/foo/bar/lib.rs"
        )));

        // Hand-authored production paths must NOT match.
        assert!(!is_vendored_asset_path(Path::new("src/main.js")));
        assert!(!is_vendored_asset_path(Path::new(
            "app/components/Button.tsx"
        )));
        assert!(!is_vendored_asset_path(Path::new("lib/handler.py")));
        // Plain `.js` outside vendor/bower with no `.min` suffix stays in scope
        // even when the directory hints at third-party origin; the engine's
        // existing `is_nonprod_path` downgrade still fires for those.
        assert!(!is_vendored_asset_path(Path::new(
            "webapp/WEB-INF/view/scripts/jquery-ui/jquery-ui-timepicker-addon.js"
        )));
    }
}
