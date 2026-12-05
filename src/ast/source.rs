//! Language selection and parsed-source lifetime.

use super::paths::{
    is_js_test_module_path, is_test_file, is_vendored_asset_path, scan_relative_path,
};
#[cfg(not(feature = "dynamic"))]
use super::queries::{JavaMemo, JavaReaderMemo};
use crate::errors::{NyxError, NyxResult};
use crate::utils::Config;
use crate::utils::ext::lowercase_ext;
use std::borrow::Cow;
use std::cell::RefCell;
use std::ops::ControlFlow;
use std::path::Path;
use std::time::Instant;
use tree_sitter::Language;

thread_local! {
    static PARSER: RefCell<tree_sitter::Parser> = RefCell::new(tree_sitter::Parser::new());
    /// Records the timeout budget (in ms) when a tree-sitter parse is
    /// aborted due to [`parse_timeout_ms`].  Callers that want to surface
    /// the event as a synthetic informational diagnostic read this slot
    /// immediately after [`ParsedSource::try_new`] returns `Ok(None)`
    /// and clear it with `take_last_parse_timeout_ms`.
    static LAST_PARSE_TIMEOUT_MS: std::cell::Cell<Option<u64>> = const {
        std::cell::Cell::new(None)
    };
}

/// Consume and return the most recent parse-timeout event on this thread
/// (set by `ParsedSource::try_new`).  Used to lift the event into a
/// synthetic diagnostic carrying an [`crate::engine_notes::EngineNote::ParseTimeout`].
pub fn take_last_parse_timeout_ms() -> Option<u64> {
    LAST_PARSE_TIMEOUT_MS.with(|c| c.take())
}

/// Resolve the effective parse-timeout budget in milliseconds.  Tree-sitter
/// is generally fast, but adversarially-crafted inputs (deeply ambiguous
/// grammar constructs, pathological backtracking) can drive it into slow
/// parses; the default 10 s ceiling lets a 10 000-file scan survive even if
/// every file is hostile.  Configured via `analysis.engine.parse_timeout_ms`
/// in `nyx.conf` (or `--parse-timeout-ms` on the CLI); `0` disables the cap.
fn parse_timeout_ms() -> u64 {
    crate::utils::analysis_options::current().parse_timeout_ms
}

/// Resolve a file extension to a language slug (e.g. `"rust"`,
/// `"javascript"`).  Public façade over `lang_for_path` for callers
/// that only need the slug, used by the debug API to look up
/// per-language rule enablement without re-parsing the file.
pub fn lang_slug_for_path(path: &Path) -> Option<&'static str> {
    lang_for_path(path).map(|(_, slug)| slug)
}

/// Resolve a file extension to a (tree‑sitter Language, slug) pair.
pub(super) fn lang_for_path(path: &Path) -> Option<(Language, &'static str)> {
    // Distinguish `.tsx` from `.ts` before normalising via `lowercase_ext` —
    // the latter merges both into the `"ts"` slug, which would lose the
    // information needed to pick the JSX-aware TSX grammar.  The slug returned
    // here stays `"typescript"` for both so all downstream KINDS / RULES /
    // PARAM_CONFIG entries apply uniformly.
    let raw_ext = path
        .extension()
        .and_then(|s| s.to_str())
        .map(|s| s.to_ascii_lowercase());
    if matches!(raw_ext.as_deref(), Some("tsx")) {
        return Some((
            Language::from(tree_sitter_typescript::LANGUAGE_TSX),
            "typescript",
        ));
    }
    if matches!(raw_ext.as_deref(), Some("jsx")) {
        return Some((
            Language::from(tree_sitter_javascript::LANGUAGE),
            "javascript",
        ));
    }
    match lowercase_ext(path) {
        Some("rs") => Some((Language::from(tree_sitter_rust::LANGUAGE), "rust")),
        Some("c") => Some((Language::from(tree_sitter_c::LANGUAGE), "c")),
        // Real-world C++ codebases (gRPC, rocksdb, LLVM, …) overwhelmingly
        // use `.cc` / `.cxx` / `.hpp` / `.hh` / `.h++` rather than the
        // `.cpp` synthetic-fixture extension.  Without these mappings,
        // the scanner silently skipped them.  Headers (`.h` is omitted
        // intentionally, it's also valid C and disambiguating without a
        // build system is brittle).
        Some("cpp" | "cc" | "cxx" | "c++" | "hpp" | "hxx" | "hh" | "h++") => {
            Some((Language::from(tree_sitter_cpp::LANGUAGE), "cpp"))
        }
        Some("java") => Some((Language::from(tree_sitter_java::LANGUAGE), "java")),
        Some("go") => Some((Language::from(tree_sitter_go::LANGUAGE), "go")),
        Some("php") => Some((Language::from(tree_sitter_php::LANGUAGE_PHP), "php")),
        Some("py") => Some((Language::from(tree_sitter_python::LANGUAGE), "python")),
        Some("ts") => Some((
            Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT),
            "typescript",
        )),
        Some("js") => Some((
            Language::from(tree_sitter_javascript::LANGUAGE),
            "javascript",
        )),
        Some("rb") => Some((Language::from(tree_sitter_ruby::LANGUAGE), "ruby")),
        _ => None,
    }
}

/// All language slugs the scanner can parse, paired with the file extensions
/// that map to them. Single source of truth shared with [`lang_for_path`]; the
/// `supported_extensions_resolve_to_their_slug` test asserts they stay in sync.
pub(crate) const SUPPORTED_LANGUAGE_EXTENSIONS: &[(&str, &[&str])] = &[
    ("rust", &["rs"]),
    ("c", &["c"]),
    (
        "cpp",
        &["cpp", "cc", "cxx", "c++", "hpp", "hxx", "hh", "h++"],
    ),
    ("java", &["java"]),
    ("go", &["go"]),
    ("php", &["php"]),
    ("python", &["py"]),
    ("typescript", &["ts", "tsx", "mts", "cts"]),
    ("javascript", &["js", "jsx", "mjs", "cjs"]),
    ("ruby", &["rb"]),
];

/// File extensions associated with a language slug (case-insensitive). Returns
/// an empty slice if `slug` is not a supported language.
pub fn extensions_for_lang(slug: &str) -> &'static [&'static str] {
    SUPPORTED_LANGUAGE_EXTENSIONS
        .iter()
        .find(|(s, _)| s.eq_ignore_ascii_case(slug))
        .map(|(_, exts)| *exts)
        .unwrap_or(&[])
}

/// Fast binary-file guard: skip if >1% NUL bytes.
fn is_binary(bytes: &[u8]) -> bool {
    bytes.iter().filter(|b| **b == 0).count() * 100 / bytes.len().max(1) > 1
}

/// Level 1: parsed tree + lang info. No CFG construction.
pub(super) struct ParsedSource<'a> {
    pub(super) tree: tree_sitter::Tree,
    pub(super) ts_lang: Language,
    pub(super) lang_slug: &'static str,
    pub(super) bytes: &'a [u8],
    pub(super) path: &'a Path,
    /// `path` relative to the scan root (see [`scan_relative_path`]).  The
    /// path-shape classifiers (test file, non-production, vendored asset)
    /// read this one.
    pub(super) rel_path: &'a Path,
    pub(super) file_path_str: Cow<'a, str>,
    /// Identifier positions and JS exports, built on the first weak-hash or
    /// insecure-random match (Layer P).
    pub(super) crypto_names: std::cell::OnceCell<crate::patterns::crypto_purpose::NameIndex>,
    /// Go `math/rand` calls whose value reaches a secret, built on the first
    /// match of the Go insecure random rule.
    pub(super) go_rand: std::cell::OnceCell<crate::patterns::go_rand::GoRandIndex>,
    pub(super) go_fixed_ivs: std::cell::OnceCell<crate::patterns::go_cipher::FixedIvs>,
    pub(super) go_imports_testing: std::cell::OnceCell<bool>,
    pub(super) rust_parsed_addresses: crate::patterns::rust::parsed_addresses::ParsedAddresses,
    pub(super) rust_bounds: crate::patterns::rust_bounds::RustBounds<'a>,
    pub(super) go_fmt_receivers: crate::patterns::go_secrets::FmtReceivers,
    python_bindings: std::cell::OnceCell<crate::cfg::python_bindings::PythonBindings>,
    /// Java pattern layer J: per-file memo of the local-variable walks behind
    /// the reflective-call recognizer, so many calls on one local walk its
    /// method once per check.
    #[cfg(not(feature = "dynamic"))]
    pub(super) java_method_locals: JavaMemo,
    /// Java pattern layer J3: per-file memo of the declared-type walks behind
    /// the object-stream reader recognizer.
    #[cfg(not(feature = "dynamic"))]
    pub(super) java_reader_types: JavaReaderMemo,
    /// Registers `bytes` as this thread's validated source (once, on parse) so
    /// node-text extraction can slice the pre-validated bytes as `&str` instead
    /// of re-validating each range. Kept last so its `Drop` clears the thread-
    /// local registration before the borrowed `bytes` can be freed by the
    /// caller. See [`crate::cfg::ValidSourceGuard`].
    _valid_source: crate::cfg::ValidSourceGuard,
}

impl<'a> ParsedSource<'a> {
    /// Parse bytes into a tree-sitter AST. Returns `None` for binary files,
    /// parse timeouts, or unsupported languages.  File-size filtering is
    /// handled at the walker boundary via
    /// [`ScannerConfig::max_file_size_mb`]; the timeout check here defends
    /// against hostile inputs (pathological grammar ambiguities) that could
    /// tie up a worker indefinitely even for files within the size cap.
    pub(super) fn try_new(
        bytes: &'a [u8],
        path: &'a Path,
        scan_root: Option<&Path>,
    ) -> NyxResult<Option<Self>> {
        // Clear any stale parse-timeout signal from a prior `try_new` on
        // this thread that the caller did not consume.  Ensures the slot
        // always reflects "this parse" by the time we return.
        LAST_PARSE_TIMEOUT_MS.with(|c| c.set(None));
        let rel_path = scan_relative_path(path, scan_root);
        if is_vendored_asset_path(rel_path) {
            return Ok(None);
        }
        if is_binary(bytes) {
            return Ok(None);
        }
        let Some((ts_lang, lang_slug)) = lang_for_path(path) else {
            return Ok(None);
        };
        let timeout_ms = parse_timeout_ms();
        let start = Instant::now();
        let mut timed_out = false;
        let parsed = PARSER.with(|cell| -> NyxResult<Option<tree_sitter::Tree>> {
            let mut parser = cell.borrow_mut();
            parser.set_language(&ts_lang)?;
            if timeout_ms == 0 {
                return Ok(parser.parse(bytes, None));
            }
            let len = bytes.len();
            let mut input = |i: usize, _pt: tree_sitter::Point| -> &[u8] {
                if i < len { &bytes[i..] } else { &[] }
            };
            let mut progress = |_state: &tree_sitter::ParseState| -> ControlFlow<()> {
                if start.elapsed().as_millis() as u64 >= timeout_ms {
                    timed_out = true;
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            };
            let options = tree_sitter::ParseOptions::new().progress_callback(&mut progress);
            Ok(parser.parse_with_options(&mut input, None, Some(options)))
        })?;
        let Some(tree) = parsed else {
            if timed_out {
                tracing::warn!(
                    file = %path.display(),
                    timeout_ms,
                    "tree-sitter parse timed out; skipping file",
                );
                LAST_PARSE_TIMEOUT_MS.with(|c| c.set(Some(timeout_ms)));
                return Ok(None);
            }
            return Err(NyxError::Other("tree-sitter failed".into()));
        };
        Ok(Some(Self::from_tree(
            tree, ts_lang, lang_slug, bytes, path, rel_path,
        )))
    }

    pub(super) fn from_tree(
        tree: tree_sitter::Tree,
        ts_lang: Language,
        lang_slug: &'static str,
        bytes: &'a [u8],
        path: &'a Path,
        rel_path: &'a Path,
    ) -> Self {
        LAST_PARSE_TIMEOUT_MS.with(|c| c.set(None));
        // Validate the whole file as UTF-8 exactly once and register it so the
        // per-node `slice_str` fast path can skip re-validation. The guard's
        // registration is torn down when `ParsedSource` drops.
        Self {
            tree,
            ts_lang,
            lang_slug,
            bytes,
            path,
            rel_path,
            file_path_str: path.to_string_lossy(),
            crypto_names: std::cell::OnceCell::new(),
            python_bindings: std::cell::OnceCell::new(),
            go_rand: std::cell::OnceCell::new(),
            go_fixed_ivs: std::cell::OnceCell::new(),
            go_imports_testing: std::cell::OnceCell::new(),
            go_fmt_receivers: Default::default(),
            rust_bounds: Default::default(),
            rust_parsed_addresses: Default::default(),
            #[cfg(not(feature = "dynamic"))]
            java_method_locals: Default::default(),
            #[cfg(not(feature = "dynamic"))]
            java_reader_types: Default::default(),
            _valid_source: crate::cfg::ValidSourceGuard::new(bytes),
        }
    }

    pub(super) fn python_bindings(&self) -> &crate::cfg::python_bindings::PythonBindings {
        self.python_bindings.get_or_init(|| {
            crate::cfg::python_bindings::PythonBindings::build(self.tree.root_node(), self.bytes)
        })
    }

    /// Whether auth-analysis findings are reported for this file.  Go
    /// never links `_test.go` files into a non-test build, so no request
    /// can reach a function defined in one and the auth rules (a handler
    /// missing an authorization step) have nothing to report there.
    /// `--keep-nonprod-severity` keeps them.
    ///
    /// JS/TS test, e2e and factory modules are never part of a served
    /// bundle either, so the same gate applies to them, including files
    /// under a `test`, `tests`, `__tests__` or `e2e` directory.
    pub(super) fn reports_auth_findings(&self, cfg: &Config) -> bool {
        if cfg.scanner.include_nonprod {
            return true;
        }
        match self.lang_slug {
            "go" => !is_test_file(self.rel_path),
            "javascript" | "typescript" | "tsx" | "jsx" => !is_js_test_module_path(self.rel_path),
            _ => true,
        }
    }
}
