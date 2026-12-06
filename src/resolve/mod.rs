//! TS/JS module resolver foundation.
//!
//! Walks every `package.json` and `tsconfig.json` under a scan root once,
//! builds a project-wide [`ModuleGraph`], and exposes a single entry point
//! for resolving an import specifier (relative path, package import, scoped
//! package, tsconfig `paths` alias, or `node:*` builtin) to a concrete file
//! path on disk plus the exported symbol the import binds to.
//!
//! This module ships the resolver foundation only. Phases 05/09/10 consume
//! the resolved key when threading import information through SSA lowering,
//! callee resolution, and cross-file taint, no behaviour change to findings
//! is gated by phase 04 alone.
//!
//! # Public surface
//!
//! * [`ModuleGraph`], project-scoped resolver state.
//! * [`PackageEntry`], one row per resolved `package.json`.
//! * [`TsConfigPaths`], `compilerOptions.baseUrl` + `paths` for one tsconfig.
//! * [`GlobPattern`], the matched-prefix form of a tsconfig `paths` key.
//! * [`ImportTable`], per-file resolved-import view.
//! * [`ImportBinding`], one resolved import binding (local name → file +
//!   exported name).
//! * [`ResolvedModule`], the resolver's reply for a single specifier.
//! * [`build_module_graph`], walk-and-build entry point.
//!
//! Resolution is deliberately conservative: when a specifier cannot be
//! mapped to a file under the scan root the resolver returns
//! `ResolvedModule { file: None, .. }` rather than fabricating a path. The
//! consumer side decides whether to treat unresolved imports as opaque
//! (current behaviour) or as taint stops (phase 09+).

use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

/// One discovered `package.json`.
///
/// `name` is the value of the JSON `"name"` field (`"@scope/util"` or
/// `"my-pkg"`). `root` is the directory containing the manifest, used as
/// the package root for both bare and relative resolution.
/// `manifest_main` carries the legacy `main` / `module` / `types` field
/// (preserved verbatim, in spec-priority order). `exports` carries the
/// raw `"exports"` JSON value when present, parsed lazily by
/// `resolve_exports_to_relpath` each time a specifier asks for it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PackageEntry {
    pub name: String,
    pub root: PathBuf,
    #[serde(default)]
    pub manifest_main: Option<String>,
    #[serde(default)]
    pub exports: Option<serde_json::Value>,
    #[serde(default)]
    pub(crate) nest_express_dependency: bool,
}

/// One match key from a `tsconfig.json` `paths` mapping.
///
/// Holds the prefix that precedes the `*` (or the full key for non-glob
/// mappings) plus a flag telling [`ModuleGraph::resolve_specifier`] whether
/// the wildcard portion needs to be substituted into each candidate target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GlobPattern {
    pub prefix: String,
    pub has_wildcard: bool,
}

/// `tsconfig.json` `compilerOptions.baseUrl` and `paths` for one file.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TsConfigPaths {
    pub base_url: PathBuf,
    pub paths: Vec<(GlobPattern, Vec<PathBuf>)>,
    #[serde(default)]
    emits_decorator_metadata: bool,
    #[cfg(not(feature = "dynamic"))]
    #[serde(default)]
    referenced_metadata_project: Option<MetadataProject>,
}

#[cfg(not(feature = "dynamic"))]
#[derive(Debug, Clone, Serialize, Deserialize)]
struct MetadataProject {
    settings: Box<TsConfigPaths>,
    directory: PathBuf,
    files: Vec<String>,
    include: Vec<String>,
    exclude: Vec<String>,
}

#[cfg(not(feature = "dynamic"))]
impl MetadataProject {
    fn includes(&self, file: &Path) -> bool {
        let Ok(relative) = file.strip_prefix(&self.directory) else {
            return false;
        };
        if self.files.iter().any(|name| Path::new(name) == relative) {
            return true;
        }
        let matches = |pattern: &String| {
            let pattern = pattern.trim_start_matches("./");
            relative.starts_with(pattern)
                || glob::Pattern::new(pattern).is_ok_and(|glob| {
                    glob.matches_path_with(
                        relative,
                        glob::MatchOptions {
                            case_sensitive: true,
                            require_literal_separator: true,
                            ..Default::default()
                        },
                    )
                })
        };
        self.include.iter().any(matches) && !self.exclude.iter().any(matches)
    }
}

impl TsConfigPaths {
    fn resolve_alias(&self, spec: &str) -> Option<PathBuf> {
        for (pat, targets) in &self.paths {
            let suffix = match (pat.has_wildcard, spec.strip_prefix(&pat.prefix)) {
                (true, Some(rest)) => Some(rest),
                (false, _) if spec == pat.prefix => Some(""),
                _ => None,
            };
            let Some(suffix) = suffix else { continue };
            for target in targets {
                let candidate_str = if pat.has_wildcard {
                    target.to_string_lossy().replace('*', suffix)
                } else {
                    target.to_string_lossy().into_owned()
                };
                let mut candidate = self.base_url.clone();
                candidate.push(candidate_str);
                if let Some(file) = resolve_file_or_index(&candidate) {
                    return Some(file);
                }
            }
        }
        None
    }
}

/// One per-file resolved import binding.
///
/// Mirrors the shape of an ES module specifier on the import side
/// (`local_name`, `source_module`) plus the resolver's verdict
/// (`resolved_file`, `exported_name`). Either of the verdict fields can
/// be `None` when the specifier cannot be mapped, the binding is still
/// stored so downstream consumers see the unresolved-but-known set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportBinding {
    pub local_name: String,
    pub source_module: String,
    pub resolved_file: Option<PathBuf>,
    pub exported_name: Option<String>,
}

/// Project-wide per-file import view.
///
/// Logical container for [`ImportBinding`] vectors keyed by the importing
/// file. Phase 04 populates entries lazily as files are CFG-built; phases
/// 05/09/10 read them.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ImportTable {
    pub per_file: HashMap<PathBuf, Vec<ImportBinding>>,
}

/// Result of [`ModuleGraph::resolve_specifier`].
///
/// `file` is `None` for builtins (`node:*`) and unresolvable specifiers.
/// `package` is `Some` when the specifier landed inside a discovered
/// [`PackageEntry`]. The combination distinguishes "resolved into a known
/// package" from "resolved into a free file" from "no resolution at all".
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedModule {
    pub file: Option<PathBuf>,
    pub package: Option<String>,
    pub is_builtin: bool,
}

const NODE_BUILTINS: &[&str] = &[
    "assert",
    "async_hooks",
    "buffer",
    "child_process",
    "cluster",
    "console",
    "constants",
    "crypto",
    "dgram",
    "diagnostics_channel",
    "dns",
    "domain",
    "events",
    "fs",
    "fs/promises",
    "http",
    "http2",
    "https",
    "inspector",
    "module",
    "net",
    "os",
    "path",
    "perf_hooks",
    "process",
    "punycode",
    "querystring",
    "readline",
    "repl",
    "stream",
    "stream/promises",
    "stream/web",
    "string_decoder",
    "sys",
    "timers",
    "timers/promises",
    "tls",
    "trace_events",
    "tty",
    "url",
    "util",
    "util/types",
    "v8",
    "vm",
    "wasi",
    "worker_threads",
    "zlib",
];

const RESOLVE_EXTENSIONS: &[&str] = &["ts", "tsx", "mts", "cts", "js", "jsx", "mjs", "cjs"];

/// Project-wide resolver state.
///
/// Built once per scan via [`build_module_graph`]. All public methods are
/// `&self`, the per-file [`ImportTable`] is filled in afterwards by the
/// CFG layer (concurrently across rayon workers, see
/// [`ModuleGraph::record_imports_for_file`]).
#[derive(Debug, Default)]
pub struct ModuleGraph {
    packages: Vec<PackageEntry>,
    /// Package root to its index in `packages`.  A root seen twice (from
    /// overlapping scan roots) maps to its last entry.
    package_roots: rustc_hash::FxHashMap<PathBuf, usize>,
    tsconfigs: Vec<(PathBuf, TsConfigPaths)>,
    pub(crate) source_paths_fingerprint: Option<u64>,
    builtins: HashSet<String>,
    imports: std::sync::RwLock<ImportTable>,
    canon: CanonCache,
}

/// Number of independent lock shards in [`CanonCache`].
const CANON_SHARDS: usize = 16;

/// Memo of successful `Path::canonicalize` results, keyed by the path as
/// passed in.  Every resolver query canonicalises its input (a `realpath`
/// syscall per file per query), and a scan asks about the same files from
/// many rayon workers, so the table is sharded to keep read locks off one
/// shared cache line.  Failed canonicalisations are not recorded: a path
/// that does not exist yet must be retried, not frozen.
#[derive(Debug, Default)]
struct CanonCache {
    shards: [std::sync::RwLock<HashMap<PathBuf, PathBuf>>; CANON_SHARDS],
}

impl CanonCache {
    fn shard(&self, p: &Path) -> &std::sync::RwLock<HashMap<PathBuf, PathBuf>> {
        use std::hash::BuildHasher;
        &self.shards[(rustc_hash::FxBuildHasher.hash_one(p) as usize) % CANON_SHARDS]
    }

    fn canonical(&self, p: &Path) -> PathBuf {
        let shard = self.shard(p);
        if let Ok(g) = shard.read()
            && let Some(hit) = g.get(p)
        {
            return hit.clone();
        }
        match p.canonicalize() {
            Ok(c) => {
                if let Ok(mut g) = shard.write() {
                    g.insert(p.to_path_buf(), c.clone());
                }
                c
            }
            Err(_) => p.to_path_buf(),
        }
    }
}

impl ModuleGraph {
    /// Empty graph with the standard `node:*` builtin set seeded.
    pub fn empty() -> Self {
        let builtins = NODE_BUILTINS.iter().map(|s| (*s).to_string()).collect();
        Self {
            packages: Vec::new(),
            package_roots: rustc_hash::FxHashMap::default(),
            tsconfigs: Vec::new(),
            source_paths_fingerprint: None,
            builtins,
            imports: std::sync::RwLock::new(ImportTable::default()),
            canon: CanonCache::default(),
        }
    }

    /// All discovered [`PackageEntry`] rows, deepest-root last.
    pub fn packages(&self) -> &[PackageEntry] {
        &self.packages
    }

    /// All discovered tsconfig `paths` mappings.
    pub fn tsconfigs(&self) -> &[(PathBuf, TsConfigPaths)] {
        &self.tsconfigs
    }

    /// Check the nearest TypeScript configuration for explicit legacy
    /// decorator metadata emission, which Nest needs to resolve DTO classes.
    pub(crate) fn emits_decorator_metadata(&self, importer: &Path) -> bool {
        self.nearest_tsconfig(&self.canon.canonical(importer))
            .is_some_and(|config| config.emits_decorator_metadata)
    }

    #[cfg(not(feature = "dynamic"))]
    pub(crate) fn emits_provider_metadata(&self, importer: &Path) -> bool {
        let importer = self.canon.canonical(importer);
        self.nearest_tsconfig(&importer).is_some_and(|config| {
            config.emits_decorator_metadata
                || config
                    .referenced_metadata_project
                    .as_ref()
                    .is_some_and(|p| p.settings.emits_decorator_metadata && p.includes(&importer))
        })
    }

    fn nearest_tsconfig(&self, importer: &Path) -> Option<&TsConfigPaths> {
        self.tsconfigs
            .iter()
            .filter(|(path, _)| {
                path.file_name().is_some_and(|name| name == "tsconfig.json")
                    && path.parent().is_some_and(|dir| importer.starts_with(dir))
            })
            .max_by_key(|(path, _)| path.components().count())
            .map(|(_, config)| config)
    }

    /// Package metadata and aliases affect persisted imports and namespaces.
    pub(crate) fn cache_fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(&(self.packages(), self.tsconfigs()))
    }

    /// `true` when `spec` is a known node builtin (`node:fs`, `fs`,
    /// `fs/promises`, etc.).
    pub fn is_builtin(&self, spec: &str) -> bool {
        let bare = spec.strip_prefix("node:").unwrap_or(spec);
        self.builtins.contains(bare)
    }

    /// Innermost [`PackageEntry`] containing `file`, if any.
    ///
    /// "Innermost" = the entry whose `root` is the deepest ancestor of
    /// `file`. Returns `None` for paths outside every package root (e.g.
    /// scratch files in a parent directory of the scan root).
    pub fn package_for(&self, file: &Path) -> Option<&PackageEntry> {
        let canonical = self.canon.canonical(file);
        canonical
            .ancestors()
            .find_map(|dir| self.package_roots.get(dir))
            .map(|&i| &self.packages[i])
    }

    /// Project-relative or package-qualified namespace string for `file`.
    ///
    /// Returns `"@scope/name::src/file.ts"` when `file` lies inside a
    /// resolved package and `"src/file.ts"` (the bare scan-root-relative
    /// path) otherwise. Phase 10 will route [`crate::symbol::FuncKey`]
    /// construction through this helper, phase 04 only exposes it.
    pub fn project_namespace_for(&self, file: &Path, scan_root: &Path) -> String {
        let canonical_file = self.canon.canonical(file);
        let canonical_root = self.canon.canonical(scan_root);
        let rel = canonical_file
            .strip_prefix(&canonical_root)
            .unwrap_or(&canonical_file)
            .to_string_lossy()
            .into_owned();
        match self.package_for(file) {
            Some(pkg) => format!("{}::{}", pkg.name, rel),
            None => rel,
        }
    }

    /// Resolve `spec` as imported by `importer`.
    ///
    /// Walks the resolution tower in spec order:
    /// 1. `node:*` and bare-name builtins → `is_builtin: true`.
    /// 2. Relative (`./`, `../`) → file relative to `importer`'s parent.
    /// 3. Tsconfig `paths` alias → first existing target under `baseUrl`.
    /// 4. Bare package name (`@scope/util`, `lodash`) → matching
    ///    [`PackageEntry`] root, optionally appending the sub-path
    ///    (`@scope/util/sub/file`).
    ///
    /// Returns `None` only when the specifier is structurally invalid
    /// (empty string). All other failures land as
    /// `Some(ResolvedModule { file: None, .. })` so the caller sees the
    /// attempted classification.
    pub fn resolve_specifier(&self, importer: &Path, spec: &str) -> Option<ResolvedModule> {
        if spec.is_empty() {
            return None;
        }

        if self.is_builtin(spec) {
            return Some(ResolvedModule {
                file: None,
                package: None,
                is_builtin: true,
            });
        }

        if spec.starts_with("./") || spec.starts_with("../") || spec == "." || spec == ".." {
            let base = importer.parent().unwrap_or_else(|| Path::new(""));
            let joined = base.join(spec);
            let file = resolve_file_or_index(&joined);
            let package = file
                .as_ref()
                .and_then(|f| self.package_for(f).map(|p| p.name.clone()));
            return Some(ResolvedModule {
                file,
                package,
                is_builtin: false,
            });
        }

        if let Some(file) = self.resolve_tsconfig_alias(importer, spec) {
            let package = self.package_for(&file).map(|p| p.name.clone());
            return Some(ResolvedModule {
                file: Some(file),
                package,
                is_builtin: false,
            });
        }

        if let Some(resolved) = self.resolve_bare_package(spec) {
            return Some(resolved);
        }

        Some(ResolvedModule {
            file: None,
            package: None,
            is_builtin: false,
        })
    }

    /// All [`ImportBinding`]s recorded for `file`, or `&[]` when none.
    ///
    /// Returns an owned `Vec` snapshot rather than a borrow because the
    /// underlying [`ImportTable`] is held behind an `RwLock` for parallel
    /// CFG-time population. Most call sites only iterate once, so the
    /// clone is cheap relative to the lock contention an exposed
    /// `RwLockReadGuard` would create.
    pub fn imports_for(&self, file: &Path) -> Vec<ImportBinding> {
        self.imports
            .read()
            .ok()
            .and_then(|t| t.per_file.get(file).cloned())
            .unwrap_or_default()
    }

    /// Replace the binding list for `file` with `bindings`.
    ///
    /// Called by the CFG layer after classifying a file's import
    /// statements. Idempotent, the last writer for a given file wins.
    pub fn record_imports_for_file(&self, file: PathBuf, bindings: Vec<ImportBinding>) {
        if let Ok(mut table) = self.imports.write() {
            table.per_file.insert(file, bindings);
        }
    }

    /// Snapshot the per-file import table.
    pub fn snapshot_import_table(&self) -> ImportTable {
        self.imports.read().map(|t| t.clone()).unwrap_or_default()
    }

    fn resolve_tsconfig_alias(&self, importer: &Path, spec: &str) -> Option<PathBuf> {
        let canonical_importer = self.canon.canonical(importer);
        // Prefer the deepest tsconfig that's an ancestor of the importer;
        // fall back to any tsconfig if none matches (covers test fixtures
        // where the tsconfig sits at the scan root and `importer` is a
        // synthetic absolute path).
        let mut candidates: Vec<&(PathBuf, TsConfigPaths)> = self
            .tsconfigs
            .iter()
            .filter(|(p, _)| {
                p.parent()
                    .map(|d| canonical_importer.starts_with(d))
                    .unwrap_or(false)
            })
            .collect();
        if candidates.is_empty() {
            candidates = self.tsconfigs.iter().collect();
        }
        candidates.sort_by_key(|(p, _)| std::cmp::Reverse(p.as_os_str().len()));

        for (_, ts) in candidates {
            #[cfg(not(feature = "dynamic"))]
            if let Some(project) = ts.referenced_metadata_project.as_ref()
                && !project.settings.paths.is_empty()
                && project.includes(&canonical_importer)
                && let Some(file) = project.settings.resolve_alias(spec)
            {
                return Some(file);
            }
            if let Some(file) = ts.resolve_alias(spec) {
                return Some(file);
            }
        }
        None
    }

    fn resolve_bare_package(&self, spec: &str) -> Option<ResolvedModule> {
        let (pkg_name, sub) = split_package_specifier(spec)?;
        let entry = self.packages.iter().find(|p| p.name == pkg_name)?;
        let resolved_file = package_entry_resolve(entry, &sub);
        Some(ResolvedModule {
            file: resolved_file,
            package: Some(entry.name.clone()),
            is_builtin: false,
        })
    }
}

/// Extract resolved [`ImportBinding`]s from a parsed JS/TS file.
///
/// Walks top-level `import_statement` nodes, captures every named, default,
/// and namespace specifier, and resolves each against `graph` from the
/// importer's perspective. CommonJS `require(...)` patterns are handled
/// alongside the ES variants. Specifiers that don't classify (empty
/// strings, malformed) are dropped silently, the conservative path mirrors
/// how the legacy CFG-side extractor treats unparseable imports.
///
/// The returned vector is in source order. The bindings carry both the
/// `source_module` text and the resolver verdict (`resolved_file`,
/// `exported_name`), so consumers that want raw text can keep working
/// without round-tripping through [`ResolvedModule`].
pub fn extract_resolved_imports(
    tree: &tree_sitter::Tree,
    code: &[u8],
    importer: &Path,
    graph: &ModuleGraph,
    lang: &str,
) -> Vec<ImportBinding> {
    if !matches!(lang, "javascript" | "typescript" | "tsx") {
        return Vec::new();
    }
    let raws = walk_js_top_level_imports(tree, code);
    let mut cache: HashMap<String, ResolvedModule> = HashMap::new();
    let mut out = Vec::with_capacity(raws.len());
    for raw in raws {
        let resolved = cache.entry(raw.source_spec.clone()).or_insert_with(|| {
            graph
                .resolve_specifier(importer, &raw.source_spec)
                .unwrap_or(ResolvedModule {
                    file: None,
                    package: None,
                    is_builtin: false,
                })
        });
        out.push(make_binding(
            &raw.local,
            &raw.exported,
            &raw.source_spec,
            resolved,
        ));
    }
    out
}

/// One raw JS/TS import binding lifted from a top-level
/// `import_statement` / `lexical_declaration` / `variable_declaration`,
/// pre-resolution. Both [`extract_resolved_imports`] (which adds the
/// resolver verdict) and `crate::cfg::imports::extract_local_import_view`
/// (which only needs `local` → `source_spec`) consume this.
///
/// `local` is empty for side-effect-only `import 'mod'` shapes; consumers
/// that need a local binding skip those entries.
#[derive(Debug, Clone)]
pub struct RawJsImport {
    pub local: String,
    /// `"default"` for default-import / `const x = require(...)` / shorthand
    /// destructure; `"*"` for namespace-import; the pre-alias imported name
    /// for named-import / `const { orig: alias } = require(...)`; `""` for
    /// side-effect-only `import 'mod'`.
    pub exported: String,
    /// Source module specifier with surrounding quotes stripped.
    pub source_spec: String,
}

/// Top-level walker for JS/TS `import_statement` and `require(...)`
/// declarations. Returns raw bindings without consulting any
/// [`ModuleGraph`], so it can run at CFG-build time before the resolver
/// has populated its tables.
pub fn walk_js_top_level_imports(tree: &tree_sitter::Tree, code: &[u8]) -> Vec<RawJsImport> {
    walk_js_root_imports(tree.root_node(), code)
}

pub(crate) fn walk_js_root_imports(root: tree_sitter::Node, code: &[u8]) -> Vec<RawJsImport> {
    js_root_imports(root, code, true)
}

pub(crate) fn walk_js_runtime_imports(root: tree_sitter::Node, code: &[u8]) -> Vec<RawJsImport> {
    js_root_imports(root, code, false)
}

fn js_root_imports(root: tree_sitter::Node, code: &[u8], include_types: bool) -> Vec<RawJsImport> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for child in root.children(&mut cursor) {
        match child.kind() {
            "import_statement" => walk_import_statement(child, code, include_types, &mut out),
            "lexical_declaration" | "variable_declaration" => {
                walk_require_decl(child, code, &mut out)
            }
            _ => {}
        }
    }
    out
}

fn walk_import_statement(
    node: tree_sitter::Node,
    code: &[u8],
    include_types: bool,
    out: &mut Vec<RawJsImport>,
) {
    if !include_types && node.children(&mut node.walk()).any(|n| n.kind() == "type") {
        return;
    }
    let Some(source) = node.child_by_field_name("source") else {
        return;
    };
    let Some(raw) = crate::cfg::node_str(source, code) else {
        return;
    };
    let spec = raw.trim_matches(|c| c == '\'' || c == '"' || c == '`');
    if spec.is_empty() {
        return;
    }

    let mut cursor = node.walk();
    let mut emitted_any = false;
    for clause_child in node.children(&mut cursor) {
        if clause_child.kind() != "import_clause" {
            continue;
        }
        let mut c2 = clause_child.walk();
        for part in clause_child.children(&mut c2) {
            match part.kind() {
                "identifier" => {
                    if let Some(name) = crate::cfg::node_str(part, code) {
                        out.push(RawJsImport {
                            local: name.to_string(),
                            exported: "default".to_string(),
                            source_spec: spec.to_string(),
                        });
                        emitted_any = true;
                    }
                }
                "namespace_import" => {
                    let mut c3 = part.walk();
                    for ns_child in part.children(&mut c3) {
                        if ns_child.kind() == "identifier"
                            && let Some(name) = crate::cfg::node_str(ns_child, code)
                        {
                            out.push(RawJsImport {
                                local: name.to_string(),
                                exported: "*".to_string(),
                                source_spec: spec.to_string(),
                            });
                            emitted_any = true;
                        }
                    }
                }
                "named_imports" => {
                    let mut c3 = part.walk();
                    for spec_node in part.children(&mut c3) {
                        if spec_node.kind() != "import_specifier" {
                            continue;
                        }
                        if !include_types
                            && spec_node
                                .children(&mut spec_node.walk())
                                .any(|n| n.kind() == "type")
                        {
                            continue;
                        }
                        let original = spec_node
                            .child_by_field_name("name")
                            .and_then(|n| crate::cfg::node_str(n, code));
                        let alias = spec_node
                            .child_by_field_name("alias")
                            .and_then(|n| crate::cfg::node_str(n, code));
                        let (Some(orig), local) =
                            (original, alias.unwrap_or(original.unwrap_or("")))
                        else {
                            continue;
                        };
                        if local.is_empty() {
                            continue;
                        }
                        out.push(RawJsImport {
                            local: local.to_string(),
                            exported: orig.to_string(),
                            source_spec: spec.to_string(),
                        });
                        emitted_any = true;
                    }
                }
                _ => {}
            }
        }
    }

    // Side-effect-only `import "mod"`: emit a marker so phase 09 still
    // sees the dependency edge.
    if !emitted_any {
        out.push(RawJsImport {
            local: String::new(),
            exported: String::new(),
            source_spec: spec.to_string(),
        });
    }
}

fn walk_require_decl(node: tree_sitter::Node, code: &[u8], out: &mut Vec<RawJsImport>) {
    let mut cursor = node.walk();
    for decl in node.children(&mut cursor) {
        if decl.kind() != "variable_declarator" {
            continue;
        }
        let (Some(pattern), Some(value)) = (
            decl.child_by_field_name("name"),
            decl.child_by_field_name("value"),
        ) else {
            continue;
        };
        let Some(spec) = require_spec_from_value(value, code) else {
            #[cfg(not(feature = "dynamic"))]
            // `const execSync = require('child_process').execSync` binds one
            // named export, like `const { execSync } = require(..)`.
            if pattern.kind() == "identifier"
                && value.kind() == "member_expression"
                && let Some(spec) = value
                    .child_by_field_name("object")
                    .and_then(|o| require_spec_from_value(o, code))
                && let Some(exported) = value
                    .child_by_field_name("property")
                    .and_then(|p| crate::cfg::node_str(p, code))
                && let Some(name) = crate::cfg::node_str(pattern, code)
            {
                out.push(RawJsImport {
                    local: name.to_string(),
                    exported: exported.to_string(),
                    source_spec: spec,
                });
            }

            continue;
        };
        match pattern.kind() {
            "identifier" => {
                if let Some(name) = crate::cfg::node_str(pattern, code) {
                    out.push(RawJsImport {
                        local: name.to_string(),
                        exported: "default".to_string(),
                        source_spec: spec.clone(),
                    });
                }
            }
            "object_pattern" => {
                let mut pc = pattern.walk();
                for pair in pattern.children(&mut pc) {
                    match pair.kind() {
                        "shorthand_property_identifier_pattern" | "identifier" => {
                            if let Some(name) = crate::cfg::node_str(pair, code) {
                                out.push(RawJsImport {
                                    local: name.to_string(),
                                    exported: name.to_string(),
                                    source_spec: spec.clone(),
                                });
                            }
                        }
                        "pair_pattern" => {
                            let key = pair
                                .child_by_field_name("key")
                                .and_then(|n| crate::cfg::node_str(n, code));
                            let val = pair
                                .child_by_field_name("value")
                                .and_then(|n| crate::cfg::node_str(n, code));
                            if let (Some(orig), Some(local)) = (key, val) {
                                out.push(RawJsImport {
                                    local: local.to_string(),
                                    exported: orig.to_string(),
                                    source_spec: spec.clone(),
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn require_spec_from_value(value: tree_sitter::Node, code: &[u8]) -> Option<String> {
    if value.kind() != "call_expression" {
        return None;
    }
    let func = value.child_by_field_name("function")?;
    let name = crate::cfg::node_str(func, code)?;
    if name != "require" {
        return None;
    }
    let args = value.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for arg in args.children(&mut cursor) {
        if matches!(arg.kind(), "string" | "template_string") {
            let raw = crate::cfg::node_str(arg, code)?;
            return Some(
                raw.trim_matches(|c| c == '\'' || c == '"' || c == '`')
                    .to_string(),
            );
        }
    }
    None
}

fn make_binding(
    local: &str,
    exported: &str,
    spec: &str,
    resolved: &ResolvedModule,
) -> ImportBinding {
    ImportBinding {
        local_name: local.to_string(),
        source_module: spec.to_string(),
        resolved_file: resolved.file.clone(),
        exported_name: if exported.is_empty() {
            None
        } else {
            Some(exported.to_string())
        },
    }
}

/// Walk every `roots` entry, collect all `package.json` and `tsconfig.json`,
/// and return a populated [`ModuleGraph`].
///
/// Hidden directories (`.git`, `.cache`, `.pitboss`) and `node_modules` are
/// skipped, the resolver targets first-party source. Manifest parse errors
/// are logged via `tracing::debug!` and the offending file is dropped from
/// the graph; the rest of the scan continues. Results from multiple roots
/// are merged in walk order.
pub fn build_module_graph(roots: &[PathBuf]) -> ModuleGraph {
    let mut graph = ModuleGraph::empty();

    for root in roots {
        let canonical = canonicalize_or_owned(root);
        walk_manifests(&canonical, &mut graph);
    }
    graph
}

/// UI scans also track filenames that can change an unchanged import's resolution.
#[cfg(feature = "serve")]
pub(crate) fn build_ui_module_graph(root: &Path) -> ModuleGraph {
    let mut graph = ModuleGraph::empty();
    graph.source_paths_fingerprint = Some(0);
    walk_manifests(&canonicalize_or_owned(root), &mut graph);
    graph
}

fn walk_manifests(root: &Path, graph: &mut ModuleGraph) {
    let mut stack = vec![root.to_path_buf()];
    while let Some(dir) = stack.pop() {
        let entries = match std::fs::read_dir(&dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let file_type = match entry.file_type() {
                Ok(t) => t,
                Err(_) => continue,
            };
            let file_name = entry.file_name();
            let name_lossy = file_name.to_string_lossy();
            if file_type.is_dir() {
                if name_lossy.starts_with('.') || name_lossy == "node_modules" {
                    continue;
                }
                stack.push(path);
                continue;
            }
            if !file_type.is_file() {
                continue;
            }
            // An unchanged extensionless import may resolve differently after
            // adding/removing a JS or TS file. Fold names independently of
            // filesystem enumeration order, without touching file contents.
            if let Some(fingerprint) = &mut graph.source_paths_fingerprint
                && path
                    .extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| RESOLVE_EXTENSIONS.contains(&ext))
            {
                let digest = blake3::hash(path.as_os_str().as_encoded_bytes());
                let prefix = digest.as_bytes().first_chunk::<8>().unwrap();
                *fingerprint = fingerprint.wrapping_add(u64::from_le_bytes(*prefix));
            }
            match name_lossy.as_ref() {
                "package.json" => {
                    if let Some(pkg) = parse_package_json(&path) {
                        graph
                            .package_roots
                            .insert(pkg.root.clone(), graph.packages.len());
                        graph.packages.push(pkg);
                    }
                }
                "tsconfig.json" | "jsconfig.json" => {
                    if let Some(ts) = parse_tsconfig(&path) {
                        graph.tsconfigs.push((path, ts));
                    }
                }
                _ => {}
            }
        }
    }
}

fn parse_package_json(path: &Path) -> Option<PackageEntry> {
    let bytes = std::fs::read(path).ok()?;
    let json: serde_json::Value = parse_json_lenient(&bytes).ok()?;
    let name = json.get("name")?.as_str()?.to_string();
    let root = path.parent()?.to_path_buf();
    let manifest_main = json
        .get("main")
        .and_then(|v| v.as_str())
        .or_else(|| json.get("module").and_then(|v| v.as_str()))
        .or_else(|| json.get("types").and_then(|v| v.as_str()))
        .map(|s| s.to_string());
    let exports = json.get("exports").cloned();
    Some(PackageEntry {
        name,
        root,
        manifest_main,
        exports,
        nest_express_dependency: json["dependencies"]["@nestjs/platform-express"]
            .as_str()
            .is_some_and(|version| !version.is_empty() && !version.contains([':', '/'])),
    })
}

/// Resolve a specifier to a concrete file inside `entry`'s package root.
///
/// `sub` is the post-package portion of the import specifier:
/// `""` for `@scope/util`, `"sub"` for `@scope/util/sub`, etc.
///
/// Resolution order:
/// 1. `entry.exports` if present — handles string/object/conditional/wildcard
///    shapes via [`resolve_exports_to_relpath`].
/// 2. `entry.manifest_main` (`main`/`module`/`types`) for the root entry.
/// 3. Direct path join under `entry.root` for sub-paths.
fn package_entry_resolve(entry: &PackageEntry, sub: &str) -> Option<PathBuf> {
    if let Some(exports) = entry.exports.as_ref() {
        // When `exports` is defined, Node treats it as the closure for the
        // package: legacy `main` and direct path joins under the package
        // root no longer apply. A `null` value or a missing key both
        // produce `None` here so downstream consumers see "blocked" rather
        // than silently picking up a free file.
        let rel = resolve_exports_to_relpath(exports, sub)?;
        let stripped = rel.trim_start_matches("./");
        let candidate = entry.root.join(stripped);
        return resolve_file_or_index(&candidate);
    }
    if sub.is_empty() {
        let candidate = match entry.manifest_main.as_deref() {
            Some(rel) => entry.root.join(rel),
            None => entry.root.join("index"),
        };
        return resolve_file_or_index(&candidate);
    }
    let candidate = entry.root.join(sub);
    resolve_file_or_index(&candidate)
}

/// Map `sub` against an `"exports"` JSON value to a relative path.
///
/// `sub` is the spec tail after the package name (`""`, `"sub"`,
/// `"feat/x"`, …). The returned path is relative to the package root,
/// kept verbatim from the manifest (typically `"./src/main.ts"` style).
///
/// Handles four spec-defined shapes:
/// - String value (`"exports": "./index.js"`) — root-only.
/// - Subpath map (`{ ".": "./index.js", "./sub": "./sub.js" }`).
/// - Conditional values (`{ ".": { "import": "./esm.mjs", "default": "./fallback.js" } }`).
/// - Subpath patterns (`{ "./feat/*": "./src/feat/*.js" }`).
///
/// Conditional preference order: `import` → `node` → `default` → `require`.
/// `null` values block the resolution and return `None`. Returns `None`
/// when no key matches; the caller falls back to the legacy `main` path.
fn resolve_exports_to_relpath(exports: &serde_json::Value, sub: &str) -> Option<String> {
    let key = if sub.is_empty() {
        ".".to_string()
    } else if sub.starts_with("./") {
        sub.to_string()
    } else {
        format!("./{sub}")
    };

    match exports {
        serde_json::Value::String(s) if key == "." => Some(s.clone()),
        serde_json::Value::Object(map) => {
            if let Some(val) = map.get(&key)
                && let Some(target) = pick_conditional(val)
            {
                return Some(target);
            }
            for (pat, val) in map.iter() {
                if let Some(inner) = exports_pattern_match(pat, &key)
                    && let Some(target) = pick_conditional(val)
                {
                    return Some(target.replace('*', &inner));
                }
            }
            None
        }
        _ => None,
    }
}

fn pick_conditional(val: &serde_json::Value) -> Option<String> {
    match val {
        serde_json::Value::Null => None,
        serde_json::Value::String(s) => Some(s.clone()),
        serde_json::Value::Object(map) => {
            for cond in ["import", "node", "default", "require"] {
                if let Some(v) = map.get(cond)
                    && let Some(s) = pick_conditional(v)
                {
                    return Some(s);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => arr.iter().find_map(pick_conditional),
        _ => None,
    }
}

fn exports_pattern_match(pat: &str, key: &str) -> Option<String> {
    let idx = pat.find('*')?;
    let prefix = &pat[..idx];
    let suffix = &pat[idx + 1..];
    if !key.starts_with(prefix) || !key.ends_with(suffix) {
        return None;
    }
    if key.len() < prefix.len() + suffix.len() {
        return None;
    }
    let inner = &key[prefix.len()..key.len() - suffix.len()];
    Some(inner.to_string())
}

fn metadata_enabled(options: &serde_json::Value) -> bool {
    ["experimentalDecorators", "emitDecoratorMetadata"]
        .into_iter()
        .all(|key| options.get(key).and_then(|value| value.as_bool()) == Some(true))
}

#[cfg(not(feature = "dynamic"))]
fn referenced_metadata_project(path: &Path, config: &serde_json::Value) -> Option<MetadataProject> {
    // A solution with no files delegates these inputs to its referenced project.
    if !config.get("files")?.as_array()?.is_empty()
        || config
            .get("include")
            .is_some_and(|v| v.as_array().is_none_or(|items| !items.is_empty()))
    {
        return None;
    }
    let [reference] = config.get("references")?.as_array()?.as_slice() else {
        return None;
    };
    let directory = path.parent()?.canonicalize().ok()?;
    let mut project = directory.join(reference.get("path")?.as_str()?);
    if project.is_dir() {
        project.push("tsconfig.json");
    }
    let project = project.canonicalize().ok()?;
    if !project.starts_with(&directory)
        || project == path
        || !project.is_file()
        || project.extension().is_none_or(|ext| ext != "json")
    {
        return None;
    }
    let config: serde_json::Value = parse_json_lenient(&std::fs::read(&project).ok()?).ok()?;
    let opts = config.get("compilerOptions")?;
    let strings = |key| -> Option<Vec<String>> {
        let Some(value) = config.get(key) else {
            return Some(Vec::new());
        };
        value
            .as_array()?
            .iter()
            .map(|s| s.as_str().map(str::to_owned))
            .collect()
    };
    let files = strings("files")?;
    let include = strings("include")?;
    let exclude = strings("exclude")?;
    if !include.is_empty() && config.get("extends").is_some() && config.get("exclude").is_none() {
        return None;
    }
    if include
        .iter()
        .chain(&exclude)
        .any(|s| glob::Pattern::new(s).is_err())
    {
        return None;
    }
    Some(MetadataProject {
        settings: Box::new(tsconfig_options(project.parent()?, opts)),
        directory: project.parent()?.to_owned(),
        files,
        include,
        exclude,
    })
}

fn parse_tsconfig(path: &Path) -> Option<TsConfigPaths> {
    let bytes = std::fs::read(path).ok()?;
    let json: serde_json::Value = parse_json_lenient(&bytes).ok()?;
    #[cfg(not(feature = "dynamic"))]
    let referenced_metadata_project = referenced_metadata_project(path, &json);
    #[cfg(not(feature = "dynamic"))]
    let opts = json
        .get("compilerOptions")
        .unwrap_or(&serde_json::Value::Null);
    #[cfg(feature = "dynamic")]
    let opts = json.get("compilerOptions")?;
    let mut settings = tsconfig_options(path.parent()?, opts);
    settings.emits_decorator_metadata &=
        path.file_name().is_some_and(|name| name == "tsconfig.json");
    #[cfg(not(feature = "dynamic"))]
    {
        settings.referenced_metadata_project = referenced_metadata_project;
    }
    Some(settings)
}

fn tsconfig_options(directory: &Path, opts: &serde_json::Value) -> TsConfigPaths {
    let dir = directory.to_path_buf();
    let base_url = match opts.get("baseUrl").and_then(|v| v.as_str()) {
        Some(rel) => dir.join(rel),
        None => dir,
    };
    let mut paths_out: Vec<(GlobPattern, Vec<PathBuf>)> = Vec::new();
    if let Some(paths_obj) = opts.get("paths").and_then(|v| v.as_object()) {
        for (key, val) in paths_obj {
            let targets: Vec<PathBuf> = val
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|t| t.as_str())
                .map(PathBuf::from)
                .collect();
            if targets.is_empty() {
                continue;
            }
            let (prefix, has_wildcard) = if let Some(stripped) = key.strip_suffix("/*") {
                (format!("{stripped}/"), true)
            } else if key.ends_with('*') {
                (key.trim_end_matches('*').to_string(), true)
            } else {
                (key.clone(), false)
            };
            paths_out.push((
                GlobPattern {
                    prefix,
                    has_wildcard,
                },
                targets,
            ));
        }
    }
    TsConfigPaths {
        base_url,
        paths: paths_out,
        emits_decorator_metadata: metadata_enabled(opts),
        #[cfg(not(feature = "dynamic"))]
        referenced_metadata_project: None,
    }
}

fn parse_json_lenient(bytes: &[u8]) -> Result<serde_json::Value, serde_json::Error> {
    let text = std::str::from_utf8(bytes).unwrap_or("");
    let stripped = strip_jsonc(text);
    serde_json::from_str(&stripped)
}

/// Strip line/block comments and trailing commas. tsconfig files are JSONC.
///
/// Operates on raw bytes and writes raw bytes through to the output so
/// non-ASCII UTF-8 sequences (multi-byte string contents, paths) survive
/// verbatim. The earlier `out.push(b as char)` form re-encoded each
/// continuation byte as its own char and corrupted multi-byte sequences.
/// Comment / string / trailing-comma scanning only checks ASCII bytes
/// (`/`, `*`, `\\`, `"`, `,`, `]`, `}`, `\n`), and UTF-8 continuation
/// bytes are 0x80..=0xBF which never collide with ASCII, so byte-level
/// scanning stays correct on UTF-8 input.
fn strip_jsonc(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out: Vec<u8> = Vec::with_capacity(input.len());
    let mut i = 0;
    let mut in_string = false;
    let mut escape = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            out.push(b);
            if escape {
                escape = false;
            } else if b == b'\\' {
                escape = true;
            } else if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push(b'"');
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() {
            let next = bytes[i + 1];
            if next == b'/' {
                while i < bytes.len() && bytes[i] != b'\n' {
                    i += 1;
                }
                continue;
            }
            if next == b'*' {
                i += 2;
                while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(bytes.len());
                continue;
            }
        }
        if b == b',' {
            // trailing-comma elide: peek ahead past whitespace for ] or }
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && (bytes[j] == b']' || bytes[j] == b'}') {
                i += 1;
                continue;
            }
        }
        out.push(b);
        i += 1;
    }
    String::from_utf8(out).unwrap_or_default()
}

fn split_package_specifier(spec: &str) -> Option<(String, String)> {
    if spec.starts_with('@') {
        let mut parts = spec.splitn(3, '/');
        let scope = parts.next()?;
        let pkg = parts.next()?;
        let rest = parts.next().unwrap_or("");
        Some((format!("{scope}/{pkg}"), rest.to_string()))
    } else {
        let mut parts = spec.splitn(2, '/');
        let pkg = parts.next()?;
        let rest = parts.next().unwrap_or("");
        Some((pkg.to_string(), rest.to_string()))
    }
}

fn resolve_file_or_index(candidate: &Path) -> Option<PathBuf> {
    if candidate.is_file() {
        return Some(normalize_path(candidate));
    }
    // Node / TS resolution appends each candidate extension to the FULL
    // specifier, regardless of whether the last segment already contains a
    // dot. `Path::set_extension` *replaces* the trailing component after the
    // last `.`, so it is wrong here: it would turn `./user.service` into
    // `./user.ts` and never produce `./user.service.ts` (the dominant
    // Angular/NestJS `.service`/`.component`/`.module`/`.controller`
    // convention). Build the appended filename by hand instead.
    if let Some(name) = candidate.file_name().and_then(|n| n.to_str()) {
        for ext in RESOLVE_EXTENSIONS {
            let appended = candidate.with_file_name(format!("{name}.{ext}"));
            if appended.is_file() {
                return Some(normalize_path(&appended));
            }
        }
    }
    // TypeScript NodeNext / ESM idiom: an `import './x.js'` (or `.mjs` /
    // `.cjs`) frequently refers to `x.ts` / `x.mts` / `x.cts` on disk. When
    // the specifier carries a JS-family extension that did not resolve as a
    // file above, retry with each TS-family extension swapped in.
    if let Some(stem) = candidate.file_stem().and_then(|s| s.to_str()) {
        let has_js_ext = candidate
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| matches!(e, "js" | "jsx" | "mjs" | "cjs"));
        if has_js_ext {
            for ext in ["ts", "tsx", "mts", "cts"] {
                let swapped = candidate.with_file_name(format!("{stem}.{ext}"));
                if swapped.is_file() {
                    return Some(normalize_path(&swapped));
                }
            }
        }
    }
    if candidate.is_dir() {
        for ext in RESOLVE_EXTENSIONS {
            let idx = candidate.join(format!("index.{ext}"));
            if idx.is_file() {
                return Some(normalize_path(&idx));
            }
        }
    }
    None
}

/// Lexically normalize `.` / `..` segments without touching the
/// filesystem. Used so `../bar/baz` resolves to a canonical path that
/// downstream `ends_with` / `starts_with` checks can match against the
/// scan root.
fn normalize_path(p: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in p.components() {
        match comp {
            std::path::Component::ParentDir => {
                out.pop();
            }
            std::path::Component::CurDir => {}
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn canonicalize_or_owned(p: &Path) -> PathBuf {
    p.canonicalize().unwrap_or_else(|_| p.to_path_buf())
}

#[cfg(test)]
mod resolve_file_ext_tests {
    use super::resolve_file_or_index;
    use std::fs;

    /// `import './user.service'` must resolve to `user.service.ts` on disk:
    /// the extension is APPENDED to the full specifier, not replacing the
    /// `.service` suffix (the Angular/NestJS convention).
    #[test]
    fn resolves_dotted_basename_by_appending_extension() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("user.service.ts");
        fs::write(&target, "export const x = 1;").unwrap();

        // The specifier as the importer would join it: no extension appended.
        let candidate = dir.path().join("user.service");
        let resolved = resolve_file_or_index(&candidate)
            .expect("'./user.service' should resolve to user.service.ts");
        assert!(
            resolved.ends_with("user.service.ts"),
            "expected user.service.ts, got {resolved:?}"
        );
    }

    /// TypeScript NodeNext idiom: `import './x.js'` resolves to `x.ts` on disk.
    #[test]
    fn resolves_js_specifier_to_ts_file() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("x.ts");
        fs::write(&target, "export const y = 2;").unwrap();

        let candidate = dir.path().join("x.js");
        let resolved = resolve_file_or_index(&candidate)
            .expect("'./x.js' should resolve to x.ts under NodeNext semantics");
        assert!(
            resolved.ends_with("x.ts"),
            "expected x.ts, got {resolved:?}"
        );
    }

    /// Extensionless specifiers still resolve (no regression).
    #[test]
    fn resolves_extensionless_specifier() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("plain.ts");
        fs::write(&target, "export const z = 3;").unwrap();

        let candidate = dir.path().join("plain");
        let resolved =
            resolve_file_or_index(&candidate).expect("'./plain' should resolve to plain.ts");
        assert!(resolved.ends_with("plain.ts"), "got {resolved:?}");
    }

    /// A non-JS asset import (e.g. `./image.css`) with no matching source on
    /// disk must NOT spuriously resolve to an unrelated file.
    #[test]
    fn does_not_spuriously_resolve_unrelated_asset() {
        let dir = tempfile::tempdir().unwrap();
        // A same-stem .ts exists, but a `.css` import is not a JS-family
        // extension, so the NodeNext swap must not fire.
        fs::write(dir.path().join("image.ts"), "x").unwrap();

        let candidate = dir.path().join("image.css");
        assert!(
            resolve_file_or_index(&candidate).is_none(),
            "a .css specifier must not resolve to image.ts"
        );
    }
}
