//! First-pass summary extraction from files and pre-read bytes.

use super::parsed_file::ParsedFile;
use super::source::ParsedSource;
use crate::auth_analysis;
use crate::cfg::FileCfg;
use crate::errors::NyxResult;
use crate::summary::FuncSummary;
use crate::summary::ssa_summary::SsaFuncSummary;
use crate::symbol::Lang;
use crate::utils::Config;
use std::collections::HashMap;
use std::path::Path;

/// Extract function summaries from pre-read bytes.
///
/// This is the core **pass 1** implementation. Callers that already hold the
/// file contents should use this variant to avoid a redundant `fs::read`.
pub fn extract_summaries_from_bytes(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
) -> NyxResult<Vec<FuncSummary>> {
    extract_summaries_from_bytes_with_root(bytes, path, cfg, None)
}

/// Like [`extract_summaries_from_bytes`] but forwards `scan_root` so Rust
/// summaries carry their crate-relative module path.
pub fn extract_summaries_from_bytes_with_root(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    scan_root: Option<&Path>,
) -> NyxResult<Vec<FuncSummary>> {
    let _span = tracing::debug_span!("extract_summaries", file = %path.display()).entered();
    let Some(source) = ParsedSource::try_new(bytes, path, scan_root)? else {
        return Ok(vec![]);
    };
    let parsed = ParsedFile::from_source(source, cfg);
    Ok(parsed.export_summaries_with_root(scan_root))
}

/// Convenience wrapper that reads the file then delegates to
/// [`extract_summaries_from_bytes`].
#[allow(dead_code)] // used by benchmarks and lib consumers
pub fn extract_summaries_from_file(path: &Path, cfg: &Config) -> NyxResult<Vec<FuncSummary>> {
    let bytes = std::fs::read(path)?;
    extract_summaries_from_bytes(&bytes, path, cfg)
}

/// Build a CFG from a file and return the graph, entry node, function summaries,
/// and language.
///
/// Returns `None` for binary files or unsupported languages.
/// Intended for benchmarks and isolated testing of state analysis.
pub fn build_cfg_for_file(path: &Path, cfg: &Config) -> NyxResult<Option<(FileCfg, Lang)>> {
    let bytes = std::fs::read(path)?;
    let Some(source) = ParsedSource::try_new(&bytes, path, None)? else {
        return Ok(None);
    };
    let lang = Lang::from_slug(source.lang_slug).unwrap_or(Lang::C);
    let (file_cfg, _, _) = ParsedFile::build_file_cfg(&source, cfg);
    Ok(Some((file_cfg, lang)))
}

/// Coarse and SSA summaries, bodies, imports and authorization facts for one file.
pub type ExtractedFileSummaries = (
    Vec<FuncSummary>,
    Vec<(crate::symbol::FuncKey, SsaFuncSummary)>,
    Vec<(
        crate::symbol::FuncKey,
        crate::taint::ssa_transfer::CalleeSsaBody,
    )>,
    Vec<(
        crate::symbol::FuncKey,
        auth_analysis::model::AuthCheckSummary,
    )>,
    Option<(
        String,
        std::sync::Arc<HashMap<String, crate::symbol::FuncKey>>,
    )>,
    Vec<auth_analysis::caller_scope::CallerScopeEdge>,
    Option<(String, auth_analysis::router_facts::PerFileRouterFacts)>,
);

/// Extract function summaries and related facts from one parse of the supplied bytes.
pub fn extract_all_summaries_from_bytes(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    scan_root: Option<&Path>,
) -> NyxResult<ExtractedFileSummaries> {
    extract_summaries_with_cfg_node_count(bytes, path, cfg, scan_root)
        .map(|(summaries, _)| summaries)
}

/// Also report how many CFG nodes this pass built for the index.
pub(crate) fn extract_summaries_with_cfg_node_count(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    scan_root: Option<&Path>,
) -> NyxResult<(ExtractedFileSummaries, usize)> {
    let _span = tracing::debug_span!("extract_all_summaries", file = %path.display()).entered();
    let Some(source) = ParsedSource::try_new(bytes, path, scan_root)? else {
        return Ok((Default::default(), 0));
    };
    let lang_slug = source.lang_slug;
    let parsed = ParsedFile::from_source(source, cfg);
    let func_summaries = parsed.export_summaries_with_root(scan_root);
    let (ssa_summaries, ssa_bodies) =
        parsed.extract_ssa_artifacts(None, scan_root, cfg.module_graph.as_deref());
    // Both auth fact sets come from ONE authorization model: the indexed
    // path has to persist the caller-scope edges and router facts that the
    // fused path folds in memory, or `--index auto` silently loses the
    // cross-file auth analysis (see `auth_analysis::persist`).
    let (auth_summaries, caller_scope_facts) = auth_analysis::extract_auth_facts_by_key(
        &parsed.source.tree,
        parsed.source.bytes,
        lang_slug,
        parsed.source.path,
        cfg,
        scan_root,
    );
    // Router facts are extracted unconditionally for Python, matching the
    // fused path: the auth analysis runs only under Full, but the index has
    // to be populated by the time pass 2 launches.
    let router_facts = parsed.router_facts();
    let cross_package_imports =
        parsed.cross_package_imports(scan_root, cfg.module_graph.as_deref());
    let summaries = (
        func_summaries,
        ssa_summaries,
        ssa_bodies,
        auth_summaries,
        cross_package_imports,
        caller_scope_facts,
        router_facts,
    );
    Ok((summaries, parsed.cfg_graph().node_count()))
}
