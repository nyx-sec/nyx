//! Single-file rule execution and fused pass orchestration.

use super::diagnostics::parse_timeout_diag;
use super::parsed_file::ParsedFile;
use super::preparation::Preparation;
use super::source::{ParsedSource, take_last_parse_timeout_ms};
use super::suppression::TaintSuppressionCtx;
use crate::auth_analysis;
use crate::commands::scan::Diag;
use crate::errors::NyxResult;
use crate::summary::ssa_summary::SsaFuncSummary;
use crate::summary::{FuncSummary, GlobalSummaries};
use crate::utils::Config;
use crate::utils::config::AnalysisMode;
use crate::utils::ext::lowercase_ext;
use std::collections::HashMap;
use std::path::Path;

/// Test-only: when the `NYX_TEST_FORCE_PANIC_PATH` env var is set, any file
/// path containing that substring triggers a deterministic panic here.  Used
/// by `tests/panic_recovery_tests.rs` to exercise per-file panic behaviour in
/// the scan pipeline.  The env var is re-read each call so successive tests
/// in the same process can toggle injection; `std::env::var` is an in-memory
/// lookup on supported platforms so the overhead is negligible.
fn maybe_inject_test_panic(path: &Path) {
    if let Ok(marker) = std::env::var("NYX_TEST_FORCE_PANIC_PATH")
        && !marker.is_empty()
        && path.to_string_lossy().contains(marker.as_str())
    {
        panic!(
            "NYX_TEST_FORCE_PANIC_PATH injection: {} matches {:?}",
            path.display(),
            marker
        );
    }
}

/// Parse a file and return its `AuthorizationModel` for debug inspection.
///
/// Runs only the auth-extraction pipeline, no taint, no CFG construction.
/// Returns `None` for binary files or unsupported languages.  Used by the
/// `/api/debug/auth` route to surface the structured authorization model
/// (routes, units, sensitive operations, auth checks) in the debug UI.
pub fn extract_auth_model_for_debug(
    path: &Path,
    cfg: &Config,
) -> NyxResult<Option<auth_analysis::model::AuthorizationModel>> {
    let bytes = std::fs::read(path)?;
    let Some(source) = ParsedSource::try_new(&bytes, path, None)? else {
        return Ok(None);
    };
    let rules = auth_analysis::config::build_auth_rules(cfg, source.lang_slug);
    if !rules.enabled {
        return Ok(Some(auth_analysis::model::AuthorizationModel::default()));
    }
    let model = auth_analysis::extract::extract_authorization_model(
        source.lang_slug,
        cfg.framework_ctx.as_ref(),
        &source.tree,
        source.bytes,
        source.path,
        &rules,
        None,
    );
    Ok(Some(model))
}

/// Run all enabled analyses on pre-read bytes and return diagnostics.
///
/// This is the core **pass 2** implementation. Callers that already hold the
/// file contents should use this variant to avoid a redundant `fs::read`.
pub fn run_rules_on_bytes(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&GlobalSummaries>,
    scan_root: Option<&Path>,
) -> NyxResult<Vec<Diag>> {
    let _span = tracing::debug_span!("run_rules", file = %path.display()).entered();
    maybe_inject_test_panic(path);

    let Some(source) = ParsedSource::try_new(bytes, path, scan_root)? else {
        // Not a recognized tree-sitter language, try text-based patterns,
        // but first surface a parse-timeout synthetic diag if that's what
        // caused try_new to return None.
        let mut out = scan_text_based_patterns(bytes, path, cfg);
        if let Some(timeout_ms) = take_last_parse_timeout_ms() {
            out.push(parse_timeout_diag(path, timeout_ms));
        }
        return Ok(out);
    };

    let mut out = Vec::new();

    // CFG construction + taint + cfg_analysis only needed for CFG-capable modes.
    let needs_cfg = matches!(
        cfg.scanner.mode,
        AnalysisMode::Full | AnalysisMode::Cfg | AnalysisMode::Taint
    );

    if needs_cfg {
        let parsed = ParsedFile::from_source(source, cfg);
        out = run_parsed_cfg_rules(&parsed, cfg, global_summaries, scan_root);
    } else {
        // AST-only: no CFG construction (fast path preserved)
        out.extend(source.run_ast_queries(cfg, global_summaries, scan_root));
        let parsed = ParsedFile::from_source(source, cfg);
        out.extend(parsed.run_auth_analyses(cfg, global_summaries, scan_root));
        parsed.source.finalize_diags(&mut out, cfg);
    }

    Ok(out)
}

fn run_parsed_cfg_rules(
    parsed: &ParsedFile<'_>,
    cfg: &Config,
    global_summaries: Option<&GlobalSummaries>,
    scan_root: Option<&Path>,
) -> Vec<Diag> {
    let mut out = parsed.run_cfg_analyses(cfg, global_summaries, scan_root);
    if cfg.scanner.mode == AnalysisMode::Full {
        // Layer B: suppress AST findings where taint confirmed safety.
        let suppression = TaintSuppressionCtx::build(parsed, &out);
        let ast_findings = parsed
            .source
            .run_ast_queries(cfg, global_summaries, scan_root);
        out.extend(
            ast_findings
                .into_iter()
                .filter(|d| suppression.keeps(parsed, d)),
        );
        out.extend(parsed.run_auth_analyses(cfg, global_summaries, scan_root));
    }
    parsed.source.finalize_diags(&mut out, cfg);
    out
}

/// Convenience wrapper that reads the file then delegates to
/// [`run_rules_on_bytes`].
pub fn run_rules_on_file(
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&GlobalSummaries>,
    scan_root: Option<&Path>,
) -> NyxResult<Vec<Diag>> {
    let bytes = std::fs::read(path)?;
    run_rules_on_bytes(&bytes, path, cfg, global_summaries, scan_root)
}

pub(crate) fn run_pass2_rules_on_file(
    path: &Path,
    cfg: &Config,
    global_summaries: &GlobalSummaries,
    scan_root: Option<&Path>,
    preparation: Preparation<'_>,
) -> NyxResult<Vec<Diag>> {
    let bytes = std::fs::read(path)?;
    if let Some(parsed) = preparation.load(&bytes, path, scan_root) {
        let _span = tracing::debug_span!("run_rules", file = %path.display()).entered();
        maybe_inject_test_panic(path);
        return Ok(run_parsed_cfg_rules(
            &parsed,
            cfg,
            Some(global_summaries),
            scan_root,
        ));
    }
    run_rules_on_bytes(&bytes, path, cfg, Some(global_summaries), scan_root)
}

//  Fused single-pass: extract summaries + run full analysis in one parse/CFG

/// Result of a fused analysis pass: both function summaries and diagnostics.
pub struct FusedResult {
    pub summaries: Vec<FuncSummary>,
    pub diags: Vec<Diag>,
    /// SSA-derived per-parameter summaries keyed by canonical
    /// [`crate::symbol::FuncKey`].  Keys preserve `(lang, namespace,
    /// container, name, arity, disambig, kind)` so two same-name definitions
    /// in the same file never collide.
    pub ssa_summaries: Vec<(crate::symbol::FuncKey, SsaFuncSummary)>,
    pub cfg_nodes: usize,
    /// Eligible callee bodies for cross-file symex, keyed by
    /// canonical [`crate::symbol::FuncKey`] (same identity model as
    /// `ssa_summaries`).
    pub ssa_bodies: Vec<(
        crate::symbol::FuncKey,
        crate::taint::ssa_transfer::CalleeSsaBody,
    )>,
    /// Per-function auth-check summaries for cross-file helper
    /// lifting.  One entry per analysis unit whose body proves at
    /// least one positional parameter under an ownership / membership
    /// / admin / authorization check; empty for files with no such
    /// helpers.
    pub auth_summaries: Vec<(
        crate::symbol::FuncKey,
        auth_analysis::model::AuthCheckSummary,
    )>,
    /// Per-Python-file router-level dep declarations + `include_router`
    /// edges for cross-file FastAPI router-dep propagation.  `None` for
    /// non-Python files; `Some((module_id, facts))` for Python files
    /// where `module_id` is the file's
    /// [`auth_analysis::router_facts::module_id_for_storage`] key.
    /// Pass 1 collects these into
    /// `GlobalSummaries.router_facts_by_module`; pass 2 resolves them
    /// per-file via `GlobalSummaries::resolve_cross_file_router_deps`.
    pub router_facts: Option<(String, auth_analysis::router_facts::PerFileRouterFacts)>,
    /// Per-file Phase-09 cross-package import map.  `None` when the
    /// file's resolver produced no resolved bindings; otherwise
    /// `Some((namespace, map))` where `namespace` is the file's
    /// scan-root-relative path (matching `FuncKey::namespace`) and
    /// `map` maps each local import binding name (e.g. `escapeHtml`)
    /// to the canonical `FuncKey` of the imported function in its
    /// own package.  Pass 1 collects these into
    /// `GlobalSummaries.cross_package_imports_by_namespace`; pass 2's
    /// `inline_analyse_callee` consults the index when an inlined
    /// callee body's own `cross_package_imports` Arc is empty (the
    /// indexed-mode case where bodies round-trip through SQLite and
    /// the Arc field is `#[serde(skip)]`).
    pub cross_package_imports: Option<(
        String,
        std::sync::Arc<HashMap<String, crate::symbol::FuncKey>>,
    )>,
    /// Pass-1 cross-file caller-scope edges harvested from this file's
    /// authorization model: one entry per (caller-unit, distinct
    /// callee-leaf) recording whether the caller is an authorized route
    /// handler.  Pass 1 folds these into
    /// `GlobalSummaries.caller_scope_by_callee`; pass 2's
    /// `apply_cross_file_caller_scope` lifts route-level auth onto private
    /// helpers whose every caller is authorized.  Empty for non-Full mode,
    /// files with auth disabled, or files with no call sites.
    pub caller_scope_facts: Vec<auth_analysis::caller_scope::CallerScopeEdge>,
}

/// Parse the file once, build the CFG once, and produce both function
/// summaries (for cross-file resolution) and full diagnostics (AST analyses +
/// taint + CFG structural analyses).
///
/// When `global_summaries` is `None`, the taint engine runs with local
/// context only (equivalent to pass 1 + partial pass 2).  A second call
/// to `run_taint_only` can refine findings with the full cross-file view
/// without re-parsing or re-building the CFG.
pub fn analyse_file_fused(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&GlobalSummaries>,
    scan_root: Option<&Path>,
) -> NyxResult<FusedResult> {
    analyse_file_fused_with_preparation(
        bytes,
        path,
        cfg,
        global_summaries,
        scan_root,
        Preparation::Fresh,
    )
}

pub(crate) fn analyse_file_fused_with_preparation(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&GlobalSummaries>,
    scan_root: Option<&Path>,
    preparation: Preparation<'_>,
) -> NyxResult<FusedResult> {
    analyse_file_fused_impl(
        bytes,
        path,
        cfg,
        global_summaries,
        scan_root,
        FusedPass::Report(preparation),
    )
}

#[cfg(not(feature = "dynamic"))]
type UnindexedBodyExports = Vec<(crate::symbol::FuncKey, crate::taint::UnindexedCalleeBody)>;

enum FusedPass<'a> {
    Report(Preparation<'a>),
    Summarize {
        preparation: Preparation<'a>,
        #[cfg(not(feature = "dynamic"))]
        deferred_bodies: &'a mut UnindexedBodyExports,
    },
    #[cfg(not(feature = "dynamic"))]
    Recursive(Preparation<'a>),
}

#[cfg(not(feature = "dynamic"))]
/// Recursive refinement consumes diagnostics and summaries but never exports
/// the local callee bodies.
pub(crate) fn analyse_file_fused_for_recursive_batch(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: &GlobalSummaries,
    scan_root: Option<&Path>,
    preparation: Preparation<'_>,
) -> NyxResult<FusedResult> {
    analyse_file_fused_impl(
        bytes,
        path,
        cfg,
        Some(global_summaries),
        scan_root,
        FusedPass::Recursive(preparation),
    )
}

#[cfg(feature = "dynamic")]
pub(crate) fn analyse_file_fused_unindexed_pass1(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    scan_root: &Path,
    preparation: Preparation<'_>,
) -> NyxResult<FusedResult> {
    analyse_file_fused_impl(
        bytes,
        path,
        cfg,
        None,
        Some(scan_root),
        FusedPass::Summarize { preparation },
    )
}

#[cfg(not(feature = "dynamic"))]
/// Only the in-memory pass-1 driver can receive deferred body snapshots.
pub(crate) fn analyse_file_fused_unindexed_pass1(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    scan_root: &Path,
    preparation: Preparation<'_>,
) -> NyxResult<(FusedResult, UnindexedBodyExports)> {
    let mut exports = Vec::new();
    let result = analyse_file_fused_impl(
        bytes,
        path,
        cfg,
        None,
        Some(scan_root),
        FusedPass::Summarize {
            preparation,
            deferred_bodies: &mut exports,
        },
    )?;
    Ok((result, exports))
}

fn analyse_file_fused_impl(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&GlobalSummaries>,
    scan_root: Option<&Path>,
    pass: FusedPass<'_>,
) -> NyxResult<FusedResult> {
    let (preparation, report_findings) = match &pass {
        FusedPass::Report(preparation) => (*preparation, true),
        FusedPass::Summarize { preparation, .. } => (*preparation, false),
        #[cfg(not(feature = "dynamic"))]
        FusedPass::Recursive(preparation) => (*preparation, true),
    };
    let _span = tracing::debug_span!("analyse_fused", file = %path.display()).entered();
    maybe_inject_test_panic(path);

    let Some(parsed) = ParsedFile::try_prepare(bytes, path, cfg, scan_root, preparation)? else {
        // Not a recognized tree-sitter language, try text-based patterns,
        // and surface a parse-timeout synthetic diag if that's what caused
        // try_new to return None.
        let parse_timeout = take_last_parse_timeout_ms();
        let mut diags = Vec::new();
        if report_findings {
            diags = scan_text_based_patterns(bytes, path, cfg);
            if let Some(timeout_ms) = parse_timeout {
                diags.push(parse_timeout_diag(path, timeout_ms));
            }
        }
        return Ok(FusedResult {
            summaries: vec![],
            diags,
            ssa_summaries: vec![],
            cfg_nodes: 0,
            ssa_bodies: vec![],
            auth_summaries: vec![],
            router_facts: None,
            cross_package_imports: None,
            caller_scope_facts: vec![],
        });
    };

    let cfg_nodes = parsed.cfg_graph().node_count();
    let summaries = parsed.export_summaries_with_root(scan_root);

    let mut out = Vec::new();

    let needs_cfg = matches!(
        cfg.scanner.mode,
        AnalysisMode::Full | AnalysisMode::Cfg | AnalysisMode::Taint
    );

    let (ssa_summaries, ssa_bodies) = if needs_cfg {
        // Lower SSA exactly once and feed both the taint engine and the
        // SSA-artifact extractor.  Pre-fix, both consumers re-lowered the
        // same `FileCfg` independently, `lower_all_functions_from_bodies`
        // accounted for ~20% of `analyse_file_fused` wall-clock on the
        // bench corpus.
        //
        // Reset the path-safe-suppressed span set BEFORE lowering: the
        // per-parameter probes inside the lowering phase publish spans
        // (`record_path_safe_suppressed_span`), and the state-analysis
        // pass downstream relies on those spans surviving until
        // `take_path_safe_suppressed_spans` drains the set inside
        // `run_cfg_analyses_with_lowered`.  The all-validated span set
        // (cap-agnostic, AST-pattern suppression evidence) follows the
        // same lifecycle and is drained inside `TaintSuppressionCtx`.
        crate::taint::ssa_transfer::reset_path_safe_suppressed_spans();
        crate::taint::ssa_transfer::reset_all_validated_spans();
        let (lowered_summaries, lowered_bodies) =
            parsed.lower_ssa_for_fused(global_summaries, scan_root, cfg.module_graph.as_deref());
        if report_findings {
            out.extend(parsed.run_cfg_analyses_with_lowered(
                cfg,
                global_summaries,
                scan_root,
                &lowered_summaries,
                &lowered_bodies,
            ));
        } else {
            // SSA summary probes can record diagnostic evidence even when we
            // skip the consumers. Do not carry those spans into another file.
            crate::taint::ssa_transfer::reset_path_safe_suppressed_spans();
            crate::taint::ssa_transfer::reset_all_validated_spans();
        }
        let eligible_bodies = match pass {
            #[cfg(not(feature = "dynamic"))]
            FusedPass::Summarize {
                deferred_bodies, ..
            } => {
                *deferred_bodies =
                    crate::taint::unindexed_pass1_bodies(&parsed.file_cfg, lowered_bodies);
                Vec::new()
            }
            #[cfg(not(feature = "dynamic"))]
            FusedPass::Recursive(_) => Vec::new(),
            _ => crate::taint::build_eligible_bodies(&parsed.file_cfg, lowered_bodies),
        };
        let summaries_vec: Vec<_> = lowered_summaries.into_iter().collect();
        (summaries_vec, eligible_bodies)
    } else {
        (vec![], vec![])
    };

    let mut auth_summaries: Vec<(
        crate::symbol::FuncKey,
        auth_analysis::model::AuthCheckSummary,
    )> = Vec::new();
    let mut caller_scope_facts: Vec<auth_analysis::caller_scope::CallerScopeEdge> = Vec::new();

    // Per-file router-dep facts for cross-file FastAPI propagation.
    // Extracted unconditionally for Python files so pass 1 can persist
    // them into `GlobalSummaries.router_facts_by_module` even on Cfg /
    // Taint modes (the auth analysis itself runs only under Full, but
    // the index has to be populated by the time pass 2 launches).
    let router_facts_for_this_file = parsed.router_facts();

    if cfg.scanner.mode == AnalysisMode::Full || cfg.scanner.mode == AnalysisMode::Ast {
        if report_findings {
            let ast_findings = parsed
                .source
                .run_ast_queries(cfg, global_summaries, scan_root);
            // Layer B only applies when taint had the opportunity to evaluate
            if needs_cfg && cfg.scanner.mode == AnalysisMode::Full {
                let suppression = TaintSuppressionCtx::build(&parsed, &out);
                out.extend(
                    ast_findings
                        .into_iter()
                        .filter(|d| suppression.keeps(&parsed, d)),
                );
            } else {
                out.extend(ast_findings);
            }
        }
        // Build the AuthorizationModel exactly once per file when Full
        // mode needs both diagnostics AND per-file summaries; pre-fix
        // the diag path and the summary path each ran their own
        // `extract::extract_authorization_model`, duplicating
        // `collect_top_level_units` + every framework extractor's AST
        // walk.  See `auth_analysis::run_auth_analysis_with_model` for
        // measured savings.
        let auth_rules = auth_analysis::config::build_auth_rules(cfg, parsed.source.lang_slug);
        if auth_rules.enabled {
            // Resolve cross-file router-deps for the current file (Python only).
            // The resolved map lives on `AuthorizationModel.cross_file_router_deps`
            // BEFORE `FlaskExtractor::extract` runs, so the in-extractor merge
            // sees both inline router-deps and the cross-file lift in one pass.
            let cross_file_router_deps = if parsed.source.lang_slug == "python"
                && let Some(gs) = global_summaries
                && let Some(child_module_id) =
                    auth_analysis::router_facts::module_id_for_path(parsed.source.path)
            {
                let resolved = gs.resolve_cross_file_router_deps(&child_module_id);
                if resolved.is_empty() {
                    None
                } else {
                    Some(resolved)
                }
            } else {
                None
            };
            let auth_model = auth_analysis::extract::extract_authorization_model(
                parsed.source.lang_slug,
                cfg.framework_ctx.as_ref(),
                &parsed.source.tree,
                parsed.source.bytes,
                parsed.source.path,
                &auth_rules,
                cross_file_router_deps.as_ref(),
            );
            // Extract summaries from the **base** model (pre var-types,
            // pre-helper-lifting) so the persisted per-file summary
            // carries only the helper's own intrinsic auth checks,
            // matching the legacy `extract_auth_summaries_by_key` path
            // bit-for-bit.
            if cfg.scanner.mode == AnalysisMode::Full {
                auth_summaries = auth_analysis::extract_auth_summaries_from_model(
                    &auth_model,
                    parsed.source.lang_slug,
                    parsed.source.path,
                    scan_root,
                );
                // Harvest cross-file caller-scope edges from the same base
                // model so pass 1 can record, per callee leaf, whether
                // every caller across the index is an authorized route
                // handler.  Pass 2 lifts route-level auth onto private
                // helpers reached only from authorized routes in other
                // files.  See `auth_analysis::caller_scope`.
                caller_scope_facts = auth_analysis::harvest_caller_scope_facts(
                    &auth_model,
                    parsed.source.lang_slug,
                    &parsed.source.tree,
                    parsed.source.bytes,
                );
            }
            if report_findings && parsed.source.reports_auth_findings(cfg) {
                let var_types = parsed.collect_file_var_types();
                out.extend(auth_analysis::run_auth_analysis_with_model(
                    auth_model,
                    &parsed.source.tree,
                    parsed.source.lang_slug,
                    parsed.source.path,
                    &auth_rules,
                    var_types.as_ref(),
                    global_summaries,
                    scan_root,
                ));
            }
        }
    }
    if report_findings {
        parsed.source.finalize_diags(&mut out, cfg);
    }

    let cross_package_imports_for_this_file =
        parsed.cross_package_imports(scan_root, cfg.module_graph.as_deref());

    preparation.record(&parsed);
    Ok(FusedResult {
        summaries,
        diags: out,
        ssa_summaries,
        cfg_nodes,
        ssa_bodies,
        auth_summaries,
        router_facts: router_facts_for_this_file,
        cross_package_imports: cross_package_imports_for_this_file,
        caller_scope_facts,
    })
}

/// Run text-based pattern scanners on files whose extension is not supported
/// by tree-sitter.  Currently handles `.ejs` templates.
fn scan_text_based_patterns(bytes: &[u8], path: &Path, cfg: &Config) -> Vec<Diag> {
    let ext = lowercase_ext(path);
    match ext {
        Some("ejs") => {
            let mut diags = crate::patterns::ejs::scan_ejs_file(path, bytes);
            // Respect severity filter
            diags.retain(|d| d.severity <= cfg.scanner.min_severity);
            diags
        }
        _ => vec![],
    }
}

#[cfg(test)]
mod tests;
