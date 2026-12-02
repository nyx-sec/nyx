//! Scan-pipeline orchestration: the two-pass + topo-batch driver behind
//! `nyx scan`.
//!
//! Coordinates summary extraction (pass 1), SCC-ordered taint analysis with a
//! bounded fixpoint (pass 2, `run_topo_batches`), the indexed parallel scan path
//! (`scan_with_index_parallel_observer`), suppression application, and per-file
//! panic isolation (`recover_or_propagate`).

#![allow(clippy::type_complexity)]

use crate::ast::preparation::{Capture, Preparation, PreparedFiles};
pub(crate) use crate::ast::{
    analyse_file_fused, extract_summaries_with_cfg_node_count, run_rules_on_bytes,
    run_rules_on_file,
};
use crate::ast::{analyse_file_fused_with_preparation, run_pass2_rules_on_file};
use crate::callgraph::{CallGraph, FileBatch};
use crate::cli::{IndexMode, OutputFormat};
use crate::commands::incremental::{
    self, GsOp, Pass2Cache, UnitKind, UnitOutputs, UnitOutputsView,
};
use crate::database::index::{IndexWriteQueue, Indexer, IssueRow};
use crate::errors::NyxResult;
use crate::patterns::{FindingCategory, Severity, SeverityFilter};
use crate::server::progress::{ScanMetrics, ScanProgress, ScanStage};
use crate::server::scan_log::ScanLogCollector;
use crate::summary::{self, GlobalSummaries};
use crate::utils::config::Config;
use crate::utils::project::get_project_info;
use crate::walk::spawn_file_walker;
use console::{Style, style};
use dashmap::DashMap;
use indicatif::{ProgressBar, ProgressStyle};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

fn make_progress_bar(len: u64, msg: &str, show: bool) -> ProgressBar {
    if !show {
        return ProgressBar::hidden();
    }
    let pb = ProgressBar::new(len);
    pb.set_style(
        ProgressStyle::with_template(
            "{spinner:.cyan} {msg} [{bar:24.cyan/blue}] {pos}/{len} files ({eta})",
        )
        .unwrap()
        .progress_chars("##-"),
    );
    pb.set_message(msg.to_string());
    pb
}

fn record_persist_error(errors: &Arc<Mutex<Vec<String>>>, message: String) {
    // Recover from a poisoned mutex rather than panicking: a panic in another
    // rayon worker must not brick the whole scan's error-reporting channel.
    let mut guard = errors.lock().unwrap_or_else(|p| p.into_inner());
    guard.push(message);
}

/// Run per-file analysis, optionally catching panics so the scan can
/// continue past a poisoned input.
///
/// When `enabled` is true, a panic inside `f` is caught, logged, and
/// converted into a `NyxError::Msg`; callers that already match on
/// `Err(_)` will gracefully skip the file.  When `enabled` is false,
/// the panic propagates unchanged, preserving the default behaviour
/// for users who want to catch engine bugs loudly.
///
/// `AssertUnwindSafe` is load-bearing: closures over `&Config` /
/// `&GlobalSummaries` are not automatically unwind-safe, and the
/// protection only needs to hold per-file (any unwind-poisoned local
/// state is discarded when the closure returns).
fn recover_or_propagate<T>(
    enabled: bool,
    path: &Path,
    logs: Option<&Arc<ScanLogCollector>>,
    f: impl FnOnce() -> NyxResult<T>,
) -> NyxResult<T> {
    if !enabled {
        return f();
    }
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)) {
        Ok(r) => r,
        Err(panic) => {
            let msg = panic
                .downcast_ref::<&str>()
                .copied()
                .map(str::to_owned)
                .or_else(|| panic.downcast_ref::<String>().cloned())
                .unwrap_or_else(|| "<non-string panic>".to_string());
            tracing::warn!(
                path = %path.display(),
                panic = %msg,
                "analysis panicked; continuing"
            );
            if let Some(l) = logs {
                l.warn(
                    format!("Analysis panicked: {msg}"),
                    Some(path.display().to_string()),
                    Some(msg.clone()),
                );
            }
            Err(crate::errors::NyxError::Msg(format!(
                "analysis panicked: {msg}"
            )))
        }
    }
}

fn fail_if_persist_errors(stage: &str, errors: Arc<Mutex<Vec<String>>>) -> NyxResult<()> {
    let errors = errors.lock().unwrap_or_else(|p| p.into_inner());
    if errors.is_empty() {
        return Ok(());
    }

    let mut details = errors.iter().take(3).cloned().collect::<Vec<_>>();
    if errors.len() > 3 {
        details.push(format!("... and {} more", errors.len() - 3));
    }

    Err(crate::errors::NyxError::Msg(format!(
        "{stage} failed to persist scan state: {}",
        details.join("; ")
    )))
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Diag {
    /// Project-relative path of the file containing the finding.
    pub path: String,
    /// 1-based line number of the sink location.
    pub line: usize,
    /// 0-based column offset of the sink location.
    pub col: usize,
    /// Finding severity (Critical / High / Medium / Low / Info).
    pub severity: Severity,
    /// Rule identifier, e.g. `taint-unsanitised-flow`, `cfg-auth-gap`,
    /// `rs.auth.missing_ownership_check`. Taint findings append a
    /// source-location suffix (`"taint-unsanitised-flow (source 12:3)"`)
    /// so sibling paths with the same sink have distinct IDs for
    /// deduplication; [`crate::evidence::Evidence::sink_caps`] disambiguates
    /// findings at the same `(path, line, col)` that reach different sinks.
    pub id: String,
    /// High-level finding category (Security, Reliability, Quality).
    pub category: FindingCategory,
    /// Whether the finding is guarded by a path validation predicate.
    /// Only set for taint findings; `false` for AST/CFG structural findings.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub path_validated: bool,
    /// The kind of validation guard protecting this path, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guard_kind: Option<String>,
    /// Optional human-readable message with additional context (e.g. state analysis details).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Structured evidence labels (e.g. Source, Sink) for console display.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub labels: Vec<(String, String)>,
    /// Confidence level (Low / Medium / High).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<crate::evidence::Confidence>,
    /// Structured evidence (source/sink spans, state transitions, notes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<crate::evidence::Evidence>,
    /// Attack-surface ranking score (higher = more exploitable / important).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank_score: Option<f64>,
    /// Breakdown of how the ranking score was computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rank_reason: Option<Vec<(String, String)>>,
    /// Worst-case attack-surface exposure: the externally-reachable
    /// route that can drive this finding, when the surface map's
    /// entry-points reach the finding's file (directly or via the call
    /// graph).  `None` when the project has no detected entry-points
    /// or no route reaches the file.  Populated by
    /// [`crate::surface::exposure::annotate_exposure`] before ranking.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exposure: Option<crate::surface::exposure::Exposure>,
    /// Whether this finding was suppressed by an inline `nyx:ignore` directive.
    #[serde(default, skip_serializing_if = "is_false")]
    pub suppressed: bool,
    /// Metadata about the suppression directive, if suppressed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suppression: Option<crate::suppress::SuppressionMeta>,
    /// Triage state applied from `.nyx/triage.json`.
    ///
    /// `open` is the default and is omitted from serialized output. Terminal
    /// states (`false_positive`, `accepted_risk`, `suppressed`, `fixed`) are
    /// hidden from CLI output and `--fail-on` by default, mirroring the web
    /// UI's triage attention queue.
    #[serde(
        default = "default_triage_state",
        skip_serializing_if = "is_default_triage_state"
    )]
    pub triage_state: String,
    /// Optional note carried with a triage decision.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub triage_note: String,
    /// Rollup data when multiple occurrences are grouped into one finding.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rollup: Option<RollupData>,
    /// Stable identifier for this finding.  Populated for taint findings
    /// so that sibling alternative paths can reference this finding by
    /// ID (see [`Self::alternative_finding_ids`]).  Empty string for
    /// non-taint findings (CFG structural, state-machine, etc.).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub finding_id: String,
    /// Stable IDs of sibling findings that share `(body, sink, source)`
    /// but represent distinct flows (different validation status or
    /// different intermediate variables).  Empty when the finding has
    /// no alternative paths.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alternative_finding_ids: Vec<String>,
    /// Blake3 hash of `(rule_id, path, line, col, sink_caps)` truncated to
    /// 64 bits.  Stable across scans for the same sink location and rule.
    /// Always present (no feature gate); enables M6.5 baseline diffing.
    /// Zero until the post-pass in `scan::handle` computes it.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub stable_hash: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

pub fn default_triage_state() -> String {
    "open".to_string()
}

pub fn is_default_triage_state(state: &str) -> bool {
    state == "open"
}

pub fn is_terminal_triage_state(state: &str) -> bool {
    matches!(
        state,
        "false_positive" | "accepted_risk" | "suppressed" | "fixed"
    )
}

pub fn is_inactive_for_cli(diag: &Diag) -> bool {
    diag.suppressed || is_terminal_triage_state(&diag.triage_state)
}

#[cfg(test)]
impl Default for Diag {
    fn default() -> Self {
        Self {
            path: String::new(),
            line: 0,
            col: 0,
            severity: crate::patterns::Severity::Low,
            id: String::new(),
            category: crate::patterns::FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: default_triage_state(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: vec![],
            stable_hash: 0,
        }
    }
}

/// Blake3 of `(rule_id, path, line, col, sink_caps)`, truncated to 64 bits.
pub fn compute_stable_hash(diag: &Diag) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(diag.id.as_bytes());
    h.update(b"\0");
    h.update(diag.path.as_bytes());
    h.update(b"\0");
    h.update(&(diag.line as u64).to_le_bytes());
    h.update(&(diag.col as u64).to_le_bytes());
    let sink_caps = diag.evidence.as_ref().map_or(0u32, |e| e.sink_caps);
    h.update(&sink_caps.to_le_bytes());
    let out = h.finalize();
    let bytes = out.as_bytes();
    u64::from_le_bytes(bytes[..8].try_into().unwrap())
}

/// Aggregate status counts for dynamic verification verdicts attached to
/// findings.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct DynamicVerificationSummary {
    pub total: usize,
    pub confirmed: usize,
    pub partially_confirmed: usize,
    pub not_confirmed: usize,
    pub inconclusive: usize,
    pub unsupported: usize,
}

impl DynamicVerificationSummary {
    pub fn from_diags(diags: &[Diag]) -> Self {
        let mut summary = Self::default();
        for diag in diags {
            let Some(verdict) = diag
                .evidence
                .as_ref()
                .and_then(|ev| ev.dynamic_verdict.as_ref())
            else {
                continue;
            };
            summary.total += 1;
            match verdict.status {
                crate::evidence::VerifyStatus::Confirmed => summary.confirmed += 1,
                crate::evidence::VerifyStatus::PartiallyConfirmed => {
                    summary.partially_confirmed += 1
                }
                crate::evidence::VerifyStatus::NotConfirmed => summary.not_confirmed += 1,
                crate::evidence::VerifyStatus::Inconclusive => summary.inconclusive += 1,
                crate::evidence::VerifyStatus::Unsupported => summary.unsupported += 1,
            }
        }
        summary
    }

    pub fn is_empty(self) -> bool {
        self.total == 0
    }
}

/// Human-readable dynamic summary used by both CLI and server scan logs.
pub fn format_dynamic_verification_summary(summary: &DynamicVerificationSummary) -> String {
    let noun = if summary.total == 1 {
        "verdict"
    } else {
        "verdicts"
    };
    format!(
        "{} {} ({} confirmed, {} partially confirmed, {} not confirmed, {} inconclusive, {} unsupported)",
        summary.total,
        noun,
        summary.confirmed,
        summary.partially_confirmed,
        summary.not_confirmed,
        summary.inconclusive,
        summary.unsupported
    )
}

/// Apply dynamic verification to a completed scan.
///
/// Returns the configured verifier options so callers that perform later
/// composite-chain re-verification can reuse preloaded summaries and callgraph
/// context.
#[cfg(feature = "dynamic")]
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_findings_for_scan(
    diags: &mut [Diag],
    project_name: &str,
    db_path: &Path,
    scan_path: &Path,
    config: &Config,
    verbose: bool,
    use_index_db: bool,
    progress: Option<&Arc<ScanProgress>>,
) -> Option<crate::dynamic::verify::VerifyOptions> {
    if !config.scanner.verify {
        return None;
    }

    if let Some(p) = progress {
        p.start_dynamic_verification(diags.len() as u64);
    }
    let verify_start = std::time::Instant::now();

    let mut opts = crate::dynamic::verify::VerifyOptions::from_config(config);
    // Phase 30 (Track C observability): surface the per-finding
    // [`crate::dynamic::trace::VerifyTrace`] on stderr when the operator
    // passes `--verbose`.
    opts.trace_verbose = verbose;

    if use_index_db && db_path.exists() {
        opts.db_path = Some(db_path.to_path_buf());
        // Preload cross-file summaries once so the spec-derivation pipeline
        // can resolve the enclosing function and callgraph entry context
        // without re-hitting SQLite per finding. Best-effort: a load failure
        // logs and falls through to the substring heuristics.
        // Resolve a module graph so summaries are keyed with the same
        // package-qualified namespaces the indexed scan path uses. Reuse
        // the one already on `config` when present; otherwise build it
        // best-effort for this root.
        let verify_cfg_with_graph = ensure_module_graph(scan_path, config);
        let verify_module_graph = config.module_graph.as_deref().or_else(|| {
            verify_cfg_with_graph
                .as_ref()
                .and_then(|c| c.module_graph.as_deref())
        });
        opts.summaries =
            load_verify_summaries(project_name, db_path, scan_path, verify_module_graph);
        if let Some(ref summaries) = opts.summaries {
            opts.callgraph = Some(load_verify_callgraph(summaries));
        }
    }

    let telemetry_log = crate::dynamic::telemetry::log_path();

    // Track P.0: route per-finding verification through cap-keyed concurrency
    // lanes so a slow `DESERIALIZE` harness can't head-of-line block fast
    // `SSRF` ones. `verify_finding` takes `&Diag`, so the parallel phase is a
    // pure read; verdicts are applied back in input order afterwards, keeping
    // the verdict sequence identical to the sequential path (determinism
    // contract). `NYX_DYNAMIC_VERIFY_PARALLEL=0` forces the legacy loop.
    let parallel = std::env::var("NYX_DYNAMIC_VERIFY_PARALLEL")
        .map(|v| !matches!(v.trim(), "0" | "false" | "no" | "off"))
        .unwrap_or(true);

    let results: Vec<crate::dynamic::report::VerifyResult> = if parallel && diags.len() > 1 {
        let lane_trace =
            verbose.then(|| std::sync::Arc::new(crate::dynamic::trace::VerifyTrace::new()));
        let out = crate::dynamic::runner::WorkerPool::run_in_lanes(
            &*diags,
            lane_trace.as_ref(),
            |d| {
                crate::labels::Cap::from_bits_truncate(
                    d.evidence.as_ref().map_or(0, |e| e.sink_caps),
                )
            },
            |_, d| crate::dynamic::verify::verify_finding(d, &opts),
        );
        if let Some(trace) = &lane_trace {
            trace.print_to_stderr();
        }
        if let Some(p) = progress {
            p.inc_dynamic_completed(out.len() as u64);
        }
        out
    } else {
        diags
            .iter()
            .map(|d| {
                let result = crate::dynamic::verify::verify_finding(d, &opts);
                if let Some(p) = progress {
                    p.inc_dynamic_completed(1);
                }
                result
            })
            .collect()
    };

    if let Some(p) = progress {
        p.record_dynamic_verify_ms(verify_start.elapsed().as_millis() as u64);
    }

    for (diag, mut result) in diags.iter_mut().zip(results) {
        if result.status == crate::dynamic::report::VerifyStatus::Confirmed
            && let Some(ref log_path) = telemetry_log
        {
            result.wrong =
                crate::dynamic::telemetry::feedback_wrong_for_finding(log_path, &result.finding_id);
        }
        if let Some(ref mut ev) = diag.evidence {
            // Cap-taxonomy alignment (Track L.12 / blocker #4): a confirmed
            // command-injection finding carries the static `SHELL_ESCAPE` sink
            // cap, but the dynamic corpus — and the eval tabulator's cap table —
            // key command execution under `CODE_EXEC` ("cmdi").  The spec was
            // already driven via `drivable_expected_cap` (SHELL_ESCAPE→CODE_EXEC);
            // reflect that on the reported evidence so a confirmed cmdi vuln
            // buckets into the `cmdi` cell (confirmed_tp) instead of the catch-all
            // `other` cell (where it would read as a false confirm).  Only applied
            // on Confirmed (the verdict proves the executable cap) and only
            // rewrites the SHELL_ESCAPE bit, so FILE_IO / SQL_QUERY / etc. are
            // untouched.  Runs after the stable-hash is computed, so dedup keys
            // are unaffected.
            if matches!(
                result.status,
                crate::dynamic::report::VerifyStatus::Confirmed
            ) {
                let remapped = crate::dynamic::spec::drivable_expected_cap(
                    crate::labels::Cap::from_bits_truncate(ev.sink_caps),
                );
                ev.sink_caps = remapped.bits();
            }
            ev.dynamic_verdict = Some(result);
        }
    }

    Some(opts)
}

/// Rollup data for grouped findings (e.g. 38 occurrences of `rs.quality.unwrap`).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct RollupData {
    /// Total number of occurrences.
    pub count: usize,
    /// First N example locations (controlled by `rollup_examples`).
    pub occurrences: Vec<Location>,
}

/// A source location within a file.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct Location {
    pub line: usize,
    pub col: usize,
}

/// Statistics about findings suppressed by the prioritization pipeline.
pub struct SuppressionStats {
    pub quality_dropped: usize,
    pub low_budget_dropped: usize,
    pub max_results_dropped: usize,
    pub include_quality: bool,
    #[allow(dead_code)]
    pub show_all: bool,
    pub max_low: u32,
    pub max_low_per_file: u32,
    pub max_low_per_rule: u32,
}

impl SuppressionStats {
    pub fn total_suppressed(&self) -> usize {
        self.quality_dropped + self.low_budget_dropped + self.max_results_dropped
    }
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Detect frameworks at `root` if `cfg.framework_ctx` is `None`, returning a
/// clone of `cfg` with the detection populated.
///
/// Returns `None` when the caller already populated `framework_ctx` (no work
/// needed).  Callers store the `Option<Config>` on the stack and rebind `cfg`
/// through `as_ref().unwrap_or(cfg)`, matching the pattern in
/// `scan_filesystem_with_observer`.
///
/// Framework detection drives framework-conditional label rules (e.g. actix /
/// axum / rocket handler-arg sources, Rails route helpers) and auth-analysis
/// extractors.  If any scan entry point forgets to populate it, the indexed
/// and non-indexed paths silently diverge, missing framework-specific
/// findings in whichever path skipped detection.  This helper exists so the
/// auto-fill stays consistent across `scan_filesystem_with_observer`,
/// `scan_with_index_parallel_observer`, and `build_index_with_observer`.
pub(crate) fn ensure_framework_ctx(root: &Path, cfg: &Config) -> Option<Config> {
    if cfg.framework_ctx.is_some() {
        return None;
    }
    let mut c = cfg.clone();
    c.framework_ctx = Some(crate::utils::detect_frameworks(root));
    Some(c)
}

/// Build a [`crate::resolve::ModuleGraph`] for `root` and stash it on a
/// clone of `cfg`. Returns `None` when the cfg already carries one or
/// when the build produced an empty graph.
///
/// Mirrors `ensure_framework_ctx`'s lifecycle: scan-path entry points
/// call this once between the file walk and pass 1, the graph is shared
/// across all per-file analysis via `Config::module_graph`. Building is
/// best-effort, errors during fs walk land as missing entries rather
/// than aborts.
pub(crate) fn ensure_module_graph(root: &Path, cfg: &Config) -> Option<Config> {
    if cfg.module_graph.is_some() {
        return None;
    }
    let graph = crate::resolve::build_module_graph(&[root.to_path_buf()]);
    let mut c = cfg.clone();
    c.module_graph = Some(std::sync::Arc::new(graph));
    Some(c)
}

/// Does `path` belong to a Preview-tier language (C or C++)?
///
/// Drives the one-time `preview-tier scan` banner in `handle()`.  Tracks
/// the extensions `lang_for_path` in `ast.rs` maps to the `"c"` and `"cpp"`
/// slugs, keep this aligned with that mapping.
pub(crate) fn is_preview_tier_path(path: &Path) -> bool {
    matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase)
            .as_deref(),
        Some("c" | "cpp")
    )
}

/// Load every persisted `FuncSummary` for `project` from `db_path` and fold
/// them into a [`GlobalSummaries`]. Best-effort: any failure (pool init,
/// summary load) logs and returns `None`, leaving dynamic verification on
/// the no-summaries code path.
///
/// Called once at the top of the verify loop so per-finding spec derivation
/// hits an in-memory index, not SQLite. The index is wrapped in `Arc` so
/// `VerifyOptions` can be cloned cheaply if a caller threads it onto
/// multiple findings concurrently in the future.
#[cfg(feature = "dynamic")]
fn load_verify_summaries(
    project: &str,
    db_path: &Path,
    scan_root: &Path,
    module_graph: Option<&crate::resolve::ModuleGraph>,
) -> Option<Arc<crate::summary::GlobalSummaries>> {
    let pool = match Indexer::init(db_path) {
        Ok(p) => p,
        Err(e) => {
            tracing::debug!("verify: indexer init failed; summary-driven spec derivation off: {e}");
            return None;
        }
    };
    let idx = match Indexer::from_pool(project, &pool) {
        Ok(i) => i,
        Err(e) => {
            tracing::debug!("verify: indexer open failed; summary-driven spec derivation off: {e}");
            return None;
        }
    };
    let all = match idx.load_all_summaries() {
        Ok(v) => v,
        Err(e) => {
            tracing::debug!("verify: load_all_summaries failed; spec derivation off: {e}");
            return None;
        }
    };
    let root_str = scan_root.to_string_lossy().into_owned();
    // Key with package-qualified namespaces (when a module graph is
    // available) so the verify-path summary index matches the keys the
    // indexed scan path and pass-1 SSA summaries use. Plain
    // normalize_namespace keys would diverge for any repo with a named
    // package.json and silently lose cross-file callee resolution.
    Some(Arc::new(crate::summary::merge_summaries_with_resolver(
        all,
        Some(&root_str),
        module_graph,
    )))
}

/// Build the whole-program [`crate::callgraph::CallGraph`] from a
/// preloaded [`crate::summary::GlobalSummaries`] so the verifier can
/// thread it into the callgraph-aware spec-derivation path
/// (`SpecDerivationStrategy::FromCallgraphEntry`).
///
/// Best-effort: callgraph construction itself never fails, but this
/// helper exists to keep the verify pipeline parallel with
/// [`load_verify_summaries`] and to absorb future failure modes (e.g.
/// interop-edge loading) behind a single optional return.
#[cfg(feature = "dynamic")]
fn load_verify_callgraph(
    summaries: &crate::summary::GlobalSummaries,
) -> Arc<crate::callgraph::CallGraph> {
    Arc::new(crate::callgraph::build_call_graph(summaries, &[]))
}

/// Entry point called by the CLI.
#[allow(clippy::too_many_arguments)]
pub fn handle(
    path: &str,
    index_mode: IndexMode,
    format: OutputFormat,
    severity_filter: Option<SeverityFilter>,
    fail_on: Option<Severity>,
    show_suppressed: bool,
    show_instances: Option<&str>,
    database_dir: &Path,
    config: &Config,
    baseline: Option<&Path>,
    baseline_write: Option<&Path>,
    gate: Option<&str>,
    #[cfg_attr(not(feature = "dynamic"), allow(unused_variables))] verbose: bool,
) -> NyxResult<()> {
    let scan_path = Path::new(path).canonicalize().map_err(|err| {
        std::io::Error::new(
            err.kind(),
            format!("cannot open scan target {path:?} ({err})"),
        )
    })?;
    let (project_name, db_path) = get_project_info(&scan_path, database_dir)?;
    let _ = crate::utils::targets::remember_target(
        database_dir,
        &scan_path,
        crate::utils::targets::TargetTouch::Scanned,
    );

    // Detect frameworks from project manifests and enrich the config.
    let config = &{
        let mut cfg = config.clone();
        if cfg.framework_ctx.is_none() {
            let fw = crate::utils::detect_frameworks(&scan_path);
            if !fw.frameworks.is_empty() {
                tracing::info!(frameworks = ?fw.frameworks, "detected frameworks");
            }
            cfg.framework_ctx = Some(fw);
        }
        cfg
    };

    let is_machine = format == OutputFormat::Json || format == OutputFormat::Sarif;
    let suppress_status = config.output.quiet || is_machine;
    if !suppress_status {
        eprintln!(
            "{} {project_name}",
            style("Scanning").cyan().bold().for_stderr()
        );
    }

    let show_progress = !suppress_status;

    // Preview-tier banner: driven by the walker output inside the scan
    // functions below.  Set to true if any C / C++ file is enumerated.
    let preview_tier_seen = Arc::new(AtomicBool::new(false));

    // Call-graph-derived file reachability map.  Populated by the inner
    // observer once the call graph is built, then consumed by the chain
    // composer below to widen cross-file Reach beyond the file-local
    // heuristic in `findings_to_edges`.
    let chain_reach_slot: std::sync::OnceLock<crate::callgraph::FileReachMap> =
        std::sync::OnceLock::new();

    let (mut diags, surface_map): (Vec<Diag>, crate::surface::SurfaceMap) =
        if index_mode == IndexMode::Off {
            scan_filesystem_with_observer(
                &scan_path,
                config,
                show_progress,
                None,
                None,
                None,
                Some(&preview_tier_seen),
                Some(&chain_reach_slot),
            )?
        } else {
            // A missing database needs no separate build: the indexed scan's
            // pass 1 extracts and stores every file it has no row for.
            let pool = Indexer::init(&db_path)?;
            if index_mode == IndexMode::Rebuild {
                tracing::debug!("Clearing the index before a rebuild");
                Indexer::from_pool(&project_name, &pool)?.clear()?;
            }
            if config.database.vacuum_on_startup {
                let idx = Indexer::from_pool(&project_name, &pool)?;
                idx.vacuum()?;
            }
            // Indexed scan path: persist + return the SurfaceMap so the
            // Phase 25 chain composer can walk it.  `scan_with_index_parallel_observer`
            // already builds and persists the map into the `surface_map`
            // SQLite table; reload it through the same pool so the indexed
            // chain emission matches the non-indexed branch.
            let scan_pool = Arc::clone(&pool);
            let diags = scan_with_index_parallel_observer(
                &project_name,
                scan_pool,
                config,
                show_progress,
                &scan_path,
                None,
                None,
                None,
                Some(&preview_tier_seen),
                Some(&chain_reach_slot),
            )?;
            let surface_map = {
                let idx = Indexer::from_pool(&project_name, &pool)?;
                idx.load_surface_map()?.unwrap_or_default()
            };
            (diags, surface_map)
        };

    // Print the Preview-tier banner to stderr once, after file enumeration
    // completes and before the console output.  Suppressed under --quiet and
    // for machine-readable output formats (JSON / SARIF) that must keep both
    // stdout and stderr clean of conversational text.
    if !suppress_status && preview_tier_seen.load(Ordering::Relaxed) {
        eprintln!(
            "{}  ·  Coverage gaps include pointer aliasing, function pointers, array-element taint, and STL flows.",
            style("Preview for C/C++").yellow().bold().for_stderr()
        );
    }

    tracing::debug!("Found {:?} issues (pre-filter).", diags.len());

    // ── Apply severity filter AFTER all downgrades/dedup ────────────────
    if let Some(ref filter) = severity_filter {
        diags.retain(|d| filter.matches(d.severity));
    }

    // ── Apply minimum-score filter AFTER ranking ─────────────────────
    if let Some(min) = config.output.min_score {
        let threshold = f64::from(min);
        diags.retain(|d| d.rank_score.unwrap_or(0.0) >= threshold);
    }

    // ── Apply minimum-confidence filter AFTER confidence assignment ──
    if let Some(min_conf) = config.output.min_confidence {
        diags.retain(|d| d.confidence.is_none_or(|c| c >= min_conf));
    }

    // ── Apply --require-converged filter ────────────────────────────
    if config.output.require_converged {
        retain_converged_findings(&mut diags);
    }

    // Inline suppressions were applied in `post_process_diags`.  A
    // single-file scan reads the triage file of the enclosing project.
    let triage_root = crate::server::triage_sync::triage_root_for_scan_path(&scan_path);
    if !show_suppressed {
        let triage_summary =
            crate::server::triage_sync::apply_triage_file_to_diags(&mut diags, &triage_root)
                .map_err(|e| crate::errors::NyxError::Msg(format!("triage sync failed: {e}")))?;
        let count = triage_summary.decisions_applied + triage_summary.suppression_rules_applied;
        if !suppress_status && count > 0 {
            let noun = if count == 1 { "decision" } else { "decisions" };
            eprintln!("Applied {count} triage {noun} from .nyx/triage.json");
        }
        diags.retain(|d| !is_inactive_for_cli(d));
    } else {
        crate::server::triage_sync::apply_triage_file_to_diags(&mut diags, &triage_root)
            .map_err(|e| crate::errors::NyxError::Msg(format!("triage sync failed: {e}")))?;
    }

    // ── Prioritization: category filter, rollup, LOW budgets ─────────
    let stats = prioritize(&mut diags, &config.output, show_instances);

    tracing::debug!("Emitting {:?} issues (post-filter).", diags.len());

    // ── Compute stable_hash for every surviving finding ──────────────────
    for diag in &mut diags {
        diag.stable_hash = compute_stable_hash(diag);
    }

    // ── Dynamic verification (feature-gated) ─────────────────────────────
    // The constructed `VerifyOptions` is held in an `Option` scoped past
    // the per-finding loop so the composite-chain re-verification pass
    // below can reuse the same preloaded summaries / callgraph without
    // a second SQLite round-trip.
    #[cfg(feature = "dynamic")]
    let verify_opts: Option<crate::dynamic::verify::VerifyOptions> = verify_findings_for_scan(
        &mut diags,
        &project_name,
        &db_path,
        &scan_path,
        config,
        verbose,
        index_mode != IndexMode::Off,
        None,
    );

    #[cfg(not(feature = "dynamic"))]
    if config.scanner.verify && !suppress_status {
        eprintln!(
            "{}  ·  Verification is unavailable in this build. Running a static scan.",
            style("Warning").yellow().bold().for_stderr()
        );
    }

    // ── Baseline write (§M6.5): persist current findings as stripped baseline
    if let Some(bw_path) = baseline_write {
        if let Err(e) = crate::baseline::write_baseline(bw_path, &diags) {
            tracing::warn!(path = %bw_path.display(), error = %e, "baseline-write failed");
            if !suppress_status {
                eprintln!(
                    "{}  ·  {e}",
                    style("Baseline write failed").yellow().bold().for_stderr()
                );
            }
        } else if !suppress_status {
            eprintln!("Saved baseline {}", bw_path.display());
        }
    }

    // ── Baseline diff (§M6.5): load previous baseline and compute transitions
    let verdict_diff = if let Some(bl_path) = baseline {
        match crate::baseline::load_baseline(bl_path) {
            Ok(baseline_entries) => {
                let diff = crate::baseline::compute_verdict_diff(&baseline_entries, &diags);
                Some(diff)
            }
            Err(e) => {
                return Err(crate::errors::NyxError::Msg(format!(
                    "--baseline {}: {e}",
                    bl_path.display()
                )));
            }
        }
    } else {
        None
    };

    // ── Phase 25: compose exploit chains from findings + SurfaceMap ────
    // When the inner scan populated the call-graph reach map, pass it
    // to the chain layer so a finding in an internal helper whose
    // enclosing function is only reached through a route handler still
    // composes against a sink in the handler's file.  When the slot is
    // empty (legacy / AST-only paths that never built a call graph),
    // the chain layer falls back to file-local reach.
    let chain_reach = chain_reach_slot.get();
    let chain_edges = crate::chain::findings_to_edges_with_reach(&diags, &surface_map, chain_reach);
    let chain_search_cfg = crate::chain::ChainSearchConfig {
        max_depth: config.chain.max_depth,
        min_score: config.chain.min_score,
    };
    // `mut` is unused when the `dynamic` feature is off: composite
    // chain re-verification is the only mutator and is cfg-gated below.
    #[allow(unused_mut)]
    let mut chains = crate::chain::find_chains_with_reach(
        &chain_edges,
        &surface_map,
        chain_search_cfg,
        chain_reach,
    );

    // Track G.3: composite chain re-verification. Only the top-N chains
    // by score reach the live composite run (cost control via
    // `[chain] reverify_top_n` — default 5, `0` to skip). Gated on the
    // master dynamic-verification switch (`scanner.verify`) so users who
    // skip per-finding verification do not pay the per-chain build /
    // sandbox cost. Mutates `chains` in place: each top-N chain's
    // `dynamic_verdict` / `severity` / `reverify_reason` flow through to
    // every downstream consumer (`filter_constituents`,
    // `build_findings_json`, `build_sarif_with_chains`, console
    // renderer).
    #[cfg(feature = "dynamic")]
    if let Some(ref opts) = verify_opts {
        if config.chain.reverify_top_n > 0 && !chains.is_empty() {
            let _ = crate::chain::reverify::reverify_top_chains(
                &mut chains,
                &diags,
                &surface_map,
                opts,
                config.chain.reverify_top_n,
            );
        }
    }

    let diags_for_output = crate::output::filter_constituents(
        diags.clone(),
        &chains,
        config.output.show_chain_constituents,
    );

    // ── Output ──────────────────────────────────────────────────────────
    match format {
        OutputFormat::Json => {
            let diff_value = verdict_diff
                .as_ref()
                .map(|d| serde_json::to_value(d).unwrap_or(serde_json::Value::Null));
            let out =
                crate::output::build_findings_json(&diags_for_output, &chains, diff_value.as_ref());
            let json = serde_json::to_string(&out)
                .map_err(|e| crate::errors::NyxError::Msg(e.to_string()))?;
            println!("{json}");
        }
        OutputFormat::Sarif => {
            let sarif =
                crate::output::build_sarif_with_chains(&diags_for_output, &chains, &scan_path);
            let json = serde_json::to_string_pretty(&sarif)
                .map_err(|e| crate::errors::NyxError::Msg(e.to_string()))?;
            println!("{json}");
            // Emit diff on stderr for SARIF (stdout is owned by the SARIF schema).
            if let Some(ref diff) = verdict_diff {
                eprint!(
                    "{}",
                    crate::baseline::format_diff_console_with_root(
                        diff,
                        Some(&scan_path),
                        Style::new().for_stderr(),
                    )
                );
            }
        }
        OutputFormat::Console => {
            tracing::debug!("Printing to console");
            print!(
                "{}",
                crate::fmt::render_console_with_root(
                    &diags_for_output,
                    &project_name,
                    Some(&stats),
                    &chains,
                    Some(&scan_path),
                )
            );
            if let Some(ref diff) = verdict_diff {
                print!(
                    "\n{}",
                    crate::baseline::format_diff_console_with_root(
                        diff,
                        Some(&scan_path),
                        Style::new()
                    )
                );
            }
        }
    }

    // ── Convergence telemetry flush ─────────────────────────────────────
    // When `NYX_CONVERGENCE_TELEMETRY=1` is set the SCC and JS/TS pass-2
    // loops have been pushing per-iteration records into the
    // `convergence_telemetry` collector.  Flush them to a JSONL sidecar
    // so downstream analysis can compute P50/P95/P99 iteration counts.
    if crate::convergence_telemetry::is_enabled() {
        let path = crate::convergence_telemetry::default_path(&scan_path);
        match crate::convergence_telemetry::write_jsonl(&path) {
            Ok(n) if n > 0 => {
                tracing::info!(
                    records = n,
                    path = %path.display(),
                    "wrote convergence telemetry sidecar"
                );
            }
            Ok(_) => {}
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    path = %path.display(),
                    "failed to write convergence telemetry sidecar"
                );
            }
        }
    }

    // ── --gate: CI gate check (exit 2 on violation) ─────────────────────
    if let (Some(diff), Some(gate_name)) = (&verdict_diff, gate) {
        if !crate::baseline::check_gate(diff, gate_name) {
            if !suppress_status {
                eprintln!(
                    "{} {gate_name}",
                    style("Gate failed").red().bold().for_stderr()
                );
            }
            std::process::exit(2);
        }
    }

    // ── --fail-on: exit non-zero if threshold breached ──────────────────
    // Suppressed findings do not count toward the threshold.
    if let Some(threshold) = fail_on {
        let breached = diags
            .iter()
            .any(|d| !is_inactive_for_cli(d) && d.severity <= threshold);
        if breached {
            std::process::exit(1);
        }
    }

    Ok(())
}

// Shared post-processing helpers

/// Apply inline suppressions, assign confidence, rank, and truncate
/// diagnostics.  Shared by every front end (CLI, `serve`, library API).
pub(crate) fn post_process_diags(diags: &mut Vec<Diag>, cfg: &Config) {
    // Put findings in a fixed order first.  Pass 2 emits them in call-graph
    // batch order, which varies between runs; the tie-breaks below
    // (duplicate-flow survivor, unranked output order, `max_results`
    // truncation) must not depend on it.
    diags.sort_by(canonical_diag_order);

    // 0. Collapse duplicate taint-unsanitised-flow findings at the same
    //    primary location. Runs first so subsequent confidence / ranking
    //    sees a single representative per (sink, rule_base, severity).
    deduplicate_taint_flows(diags);

    // Inline `nyx:ignore` directives flag (not drop) the findings they
    // cover, so the server can show them as suppressed and the CLI can
    // decide whether to print them.
    apply_suppressions(diags);

    // 1. Compute confidence first (needed by ranking).
    for d in diags.iter_mut() {
        if d.confidence.is_none() {
            d.confidence = Some(crate::evidence::compute_confidence(d));
        }
    }
    // 2. Rank (now has access to confidence).
    if cfg.output.attack_surface_ranking {
        crate::rank::rank_diags(diags);
    }
    if let Some(max) = cfg.output.max_results {
        diags.truncate(max as usize);
    }
}

/// Total order over findings by location, rule and message, independent of
/// the order the analysis produced them in.
fn canonical_diag_order(a: &Diag, b: &Diag) -> std::cmp::Ordering {
    (&a.path, a.line, a.col, &a.id, a.severity, &a.message)
        .cmp(&(&b.path, b.line, b.col, &b.id, b.severity, &b.message))
}

/// Drop diagnostics whose engine provenance notes indicate the analysis
/// that emitted them was not fully converged in a way that affects this
/// specific finding's credibility.
///
/// A diagnostic is **removed** when its evidence carries any engine
/// note whose [`crate::engine_notes::LossDirection`] is `OverReport`
/// (widening lost validation predicates, so the finding is more likely
/// a false positive) or `Bail` (SSA lowering or parse aborted before
/// producing a trustworthy result).
///
/// A diagnostic is **kept** in all other cases:
///   * no evidence struct, or
///   * evidence with no engine notes, or
///   * only informational notes (e.g. `InlineCacheReused`), or
///   * `UnderReport` notes only (the emitted flow is still real; the
///     result set is just a lower bound).
///
/// Surfaced to users via `--require-converged` / the
/// `config.output.require_converged` setting.  Intended as a strict
/// CI gate where a finding from non-converged analysis is worse than
/// no finding at all.
pub fn retain_converged_findings(diags: &mut Vec<Diag>) {
    use crate::engine_notes::{LossDirection, worst_direction};
    diags.retain(|d| {
        d.evidence
            .as_ref()
            .and_then(|ev| worst_direction(&ev.engine_notes))
            .is_none_or(|dir| {
                matches!(
                    dir,
                    LossDirection::UnderReport | LossDirection::Informational
                )
            })
    });
}

/// Collapse `taint-unsanitised-flow` findings that share the same primary
/// sink line, rule base, severity, **and sink capability bits** into a
/// single finding by keeping the tightest source (closest to the sink in
/// the same function; tiebreak by source line asc, source col asc).
///
/// Rule IDs of the form `taint-unsanitised-flow (source L:C)` share a single
/// base `taint-unsanitised-flow`. The grouping key is column-agnostic ,
/// multiple flows to the same sink line differing only in column or source
/// are collapsed to one. The rule_id preserves the source location, so the
/// kept representative still identifies which flow was reported.
///
/// The grouping key **includes the resolved sink capability bits** so that
/// two different sinks on the same line (e.g. `sink_sql(x); sink_shell(x);`)
/// are not collapsed into one finding, they represent materially different
/// vulnerabilities and must surface independently. Findings with different
/// base rule IDs (e.g. `js.code_exec.eval`) or different severities are
/// left untouched per guardrails.
pub(crate) fn deduplicate_taint_flows(diags: &mut Vec<Diag>) {
    use std::collections::HashMap;

    const TAINT_BASE: &str = "taint-unsanitised-flow";

    fn is_taint_flow(id: &str) -> bool {
        id.starts_with(TAINT_BASE)
    }

    fn sink_cap_bits(d: &Diag) -> u32 {
        d.evidence.as_ref().map(|e| e.sink_caps).unwrap_or(0)
    }

    // Group candidates by (path, line, severity, sink_cap_bits). Only
    // `taint-unsanitised-flow` rule IDs participate; findings with other
    // bases (e.g. `js.code_exec.eval`) are left untouched per guardrails.
    let mut groups: HashMap<(String, usize, Severity, u32), Vec<usize>> = HashMap::new();
    for (i, d) in diags.iter().enumerate() {
        if is_taint_flow(&d.id) {
            groups
                .entry((d.path.clone(), d.line, d.severity, sink_cap_bits(d)))
                .or_default()
                .push(i);
        }
    }

    // Score each candidate finding. Lower score = tighter / preferred.
    // (same_function_flag, hop_count, source_distance, source_line, source_col)
    fn score(d: &Diag) -> (u32, u32, usize, u32, u32) {
        let ev = d.evidence.as_ref();
        let src = ev.and_then(|e| e.source.as_ref());
        let src_line = src.map(|s| s.line).unwrap_or(u32::MAX);
        let src_col = src.map(|s| s.col).unwrap_or(u32::MAX);
        // Same-function check: first flow_step (Source) and the step at the
        // sink share an `enclosing_func`. If flow_steps are absent or the
        // function markers are missing, treat as "unknown", worse than a
        // confirmed same-function match but better than a confirmed mismatch.
        let same_function_flag: u32 = ev
            .and_then(|e| {
                let steps = &e.flow_steps;
                if steps.is_empty() {
                    return None;
                }
                let first = &steps[0];
                let last = &steps[steps.len() - 1];
                match (first.function.as_ref(), last.function.as_ref()) {
                    (Some(a), Some(b)) => Some(if a == b { 0u32 } else { 2u32 }),
                    _ => Some(1u32),
                }
            })
            .unwrap_or(1u32);
        let sink_line = d.line as u32;
        let source_distance = if src_line == u32::MAX {
            usize::MAX
        } else {
            (sink_line as i64 - src_line as i64).unsigned_abs() as usize
        };
        let hop_count = ev
            .and_then(|e| e.hop_count)
            .map(|h| h as u32)
            .unwrap_or(u32::MAX);
        (
            same_function_flag,
            hop_count,
            source_distance,
            src_line,
            src_col,
        )
    }

    let mut drop: Vec<usize> = Vec::new();
    for indices in groups.values() {
        if indices.len() <= 1 {
            continue;
        }
        let mut scored: Vec<(usize, _)> = indices.iter().map(|&i| (i, score(&diags[i]))).collect();
        scored.sort_by_key(|a| a.1);
        // Keep scored[0], drop the rest.
        for &(i, _) in scored.iter().skip(1) {
            drop.push(i);
        }
    }

    if drop.is_empty() {
        return;
    }
    drop.sort_unstable();
    drop.dedup();
    // Remove in reverse order to preserve earlier indices.
    for &i in drop.iter().rev() {
        diags.remove(i);
    }
}

/// Build the call graph from global summaries and run SCC/topo analysis.
fn build_and_analyse_call_graph(
    global_summaries: &GlobalSummaries,
) -> (
    crate::callgraph::CallGraph,
    crate::callgraph::CallGraphAnalysis,
) {
    let _span = tracing::info_span!("build_call_graph").entered();
    let call_graph = crate::callgraph::build_call_graph(global_summaries, &[]);
    let cg_analysis = crate::callgraph::analyse(&call_graph);
    tracing::info!(
        nodes = call_graph.graph.node_count(),
        edges = call_graph.graph.edge_count(),
        unresolved_not_found = call_graph.unresolved_not_found.len(),
        unresolved_ambiguous = call_graph.unresolved_ambiguous.len(),
        sccs = cg_analysis.sccs.len(),
        "call graph built"
    );
    (call_graph, cg_analysis)
}

/// Log individual unresolved/ambiguous callees at debug level, deduplicated by callee name.
fn log_unresolved_callees(call_graph: &CallGraph) {
    use std::collections::HashSet;
    let mut seen_not_found: HashSet<&str> = HashSet::new();
    for u in &call_graph.unresolved_not_found {
        if seen_not_found.insert(&u.callee_name) {
            tracing::debug!(caller=%u.caller.name, callee=%u.callee_name, "unresolved callee: not found");
        }
    }
    let mut seen_ambiguous: HashSet<&str> = HashSet::new();
    for a in &call_graph.unresolved_ambiguous {
        if seen_ambiguous.insert(&a.callee_name) {
            tracing::debug!(caller=%a.caller.name, callee=%a.callee_name, candidates=a.candidates.len(), "unresolved callee: ambiguous");
        }
    }
}

/// Stable note prefix for SCC-cap-derived diagnostics. Consumers (UI,
/// downstream filters, tests) can match on this prefix to recognise
/// findings whose analysis was truncated at the safety cap.
pub const SCC_UNCONVERGED_NOTE_PREFIX: &str = "scc_unconverged:";

/// Finer-grained note prefix used when the unconverged SCC
/// spans more than one file.  This signals to reviewers that the
/// precision cost is specifically the cross-file summary/inline
/// convergence cliff and not a pathological intra-file recursion.
///
/// `SCC_UNCONVERGED_NOTE_PREFIX` is a strict prefix of this constant so
/// existing consumers that match the base prefix continue to see these
/// findings.  Tests and UIs that want to distinguish cross-file cases
/// can match on this tighter string.
pub const SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX: &str = "scc_unconverged:cross-file ";

/// Spots an SCC fixed-point loop whose summaries come back to a state
/// they already had.
///
/// An iteration re-analyses files against the summaries the previous
/// iteration left, so once the batch's summaries equal those after an
/// earlier iteration the loop repeats that cycle until the cap and can
/// never converge.  The state is a sum of per-key fingerprints, kept up to
/// date from each iteration's changed keys only, so tracking it costs
/// O(changed keys) per iteration.
#[derive(Default)]
struct SccCycleDetector {
    /// Fingerprint each changed key held after the last iteration.
    key_fps: HashMap<crate::symbol::FuncKey, u64>,
    /// Sum of `key_contribution` over every key, relative to the state
    /// before the loop (which is 0).
    state: u64,
    /// State after each completed iteration (0 = before the loop).
    seen: HashMap<u64, usize>,
}

impl SccCycleDetector {
    fn new() -> Self {
        Self {
            seen: HashMap::from([(0, 0)]),
            ..Self::default()
        }
    }

    /// Whether `key` changed in an earlier iteration, in which case its
    /// fingerprint before the current iteration is already known and the
    /// caller need not compute it.
    fn knows(&self, key: &crate::symbol::FuncKey) -> bool {
        self.key_fps.contains_key(key)
    }

    /// Record the state after iteration `iteration` (1-based).  `changes`
    /// yields `(key, fingerprint before the iteration, fingerprint now)`
    /// for every key the iteration changed; the first fingerprint is only
    /// read for a key [`Self::knows`] does not.  Returns the cycle length
    /// when an earlier iteration already reached this state.
    fn observe(
        &mut self,
        iteration: usize,
        changes: impl IntoIterator<Item = (crate::symbol::FuncKey, u64, u64)>,
    ) -> Option<usize> {
        for (key, before, now) in changes {
            let old = self.key_fps.get(&key).copied().unwrap_or(before);
            self.state = self
                .state
                .wrapping_sub(key_contribution(&key, old))
                .wrapping_add(key_contribution(&key, now));
            self.key_fps.insert(key, now);
        }
        if let Some(&earlier) = self.seen.get(&self.state) {
            return Some(iteration - earlier);
        }
        self.seen.insert(self.state, iteration);
        None
    }
}

/// Fingerprint of one function's convergence-relevant summary values.
fn summary_fingerprint(
    caps: Option<&crate::summary::CapsFingerprint>,
    ssa: Option<&crate::summary::ssa_summary::SsaFuncSummary>,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    caps.hash(&mut h);
    // `SsaFuncSummary` has no `Hash`; the `Debug` text of its canonical form
    // is a faithful, deterministic rendering (no hash-ordered fields) that,
    // like the convergence check, ignores the order of its set fields.
    let canonical = ssa.map(|s| {
        let mut c = s.clone();
        c.canonicalize();
        c
    });
    format!("{canonical:?}").hash(&mut h);
    h.finish()
}

fn key_contribution(key: &crate::symbol::FuncKey, value_fp: u64) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    key.hash(&mut h);
    value_fp.hash(&mut h);
    h.finish()
}

/// Attach a low-confidence tag and a diagnostic note to every finding
/// produced by an SCC fixed-point group that did not converge within the
/// safety cap.
///
/// Called once per file of an unconverged group (after the pass-2 rayon
/// parallelism has collected the per-file diags) so the cost is O(n) over
/// the group's findings, much cheaper than a per-finding `warn!`.
///
/// Confidence is **capped** at `Low` rather than unconditionally set:
/// upstream analysis may have proven something particularly strong about
/// an individual finding (e.g. high-confidence AST match). Capping
/// preserves that attribution while still surfacing the degradation at
/// the batch level.
///
/// `cross_file = true` switches the note to the cross-file
/// variant so downstream consumers can distinguish the two reasons an
/// SCC might hit the cap.
///
/// `reason` carries the trajectory-based classification ([`CapHitReason`])
/// so operators can tell monotone-but-slow from plateau from suspected
/// oscillation.  See the [`crate::engine_notes::CapHitReason`]
/// documentation for the classification rules.
fn tag_unconverged_findings(
    diags: &mut [Diag],
    iterations: usize,
    cap: usize,
    cross_file: bool,
    reason: crate::engine_notes::CapHitReason,
) {
    use crate::engine_notes::{EngineNote, push_unique};
    use crate::evidence::{Confidence, Evidence};

    let engine_note = EngineNote::CrossFileFixpointCapped {
        iterations: iterations as u32,
        reason: reason.clone(),
    };
    let reason_tag = reason.tag();
    for d in diags.iter_mut() {
        d.confidence = match d.confidence {
            Some(c) if c < Confidence::Low => Some(c), // already-lower preserved
            _ => Some(Confidence::Low),
        };
        let note = if cross_file {
            format!(
                "{SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX}SCC did not converge within \
                 {iterations} iterations (cap {cap}, reason={reason_tag}); \
                 cross-file taint may be imprecise"
            )
        } else {
            format!(
                "{SCC_UNCONVERGED_NOTE_PREFIX}SCC did not converge within {iterations} \
                 iterations (cap {cap}, reason={reason_tag}); results may be imprecise"
            )
        };
        match d.evidence.as_mut() {
            Some(ev) => {
                if !ev.notes.iter().any(|n| n == &note) {
                    ev.notes.push(note);
                }
                push_unique(&mut ev.engine_notes, engine_note.clone());
            }
            None => {
                let mut ev = Evidence::default();
                ev.notes.push(note);
                push_unique(&mut ev.engine_notes, engine_note.clone());
                d.evidence = Some(ev);
            }
        }
    }
}

/// Safety cap on SCC fixed-point iterations.
///
/// The convergence predicate is *summary equality*: we break as soon as
/// an iteration leaves every coarse cap tuple and every SSA summary it
/// wrote unchanged (tracked per write through
/// [`crate::summary::SummaryChangeLog`]).  The cap only triggers if
/// something prevents monotone progress (e.g. a non-monotone SSA summary
/// refinement or an SCC larger than the cap length in the worst Jacobi
/// propagation order).
///
/// Why 64 and not 3?
/// -----------------
/// Pass 2 runs Jacobi iteration: every file in the batch is analysed in
/// parallel against the *pre-iteration* `global_summaries`, and updates
/// are only visible to callers on the next iteration.  In a cross-file
/// SCC with `k` functions arranged in a chain, fresh taint introduced at
/// one end of the chain needs up to `k` iterations to reach the other
/// end.  A hard cap of 3 was silently truncating propagation for any
/// SCC of 4+ cross-file functions, findings vanished with no warning.
///
/// `FuncSummary` is a finite-height lattice (≤ 48 bits of caps + a
/// bounded vector of parameter indices) and `insert()` is strictly
/// monotone (OR on caps, union on param vectors).  `SsaFuncSummary` is
/// inserted with last-writer-wins semantics but its extraction is
/// input-monotone in practice (richer `global_summaries` produce
/// at-least-as-precise summaries), and it is compared on its facts, not on
/// the order extraction listed its set-valued sink fields in
/// ([`crate::summary::ssa_summary::SsaFuncSummary::same_facts`]).  Without
/// that, a recursive call that fed the callee's site order back into the
/// caller flipped the order on every iteration and ran the batch to the
/// cap.  Therefore the real fixed-point is always reached in
/// `O(|SCC| × 16)` iterations.  64 covers every
/// realistic cross-file SCC we have seen while still bounding worst-case
/// cost for pathological cases.
///
/// If the summaries come back to a state an earlier iteration produced,
/// the loop stops at once instead of running to the cap, since the rest
/// could only repeat that cycle (see [`SccCycleDetector`]).
///
/// If the cap *is* hit, or a cycle stops the loop, we emit a `warn!` so the
/// operator knows the result is potentially imprecise rather than silently
/// truncated.
const SCC_FIXPOINT_SAFETY_CAP: usize = 64;

/// Observability hook: records the maximum number of SCC fixed-point
/// iterations used by the most recent [`run_topo_batches`] invocation.
///
/// Reset to 0 at the start of each invocation.  Used by convergence
/// regression tests to prove that adversarial SCCs exercise more
/// iterations than the old bound of 3.  Cheap to read in production
/// (a single relaxed atomic load) so it is always on.
static LAST_SCC_MAX_ITERATIONS: AtomicUsize = AtomicUsize::new(0);

/// Returns the max SCC fixed-point iteration count observed during the
/// most recent two-pass scan.  Intended for tests and diagnostics.
pub fn last_scc_max_iterations() -> usize {
    LAST_SCC_MAX_ITERATIONS.load(Ordering::Relaxed)
}

/// Test-only override for [`SCC_FIXPOINT_SAFETY_CAP`].  When non-zero,
/// the SCC fix-point loop uses this value instead of the const cap.
///
/// Used by convergence tests to force a cap-hit on small fixtures
/// without constructing pathological SCCs that would actually need 64+
/// iterations.  Default 0 = no override; production behaviour unchanged.
static SCC_FIXPOINT_CAP_OVERRIDE: AtomicUsize = AtomicUsize::new(0);

/// Set (or clear) the test-only SCC fix-point cap override.  `cap = 0`
/// restores the default.  Intended exclusively for integration tests
/// that need to force cap-hit behaviour.
pub fn set_scc_fixpoint_cap_override(cap: usize) {
    SCC_FIXPOINT_CAP_OVERRIDE.store(cap, Ordering::Relaxed);
}

fn effective_scc_cap() -> usize {
    let o = SCC_FIXPOINT_CAP_OVERRIDE.load(Ordering::Relaxed);
    if o == 0 { SCC_FIXPOINT_SAFETY_CAP } else { o }
}

/// Observability hook: records the cumulative number of cross-batch
/// summary refinements (FuncSummary, SsaFuncSummary, body, auth)
/// persisted by non-recursive topo batches in the most recent
/// [`run_topo_batches`] invocation.  Intended for the regression tests
/// that prove the topo-refinement pipeline is wired and producing
/// observable cross-batch state, see
/// `tests/topo_pass2_refinement_tests.rs`.  Cheap relaxed load.
static LAST_TOPO_NONRECURSIVE_REFINEMENTS: AtomicUsize = AtomicUsize::new(0);

/// Returns the cumulative count of non-recursive batch refinements
/// (summary + ssa-summary + body + auth inserts) persisted to
/// `global_summaries` during the most recent `run_topo_batches` call.
/// Reset to zero at the start of each invocation.
pub fn last_topo_nonrecursive_refinements() -> usize {
    LAST_TOPO_NONRECURSIVE_REFINEMENTS.load(Ordering::Relaxed)
}

/// Returns `true` when topo-pass-2 cross-batch summary refinement is
/// enabled.  Default: enabled.  Set `NYX_TOPO_REFINE=0` (or `false`)
/// to fall back to the legacy non-recursive branch that runs
/// [`run_rules_on_file`] without persisting refined SSA / body / auth
/// artifacts to `global_summaries`.
fn topo_refine_enabled() -> bool {
    match std::env::var("NYX_TOPO_REFINE") {
        Ok(v) => !matches!(v.as_str(), "0" | "false" | "FALSE" | "False"),
        Err(_) => true,
    }
}

/// Run `f` over `items` on the rayon pool, handing out the largest files
/// first, and return the results in `items` order.
///
/// A plain `par_iter` visits files in path order, so a multi-megabyte
/// bundle that sorts last starts last and runs alone while every other
/// worker idles.  Dispatching by descending file size (ties by position)
/// from a shared cursor starts the long jobs first and lets the short ones
/// backfill.  Results are slotted back by input index, so everything
/// downstream (summary merge order, diagnostics order) sees exactly what
/// the ordered `par_iter().map().collect()` produced.
fn par_map_largest_first<T, R, F>(items: &[T], f: F) -> Vec<R>
where
    T: AsRef<Path> + Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    let n = items.len();
    let workers = rayon::current_num_threads().min(n);
    if workers <= 1 {
        return items.iter().map(&f).collect();
    }
    let sizes: Vec<u64> = items
        .iter()
        .map(|p| std::fs::metadata(p.as_ref()).map_or(0, |m| m.len()))
        .collect();
    let mut order: Vec<usize> = (0..n).collect();
    order.sort_by_key(|&i| (std::cmp::Reverse(sizes[i]), i));
    let cursor = std::sync::atomic::AtomicUsize::new(0);
    let slots: Vec<std::sync::Mutex<Option<R>>> =
        (0..n).map(|_| std::sync::Mutex::new(None)).collect();
    rayon::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|_| {
                loop {
                    let k = cursor.fetch_add(1, Ordering::Relaxed);
                    if k >= n {
                        break;
                    }
                    let i = order[k];
                    let r = f(&items[i]);
                    *slots[i].lock().unwrap_or_else(|e| e.into_inner()) = Some(r);
                }
            });
        }
    });
    slots
        .into_iter()
        .map(|m| {
            m.into_inner()
                .unwrap_or_else(|e| e.into_inner())
                .expect("every slot is filled before the scope ends")
        })
        .collect()
}

/// The findings of a non-recursive pass-2 analysis plus its summary writes,
/// in the order the batch merge applies them: coarse summaries, SSA
/// summaries, callee bodies, auth summaries.
fn refined_outputs(
    r: crate::ast::FusedResult,
    root: Option<&str>,
    mg: Option<&crate::resolve::ModuleGraph>,
) -> UnitOutputs {
    let mut ops = Vec::with_capacity(
        r.summaries.len() + r.ssa_summaries.len() + r.ssa_bodies.len() + r.auth_summaries.len(),
    );
    for s in r.summaries {
        let key = s.func_key_with_resolver(root, mg);
        ops.push(GsOp::Func(key, s));
    }
    ops.extend(r.ssa_summaries.into_iter().map(|(k, s)| GsOp::Ssa(k, s)));
    ops.extend(r.ssa_bodies.into_iter().map(|(k, b)| GsOp::Body(k, b)));
    ops.extend(r.auth_summaries.into_iter().map(|(k, a)| GsOp::Auth(k, a)));
    UnitOutputs {
        diags: r.diags,
        ops,
    }
}

/// Run pass 2 analysis on a sequence of topo-ordered file batches.
///
/// Batches come from [`crate::callgraph::scc_file_batches_with_metadata`],
/// one level of the file dependency DAG each, so the files of a batch run
/// in parallel against the same `global_summaries` state and their
/// refinements are merged back in batch order after the parallel section.
/// For batches with recursion, iterates until summaries converge (bounded
/// by [`SCC_FIXPOINT_SAFETY_CAP`]).  Updates `global_summaries` between
/// batches so later callers see refined callee context.
///
/// `call_graph` is required by the Phase-B worklist: after each
/// iteration we compute the set of FuncKeys whose summary changed,
/// fan out to their callers via the call graph, and only re-analyse
/// files that contain a caller of a changed key in the next iteration.
/// This reduces per-iteration cost from O(|batch.files|) to
/// O(|dirty_files|), which is typically a small fraction of the
/// batch for SCCs larger than 4 to 8 functions.
///
/// When `call_graph` is missing an edge (e.g. a summary was inserted
/// after graph construction), we conservatively fall back to
/// re-analysing the full batch, correctness is preserved at the cost
/// of the worklist optimisation for that iteration.
#[allow(clippy::too_many_arguments)]
fn run_topo_batches(
    batches: &[FileBatch<'_>],
    orphans: &[&PathBuf],
    global_summaries: &mut GlobalSummaries,
    call_graph: &CallGraph,
    cfg: &Config,
    scan_root: Option<&Path>,
    pb: &ProgressBar,
    progress: Option<&Arc<ScanProgress>>,
    logs: Option<&Arc<ScanLogCollector>>,
    incr: Option<&Pass2Cache>,
    prepared_files: Option<&PreparedFiles>,
) -> Vec<Diag> {
    let root_str = scan_root.map(|r| r.to_string_lossy());
    let root_str_ref = root_str.as_deref();
    let mut result: Vec<Diag> = Vec::new();

    // Reset the observability counter for this invocation so tests and
    // diagnostics always see fresh data.
    LAST_SCC_MAX_ITERATIONS.store(0, Ordering::Relaxed);
    LAST_TOPO_NONRECURSIVE_REFINEMENTS.store(0, Ordering::Relaxed);

    let refine_nonrecursive = topo_refine_enabled();
    let preparation = Preparation::reuse(prepared_files);

    for (batch_idx, batch) in batches.iter().enumerate() {
        if batch.has_mutual_recursion {
            // A recursive batch is cached as one unit: reuse replays every
            // summary write its fixed-point loop made, in order.
            let unit = incr.map(|c| {
                (
                    c,
                    incremental::unit_key(UnitKind::Batch, &batch.files),
                    incremental::batch_shape(batch, call_graph, scan_root, cfg),
                )
            });
            let mut verify_against: Option<UnitOutputs> = None;
            if let Some((c, key, shape)) = &unit
                && let Some(hit) =
                    c.lookup(key, UnitKind::Batch, &batch.files, *shape, global_summaries)
            {
                if c.verify() {
                    verify_against = Some(hit.outputs);
                } else {
                    LAST_SCC_MAX_ITERATIONS.fetch_max(hit.iterations, Ordering::Relaxed);
                    let UnitOutputs { diags, ops } = hit.outputs;
                    for op in ops {
                        op.apply(global_summaries);
                    }
                    pb.inc(batch.files.len() as u64);
                    if let Some(p) = progress {
                        p.inc_analyzed(batch.files.len() as u64);
                        p.inc_batches_completed(1);
                    }
                    result.extend(diags);
                    continue;
                }
            }
            let mut batch_trace = crate::summary::deps::DepTrace::default();
            let mut batch_ops: Vec<GsOp> = Vec::new();
            let mut batch_written: rustc_hash::FxHashSet<crate::symbol::FuncKey> =
                rustc_hash::FxHashSet::default();
            let mut batch_complete = true;

            // SCC fixed-point: iterate until summaries converge (snapshot
            // equality) or we hit the safety cap.
            //
            // `batch.cross_file` distinguishes SCCs whose recursion
            // spans multiple files.  These require joint
            // summary + inline-cache convergence.  Today the per-file
            // inline cache is reconstructed fresh in `analyse_file` so
            // summary convergence implicitly implies inline convergence
            // (monotone summaries ⇒ deterministic inline results).  The
            // `cross_file` flag is threaded through so that cap-hit
            // diagnostics can report the more specific cause.
            let scc_cap = effective_scc_cap();
            let cross_file_scc = batch.cross_file;
            if cross_file_scc {
                tracing::debug!(
                    batch = batch_idx,
                    files = batch.files.len(),
                    "cross-file SCC fixed-point: iterating with joint \
                     summary + inline convergence"
                );
            }
            let mut converged = false;
            let mut iters_used: usize = 0;
            // Ring buffer of per-iteration change-set sizes, used to
            // classify the reason when the cap actually fires.  Bounded
            // at 4 entries so the memory overhead is negligible even
            // with a 64-iter budget; the classifier only needs the tail.
            let mut delta_trajectory: smallvec::SmallVec<[u32; 4]> = smallvec::SmallVec::new();

            // SCC fixpoint worklist: files to re-analyse in this iteration.
            // Initialised to the full batch so iteration 0 behaves like
            // the unconditional re-analysis; subsequent iterations prune
            // to files containing a caller of a changed summary.
            //
            // Storing `PathBuf` clones (matching how the rest of the
            // SCC loop identifies files) so membership tests are cheap
            // HashSet lookups.
            let mut dirty_files: HashSet<std::path::PathBuf> =
                batch.files.iter().map(|p| (*p).clone()).collect();

            // Per-file diag cache: retains the most-recent iteration's
            // diagnostics for each file.  When Phase-B skips a clean
            // file in iteration N, its diags from iteration N-1 are
            // still in this map, preserving final-iteration
            // completeness.
            let mut diags_by_file: HashMap<std::path::PathBuf, Vec<Diag>> = HashMap::new();

            // Namespaces that own a key whose summary changed in the most
            // recent iteration.  Read after a cap hit to find the
            // fixed-point groups that were still moving.
            let mut last_changed_namespaces: HashSet<String> = HashSet::new();

            // Set when the summaries return to an earlier state, so the
            // loop could only repeat that cycle until the cap.
            let mut cycle = SccCycleDetector::new();
            let mut cycle_period: Option<usize> = None;

            for iter in 0..scc_cap {
                iters_used = iter + 1;
                // Only the summaries of the files re-analysed below can
                // change in this iteration, so the log of their pre-write
                // values is all the convergence check needs.
                let mut change_log = crate::summary::SummaryChangeLog::new();

                // Phase-B: restrict this iteration's analysis to dirty
                // files only.  `batch.files` is the authoritative list
                // for ordering / membership; `dirty_files` filters.
                let iter_files: Vec<&PathBuf> = batch
                    .files
                    .iter()
                    .filter(|p| dirty_files.contains(**p))
                    .copied()
                    .collect();

                #[cfg(feature = "dynamic")]
                #[allow(clippy::type_complexity)]
                let batch_results: Vec<(
                    std::path::PathBuf,
                    // `false` when this file's read or analysis failed this
                    // iteration. A failed file must NOT overwrite the diags it
                    // produced in an earlier successful iteration with an empty
                    // vector, so the result loop below skips the diags cache
                    // update when this flag is false.
                    bool,
                    Vec<Diag>,
                    Vec<crate::summary::FuncSummary>,
                    Vec<(
                        crate::symbol::FuncKey,
                        crate::summary::ssa_summary::SsaFuncSummary,
                    )>,
                    Vec<(
                        crate::symbol::FuncKey,
                        crate::taint::ssa_transfer::CalleeSsaBody,
                    )>,
                    crate::summary::deps::DepTrace,
                )> = par_map_largest_first(&iter_files, |path| {
                    if let Some(p) = progress {
                        p.set_current_file(&path.to_string_lossy());
                    }
                    let bytes = match std::fs::read(path) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!(
                                "pass 2 (SCC iter {}): cannot read {}: {e}",
                                iter,
                                path.display()
                            );
                            if let Some(l) = logs {
                                l.warn(
                                    format!("Cannot read file for pass 2: {e}"),
                                    Some(path.display().to_string()),
                                    None,
                                );
                            }
                            return (
                                path.to_path_buf(),
                                false,
                                vec![],
                                vec![],
                                vec![],
                                vec![],
                                Default::default(),
                            );
                        }
                    };
                    let (res, trace) = incremental::traced(incr, || {
                        recover_or_propagate(cfg.scanner.enable_panic_recovery, path, logs, || {
                            analyse_file_fused_with_preparation(
                                &bytes,
                                path,
                                cfg,
                                Some(global_summaries),
                                scan_root,
                                preparation,
                            )
                        })
                    });
                    match res {
                        Ok(r) => {
                            pb.inc(0); // don't double-count iterations in progress bar
                            (
                                path.to_path_buf(),
                                true,
                                r.diags,
                                r.summaries,
                                r.ssa_summaries,
                                r.ssa_bodies,
                                trace,
                            )
                        }
                        Err(e) => {
                            tracing::warn!("pass 2 (SCC iter {}): {}: {e}", iter, path.display());
                            if let Some(l) = logs {
                                l.warn(
                                    format!("Pass 2 (SCC iter {iter}) analysis failed: {e}"),
                                    Some(path.display().to_string()),
                                    None,
                                );
                            }
                            (
                                path.to_path_buf(),
                                false,
                                vec![],
                                vec![],
                                vec![],
                                vec![],
                                Default::default(),
                            )
                        }
                    }
                });

                #[cfg(not(feature = "dynamic"))]
                #[allow(clippy::type_complexity)]
                let batch_results: Vec<(
                    std::path::PathBuf,
                    // `false` when this file's read or analysis failed this
                    // iteration. A failed file must NOT overwrite the diags it
                    // produced in an earlier successful iteration with an empty
                    // vector, so the result loop below skips the diags cache
                    // update when this flag is false.
                    bool,
                    Vec<Diag>,
                    Vec<crate::summary::FuncSummary>,
                    Vec<(
                        crate::symbol::FuncKey,
                        crate::summary::ssa_summary::SsaFuncSummary,
                    )>,
                    crate::summary::deps::DepTrace,
                )> = par_map_largest_first(&iter_files, |path| {
                    if let Some(p) = progress {
                        p.set_current_file(&path.to_string_lossy());
                    }
                    let bytes = match std::fs::read(path) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!(
                                "pass 2 (SCC iter {}): cannot read {}: {e}",
                                iter,
                                path.display()
                            );
                            if let Some(l) = logs {
                                l.warn(
                                    format!("Cannot read file for pass 2: {e}"),
                                    Some(path.display().to_string()),
                                    None,
                                );
                            }
                            return (
                                path.to_path_buf(),
                                false,
                                vec![],
                                vec![],
                                vec![],
                                Default::default(),
                            );
                        }
                    };
                    let (res, trace) = incremental::traced(incr, || {
                        recover_or_propagate(cfg.scanner.enable_panic_recovery, path, logs, || {
                            crate::ast::analyse_file_fused_for_recursive_batch(
                                &bytes,
                                path,
                                cfg,
                                global_summaries,
                                scan_root,
                                preparation,
                            )
                        })
                    });
                    match res {
                        Ok(r) => {
                            pb.inc(0); // don't double-count iterations in progress bar
                            (
                                path.to_path_buf(),
                                true,
                                r.diags,
                                r.summaries,
                                r.ssa_summaries,
                                trace,
                            )
                        }
                        Err(e) => {
                            tracing::warn!("pass 2 (SCC iter {}): {}: {e}", iter, path.display());
                            if let Some(l) = logs {
                                l.warn(
                                    format!("Pass 2 (SCC iter {iter}) analysis failed: {e}"),
                                    Some(path.display().to_string()),
                                    None,
                                );
                            }
                            (
                                path.to_path_buf(),
                                false,
                                vec![],
                                vec![],
                                vec![],
                                Default::default(),
                            )
                        }
                    }
                });

                let mut ssa_count: usize = 0;
                let mg = cfg.module_graph.as_deref();
                #[cfg(feature = "dynamic")]
                for (path, analysis_ok, diags, summaries, ssa_summaries, _ssa_bodies, trace) in
                    batch_results
                {
                    if unit.is_some() {
                        batch_complete &= analysis_ok;
                        batch_trace.merge(trace);
                    }
                    // Phase-B: replace (not append) this file's diags
                    // so the cache always reflects the latest
                    // iteration's output.  Clean files skipped this
                    // iteration retain their previous diags.
                    //
                    // A file whose read or analysis FAILED this iteration is
                    // not "clean" but must be treated like one for the diags
                    // cache: overwriting with the empty vector would erase
                    // findings the same file produced in an earlier successful
                    // iteration. Its (empty) summaries are likewise a no-op
                    // below, leaving the previous iteration's summaries intact.
                    if analysis_ok {
                        diags_by_file.insert(path, diags);
                    }

                    for s in summaries {
                        let key = s.func_key_with_resolver(root_str_ref, mg);
                        if unit.is_some() {
                            batch_ops.push(GsOp::Func(key.clone(), s.clone()));
                        }
                        global_summaries.insert_tracked(key, s, &mut change_log);
                    }

                    for (key, ssa_sum) in ssa_summaries {
                        if unit.is_some() {
                            batch_ops.push(GsOp::Ssa(key.clone(), ssa_sum.clone()));
                        }
                        global_summaries.insert_ssa_tracked(key, ssa_sum, &mut change_log);
                        ssa_count += 1;
                    }
                }

                #[cfg(not(feature = "dynamic"))]
                for (path, analysis_ok, diags, summaries, ssa_summaries, trace) in batch_results {
                    if unit.is_some() {
                        batch_complete &= analysis_ok;
                        batch_trace.merge(trace);
                    }
                    // Phase-B: replace (not append) this file's diags
                    // so the cache always reflects the latest
                    // iteration's output.  Clean files skipped this
                    // iteration retain their previous diags.
                    //
                    // A file whose read or analysis FAILED this iteration is
                    // not "clean" but must be treated like one for the diags
                    // cache: overwriting with the empty vector would erase
                    // findings the same file produced in an earlier successful
                    // iteration. Its (empty) summaries are likewise a no-op
                    // below, leaving the previous iteration's summaries intact.
                    if analysis_ok {
                        diags_by_file.insert(path, diags);
                    }

                    for s in summaries {
                        let key = s.func_key_with_resolver(root_str_ref, mg);
                        if unit.is_some() {
                            batch_ops.push(GsOp::Func(key.clone(), s.clone()));
                        }
                        global_summaries.insert_tracked(key, s, &mut change_log);
                    }

                    for (key, ssa_sum) in ssa_summaries {
                        if unit.is_some() {
                            batch_ops.push(GsOp::Ssa(key.clone(), ssa_sum.clone()));
                        }
                        global_summaries.insert_ssa_tracked(key, ssa_sum, &mut change_log);
                        ssa_count += 1;
                    }
                }

                if unit.is_some() {
                    batch_written.extend(change_log.written_keys().cloned());
                }

                // Phase-B: collect the exact set of FuncKeys whose
                // summary changed this iteration, and derive the next
                // iteration's dirty-file set from it.
                //
                // A file becomes dirty for iteration N+1 iff it
                // contains at least one caller of a FuncKey that
                // changed in iteration N.  If no key changed, the
                // iteration converged and the dirty set is empty.
                let changed_cap_keys = change_log.changed_cap_keys(global_summaries);
                let changed_ssa_keys = change_log.changed_ssa_keys(global_summaries);
                let ssa_converged = changed_ssa_keys.is_empty();
                let iter_converged = changed_cap_keys.is_empty() && ssa_converged;
                // Both values of every changed SSA summary, for tracking
                // down a batch that does not converge.
                if tracing::enabled!(tracing::Level::TRACE) {
                    for k in &changed_ssa_keys {
                        tracing::trace!(
                            batch = batch_idx,
                            iteration = iter,
                            key = %k,
                            before = ?change_log.ssa_before(k),
                            after = ?global_summaries.get_ssa(k),
                            "SCC SSA summary changed"
                        );
                    }
                }
                let all_changed_keys: HashSet<crate::symbol::FuncKey> =
                    changed_cap_keys.union(&changed_ssa_keys).cloned().collect();
                last_changed_namespaces = all_changed_keys
                    .iter()
                    .map(|k| k.namespace.clone())
                    .collect();
                let changed_caps_count = changed_cap_keys.len();
                let changed_ssa_count = changed_ssa_keys.len();
                let iter_delta = changed_caps_count + changed_ssa_count;
                if delta_trajectory.len() == 4 {
                    delta_trajectory.remove(0);
                }
                delta_trajectory.push(iter_delta as u32);

                // Recompute dirty_files for the next iteration: every
                // file in the batch that owns at least one caller of a
                // changed key.  Fall back to the full batch when the
                // call graph does not resolve any caller (e.g. all
                // changes happened in leaf functions that no one in
                // this batch calls, rare but must not regress to
                // missed analysis).
                let namespaces_needing_reanalysis =
                    crate::callgraph::namespaces_for_callers(call_graph, &all_changed_keys);
                let next_dirty: HashSet<std::path::PathBuf> = batch
                    .files
                    .iter()
                    .filter(|p| {
                        let abs = p.to_string_lossy();
                        let rel = crate::symbol::namespace_with_package(&abs, root_str_ref, mg);
                        namespaces_needing_reanalysis.contains(&rel)
                    })
                    .map(|p| (*p).clone())
                    .collect();
                dirty_files = next_dirty;

                tracing::debug!(
                    batch = batch_idx,
                    files = batch.files.len(),
                    recursive = true,
                    iteration = iter,
                    ssa_summaries_updated = ssa_count,
                    ssa_converged,
                    converged = iter_converged,
                    delta = iter_delta,
                    dirty_next = dirty_files.len(),
                    "SCC batch iteration"
                );
                // Phase-B strengthened fixpoint: converged iff no
                // summary changed (snapshot equality) *and* no
                // downstream caller remains to reprocess.  The latter
                // catches the rare case where snapshot equality holds
                // by coincidence but the call graph would still have
                // requested re-analysis.  In practice one implies the
                // other; asserting both is a defensive invariant.
                if iter_converged && dirty_files.is_empty() {
                    converged = true;
                    break;
                }
                if iter_converged {
                    // Snapshots equal but dirty_files non-empty is
                    // anomalous, log and treat as converged
                    // (snapshot equality is the correctness-preserving
                    // signal).
                    tracing::debug!(
                        batch = batch_idx,
                        dirty = dirty_files.len(),
                        "SCC converged by snapshot but dirty_files non-empty; \
                         call graph disagrees with summary diff, accepting \
                         snapshot as authoritative"
                    );
                    converged = true;
                    break;
                }

                let gs: &GlobalSummaries = global_summaries;
                let changes: Vec<(crate::symbol::FuncKey, u64, u64)> = all_changed_keys
                    .iter()
                    .map(|k| {
                        let before = if cycle.knows(k) {
                            0
                        } else {
                            let (caps, ssa) = change_log.values_before(gs, k);
                            summary_fingerprint(caps.as_ref(), ssa)
                        };
                        let caps_now = gs.get(k).map(crate::summary::caps_fingerprint);
                        let now = summary_fingerprint(caps_now.as_ref(), gs.get_ssa(k));
                        (k.clone(), before, now)
                    })
                    .collect();
                if let Some(period) = cycle.observe(iters_used, changes) {
                    tracing::debug!(
                        batch = batch_idx,
                        iteration = iter,
                        period,
                        "SCC batch summaries repeat an earlier state; stopping"
                    );
                    cycle_period = Some(period);
                    break;
                }
            }
            LAST_SCC_MAX_ITERATIONS.fetch_max(iters_used, Ordering::Relaxed);

            // Emit per-batch telemetry record (no-op unless
            // NYX_CONVERGENCE_TELEMETRY=1).  Recorded regardless of
            // converged / cap-hit so the downstream distribution
            // analysis sees early-convergence runs too.
            crate::convergence_telemetry::record(
                crate::convergence_telemetry::ConvergenceEvent::SccBatch(
                    crate::convergence_telemetry::SccBatchRecord {
                        schema: crate::convergence_telemetry::SCHEMA_VERSION,
                        batch_index: batch_idx,
                        file_count: batch.files.len(),
                        cross_file: cross_file_scc,
                        iterations: iters_used,
                        cap: scc_cap,
                        converged,
                        trajectory: delta_trajectory.clone(),
                    },
                ),
            );

            // A recursive batch holds every recursive file of one level,
            // so it can mix unrelated fixed-point groups.  On a cap hit,
            // only a group whose own summaries still changed in the last
            // iteration is unconverged.  A group that settled earlier keeps
            // its findings untagged, even when one of its files was
            // re-analysed because it calls into a group that kept moving;
            // that matches how callers outside the SCC were always
            // treated.  If no changed key maps to a file of the batch,
            // fall back to tagging every group.
            let cap_hit = if converged {
                None
            } else {
                let reason = match cycle_period {
                    Some(period) => crate::engine_notes::CapHitReason::SuspectedOscillation {
                        period: u8::try_from(period).unwrap_or(u8::MAX),
                        trajectory: delta_trajectory.clone(),
                    },
                    None => crate::engine_notes::CapHitReason::classify(&delta_trajectory),
                };
                let mg = cfg.module_graph.as_deref();
                let mut unconverged_groups: HashSet<usize> = batch
                    .files
                    .iter()
                    .enumerate()
                    .filter(|(_, p)| {
                        let abs = p.to_string_lossy();
                        let ns = crate::symbol::namespace_with_package(&abs, root_str_ref, mg);
                        last_changed_namespaces.contains(&ns)
                    })
                    .map(|(i, _)| batch.group_of(i))
                    .collect();
                if unconverged_groups.is_empty() {
                    unconverged_groups =
                        (0..batch.files.len()).map(|i| batch.group_of(i)).collect();
                }
                let unconverged_files = (0..batch.files.len())
                    .filter(|&i| unconverged_groups.contains(&batch.group_of(i)))
                    .count();
                tracing::warn!(
                    batch = batch_idx,
                    files = batch.files.len(),
                    unconverged_files,
                    iterations = iters_used,
                    cap = scc_cap,
                    cross_file = cross_file_scc,
                    reason = reason.tag(),
                    "SCC batch did not converge, results may be imprecise. \
                     Hitting the cap usually indicates a very large \
                     mutually-recursive region; summaries that cycle \
                     (reason suspected_oscillation) indicate a non-monotone \
                     summary refinement. Please file a bug with a reproducer."
                );
                if let Some(l) = logs {
                    l.warn(
                        format!(
                            "SCC batch {batch_idx} ({unconverged_files} of {} files, \
                             cross_file={cross_file_scc}) did not converge in \
                             {iters_used} iterations (cap {scc_cap}, reason={})",
                            batch.files.len(),
                            reason.tag()
                        ),
                        None,
                        None,
                    );
                }
                Some((reason, unconverged_groups))
            };

            // Flatten per-file diags in batch order for deterministic
            // output.  Files that were in the batch but never made dirty
            // (shouldn't happen, iter 0 runs all of them) are skipped
            // silently.
            //
            // Findings of an unconverged group are tagged so operators
            // know the results are potentially imprecise. Cap confidence
            // at Low (overriding any higher pre-set) and append a note to
            // the evidence so downstream UIs / reviewers can surface the
            // degradation.  Cross-file groups get a tighter note prefix
            // so the precision cause is explicit.
            let mut iteration_diags: Vec<Diag> = Vec::new();
            for (i, p) in batch.files.iter().enumerate() {
                let Some(mut v) = diags_by_file.remove(*p) else {
                    continue;
                };
                if let Some((reason, unconverged_groups)) = &cap_hit {
                    let group = batch.group_of(i);
                    if unconverged_groups.contains(&group) {
                        tag_unconverged_findings(
                            &mut v,
                            iters_used,
                            scc_cap,
                            batch.group_is_cross_file(group),
                            reason.clone(),
                        );
                    }
                }
                iteration_diags.extend(v);
            }
            // Count progress for these files once.
            pb.inc(batch.files.len() as u64);
            if let Some(p) = progress {
                p.inc_analyzed(batch.files.len() as u64);
                p.inc_batches_completed(1);
            }
            if let Some((c, key, shape)) = &unit {
                let outputs = UnitOutputs {
                    diags: iteration_diags,
                    ops: batch_ops,
                };
                let view = UnitOutputsView::all(&outputs);
                let matches = verify_against
                    .as_ref()
                    .is_some_and(|cached| c.check(key, cached, &view));
                // A file that failed to read or analyse keeps the batch out of
                // the cache, so the next scan retries it.
                if batch_complete
                    && !matches
                    && let Some(bytes) = incremental::encode_outputs(&view)
                {
                    batch_trace.retain_external(&batch_written);
                    c.store(
                        key,
                        UnitKind::Batch,
                        &batch.files,
                        *shape,
                        iters_used,
                        batch_trace,
                        &bytes,
                    );
                }
                iteration_diags = outputs.diags;
            }
            result.extend(iteration_diags);
        } else if refine_nonrecursive {
            // Non-recursive batch with cross-batch refinement.
            //
            // Run `analyse_file_fused` so the batch produces refined
            // FuncSummary / SsaFuncSummary / CalleeSsaBody / AuthCheckSummary
            // artifacts on top of pass-1's output.  After the batch's
            // parallel section completes, persist those refinements into
            // `global_summaries` sequentially.  Subsequent batches in
            // topo order (caller-most batches) then resolve their call
            // sites against the refined cross-file context, the final
            // step in the callee-first topo pipeline that pass-2
            // sequencing was always meant to deliver.
            //
            // Opt out via `NYX_TOPO_REFINE=0` if a precision regression
            // surfaces; the legacy `run_rules_on_file` branch stays
            // available for triage.
            let mg = cfg.module_graph.as_deref();
            let batch_results: Vec<UnitOutputs> = par_map_largest_first(&batch.files, |path| {
                if let Some(p) = progress {
                    p.set_current_file(&path.to_string_lossy());
                }
                let unit = incr.map(|c| (c, incremental::unit_key(UnitKind::File, &[*path])));
                let mut verify_against: Option<UnitOutputs> = None;
                if let Some((c, key)) = &unit
                    && let Some(hit) = c.lookup(key, UnitKind::File, &[*path], 0, global_summaries)
                {
                    if !c.verify() {
                        pb.inc(1);
                        if let Some(p) = progress {
                            p.inc_analyzed(1);
                        }
                        return hit.outputs;
                    }
                    verify_against = Some(hit.outputs);
                }
                let bytes = match std::fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!(
                            "pass 2 (non-recursive): cannot read {}: {e}",
                            path.display()
                        );
                        if let Some(l) = logs {
                            l.warn(
                                format!("Cannot read file for pass 2: {e}"),
                                Some(path.display().to_string()),
                                None,
                            );
                        }
                        pb.inc(1);
                        if let Some(p) = progress {
                            p.inc_analyzed(1);
                        }
                        return UnitOutputs::default();
                    }
                };
                let (res, trace) = incremental::traced(incr, || {
                    recover_or_propagate(cfg.scanner.enable_panic_recovery, path, logs, || {
                        analyse_file_fused_with_preparation(
                            &bytes,
                            path,
                            cfg,
                            Some(global_summaries),
                            scan_root,
                            preparation,
                        )
                    })
                });
                match res {
                    Ok(r) => {
                        pb.inc(1);
                        if let Some(p) = progress {
                            p.inc_analyzed(1);
                        }
                        let outputs = refined_outputs(r, root_str_ref, mg);
                        if let Some((c, key)) = &unit {
                            let view = UnitOutputsView::without_noops(&outputs, global_summaries);
                            let matches = verify_against
                                .as_ref()
                                .is_some_and(|cached| c.check(key, cached, &view));
                            if !matches && let Some(bytes) = incremental::encode_outputs(&view) {
                                c.store(key, UnitKind::File, &[*path], 0, 0, trace, &bytes);
                            }
                        }
                        outputs
                    }
                    Err(e) => {
                        tracing::warn!("pass 2 (non-recursive): {}: {e}", path.display());
                        if let Some(l) = logs {
                            l.warn(
                                format!("Pass 2 analysis failed: {e}"),
                                Some(path.display().to_string()),
                                None,
                            );
                        }
                        pb.inc(1);
                        if let Some(p) = progress {
                            p.inc_analyzed(1);
                        }
                        UnitOutputs::default()
                    }
                }
            });

            // Sequential persistence: union refined artifacts back into
            // `global_summaries` so caller-most batches see them.
            let mut batch_diags: Vec<Diag> = Vec::new();
            let mut refined_summaries: usize = 0;
            let mut refined_ssa: usize = 0;
            let mut refined_bodies: usize = 0;
            let mut refined_auth: usize = 0;
            for outputs in batch_results {
                batch_diags.extend(outputs.diags);
                for op in outputs.ops {
                    match op {
                        GsOp::Func(..) => refined_summaries += 1,
                        GsOp::Ssa(..) => refined_ssa += 1,
                        GsOp::Body(..) => refined_bodies += 1,
                        GsOp::Auth(..) => refined_auth += 1,
                    }
                    op.apply(global_summaries);
                }
            }
            let total_refinements = refined_summaries + refined_ssa + refined_bodies + refined_auth;
            LAST_TOPO_NONRECURSIVE_REFINEMENTS.fetch_add(total_refinements, Ordering::Relaxed);

            tracing::debug!(
                batch = batch_idx,
                files = batch.files.len(),
                recursive = false,
                refined_summaries,
                refined_ssa,
                refined_bodies,
                refined_auth,
                "non-recursive batch complete (refinements persisted)"
            );
            if let Some(p) = progress {
                p.inc_batches_completed(1);
            }
            result.extend(batch_diags);
        } else {
            // Legacy non-recursive batch (NYX_TOPO_REFINE=0): single
            // pass that discards refined SSA / body / auth artifacts.
            let batch_diags: Vec<Diag> = par_map_largest_first(&batch.files, |path| {
                if let Some(p) = progress {
                    p.set_current_file(&path.to_string_lossy());
                }
                let d = match recover_or_propagate(
                    cfg.scanner.enable_panic_recovery,
                    path,
                    logs,
                    || run_pass2_rules_on_file(path, cfg, global_summaries, scan_root, preparation),
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::warn!("pass 2: {}: {e}", path.display());
                        if let Some(l) = logs {
                            l.warn(
                                format!("Pass 2 analysis failed: {e}"),
                                Some(path.display().to_string()),
                                None,
                            );
                        }
                        vec![]
                    }
                };
                pb.inc(1);
                if let Some(p) = progress {
                    p.inc_analyzed(1);
                }
                d
            })
            .into_iter()
            .flatten()
            .collect();

            tracing::debug!(
                batch = batch_idx,
                files = batch.files.len(),
                recursive = false,
                "non-recursive batch complete (legacy, refinement disabled)"
            );
            if let Some(p) = progress {
                p.inc_batches_completed(1);
            }
            result.extend(batch_diags);
        }
    }

    // Orphan files (no functions in call graph), process last, single pass.
    if !orphans.is_empty() {
        let orphan_diags: Vec<Diag> = par_map_largest_first(orphans, |path| {
            if let Some(p) = progress {
                p.set_current_file(&path.to_string_lossy());
            }
            let unit = incr.map(|c| (c, incremental::unit_key(UnitKind::Orphan, &[*path])));
            let mut verify_against: Option<UnitOutputs> = None;
            if let Some((c, key)) = &unit
                && let Some(hit) = c.lookup(key, UnitKind::Orphan, &[*path], 0, global_summaries)
            {
                if !c.verify() {
                    pb.inc(1);
                    if let Some(p) = progress {
                        p.inc_analyzed(1);
                    }
                    return hit.outputs.diags;
                }
                verify_against = Some(hit.outputs);
            }
            let (res, trace) = incremental::traced(incr, || {
                recover_or_propagate(cfg.scanner.enable_panic_recovery, path, logs, || {
                    run_pass2_rules_on_file(path, cfg, global_summaries, scan_root, preparation)
                })
            });
            let d = match res {
                Ok(d) => {
                    if let Some((c, key)) = &unit {
                        let outputs = UnitOutputs {
                            diags: d,
                            ops: Vec::new(),
                        };
                        let view = UnitOutputsView::all(&outputs);
                        let matches = verify_against
                            .as_ref()
                            .is_some_and(|cached| c.check(key, cached, &view));
                        if !matches && let Some(bytes) = incremental::encode_outputs(&view) {
                            c.store(key, UnitKind::Orphan, &[*path], 0, 0, trace, &bytes);
                        }
                        outputs.diags
                    } else {
                        d
                    }
                }
                Err(e) => {
                    tracing::warn!("pass 2: {}: {e}", path.display());
                    if let Some(l) = logs {
                        l.warn(
                            format!("Pass 2 analysis failed: {e}"),
                            Some(path.display().to_string()),
                            None,
                        );
                    }
                    vec![]
                }
            };
            pb.inc(1);
            if let Some(p) = progress {
                p.inc_analyzed(1);
            }
            d
        })
        .into_iter()
        .flatten()
        .collect();
        if let Some(p) = progress {
            p.inc_batches_completed(1);
        }
        result.extend(orphan_diags);
    }

    result
}

// Two-pass scanning (no index)

/// Walk the filesystem and perform a two-pass scan:
///
///  **Pass 1**: parse every file and extract function summaries.
///  **Pass 2**: run taint analysis with the merged cross-file summaries,
///              reusing the retained syntax and local CFG of unchanged files.
///
/// AST pattern queries are run during pass 2 (they don't depend on summaries).
pub(crate) fn scan_filesystem(
    root: &Path,
    cfg: &Config,
    show_progress: bool,
) -> NyxResult<Vec<Diag>> {
    scan_filesystem_with_observer(root, cfg, show_progress, None, None, None, None, None)
        .map(|(diags, _surface_map)| diags)
}

/// Same as [`scan_filesystem`] but additionally returns the `SurfaceMap`
/// built from the post-pass-2 view.  The non-indexed path used to drop
/// the surface map on the floor; this entry-point lets `nyx surface` (and
/// other consumers that need the attack-surface model alongside the
/// findings) avoid running the analysis twice.
pub(crate) fn scan_filesystem_with_surface_map(
    root: &Path,
    cfg: &Config,
    show_progress: bool,
) -> NyxResult<(Vec<Diag>, crate::surface::SurfaceMap)> {
    scan_filesystem_with_observer(root, cfg, show_progress, None, None, None, None, None)
}

/// Walk the filesystem and perform a two-pass scan, optionally reporting
/// progress and metrics through the supplied atomic structs.
///
/// When `preview_tier_seen` is supplied, the observer sets it to `true` once
/// it encounters the first Preview-tier file (C / C++) in the walked set.
/// Used by the CLI to drive the one-time Preview-tier banner.
#[allow(clippy::too_many_arguments)]
pub(crate) fn scan_filesystem_with_observer(
    root: &Path,
    cfg: &Config,
    show_progress: bool,
    progress: Option<&Arc<ScanProgress>>,
    metrics: Option<&Arc<ScanMetrics>>,
    logs: Option<&Arc<ScanLogCollector>>,
    preview_tier_seen: Option<&Arc<AtomicBool>>,
    chain_reach_out: Option<&std::sync::OnceLock<crate::callgraph::FileReachMap>>,
) -> NyxResult<(Vec<Diag>, crate::surface::SurfaceMap)> {
    // Ensure framework context is available (handle sets it, but direct
    // callers like scan_no_index may not).
    let owned_cfg = ensure_framework_ctx(root, cfg);
    let cfg = owned_cfg.as_ref().unwrap_or(cfg);

    if let Some(p) = progress {
        p.set_stage(ScanStage::Discovering);
    }

    // ── Collect file list ────────────────────────────────────────────────
    let walk_start = std::time::Instant::now();
    let all_paths: Vec<PathBuf> = {
        let _span = tracing::info_span!("walk_files").entered();
        let (rx, handle) = spawn_file_walker(root, cfg);
        let paths: Vec<PathBuf> = rx.into_iter().flatten().collect();
        if let Err(err) = handle.join() {
            tracing::error!("walker thread panicked: {:#?}", err);
            if let Some(l) = logs {
                l.error("Walker thread panicked", None, Some(format!("{err:#?}")));
            }
        }
        paths
    };
    tracing::info!(file_count = all_paths.len(), "file walk complete");

    // ── Build TS/JS module graph once for the scan root ──────────────────
    // Phase 04: resolver foundation. The graph is built between walk and
    // pass 1 so every per-file analysis (CFG-time import classification,
    // pass-2 cross-file lookup) sees the same view. Build cost is bounded
    // (no AST parsing, manifests only) and the result lives behind an
    // `Arc` on `Config::module_graph`.
    let owned_cfg_with_graph = ensure_module_graph(root, cfg);
    let cfg = owned_cfg_with_graph.as_ref().unwrap_or(cfg);

    if let Some(flag) = preview_tier_seen {
        if all_paths.iter().any(|p| is_preview_tier_path(p)) {
            flag.store(true, Ordering::Relaxed);
        }
    }

    if let Some(p) = progress {
        p.record_walk_ms(walk_start.elapsed().as_millis() as u64);
        p.set_files_discovered(all_paths.len() as u64);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "File walk complete: {} files discovered in {}ms",
                all_paths.len(),
                walk_start.elapsed().as_millis()
            ),
            None,
        );
    }

    let needs_taint = matches!(
        cfg.scanner.mode,
        crate::utils::config::AnalysisMode::Full
            | crate::utils::config::AnalysisMode::Cfg
            | crate::utils::config::AnalysisMode::Taint
    );

    if !needs_taint {
        // ── AST-only: single fused pass (no cross-file context needed) ──
        if let Some(p) = progress {
            p.set_stage(ScanStage::Indexing);
        }
        if let Some(l) = logs {
            l.info("Starting AST-only analysis (no taint)", None);
        }
        let _span = tracing::info_span!("ast_only_analysis", files = all_paths.len()).entered();
        let pb = make_progress_bar(all_paths.len() as u64, "Analyzing", show_progress);

        let mut diags: Vec<Diag> = all_paths
            .par_iter()
            .flat_map_iter(|path| {
                let bytes = match std::fs::read(path) {
                    Ok(b) => b,
                    Err(e) => {
                        tracing::warn!("analysis: cannot read {}: {e}", path.display());
                        if let Some(l) = logs {
                            l.warn(
                                format!("Cannot read file: {e}"),
                                Some(path.display().to_string()),
                                None,
                            );
                        }
                        pb.inc(1);
                        if let Some(p) = progress {
                            p.inc_parsed(1);
                            p.inc_analyzed(1);
                            p.set_current_file(&path.to_string_lossy());
                        }
                        return Vec::<Diag>::new();
                    }
                };
                let result = match recover_or_propagate(
                    cfg.scanner.enable_panic_recovery,
                    path,
                    logs,
                    || analyse_file_fused(&bytes, path, cfg, None, Some(root)),
                ) {
                    Ok(r) => r.diags,
                    Err(e) => {
                        tracing::warn!("analysis: {}: {e}", path.display());
                        if let Some(l) = logs {
                            l.warn(
                                format!("Analysis failed: {e}"),
                                Some(path.display().to_string()),
                                None,
                            );
                        }
                        vec![]
                    }
                };
                pb.inc(1);
                if let Some(p) = progress {
                    p.inc_parsed(1);
                    p.inc_analyzed(1);
                    p.set_current_file(&path.to_string_lossy());
                }
                result
            })
            .collect();
        pb.finish_and_clear();

        if let Some(p) = progress {
            p.set_stage(ScanStage::Complete);
        }
        post_process_diags(&mut diags, cfg);
        // AST-only mode does not produce a SurfaceMap (no CFG / summaries).
        return Ok((diags, crate::surface::SurfaceMap::new()));
    }

    // ── Taint mode: two-pass with fused pass 1 ──────────────────────────
    //
    // Pass 1 (fused): parse + CFG (once!) → extract summaries + run
    //   AST queries + local taint + CFG structural analyses.
    //   Summaries are collected for the cross-file merge.
    //
    // Pass 2: re-run full analysis with global summaries injected. A
    //   bounded set of pass-1 syntax trees and local CFGs can be reused
    //   when the file bytes still match the pass-1 inputs.

    // ── Pass 1: fused summary extraction + parallel merge ──────────────
    //
    // Each rayon thread builds a local `GlobalSummaries` from its chunk,
    // then the per-thread maps are merged in a binary reduce tree.
    // This eliminates the serial merge_summaries bottleneck.
    if let Some(p) = progress {
        p.set_stage(ScanStage::Indexing);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Starting pass 1: extracting summaries from {} files",
                all_paths.len()
            ),
            None,
        );
    }
    let pass1_start = std::time::Instant::now();
    // Keep the pass-1 source snapshot for cross-file trace locations.
    let mut pass1_hashes = vec![None; all_paths.len()];
    let capture = Capture::from_env();
    let preparation = capture
        .as_ref()
        .map_or(Preparation::Fresh, Preparation::Record);
    let mut global_summaries: GlobalSummaries = {
        let _span = tracing::info_span!("pass1_fused", files = all_paths.len()).entered();
        let pb = make_progress_bar(
            all_paths.len() as u64,
            "Extracting summaries",
            show_progress,
        );
        let root_str = root.to_string_lossy();
        let mg = cfg.module_graph.as_deref();

        #[cfg(feature = "dynamic")]
        let gs = all_paths
            .par_iter()
            .zip(&mut pass1_hashes)
            .fold(GlobalSummaries::new, |mut local_gs, (path, digest)| {
                if let Ok(bytes) = std::fs::read(path) {
                    match recover_or_propagate(
                        cfg.scanner.enable_panic_recovery,
                        path,
                        logs,
                        || {
                            analyse_file_fused_with_preparation(
                                &bytes,
                                path,
                                cfg,
                                None,
                                Some(root),
                                preparation,
                            )
                        },
                    ) {
                        Ok(r) => {
                            *digest = Some(blake3::hash(&bytes));
                            // Extract lang slug before consuming summaries
                            let first_lang = r.summaries.first().map(|s| s.lang.clone());

                            for s in r.summaries {
                                let key = s.func_key_with_resolver(Some(&root_str), mg);
                                local_gs.insert(key, s);
                            }

                            // Insert SSA summaries keyed by FuncKey
                            if !r.ssa_summaries.is_empty() {
                                for (key, ssa_sum) in r.ssa_summaries {
                                    local_gs.insert_ssa(key, ssa_sum);
                                }
                            }

                            // Insert eligible callee bodies
                            for (key, body) in r.ssa_bodies {
                                local_gs.insert_body(key, body);
                            }

                            // Insert per-function auth-check summaries so
                            // pass 2's `run_auth_analysis` can lift helpers
                            // defined in other files.
                            for (key, auth_sum) in r.auth_summaries {
                                local_gs.insert_auth(key, auth_sum);
                            }

                            // Insert per-Python-file router-dep facts so
                            // pass 2's auth analysis can lift FastAPI
                            // router-level `dependencies=[Security(...)]`
                            // declarations across the
                            // `<parent>.include_router(<this_file>.<router>,
                            // ...)` boundary — the canonical airflow
                            // execution-API auth shape.
                            if let Some((module_id, facts)) = r.router_facts {
                                local_gs.insert_router_facts(module_id, facts);
                            }

                            // Fold per-file cross-file caller-scope edges so
                            // pass 2 can lift route-level auth onto private
                            // helpers reached only from authorized route
                            // handlers in other files (the sentry / saleor /
                            // airflow cross-file helper FP shape).  See
                            // `auth_analysis::caller_scope`.
                            for edge in r.caller_scope_facts {
                                local_gs.fold_caller_scope_edge(edge);
                            }

                            // Phase-09 indexed-mode parity: cache the
                            // file's cross-package import map by namespace
                            // so an inlined callee body loaded from SQLite
                            // (where the body's own Arc is stripped by
                            // `#[serde(skip)]`) can recover its package
                            // boundary at step 0.7.
                            if let Some((ns, map)) = r.cross_package_imports {
                                local_gs.insert_cross_package_imports(ns, map);
                            }

                            // Record language for progress
                            if let Some(p) = progress {
                                if let Some(ref lang) = first_lang {
                                    p.record_language(lang);
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!("pass 1: {}: {e}", path.display());
                            if let Some(l) = logs {
                                l.warn(
                                    format!("Pass 1 analysis failed: {e}"),
                                    Some(path.display().to_string()),
                                    None,
                                );
                            }
                        }
                    }
                } else {
                    tracing::warn!("pass 1: cannot read {}", path.display());
                    if let Some(l) = logs {
                        l.warn("Cannot read file", Some(path.display().to_string()), None);
                    }
                }
                pb.inc(1);
                if let Some(p) = progress {
                    p.inc_parsed(1);
                    p.set_current_file(&path.to_string_lossy());
                }
                local_gs
            })
            .reduce(GlobalSummaries::new, |mut a, b| {
                a.merge(b);
                a
            });

        #[cfg(not(feature = "dynamic"))]
        let gs = all_paths
            .par_iter()
            .zip(&mut pass1_hashes)
            .fold(GlobalSummaries::new, |mut local_gs, (path, digest)| {
                if let Ok(bytes) = std::fs::read(path) {
                    match recover_or_propagate(
                        cfg.scanner.enable_panic_recovery,
                        path,
                        logs,
                        || {
                            crate::ast::analyse_file_fused_unindexed_pass1(
                                &bytes,
                                path,
                                cfg,
                                root,
                                preparation,
                            )
                        },
                    ) {
                        Ok((r, bodies)) => {
                            *digest = Some(blake3::hash(&bytes));
                            // Extract lang slug before consuming summaries
                            let first_lang = r.summaries.first().map(|s| s.lang.clone());

                            for s in r.summaries {
                                let key = s.func_key_with_resolver(Some(&root_str), mg);
                                local_gs.insert(key, s);
                            }

                            // Insert SSA summaries keyed by FuncKey
                            if !r.ssa_summaries.is_empty() {
                                for (key, ssa_sum) in r.ssa_summaries {
                                    local_gs.insert_ssa(key, ssa_sum);
                                }
                            }

                            // Insert eligible callee bodies
                            for (key, body) in bodies {
                                local_gs.insert_unindexed_body(key, body);
                            }

                            // Insert per-function auth-check summaries so
                            // pass 2's `run_auth_analysis` can lift helpers
                            // defined in other files.
                            for (key, auth_sum) in r.auth_summaries {
                                local_gs.insert_auth(key, auth_sum);
                            }

                            // Insert per-Python-file router-dep facts so
                            // pass 2's auth analysis can lift FastAPI
                            // router-level `dependencies=[Security(...)]`
                            // declarations across the
                            // `<parent>.include_router(<this_file>.<router>,
                            // ...)` boundary - the canonical airflow
                            // execution-API auth shape.
                            if let Some((module_id, facts)) = r.router_facts {
                                local_gs.insert_router_facts(module_id, facts);
                            }

                            // Fold per-file cross-file caller-scope edges so
                            // pass 2 can lift route-level auth onto private
                            // helpers reached only from authorized route
                            // handlers in other files (the sentry / saleor /
                            // airflow cross-file helper FP shape).  See
                            // `auth_analysis::caller_scope`.
                            for edge in r.caller_scope_facts {
                                local_gs.fold_caller_scope_edge(edge);
                            }

                            // Phase-09 indexed-mode parity: cache the
                            // file's cross-package import map by namespace
                            // so an inlined callee body loaded from SQLite
                            // (where the body's own Arc is stripped by
                            // `#[serde(skip)]`) can recover its package
                            // boundary at step 0.7.
                            if let Some((ns, map)) = r.cross_package_imports {
                                local_gs.insert_cross_package_imports(ns, map);
                            }

                            // Record language for progress
                            if let Some(p) = progress {
                                if let Some(ref lang) = first_lang {
                                    p.record_language(lang);
                                }
                            }
                        }
                        Err(e) => {
                            tracing::warn!("pass 1: {}: {e}", path.display());
                            if let Some(l) = logs {
                                l.warn(
                                    format!("Pass 1 analysis failed: {e}"),
                                    Some(path.display().to_string()),
                                    None,
                                );
                            }
                        }
                    }
                } else {
                    tracing::warn!("pass 1: cannot read {}", path.display());
                    if let Some(l) = logs {
                        l.warn("Cannot read file", Some(path.display().to_string()), None);
                    }
                }
                pb.inc(1);
                if let Some(p) = progress {
                    p.inc_parsed(1);
                    p.set_current_file(&path.to_string_lossy());
                }
                local_gs
            })
            .reduce(GlobalSummaries::new, |mut a, b| {
                a.merge(b);
                a
            });

        pb.finish_and_clear();
        tracing::info!("pass 1 complete");
        gs
    };
    if let Some(p) = progress {
        p.record_pass1_ms(pass1_start.elapsed().as_millis() as u64);
    }
    // Observability: record how many cross-file SSA bodies wound up in
    // GlobalSummaries so we can distinguish "no bodies available" from
    // "bodies available but inline didn't fire."
    tracing::debug!(
        cross_file_bodies = global_summaries.bodies_len(),
        "pass 1: cross-file SSA bodies available for taint"
    );
    if let Some(l) = logs {
        l.info(
            format!(
                "Pass 1 complete in {}ms ({} cross-file SSA bodies, {} auth summaries)",
                pass1_start.elapsed().as_millis(),
                global_summaries.bodies_len(),
                global_summaries.auth_len(),
            ),
            None,
        );
    }

    // ── Build call graph ────────────────────────────────────────────────
    if let Some(l) = logs {
        l.info("Building call graph", None);
    }
    let cg_start = std::time::Instant::now();
    // Install the type-hierarchy index on `global_summaries` BEFORE
    // building the call graph so the runtime taint engine consults
    // exactly the same view of virtual dispatch that the call-graph
    // builder uses to fan out edges.  See
    // `GlobalSummaries::install_hierarchy` and
    // `GlobalSummaries::resolve_callee_widened`.
    global_summaries.install_hierarchy();
    let (call_graph, cg_analysis) = build_and_analyse_call_graph(&global_summaries);
    global_summaries.install_called_keys(&call_graph);
    log_unresolved_callees(&call_graph);
    if let Some(p) = progress {
        p.record_call_graph_ms(cg_start.elapsed().as_millis() as u64);
    }
    if let Some(m) = metrics {
        m.call_edges.store(
            call_graph.graph.edge_count() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        m.functions_analyzed.store(
            call_graph.graph.node_count() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        m.unresolved_calls.store(
            (call_graph.unresolved_not_found.len() + call_graph.unresolved_ambiguous.len()) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Call graph built in {}ms: {} nodes, {} edges, {} unresolved",
                cg_start.elapsed().as_millis(),
                call_graph.graph.node_count(),
                call_graph.graph.edge_count(),
                call_graph.unresolved_not_found.len() + call_graph.unresolved_ambiguous.len(),
            ),
            None,
        );
    }

    if let Some(out) = chain_reach_out {
        let _ =
            out.set(crate::callgraph::FileReachMap::build(&call_graph).with_scan_root(Some(root)));
    }

    // ── Pass 2: re-run with cross-file global summaries ──────────────────
    if let Some(p) = progress {
        p.set_stage(ScanStage::Analyzing);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Starting pass 2: taint analysis on {} files",
                all_paths.len()
            ),
            None,
        );
    }
    let pass2_start = std::time::Instant::now();
    let mut gs = global_summaries;
    let mut diags: Vec<Diag> = {
        let _span = tracing::info_span!("pass2_analysis", files = all_paths.len()).entered();
        let pb = make_progress_bar(all_paths.len() as u64, "Analyzing", show_progress);

        let (batches, orphans) = crate::callgraph::scc_file_batches_with_metadata(
            &call_graph,
            &cg_analysis,
            &all_paths,
            root,
        );
        tracing::info!(
            batches = batches.len(),
            largest_batch = batches.iter().map(|b| b.files.len()).max().unwrap_or(0),
            orphan_files = orphans.len(),
            "topo-ordered file batches computed"
        );
        if let Some(l) = logs {
            l.info(
                format!(
                    "Topo-ordered file batches: {} batches, {} orphan files",
                    batches.len(),
                    orphans.len()
                ),
                None,
            );
        }

        let total_batches = batches.len() as u64 + u64::from(!orphans.is_empty());
        if let Some(p) = progress {
            p.set_batches_total(total_batches);
        }
        let prepared = capture.map(Capture::finish);
        let result = run_topo_batches(
            &batches,
            &orphans,
            &mut gs,
            &call_graph,
            cfg,
            Some(root),
            &pb,
            progress,
            logs,
            None,
            prepared.as_ref(),
        );
        let (retained, reused) = prepared.as_ref().map_or((0, 0), PreparedFiles::counts);
        tracing::info!(retained, reused, "pass 2 file preparations");

        pb.finish_and_clear();
        result
    };
    tracing::info!(diags = diags.len(), "pass 2 complete");

    let trace_hashes: HashMap<&Path, blake3::Hash> = all_paths
        .iter()
        .zip(pass1_hashes)
        .filter_map(|(path, digest)| Some((path.as_path(), digest?)))
        .collect();
    fill_cross_file_trace_hashes(&mut diags, root, |path| trace_hashes.get(path).copied());

    // Phase 21: build the SurfaceMap from the post-pass-2 view.
    // No persistence here; the index-backed path persists into the
    // `surface_map` SQLite table.  The map is returned alongside the
    // diagnostics so consumers (e.g. `nyx surface`) can avoid scanning
    // twice.
    let surface_map =
        crate::surface::build::build_surface_map(&crate::surface::build::SurfaceBuildInputs {
            files: &all_paths,
            scan_root: Some(root),
            global_summaries: &gs,
            call_graph: &call_graph,
            config: cfg,
        });
    if let Some(p) = progress {
        p.record_pass2_ms(pass2_start.elapsed().as_millis() as u64);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Pass 2 complete in {}ms: {} raw findings",
                pass2_start.elapsed().as_millis(),
                diags.len()
            ),
            None,
        );
    }

    let pp_start = std::time::Instant::now();
    if let Some(p) = progress {
        p.set_stage(ScanStage::PostProcessing);
    }
    // Surface exposure: tag each finding with the worst-case route that
    // reaches it before ranking, so `rank_diags` can weigh external
    // reachability.
    crate::surface::exposure::annotate_exposure(
        &mut diags,
        &surface_map,
        chain_reach_out.and_then(|s| s.get()),
        Some(root),
    );
    post_process_diags(&mut diags, cfg);
    if let Some(p) = progress {
        p.record_post_process_ms(pp_start.elapsed().as_millis() as u64);
        p.set_stage(ScanStage::Complete);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Post-processing complete in {}ms: {} final findings",
                pp_start.elapsed().as_millis(),
                diags.len()
            ),
            None,
        );
    }

    Ok((diags, surface_map))
}

/// Complete trace locations from this scan's snapshots, preserving hashes taken
/// directly from the parser input for the current file.
fn fill_cross_file_trace_hashes(
    diags: &mut [Diag],
    root: &Path,
    lookup: impl Fn(&Path) -> Option<blake3::Hash>,
) {
    for evidence in diags.iter_mut().filter_map(|diag| diag.evidence.as_mut()) {
        for step in &evidence.flow_steps {
            if evidence.trace_file_hashes.contains_key(&step.file) {
                continue;
            }
            let path = Path::new(&step.file);
            let digest = if path.starts_with(root) {
                lookup(path)
            } else {
                lookup(&root.join(path))
            };
            if let Some(digest) = digest {
                evidence
                    .trace_file_hashes
                    .insert(step.file.clone(), digest.to_hex().to_string());
            }
        }
    }
}

// Two-pass scanning (with index)

/// Indexed two-pass scan:
///
///  **Pass 1**: for every file that needs scanning, extract summaries and
///              persist them to the database. Unchanged files keep their
///              existing summaries.
///  **Pass 2**: load *all* summaries from the DB, merge them, and re-run
///              taint analysis on every file with the full cross-file view.
///              Files whose *own* code has not changed AND whose
///              dependencies have not changed can serve cached issues
///              instead. (Today we conservatively re-analyse every file in
///              pass 2; caching will be refined later.)
pub fn scan_with_index_parallel(
    project: &str,
    pool: Arc<Pool<SqliteConnectionManager>>,
    cfg: &Config,
    show_progress: bool,
    scan_root: &Path,
) -> NyxResult<Vec<Diag>> {
    scan_with_index_parallel_observer(
        project,
        pool,
        cfg,
        show_progress,
        scan_root,
        None,
        None,
        None,
        None,
        None,
    )
}

/// See `scan_filesystem_with_observer` for `preview_tier_seen`.
#[allow(clippy::too_many_arguments)]
pub fn scan_with_index_parallel_observer(
    project: &str,
    pool: Arc<Pool<SqliteConnectionManager>>,
    cfg: &Config,
    show_progress: bool,
    scan_root: &Path,
    progress: Option<&Arc<ScanProgress>>,
    metrics: Option<&Arc<ScanMetrics>>,
    logs: Option<&Arc<ScanLogCollector>>,
    preview_tier_seen: Option<&Arc<AtomicBool>>,
    chain_reach_out: Option<&std::sync::OnceLock<crate::callgraph::FileReachMap>>,
) -> NyxResult<Vec<Diag>> {
    // Match scan_filesystem_with_observer: auto-fill framework detection when
    // the caller didn't supply one.  Without this, directly-invoked indexed
    // scans drop framework-specific findings and break indexed/non-indexed
    // parity.
    let owned_cfg = ensure_framework_ctx(scan_root, cfg);
    let cfg = owned_cfg.as_ref().unwrap_or(cfg);

    if let Some(p) = progress {
        p.set_stage(ScanStage::Discovering);
    }
    let walk_start = std::time::Instant::now();
    let (rx, handle) = spawn_file_walker(scan_root, cfg);
    let files: Vec<PathBuf> = rx.into_iter().flatten().collect();
    if let Err(err) = handle.join() {
        tracing::error!("walker thread panicked: {:#?}", err);
        if let Some(l) = logs {
            l.error(
                "Walker thread panicked during indexed scan",
                None,
                Some(format!("{err:#?}")),
            );
        }
    }
    if let Some(flag) = preview_tier_seen {
        if files.iter().any(|p| is_preview_tier_path(p)) {
            flag.store(true, Ordering::Relaxed);
        }
    }
    if let Some(p) = progress {
        p.record_walk_ms(walk_start.elapsed().as_millis() as u64);
        p.set_files_discovered(files.len() as u64);
        p.set_file_languages(&files);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Indexed scan discovered {} files in {}ms",
                files.len(),
                walk_start.elapsed().as_millis()
            ),
            None,
        );
    }

    // Phase 04: build the TS/JS module graph between fs walk and pass 1
    // so the indexed scan path sees the same resolver state as the
    // non-indexed path (`scan_filesystem_with_observer`).
    let owned_cfg_with_graph = ensure_module_graph(scan_root, cfg);
    let cfg = owned_cfg_with_graph.as_ref().unwrap_or(cfg);
    let ui_sources = cfg
        .module_graph
        .as_deref()
        .and_then(|g| g.source_paths_fingerprint)
        .map(|fingerprint| format!("{}:{fingerprint}", scan_root.display()));
    let indexed_files = {
        let idx = Indexer::from_pool(project, &pool)?;
        idx.begin_resolver_scan(ui_sources.as_deref())?;
        if idx.reconcile_analysis_cache_key(&cfg.analysis_cache_key())?
            && let Some(l) = logs
        {
            l.info(
                "Analysis settings or module resolution changed; refreshing indexed files",
                None,
            );
        }
        idx.get_files(project)?
    };

    let current_files: HashSet<PathBuf> = files.iter().cloned().collect();
    let removed_files: Vec<PathBuf> = indexed_files
        .into_iter()
        .filter(|path| !current_files.contains(path))
        .collect();
    if !removed_files.is_empty() {
        let mut idx = Indexer::from_pool(project, &pool)?;
        for path in &removed_files {
            idx.remove_file_and_related(path)?;
        }
        tracing::info!(
            removed = removed_files.len(),
            "pruned deleted files from indexed scan state"
        );
        if let Some(l) = logs {
            l.info(
                format!(
                    "Pruned {} deleted files from indexed state",
                    removed_files.len()
                ),
                None,
            );
        }
    }

    let needs_taint = matches!(
        cfg.scanner.mode,
        crate::utils::config::AnalysisMode::Full
            | crate::utils::config::AnalysisMode::Cfg
            | crate::utils::config::AnalysisMode::Taint
    );

    // Records the pass-1-time content hash for every file whose summary
    // extraction succeeded (or was correctly skipped as unchanged). The
    // post-pass-2 persistence loop stamps the `files` table hash only for
    // these entries, using the pass-1 hash. Files whose pass-1 extraction
    // FAILED (recovered panic, hard parse failure, transient read error)
    // are absent, so their `files` row keeps its previous hash and
    // `should_scan_with_hash` retries them on the next scan instead of
    // freezing stale summaries against the new content forever.
    let pass1_safe_hashes: Arc<Mutex<HashMap<PathBuf, Vec<u8>>>> =
        Arc::new(Mutex::new(HashMap::new()));

    // ── Pass 1: ensure summaries are up‑to‑date ──────────────────────────
    if needs_taint {
        if let Some(p) = progress {
            p.set_stage(ScanStage::Indexing);
        }
        if let Some(l) = logs {
            l.info(
                format!("Refreshing persisted summaries for {} files", files.len()),
                None,
            );
        }
        let _span = tracing::info_span!("pass1_indexed", files = files.len()).entered();
        let pb = make_progress_bar(files.len() as u64, "Extracting summaries", show_progress);
        let pass1_start = std::time::Instant::now();
        let persist_errors = Arc::new(Mutex::new(Vec::new()));
        let skipped_files = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let writer = IndexWriteQueue::start(project.to_owned(), Arc::clone(&pool));
        let write_tx = writer.sender();

        let scan_root_ref = scan_root.to_path_buf();
        let persist_errors_ref = Arc::clone(&persist_errors);
        let skipped_files_ref = Arc::clone(&skipped_files);
        let pass1_safe_hashes_ref = Arc::clone(&pass1_safe_hashes);
        let progress_ref = progress.cloned();
        files.par_iter().for_each_init(
            || Indexer::from_pool(project, &pool).expect("db pool"),
            |idx, path| {
                if let Some(p) = &progress_ref {
                    p.set_current_file(&path.to_string_lossy());
                }
                // Read once, hash once, use the hash for the change check
                // to avoid a second file read inside should_scan.
                if let Ok(bytes) = std::fs::read(path) {
                    let hash = Indexer::digest_bytes(&bytes);
                    let needs_scan = idx.should_scan_with_hash(path, &hash).unwrap_or(true);
                    if needs_scan {
                        match recover_or_propagate(
                            cfg.scanner.enable_panic_recovery,
                            path,
                            logs,
                            || {
                                extract_summaries_with_cfg_node_count(
                                    &bytes,
                                    path,
                                    cfg,
                                    Some(&scan_root_ref),
                                )
                            },
                        ) {
                            Ok(((
                                func_sums,
                                ssa_sums,
                                ssa_bodies,
                                auth_sums,
                                cross_pkg_imports,
                                caller_scope_facts,
                                router_facts,
                            ), cfg_nodes)) => {
                                if let Some(m) = metrics {
                                    m.cfg_nodes.fetch_add(cfg_nodes as u64, std::sync::atomic::Ordering::Relaxed);
                                }
                                if let Some(p) = &progress_ref {
                                    p.inc_parsed(1);
                                }
                                let ssa_rows: Vec<_> = ssa_sums
                                    .into_iter()
                                    .map(|(key, sum)| {
                                        (
                                            key.name,
                                            key.arity.unwrap_or(0),
                                            key.lang.as_str().to_string(),
                                            key.namespace,
                                            key.container,
                                            key.disambig,
                                            key.kind,
                                            sum,
                                        )
                                    })
                                    .collect();
                                let body_rows =
                                    crate::database::index::encode_ssa_body_rows(ssa_bodies);
                                let auth_rows: Vec<_> = auth_sums
                                    .into_iter()
                                    .map(|(key, sum)| {
                                        (
                                            key.name,
                                            key.arity.unwrap_or(0),
                                            key.lang.as_str().to_string(),
                                            key.namespace,
                                            key.container,
                                            key.disambig,
                                            key.kind,
                                            sum,
                                        )
                                    })
                                    .collect();
                                let caller_scope_rows: Vec<_> = caller_scope_facts
                                    .iter()
                                    .map(crate::auth_analysis::persist::CallerScopeEdgeRow::from)
                                    .collect();
                                let router_facts_row =
                                    router_facts.as_ref().map(|(module_id, facts)| {
                                        (
                                            module_id.clone(),
                                            crate::auth_analysis::persist::PerFileRouterFactsRow::from(
                                                facts,
                                            ),
                                        )
                                    });
                                // Extraction succeeded: this file's `files`
                                // row may be stamped with the pass-1 hash.
                                // Pass-1 persist failures abort the scan
                                // (writer_result? below), so a successful
                                // enqueue is a sufficient safety signal.
                                if let Ok(mut m) = pass1_safe_hashes_ref.lock() {
                                    m.insert(path.clone(), hash.clone());
                                }
                                // Single transaction for all four caches:
                                // one fsync per file instead of four.
                                let path_for_write = path.clone();
                                let path_label = path.display().to_string();
                                if let Err(e) = write_tx.enqueue(move |writer_idx| {
                                    let body_rows = body_rows?;
                                    let cpi_arg = cross_pkg_imports
                                        .as_ref()
                                        .map(|(ns, map)| (ns.as_str(), map.as_ref()));
                                    let rf_arg = router_facts_row
                                        .as_ref()
                                        .map(|(module_id, facts)| (module_id.as_str(), facts));
                                    writer_idx.replace_all_for_file(
                                        &path_for_write,
                                        &hash,
                                        &func_sums,
                                        &ssa_rows,
                                        &body_rows,
                                        &auth_rows,
                                        cpi_arg,
                                        &caller_scope_rows,
                                        rf_arg,
                                    )
                                }) {
                                    record_persist_error(
                                        &persist_errors_ref,
                                        format!("queue summaries {path_label}: {e}"),
                                    );
                                }
                            }
                            Err(e) => {
                                tracing::warn!("pass 1: {}: {e}", path.display());
                            }
                        }
                    } else {
                        skipped_files_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                        if let Some(p) = &progress_ref {
                            p.inc_skipped(1);
                        }
                        // Skipped-as-unchanged: the `files` row hash already
                        // equals `hash`, so re-stamping it is a safe no-op.
                        if let Ok(mut m) = pass1_safe_hashes_ref.lock() {
                            m.insert(path.clone(), hash.clone());
                        }
                    }
                } else {
                    tracing::warn!("pass 1: cannot read {}", path.display());
                }
                pb.inc(1);
            },
        );
        drop(write_tx);
        let writer_result = writer.finish("Pass 1");
        pb.finish_and_clear();
        let skipped = skipped_files.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(p) = progress {
            p.set_files_skipped(skipped);
            p.record_pass1_ms(pass1_start.elapsed().as_millis() as u64);
        }
        if let Some(m) = metrics {
            m.summaries_reused
                .store(skipped, std::sync::atomic::Ordering::Relaxed);
        }
        if let Some(l) = logs {
            l.info(
                format!(
                    "Indexed pass 1 complete: {} refreshed, {} reused",
                    files.len().saturating_sub(skipped as usize),
                    skipped
                ),
                None,
            );
        }
        fail_if_persist_errors("Pass 1", persist_errors)?;
        writer_result?;
    }

    // ── Load global summaries ────────────────────────────────────────────
    let root_str = scan_root.to_string_lossy();
    let global_summaries: Option<GlobalSummaries> = if needs_taint {
        if let Some(p) = progress {
            p.set_stage(ScanStage::LoadingSummaries);
        }
        let _span = tracing::info_span!("load_summaries_db").entered();
        let idx = Indexer::from_pool(project, &pool)?;
        let all = idx.load_all_summaries()?;
        tracing::info!(summaries = all.len(), "loaded cross-file summaries from DB");
        // Key coarse summaries with the SAME package-qualified namespaces that
        // pass-1 SSA summaries (namespace_with_package) and pass-2 refinements
        // (func_key_with_resolver) use. Plain merge_summaries here would key
        // them by normalize_namespace, so cross-file SSA resolution would miss
        // every package-resident function in any repo with a named package.json.
        let mut gs = summary::merge_summaries_with_resolver(
            all,
            Some(&root_str),
            cfg.module_graph.as_deref(),
        );

        // Load and insert SSA summaries
        let ssa_rows = idx.load_all_ssa_summaries()?;
        let ssa_count = ssa_rows.len();
        if !ssa_rows.is_empty() {
            tracing::info!(
                ssa_summaries = ssa_rows.len(),
                "loaded SSA summaries from DB"
            );
            for (file_path, name, lang_str, arity, namespace, container, disambig, kind, ssa_sum) in
                ssa_rows
            {
                let lang =
                    crate::symbol::Lang::from_slug(&lang_str).unwrap_or(crate::symbol::Lang::Rust);
                // Use persisted namespace; fall back to normalized file_path
                let ns = if namespace.is_empty() {
                    crate::symbol::namespace_with_package(
                        &file_path,
                        Some(&root_str),
                        cfg.module_graph.as_deref(),
                    )
                } else {
                    namespace
                };
                let key = crate::symbol::FuncKey::from_parts(
                    lang,
                    ns,
                    container,
                    name,
                    if arity >= 0 {
                        Some(arity as usize)
                    } else {
                        None
                    },
                    disambig,
                    kind,
                );
                gs.insert_ssa(key, ssa_sum);
            }
        }

        // Load Phase-09 cross-package import maps so an inlined callee
        // body loaded from SQLite (where the body's own Arc is stripped
        // by `#[serde(skip)]`) can recover its package boundary at
        // step 0.7.  Indexed-mode parity with `scan_filesystem`.
        match idx.load_all_cross_package_imports() {
            Ok(rows) => {
                for (_file_path, namespace, map) in rows {
                    if !map.is_empty() {
                        gs.insert_cross_package_imports(namespace, std::sync::Arc::new(map));
                    }
                }
            }
            Err(e) => {
                tracing::warn!("failed to load cross_package_imports from DB: {e}");
            }
        }

        // Load cross-file callee bodies from DB.  They stay encoded until a
        // re-analysed unit reads one, so a rescan that reuses every unit
        // never decodes or frees them.
        let body_count = if crate::symex::cross_file_symex_enabled() {
            match idx.load_all_encoded_ssa_bodies() {
                Ok(body_rows) => {
                    let count = body_rows.len();
                    for (
                        file_path,
                        name,
                        lang_str,
                        arity,
                        namespace,
                        container,
                        disambig,
                        kind,
                        body,
                    ) in body_rows
                    {
                        let lang = crate::symbol::Lang::from_slug(&lang_str)
                            .unwrap_or(crate::symbol::Lang::Rust);
                        let ns = if namespace.is_empty() {
                            crate::symbol::namespace_with_package(
                                &file_path,
                                Some(&root_str),
                                cfg.module_graph.as_deref(),
                            )
                        } else {
                            namespace
                        };
                        let key = crate::symbol::FuncKey::from_parts(
                            lang,
                            ns,
                            container,
                            name,
                            if arity >= 0 {
                                Some(arity as usize)
                            } else {
                                None
                            },
                            disambig,
                            kind,
                        );
                        gs.insert_encoded_body(key, body);
                    }
                    count
                }
                Err(e) => {
                    tracing::warn!("failed to load SSA bodies from DB: {e}");
                    0
                }
            }
        } else {
            0
        };

        // Load per-function auth-check summaries so pass 2's
        // `run_auth_analysis` can lift helpers defined in other files.
        let auth_rows = idx.load_all_auth_summaries()?;
        let auth_count = auth_rows.len();
        if !auth_rows.is_empty() {
            tracing::info!(
                auth_summaries = auth_rows.len(),
                "loaded auth summaries from DB"
            );
            for (
                file_path,
                name,
                lang_str,
                arity,
                namespace,
                container,
                disambig,
                kind,
                auth_sum,
            ) in auth_rows
            {
                let lang =
                    crate::symbol::Lang::from_slug(&lang_str).unwrap_or(crate::symbol::Lang::Rust);
                let ns = if namespace.is_empty() {
                    crate::symbol::namespace_with_package(
                        &file_path,
                        Some(&root_str),
                        cfg.module_graph.as_deref(),
                    )
                } else {
                    namespace
                };
                let key = crate::symbol::FuncKey::from_parts(
                    lang,
                    ns,
                    container,
                    name,
                    if arity >= 0 {
                        Some(arity as usize)
                    } else {
                        None
                    },
                    disambig,
                    kind,
                );
                gs.insert_auth(key, auth_sum);
            }
        }

        // Cross-file authorization fact sets.  Replayed through the SAME
        // `fold_caller_scope_edge` / `insert_router_facts` entry points the
        // non-indexed pass-1 fold uses, so the merge semantics are identical
        // between the two paths by construction rather than by parallel
        // implementation.
        //
        // The fold is associative and commutative — `has_caller` OR,
        // `all_authorized` AND (identity `true`), `lifted_checks` union — so
        // replaying per-file edge lists in `ORDER BY file_path` reproduces the
        // accumulator the rayon reduce would have built, whatever the file
        // order was.
        let mut caller_scope_edge_count = 0usize;
        match idx.load_all_caller_scope_edges() {
            Ok(rows) => {
                caller_scope_edge_count = rows.len();
                for row in rows {
                    gs.fold_caller_scope_edge(row.into());
                }
            }
            Err(e) => tracing::warn!("failed to load caller_scope_edges from DB: {e}"),
        }
        let mut router_facts_count = 0usize;
        match idx.load_all_router_facts() {
            Ok(rows) => {
                router_facts_count = rows.len();
                for (module_id, facts) in rows {
                    gs.insert_router_facts(module_id, facts.into());
                }
            }
            Err(e) => tracing::warn!("failed to load router_facts from DB: {e}"),
        }
        if caller_scope_edge_count > 0 || router_facts_count > 0 {
            tracing::info!(
                caller_scope_edges = caller_scope_edge_count,
                router_facts = router_facts_count,
                "loaded cross-file authorization facts from DB"
            );
        }

        // Same observability as the non-indexed scan path so callers
        // see a uniform "cross-file bodies available" signal regardless
        // of which scan path populated GlobalSummaries.
        tracing::debug!(
            cross_file_bodies = body_count,
            "indexed scan: cross-file SSA bodies available for taint"
        );
        if let Some(l) = logs {
            l.info(
                format!(
                    "Loaded {} coarse summaries, {} SSA summaries, {} SSA bodies, {} auth summaries from DB",
                    gs.func_count(),
                    ssa_count,
                    body_count,
                    auth_count,
                ),
                None,
            );
        }

        Some(gs)
    } else {
        None
    };

    if !needs_taint {
        // ── AST-only: parallel scan, index tracks changed files ──────────
        if let Some(p) = progress {
            p.set_stage(ScanStage::Analyzing);
        }
        if let Some(l) = logs {
            l.info("Starting AST-only indexed analysis", None);
        }
        let pass2_start = std::time::Instant::now();
        let _span = tracing::info_span!("pass2_indexed_ast_only").entered();
        let pb2 = make_progress_bar(files.len() as u64, "Analyzing", show_progress);
        let diag_map: DashMap<String, Vec<Diag>> = DashMap::new();
        let persist_errors = Arc::new(Mutex::new(Vec::new()));
        let unchanged_files = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let writer = IndexWriteQueue::start(project.to_owned(), Arc::clone(&pool));
        let write_tx = writer.sender();

        let persist_errors_ref = Arc::clone(&persist_errors);
        let unchanged_files_ref = Arc::clone(&unchanged_files);
        let progress_ref = progress.cloned();
        files.into_par_iter().for_each_init(
            || Indexer::from_pool(project, &pool).expect("db pool"),
            |idx, path| {
                if let Some(p) = &progress_ref {
                    p.set_current_file(&path.to_string_lossy());
                }
                let bytes_opt = std::fs::read(&path).ok();
                let hash = bytes_opt.as_ref().map(|b| Indexer::digest_bytes(b));

                let changed = match (&hash, &bytes_opt) {
                    (Some(h), _) => idx.should_scan_with_hash(&path, h).unwrap_or(true),
                    _ => true,
                };

                // Every file is analysed, changed or not.  The `issues` rows
                // keep only (rule, severity, line, col), so a Diag rebuilt
                // from them has no message, evidence or confidence; AST rules
                // are cheap next to the taint passes the index exists to
                // skip.  The index records which files changed and which
                // were removed.
                if let Some(p) = &progress_ref {
                    p.inc_parsed(1);
                    p.inc_analyzed(1);
                }
                let mut diags =
                    recover_or_propagate(cfg.scanner.enable_panic_recovery, &path, logs, || {
                        match &bytes_opt {
                            Some(bytes) => {
                                run_rules_on_bytes(bytes, &path, cfg, None, Some(scan_root))
                            }
                            None => run_rules_on_file(&path, cfg, None, Some(scan_root)),
                        }
                    })
                    .unwrap_or_default();

                if changed {
                    let issue_rows: Vec<(String, String, i64, i64)> = diags
                        .iter()
                        .map(|d| {
                            (
                                d.id.clone(),
                                d.severity.as_db_str().to_string(),
                                d.line as i64,
                                d.col as i64,
                            )
                        })
                        .collect();
                    let path_for_write = path.clone();
                    let path_label = path.display().to_string();
                    let hash_for_write = hash;
                    if let Err(e) = write_tx.enqueue(move |writer_idx| {
                        let file_id = match &hash_for_write {
                            Some(h) => writer_idx.upsert_file_with_hash(&path_for_write, h),
                            None => writer_idx.upsert_file(&path_for_write),
                        }?;
                        writer_idx.replace_issues(
                            file_id,
                            issue_rows
                                .iter()
                                .map(|(rule_id, severity, line, col)| IssueRow {
                                    rule_id: rule_id.as_str(),
                                    severity: severity.as_str(),
                                    line: *line,
                                    col: *col,
                                }),
                        )?;
                        Ok(())
                    }) {
                        record_persist_error(
                            &persist_errors_ref,
                            format!("queue issues {path_label}: {e}"),
                        );
                    }
                } else {
                    unchanged_files_ref.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }

                // AST-only: drop taint/cfg findings
                diags.retain(|d| !d.id.starts_with("taint") && !d.id.starts_with("cfg-"));

                if !diags.is_empty() {
                    diag_map
                        .entry(path.to_string_lossy().to_string())
                        .or_default()
                        .append(&mut diags);
                }
                pb2.inc(1);
            },
        );
        drop(write_tx);
        let writer_result = writer.finish("AST-only pass 2");
        pb2.finish_and_clear();
        let unchanged = unchanged_files.load(std::sync::atomic::Ordering::Relaxed);
        if let Some(p) = progress {
            p.record_pass2_ms(pass2_start.elapsed().as_millis() as u64);
            p.set_stage(ScanStage::PostProcessing);
        }
        fail_if_persist_errors("AST-only pass 2", persist_errors)?;
        writer_result?;

        let mut diags: Vec<Diag> = diag_map.into_iter().flat_map(|(_, v)| v).collect();
        let post_process_start = std::time::Instant::now();
        post_process_diags(&mut diags, cfg);
        if let Some(p) = progress {
            p.record_post_process_ms(post_process_start.elapsed().as_millis() as u64);
            p.set_stage(ScanStage::Complete);
        }
        if let Some(l) = logs {
            l.info(
                format!(
                    "AST-only indexed scan complete in {}ms: {} findings, {} unchanged files",
                    pass2_start.elapsed().as_millis(),
                    diags.len(),
                    unchanged
                ),
                None,
            );
        }
        return Ok(diags);
    }

    // ── Taint mode: build call graph + topo-ordered pass 2 ────────────
    let mut global_summaries = global_summaries.ok_or_else(|| {
        crate::errors::NyxError::Msg(
            "internal: global_summaries missing in taint-mode pass 2".to_string(),
        )
    })?;
    if let Some(p) = progress {
        p.set_stage(ScanStage::BuildingCallGraph);
    }
    let cg_start = std::time::Instant::now();
    // Install the type-hierarchy index on `global_summaries` BEFORE
    // building the call graph so the runtime taint engine consults
    // exactly the same view of virtual dispatch that the call-graph
    // builder uses to fan out edges.  See
    // `GlobalSummaries::install_hierarchy` and
    // `GlobalSummaries::resolve_callee_widened`.
    global_summaries.install_hierarchy();
    let (call_graph, cg_analysis) = build_and_analyse_call_graph(&global_summaries);
    global_summaries.install_called_keys(&call_graph);
    log_unresolved_callees(&call_graph);
    if let Some(p) = progress {
        p.record_call_graph_ms(cg_start.elapsed().as_millis() as u64);
    }
    if let Some(m) = metrics {
        m.call_edges.store(
            call_graph.graph.edge_count() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        m.functions_analyzed.store(
            call_graph.graph.node_count() as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
        m.unresolved_calls.store(
            (call_graph.unresolved_not_found.len() + call_graph.unresolved_ambiguous.len()) as u64,
            std::sync::atomic::Ordering::Relaxed,
        );
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Call graph built in {}ms: {} nodes, {} edges, {} unresolved",
                cg_start.elapsed().as_millis(),
                call_graph.graph.node_count(),
                call_graph.graph.edge_count(),
                call_graph.unresolved_not_found.len() + call_graph.unresolved_ambiguous.len(),
            ),
            None,
        );
    }

    if let Some(out) = chain_reach_out {
        let _ = out.set(
            crate::callgraph::FileReachMap::build(&call_graph).with_scan_root(Some(scan_root)),
        );
    }

    let (batches, orphans) = crate::callgraph::scc_file_batches_with_metadata(
        &call_graph,
        &cg_analysis,
        &files,
        scan_root,
    );
    tracing::info!(
        batches = batches.len(),
        largest_batch = batches.iter().map(|b| b.files.len()).max().unwrap_or(0),
        orphan_files = orphans.len(),
        "topo-ordered file batches computed (indexed)"
    );
    if let Some(l) = logs {
        l.info(
            format!(
                "Topo-ordered indexed analysis plan: {} batches, {} orphan files",
                batches.len(),
                orphans.len()
            ),
            None,
        );
    }

    let _span = tracing::info_span!("pass2_indexed").entered();
    if let Some(p) = progress {
        p.set_stage(ScanStage::Analyzing);
        p.set_batches_total(batches.len() as u64 + u64::from(!orphans.is_empty()));
    }
    let pass2_start = std::time::Instant::now();
    let pb2 = make_progress_bar(files.len() as u64, "Analyzing", show_progress);

    let safe_hashes = pass1_safe_hashes
        .lock()
        .map(|m| m.clone())
        .unwrap_or_default();
    let pass2_cache = {
        let idx = Indexer::from_pool(project, &pool)?;
        let key = incremental::cache_key(cfg, scan_root, topo_refine_enabled());
        Pass2Cache::load(&idx, &key, safe_hashes.clone())?
    };
    let topo_diags = run_topo_batches(
        &batches,
        &orphans,
        &mut global_summaries,
        &call_graph,
        cfg,
        Some(scan_root),
        &pb2,
        progress,
        logs,
        Some(&pass2_cache),
        None,
    );
    pb2.finish_and_clear();
    let rewritten = pass2_cache.analysed_paths();
    let pass2_stats = {
        let mut idx = Indexer::from_pool(project, &pool)?;
        pass2_cache.finish(&mut idx)?
    };
    if let Some(m) = metrics {
        let _ = m.pass2.set(pass2_stats);
    }
    tracing::info!(
        reused = pass2_stats.units_reused,
        analysed = pass2_stats.units_analysed,
        verify_mismatches = pass2_stats.verify_mismatches,
        "incremental pass 2"
    );
    if let Some(l) = logs {
        l.info(
            format!(
                "Pass 2 reused {} cached units and analysed {}",
                pass2_stats.units_reused, pass2_stats.units_analysed
            ),
            None,
        );
    }
    if pass2_stats.verify_mismatches > 0 {
        tracing::warn!(
            mismatches = pass2_stats.verify_mismatches,
            "incremental pass 2 verification found reused units that differ from a fresh analysis"
        );
    }
    if let Some(p) = progress {
        p.record_pass2_ms(pass2_start.elapsed().as_millis() as u64);
        p.set_stage(ScanStage::PostProcessing);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Indexed pass 2 complete in {}ms: {} raw findings",
                pass2_start.elapsed().as_millis(),
                topo_diags.len()
            ),
            None,
        );
    }

    // Persist issues to DB after topo analysis, grouped by file.  A file
    // whose pass-2 unit was reused has the same findings as last time, so
    // only files pass 2 analysed again are rewritten.
    {
        let mut by_file: HashMap<&str, Vec<&Diag>> = HashMap::new();
        for d in &topo_diags {
            by_file.entry(&d.path).or_default().push(d);
        }
        let mut idx = Indexer::from_pool(project, &pool)?;
        for path in &files {
            if !path.exists() {
                idx.remove_file_and_related(path)?;
                continue;
            }
            if !rewritten.contains(path) {
                continue;
            }

            // Only stamp the `files` row when pass-1 extraction for this file
            // succeeded (or was correctly skipped as unchanged); use the
            // pass-1-time hash, never a fresh re-read (avoids the TOCTOU where
            // a mid-scan edit would pair pass-1 artifacts with content that was
            // never analysed). Files whose pass-1 extraction FAILED are absent
            // from `safe_hashes`: their `files` row is left untouched so its
            // previous hash forces a pass-1 retry on the next scan instead of
            // freezing stale summaries against the new content forever. Their
            // best-effort pass-2 findings still appear in this scan's in-memory
            // result; we just do not persist them or advance the hash.
            let Some(pass1_hash) = safe_hashes.get(path) else {
                continue;
            };

            let file_id = idx.upsert_file_with_hash(path, pass1_hash)?;
            let empty: [&Diag; 0] = [];
            let file_diags = by_file
                .get(path.to_string_lossy().as_ref())
                .map(Vec::as_slice)
                .unwrap_or(&empty);

            idx.replace_issues(
                file_id,
                file_diags.iter().map(|d| IssueRow {
                    rule_id: &d.id,
                    severity: d.severity.as_db_str(),
                    line: d.line as i64,
                    col: d.col as i64,
                }),
            )?;
        }
    }
    if let Some(l) = logs {
        l.info(
            format!("Persisted findings for {} files", files.len()),
            None,
        );
    }

    let mut diags = topo_diags;
    fill_cross_file_trace_hashes(&mut diags, scan_root, |path| {
        blake3::Hash::from_slice(safe_hashes.get(path)?).ok()
    });

    // Phase 21: build + persist the SurfaceMap from the post-pass-2
    // view.  Errors here are logged but not propagated — the surface
    // map is an additive Phase F deliverable, not a scan gate.
    {
        let mut idx = Indexer::from_pool(project, &pool)?;
        let stored_probes = idx.load_surface_probes().unwrap_or_else(|e| {
            tracing::warn!("failed to load surface probes: {e}");
            HashMap::new()
        });
        let probe_cache =
            crate::surface::build::SurfaceProbeCache::new(stored_probes, &safe_hashes);
        let surface_map = crate::surface::build::build_surface_map_cached(
            &crate::surface::build::SurfaceBuildInputs {
                files: &files,
                scan_root: Some(scan_root),
                global_summaries: &global_summaries,
                call_graph: &call_graph,
                config: cfg,
            },
            &probe_cache,
        );
        if let Err(e) = idx.write_surface_probes(&probe_cache.into_fresh()) {
            tracing::warn!("failed to persist surface probes: {e}");
        }
        if let Err(e) = idx.replace_surface_map(&surface_map) {
            tracing::warn!("failed to persist surface_map: {e}");
        } else if let Some(l) = logs {
            l.info(
                format!(
                    "Surface map: {} nodes, {} edges",
                    surface_map.node_count(),
                    surface_map.edge_count()
                ),
                None,
            );
        }
        // Surface exposure: tag each finding with the worst-case route
        // that reaches it before ranking, so `rank_diags` can weigh
        // external reachability.
        crate::surface::exposure::annotate_exposure(
            &mut diags,
            &surface_map,
            chain_reach_out.and_then(|s| s.get()),
            Some(scan_root),
        );
    }

    // NOTE: Taint-mode output is *not* filtered here.  `run_rules_on_bytes`
    // already gates AST queries and auth analyses behind `mode == Full`, so
    // Taint-mode raw output is exactly the set of diagnostics the analysis
    // pipeline intends to produce (taint + cfg-* + state-* from state
    // analysis + auth.* when configured).  A previous revision clipped this
    // to `taint*`/`cfg-*` only, silently dropping state-model findings and
    // breaking parity with `scan_filesystem`, fixed.  Mode-scoped
    // filtering, if ever needed, belongs in the analysis layer, not here.

    let post_process_start = std::time::Instant::now();
    post_process_diags(&mut diags, cfg);
    if let Some(p) = progress {
        p.record_post_process_ms(post_process_start.elapsed().as_millis() as u64);
        p.set_stage(ScanStage::Complete);
    }
    if let Some(l) = logs {
        l.info(
            format!(
                "Indexed scan complete in {}ms: {} final findings",
                pass2_start.elapsed().as_millis(),
                diags.len()
            ),
            None,
        );
    }

    if let Some(key) = ui_sources {
        Indexer::from_pool(project, &pool)?
            .set_metadata(crate::database::index::UI_RESOLVER_SOURCES, &key)?;
    }
    Ok(diags)
}

//  Low-noise prioritization pipeline

/// Rules eligible for rollup grouping (high-frequency, low-signal patterns).
const ROLLUP_RULES: &[&str] = &[
    "rs.quality.unwrap",
    "rs.quality.expect",
    "rs.quality.panic_macro",
];

/// Apply category filtering, rollup grouping, and LOW budgets to reduce noise.
///
/// Modifies `diags` in place and returns suppression statistics for the footer.
pub(crate) fn prioritize(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
    show_instances: Option<&str>,
) -> SuppressionStats {
    let mut stats = SuppressionStats {
        quality_dropped: 0,
        low_budget_dropped: 0,
        max_results_dropped: 0,
        include_quality: config.include_quality,
        show_all: config.show_all,
        max_low: config.max_low,
        max_low_per_file: config.max_low_per_file,
        max_low_per_rule: config.max_low_per_rule,
    };

    if config.show_all {
        return stats;
    }

    // ── 1. Category filter: drop Quality unless include_quality ────────
    if !config.include_quality {
        let before = diags.len();
        diags.retain(|d| d.category != FindingCategory::Quality);
        stats.quality_dropped = before - diags.len();
    }

    // ── 2. Rollup: group high-frequency LOW Quality findings ──────────
    rollup_findings(diags, config, show_instances);

    // ── 3. LOW budgets ────────────────────────────────────────────────
    apply_low_budgets(diags, config, &mut stats);

    // ── 4. Global max_results with severity stability ─────────────────
    if let Some(max) = config.max_results {
        let max = max as usize;
        if diags.len() > max {
            // Partition by severity priority: High first, then Medium, then Low
            let high_count = diags
                .iter()
                .filter(|d| d.severity == Severity::High)
                .count();
            let med_count = diags
                .iter()
                .filter(|d| d.severity == Severity::Medium)
                .count();

            let original_total = diags.len();
            if high_count >= max {
                // Only High fits
                diags.retain(|d| d.severity == Severity::High);
                diags.truncate(max);
            } else if high_count + med_count >= max {
                // High + some Medium
                let med_slots = max - high_count;
                let mut med_seen = 0usize;
                diags.retain(|d| {
                    if d.severity == Severity::High {
                        true
                    } else if d.severity == Severity::Medium && med_seen < med_slots {
                        med_seen += 1;
                        true
                    } else {
                        false
                    }
                });
            } else {
                // High + Medium + some Low
                let low_slots = max - high_count - med_count;
                let mut low_seen = 0usize;
                diags.retain(|d| {
                    if d.severity == Severity::High || d.severity == Severity::Medium {
                        true
                    } else if low_seen < low_slots {
                        low_seen += 1;
                        true
                    } else {
                        false
                    }
                });
            }
            stats.max_results_dropped = original_total - diags.len();
        }
    }

    stats
}

/// Group eligible LOW Quality findings into rollup Diags.
fn rollup_findings(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
    show_instances: Option<&str>,
) {
    use std::collections::HashMap;

    // Identify which diags are eligible for rollup
    let mut groups: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for (i, d) in diags.iter().enumerate() {
        if d.severity != Severity::Low {
            continue;
        }
        if d.category != FindingCategory::Quality {
            continue;
        }
        if !ROLLUP_RULES.contains(&d.id.as_str()) {
            continue;
        }
        if show_instances == Some(d.id.as_str()) {
            continue;
        }
        groups
            .entry((d.path.clone(), d.id.clone()))
            .or_default()
            .push(i);
    }

    // Only rollup groups with more than 1 occurrence
    let mut to_remove: Vec<usize> = Vec::new();
    let mut rollups: Vec<Diag> = Vec::new();

    for ((_path, _rule_id), mut indices) in groups {
        if indices.len() <= 1 {
            continue;
        }

        // Sort by (line, col) for deterministic canonical location
        indices.sort_by_key(|&i| (diags[i].line, diags[i].col));

        let canonical_idx = indices[0];
        let total = indices.len();

        // Collect example locations (first N)
        let examples: Vec<Location> = indices
            .iter()
            .take(config.rollup_examples as usize)
            .map(|&i| Location {
                line: diags[i].line,
                col: diags[i].col,
            })
            .collect();

        // Build rollup Diag from canonical
        let canonical = &diags[canonical_idx];
        let rollup_diag = Diag {
            path: canonical.path.clone(),
            line: canonical.line,
            col: canonical.col,
            severity: canonical.severity,
            id: canonical.id.clone(),
            category: canonical.category,
            path_validated: false,
            guard_kind: None,
            message: canonical.message.clone(),
            labels: vec![],
            confidence: canonical.confidence,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: Some(RollupData {
                count: total,
                occurrences: examples,
            }),
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        };

        rollups.push(rollup_diag);
        to_remove.extend(indices);
    }

    if to_remove.is_empty() {
        return;
    }

    // Remove originals (in reverse order to preserve indices)
    to_remove.sort_unstable();
    to_remove.dedup();
    for &i in to_remove.iter().rev() {
        diags.remove(i);
    }

    // Sort rollups for deterministic output: by (path, id, line)
    rollups.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then(a.id.cmp(&b.id))
            .then(a.line.cmp(&b.line))
    });

    // Add rollup diags
    diags.extend(rollups);
}

/// Enforce per-file, per-rule, and total LOW budgets.
fn apply_low_budgets(
    diags: &mut Vec<Diag>,
    config: &crate::utils::config::OutputConfig,
    stats: &mut SuppressionStats,
) {
    use std::collections::HashMap;

    let mut per_file: HashMap<String, u32> = HashMap::new();
    let mut per_rule: HashMap<String, u32> = HashMap::new();
    let mut total_low: u32 = 0;

    let before = diags.len();
    diags.retain(|d| {
        // High/Medium always kept
        if d.severity != Severity::Low {
            return true;
        }

        // Check per-file budget
        let file_count = per_file.entry(d.path.clone()).or_insert(0);
        if *file_count >= config.max_low_per_file {
            return false;
        }

        // Check per-rule budget
        let rule_count = per_rule.entry(d.id.clone()).or_insert(0);
        if *rule_count >= config.max_low_per_rule {
            return false;
        }

        // Check total budget
        if total_low >= config.max_low {
            return false;
        }

        *file_count += 1;
        *rule_count += 1;
        total_low += 1;
        true
    });
    stats.low_budget_dropped = before - diags.len();
}

//  Inline suppression application

/// Apply inline `nyx:ignore` / `nyx:ignore-next-line` suppressions to `diags`.
///
/// For each unique file path in the diagnostics, the source file is read once,
/// suppression directives are parsed, and matching findings are marked as
/// suppressed.
fn apply_suppressions(diags: &mut [Diag]) {
    use std::collections::HashMap;

    // Group diag indices by path (clone path strings to avoid borrowing diags).
    let mut by_path: HashMap<String, Vec<usize>> = HashMap::new();
    for (i, d) in diags.iter().enumerate() {
        by_path.entry(d.path.clone()).or_default().push(i);
    }

    for (path, indices) in &by_path {
        let Ok(source) = std::fs::read_to_string(path) else {
            continue;
        };
        let file_path = Path::new(path.as_str());
        let index = crate::suppress::parse_inline_suppressions(file_path, &source);
        if index.is_empty() {
            continue;
        }
        for &i in indices {
            if let Some(meta) = index.check(diags[i].line, &diags[i].id) {
                diags[i].suppressed = true;
                diags[i].suppression = Some(meta);
            }
        }
    }
}

//  dynamic verification summary tests

#[cfg(test)]
mod dynamic_summary_tests {
    use super::*;
    use crate::evidence::{Evidence, VerifyResult, VerifyStatus};

    fn diag_with_status(status: VerifyStatus) -> Diag {
        Diag {
            evidence: Some(Evidence {
                dynamic_verdict: Some(VerifyResult {
                    finding_id: "abc123".into(),
                    status,
                    triggered_payload: None,
                    reason: None,
                    inconclusive_reason: None,
                    detail: None,
                    attempts: vec![],
                    toolchain_match: None,
                    differential: None,
                    replay_stable: None,
                    wrong: None,
                    hardening_outcome: None,
                }),
                ..Evidence::default()
            }),
            ..Diag::default()
        }
    }

    #[test]
    fn dynamic_summary_counts_verdict_statuses() {
        let diags = vec![
            diag_with_status(VerifyStatus::Confirmed),
            diag_with_status(VerifyStatus::NotConfirmed),
            diag_with_status(VerifyStatus::Inconclusive),
            diag_with_status(VerifyStatus::Unsupported),
            Diag::default(),
        ];

        let summary = DynamicVerificationSummary::from_diags(&diags);

        assert_eq!(summary.total, 4);
        assert_eq!(summary.confirmed, 1);
        assert_eq!(summary.not_confirmed, 1);
        assert_eq!(summary.inconclusive, 1);
        assert_eq!(summary.unsupported, 1);
    }
}

//  deduplicate_taint_flows tests

#[cfg(test)]
mod dedup_taint_flow_tests {
    use super::*;
    use crate::evidence::{Evidence, FlowStep, FlowStepKind, SpanEvidence};

    fn make_taint(path: &str, line: usize, col: usize, source_line: u32, source_col: u32) -> Diag {
        Diag {
            path: path.into(),
            line,
            col,
            severity: Severity::High,
            id: format!("taint-unsanitised-flow (source {source_line}:{source_col})"),
            category: FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: Some(Evidence {
                source: Some(SpanEvidence {
                    path: path.into(),
                    line: source_line,
                    col: source_col,
                    kind: "source".into(),
                    snippet: None,
                }),
                sink: Some(SpanEvidence {
                    path: path.into(),
                    line: line as u32,
                    col: col as u32,
                    kind: "sink".into(),
                    snippet: None,
                }),
                hop_count: Some(1),
                flow_steps: vec![
                    FlowStep {
                        step: 1,
                        kind: FlowStepKind::Source,
                        file: path.into(),
                        line: source_line,
                        col: source_col,
                        snippet: None,
                        variable: None,
                        callee: None,
                        function: Some("f".into()),
                        is_cross_file: false,
                    },
                    FlowStep {
                        step: 2,
                        kind: FlowStepKind::Sink,
                        file: path.into(),
                        line: line as u32,
                        col: col as u32,
                        snippet: None,
                        variable: None,
                        callee: None,
                        function: Some("f".into()),
                        is_cross_file: false,
                    },
                ],
                ..Default::default()
            }),
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        }
    }

    #[test]
    fn dedup_collapses_two_sources_to_same_sink_keeps_tighter_source() {
        // Two findings at line 10: one with source at line 3 (distance 7),
        // one with source at line 8 (distance 2). The closer source wins.
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("a.rs", 10, 5, 8, 1),
        ];
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 1);
        assert!(
            diags[0].id.contains("(source 8:1)"),
            "should keep tighter source, got id={}",
            diags[0].id
        );
    }

    #[test]
    fn dedup_does_not_drop_different_sink_locations() {
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("a.rs", 12, 5, 3, 1),
        ];
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 2);
    }

    #[test]
    fn dedup_does_not_drop_across_severities() {
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("a.rs", 10, 5, 8, 1),
        ];
        diags[1].severity = Severity::Medium;
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 2);
    }

    #[test]
    fn dedup_does_not_drop_across_paths() {
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("b.rs", 10, 5, 3, 1),
        ];
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 2);
    }

    #[test]
    fn dedup_leaves_non_taint_rule_ids_alone() {
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("a.rs", 10, 5, 8, 1),
        ];
        diags[1].id = "js.code_exec.eval".into();
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 2);
    }

    #[test]
    fn dedup_collapses_same_line_different_columns() {
        // Two findings at line 10 but different columns, the widened key
        // (path, line, severity) collapses them; the tighter source wins.
        let mut diags = vec![
            make_taint("a.rs", 10, 3, 4, 1),
            make_taint("a.rs", 10, 17, 8, 1),
        ];
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 1);
        assert!(
            diags[0].id.contains("(source 8:1)"),
            "should keep tighter source (distance 2), got id={}",
            diags[0].id
        );
    }

    #[test]
    fn dedup_does_not_drop_different_sink_caps_on_same_line() {
        // Two findings at line 10, same column, same severity, but with
        // different resolved sink capability bits (SQL vs SHELL). They must
        // NOT collapse: different sink kinds are materially different
        // vulnerabilities. Regression guard.
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("a.rs", 10, 5, 3, 1),
        ];
        if let Some(ev) = diags[0].evidence.as_mut() {
            ev.sink_caps = crate::labels::Cap::SQL_QUERY.bits();
        }
        if let Some(ev) = diags[1].evidence.as_mut() {
            ev.sink_caps = crate::labels::Cap::SHELL_ESCAPE.bits();
        }
        deduplicate_taint_flows(&mut diags);
        assert_eq!(
            diags.len(),
            2,
            "findings with different sink caps must not dedup"
        );
    }

    #[test]
    fn dedup_collapses_same_sink_caps_on_same_line() {
        // Same line, same severity, same sink caps, this is the canonical
        // dedup case (two flows to the same sink, differing only in source).
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 3, 1),
            make_taint("a.rs", 10, 5, 8, 1),
        ];
        if let Some(ev) = diags[0].evidence.as_mut() {
            ev.sink_caps = crate::labels::Cap::SHELL_ESCAPE.bits();
        }
        if let Some(ev) = diags[1].evidence.as_mut() {
            ev.sink_caps = crate::labels::Cap::SHELL_ESCAPE.bits();
        }
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 1);
    }

    #[test]
    fn dedup_prefers_same_function_over_cross_function() {
        // Two findings at line 10: one from same function, one from cross-function.
        let mut diags = vec![
            make_taint("a.rs", 10, 5, 8, 1),
            make_taint("a.rs", 10, 5, 2, 1),
        ];
        // Second one is cross-function (different enclosing_func on the Source step).
        if let Some(ev) = diags[1].evidence.as_mut() {
            if let Some(first) = ev.flow_steps.first_mut() {
                first.function = Some("other".into());
            }
        }
        deduplicate_taint_flows(&mut diags);
        assert_eq!(diags.len(), 1);
        // Kept should be the same-function one (source 8:1).
        assert!(diags[0].id.contains("(source 8:1)"));
    }
}

#[cfg(test)]
mod scc_tagging_tests {
    use super::*;
    use crate::evidence::{Confidence, Evidence};

    fn make_diag(confidence: Option<Confidence>) -> Diag {
        Diag {
            path: "a.py".into(),
            line: 1,
            col: 1,
            severity: Severity::High,
            id: "taint-unsanitised-flow".into(),
            category: FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence,
            evidence: Some(Evidence::default()),
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        }
    }

    #[test]
    fn tag_unconverged_caps_confidence_and_appends_note() {
        let mut diags = vec![make_diag(Some(Confidence::High)), make_diag(None)];
        tag_unconverged_findings(
            &mut diags,
            64,
            64,
            false,
            crate::engine_notes::CapHitReason::Unknown,
        );

        assert_eq!(diags[0].confidence, Some(Confidence::Low));
        assert_eq!(diags[1].confidence, Some(Confidence::Low));
        for d in &diags {
            let ev = d.evidence.as_ref().expect("evidence populated");
            assert!(
                ev.notes
                    .iter()
                    .any(|n| n.starts_with(SCC_UNCONVERGED_NOTE_PREFIX)),
                "expected scc_unconverged note, got {:?}",
                ev.notes
            );
        }
    }

    #[test]
    fn tag_unconverged_preserves_lower_than_low_confidence() {
        // Nothing is strictly below Low today, but the cap-at-Low logic
        // should still produce Low as the floor when confidence is Low.
        let mut diags = vec![make_diag(Some(Confidence::Low))];
        tag_unconverged_findings(
            &mut diags,
            10,
            64,
            false,
            crate::engine_notes::CapHitReason::Unknown,
        );
        assert_eq!(diags[0].confidence, Some(Confidence::Low));
    }

    #[test]
    fn tag_unconverged_creates_evidence_when_missing() {
        let mut d = make_diag(None);
        d.evidence = None;
        let mut diags = vec![d];
        tag_unconverged_findings(
            &mut diags,
            7,
            64,
            false,
            crate::engine_notes::CapHitReason::Unknown,
        );

        let ev = diags[0].evidence.as_ref().expect("evidence created");
        assert!(
            ev.notes
                .iter()
                .any(|n| n.starts_with(SCC_UNCONVERGED_NOTE_PREFIX))
        );
    }

    #[test]
    fn tag_unconverged_does_not_duplicate_notes_on_rerun() {
        let mut diags = vec![make_diag(None)];
        tag_unconverged_findings(
            &mut diags,
            64,
            64,
            false,
            crate::engine_notes::CapHitReason::Unknown,
        );
        tag_unconverged_findings(
            &mut diags,
            64,
            64,
            false,
            crate::engine_notes::CapHitReason::Unknown,
        );
        let notes = &diags[0].evidence.as_ref().unwrap().notes;
        let count = notes
            .iter()
            .filter(|n| n.starts_with(SCC_UNCONVERGED_NOTE_PREFIX))
            .count();
        assert_eq!(count, 1, "should not duplicate scc_unconverged note");
    }

    #[test]
    fn tag_unconverged_cross_file_variant_uses_tighter_prefix() {
        // Cross-file SCC cap-hit should emit a cross-file note
        // variant while remaining a strict superset of the base
        // prefix so existing consumers still match.
        let mut diags = vec![make_diag(None)];
        tag_unconverged_findings(
            &mut diags,
            64,
            64,
            true,
            crate::engine_notes::CapHitReason::Unknown,
        );

        let ev = diags[0].evidence.as_ref().expect("evidence populated");
        // The cross-file note must also start with the base prefix so
        // callers filtering on `SCC_UNCONVERGED_NOTE_PREFIX` still see it.
        assert!(SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX.starts_with(SCC_UNCONVERGED_NOTE_PREFIX));
        assert!(
            ev.notes
                .iter()
                .any(|n| n.starts_with(SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX)),
            "expected cross-file scc_unconverged note, got {:?}",
            ev.notes
        );
    }

    #[test]
    fn tag_unconverged_non_cross_file_does_not_use_cross_file_prefix() {
        // Sanity check: the non-cross-file variant must not emit the
        // cross-file note. Prevents accidental tag unification.
        let mut diags = vec![make_diag(None)];
        tag_unconverged_findings(
            &mut diags,
            64,
            64,
            false,
            crate::engine_notes::CapHitReason::Unknown,
        );

        let ev = diags[0].evidence.as_ref().expect("evidence populated");
        assert!(
            !ev.notes
                .iter()
                .any(|n| n.starts_with(SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX)),
            "intra-file SCC should not carry cross-file note, got {:?}",
            ev.notes
        );
    }

    fn key(name: &str) -> crate::symbol::FuncKey {
        crate::symbol::FuncKey::from_parts(
            crate::symbol::Lang::Go,
            "main.go",
            String::new(),
            name,
            Some(1),
            None,
            crate::symbol::FuncKind::Function,
        )
    }

    /// Two summaries that flip between two values every iteration repeat
    /// the state from two iterations back.
    #[test]
    fn cycle_detector_reports_period_two_flip() {
        let mut d = SccCycleDetector::new();
        let (a, b) = (key("serveHTTP"), key("handleError"));
        // Iteration 1 moves both keys off their pre-loop values.
        assert_eq!(
            d.observe(1, [(a.clone(), 10, 11), (b.clone(), 20, 21)]),
            None
        );
        // Iteration 2 flips both to a second value.
        assert_eq!(d.observe(2, [(a.clone(), 0, 12), (b.clone(), 0, 22)]), None);
        // Iteration 3 flips back: the state after iteration 1 again.
        assert_eq!(
            d.observe(3, [(a.clone(), 0, 11), (b.clone(), 0, 21)]),
            Some(2)
        );
    }

    /// Returning to the values the summaries had before the loop counts.
    #[test]
    fn cycle_detector_reports_return_to_initial_state() {
        let mut d = SccCycleDetector::new();
        let a = key("walk");
        assert_eq!(d.observe(1, [(a.clone(), 5, 6)]), None);
        assert_eq!(d.observe(2, [(a.clone(), 0, 5)]), Some(2));
    }

    /// Monotone growth never revisits a state, and two keys swapping
    /// values is a different state, not a repeat.
    #[test]
    fn cycle_detector_ignores_progress_and_swaps() {
        let mut d = SccCycleDetector::new();
        let (a, b) = (key("a"), key("b"));
        for i in 1..=8u64 {
            assert_eq!(d.observe(i as usize, [(a.clone(), i, i + 1)]), None);
        }
        let mut d = SccCycleDetector::new();
        assert_eq!(d.observe(1, [(a.clone(), 1, 2), (b.clone(), 3, 4)]), None);
        assert_eq!(d.observe(2, [(a.clone(), 0, 4), (b.clone(), 0, 2)]), None);
        assert!(d.knows(&a) && d.knows(&b) && !d.knows(&key("c")));
    }

    #[test]
    fn summary_fingerprint_tells_values_apart() {
        use crate::summary::ssa_summary::SsaFuncSummary;
        let caps: crate::summary::CapsFingerprint = (1, 0, 4, vec![0]);
        let ssa = SsaFuncSummary::default();
        let base = summary_fingerprint(Some(&caps), Some(&ssa));
        assert_eq!(base, summary_fingerprint(Some(&caps), Some(&ssa.clone())));
        assert_ne!(base, summary_fingerprint(None, Some(&ssa)));
        assert_ne!(base, summary_fingerprint(Some(&caps), None));
        let other = SsaFuncSummary {
            source_caps: crate::labels::Cap::ENV_VAR,
            ..SsaFuncSummary::default()
        };
        assert_ne!(base, summary_fingerprint(Some(&caps), Some(&other)));
    }
}

#[test]
fn scan_with_index_parallel_uses_existing_index_without_rescanning() {
    let mut cfg = Config::default();
    cfg.performance.worker_threads = Some(1);
    cfg.performance.channel_multiplier = 1;
    cfg.performance.batch_size = 2;

    let td = tempfile::tempdir().unwrap();
    let project_dir = td.path().join("proj");
    std::fs::create_dir(&project_dir).unwrap();
    std::fs::write(project_dir.join("foo.txt"), "abc").unwrap();

    let (project_name, db_path) = get_project_info(&project_dir, td.path()).unwrap();
    crate::commands::index::build_index(&project_name, &project_dir, &db_path, &cfg, false)
        .unwrap();

    let pool = Indexer::init(&db_path).unwrap();

    assert_eq!(
        Indexer::from_pool(&project_name, &pool)
            .unwrap()
            .get_files(&project_name)
            .unwrap()
            .len(),
        1
    );

    let diags =
        scan_with_index_parallel(&project_name, Arc::clone(&pool), &cfg, false, &project_dir)
            .expect("scan should succeed");

    assert!(diags.is_empty());
}

#[test]
fn scan_with_index_parallel_discovers_new_files_after_index_build() {
    let mut cfg = Config::default();
    cfg.performance.worker_threads = Some(1);
    cfg.performance.channel_multiplier = 1;
    cfg.performance.batch_size = 2;

    let td = tempfile::tempdir().unwrap();
    let project_dir = td.path().join("proj");
    std::fs::create_dir(&project_dir).unwrap();
    std::fs::write(project_dir.join("foo.txt"), "abc").unwrap();

    let (project_name, db_path) = get_project_info(&project_dir, td.path()).unwrap();
    crate::commands::index::build_index(&project_name, &project_dir, &db_path, &cfg, false)
        .unwrap();

    std::fs::write(project_dir.join("bar.txt"), "xyz").unwrap();

    let pool = Indexer::init(&db_path).unwrap();
    scan_with_index_parallel(&project_name, Arc::clone(&pool), &cfg, false, &project_dir)
        .expect("scan should succeed");

    let files = Indexer::from_pool(&project_name, &pool)
        .unwrap()
        .get_files(&project_name)
        .unwrap();
    assert_eq!(
        files.len(),
        2,
        "new files should be discovered without rebuild"
    );
}

#[test]
fn indexed_scan_drops_cached_summaries_when_rules_change() {
    let mut cfg = Config::default();
    cfg.performance.worker_threads = Some(1);
    cfg.performance.channel_multiplier = 1;

    let td = tempfile::tempdir().unwrap();
    let project_dir = td.path().join("proj");
    std::fs::create_dir(&project_dir).unwrap();
    std::fs::write(project_dir.join("util.py"), "def run(x):\n    my_exec(x)\n").unwrap();
    std::fs::write(
        project_dir.join("app.py"),
        "from flask import Flask, request\nfrom util import run\napp = Flask(__name__)\n\n\
         @app.route('/a')\ndef a():\n    run(request.args.get('v'))\n    return 'ok'\n",
    )
    .unwrap();

    let (project_name, db_path) = get_project_info(&project_dir, td.path()).unwrap();
    crate::commands::index::build_index(&project_name, &project_dir, &db_path, &cfg, false)
        .unwrap();
    let pool = Indexer::init(&db_path).unwrap();
    let taint = |diags: &[Diag]| diags.iter().filter(|d| d.id.starts_with("taint-")).count();
    let before =
        scan_with_index_parallel(&project_name, Arc::clone(&pool), &cfg, false, &project_dir)
            .unwrap();
    assert_eq!(taint(&before), 0, "my_exec is not a sink yet: {before:?}");

    // Declaring `my_exec` a sink changes util.py's summary although its
    // bytes did not change.
    let mut with_sink = cfg.clone();
    with_sink.analysis.languages.insert(
        "python".into(),
        crate::utils::config::LanguageAnalysisConfig {
            rules: vec![crate::utils::config::ConfigLabelRule {
                matchers: vec!["my_exec".into()],
                kind: crate::utils::config::RuleKind::Sink,
                cap: crate::utils::config::CapName::ShellEscape,
                case_sensitive: false,
            }],
            ..Default::default()
        },
    );
    let after = scan_with_index_parallel(
        &project_name,
        Arc::clone(&pool),
        &with_sink,
        false,
        &project_dir,
    )
    .unwrap();
    let off = crate::scan_no_index(&project_dir, &with_sink).unwrap();
    assert!(taint(&off) > 0, "{off:?}");
    let indexed_steps: Vec<_> = after
        .iter()
        .filter_map(|d| d.evidence.as_ref())
        .flat_map(|ev| ev.flow_steps.iter().map(move |step| (ev, step)))
        .collect();
    assert!(!indexed_steps.is_empty());
    for (ev, step) in indexed_steps {
        let bytes = std::fs::read(project_dir.join(&step.file)).unwrap();
        assert_eq!(
            ev.trace_file_hashes[&step.file],
            blake3::hash(&bytes).to_hex().as_str()
        );
    }
    assert_eq!(
        taint(&after),
        taint(&off),
        "indexed: {after:?}\noff: {off:?}"
    );
}

#[test]
fn flows_from_go_test_files_are_dropped_at_the_promoted_sink() {
    let td = tempfile::tempdir().unwrap();
    let root = td.path();
    std::fs::write(
        root.join("helper.go"),
        "package app\n\nimport \"net/http\"\n\n\
         func Echo(w http.ResponseWriter, v string) {\n\tw.Header().Set(\"X-Echo\", v)\n}\n",
    )
    .unwrap();
    let test_src = "package app\n\nimport (\n\t\"net/http\"\n\t\"net/http/httptest\"\n\t\"testing\"\n)\n\n\
         func TestEcho(t *testing.T) {\n\
         \tr := httptest.NewRequest(\"GET\", \"/?q=x\", nil)\n\
         \tw := httptest.NewRecorder()\n\
         \tEcho(w, r.URL.Query().Get(\"q\"))\n}\n";
    std::fs::write(root.join("helper_test.go"), test_src).unwrap();

    let mut cfg = Config::default();
    cfg.performance.worker_threads = Some(1);
    let in_helper = |diags: &[Diag]| {
        diags
            .iter()
            .filter(|d| d.id.starts_with("taint-") && d.path.ends_with("helper.go"))
            .count()
    };
    // A mock request built in a test is not attacker input: the flow it
    // drives into the production sink is not reported.
    let diags = crate::scan_no_index(root, &cfg).unwrap();
    assert_eq!(in_helper(&diags), 0, "{diags:?}");
    // `include_nonprod` keeps non-production flows.
    let mut keep = cfg.clone();
    keep.scanner.include_nonprod = true;
    let diags = crate::scan_no_index(root, &keep).unwrap();
    assert!(in_helper(&diags) > 0, "{diags:?}");

    // The same caller in a production file reports at full severity.
    std::fs::remove_file(root.join("helper_test.go")).unwrap();
    std::fs::write(root.join("caller.go"), test_src).unwrap();
    let diags = crate::scan_no_index(root, &cfg).unwrap();
    assert!(
        diags
            .iter()
            .any(|d| d.id.starts_with("taint-") && d.severity == Severity::High),
        "{diags:?}"
    );
}

#[test]
fn ast_only_indexed_scan_keeps_messages_on_unchanged_files() {
    let mut cfg = Config::default();
    cfg.scanner.mode = crate::utils::config::AnalysisMode::Ast;
    cfg.performance.worker_threads = Some(1);
    cfg.performance.channel_multiplier = 1;

    let td = tempfile::tempdir().unwrap();
    let project_dir = td.path().join("proj");
    std::fs::create_dir(&project_dir).unwrap();
    std::fs::write(
        project_dir.join("app.py"),
        "import os\ndef run(cmd):\n    os.system(cmd)\n",
    )
    .unwrap();

    let (project_name, db_path) = get_project_info(&project_dir, td.path()).unwrap();
    crate::commands::index::build_index(&project_name, &project_dir, &db_path, &cfg, false)
        .unwrap();
    let pool = Indexer::init(&db_path).unwrap();
    let off = crate::scan_no_index(&project_dir, &cfg).unwrap();
    assert!(!off.is_empty());
    for _ in 0..2 {
        let indexed =
            scan_with_index_parallel(&project_name, Arc::clone(&pool), &cfg, false, &project_dir)
                .unwrap();
        let view = |ds: &[Diag]| {
            ds.iter()
                .map(|d| (d.id.clone(), d.line, d.message.clone(), d.confidence))
                .collect::<Vec<_>>()
        };
        assert_eq!(view(&indexed), view(&off));
        assert!(indexed.iter().all(|d| d.message.is_some()), "{indexed:?}");
    }
}

#[test]
fn unranked_output_order_is_by_location() {
    let mut cfg = Config::default();
    cfg.output.attack_surface_ranking = false;
    let diag = |path: &str, line: usize, id: &str| Diag {
        path: path.into(),
        line,
        col: 1,
        id: id.into(),
        ..Default::default()
    };
    let mut a = vec![
        diag("b.py", 3, "r1"),
        diag("a.py", 9, "r2"),
        diag("a.py", 2, "r2"),
        diag("a.py", 2, "r1"),
    ];
    let mut b: Vec<Diag> = a.iter().rev().cloned().collect();
    post_process_diags(&mut a, &cfg);
    post_process_diags(&mut b, &cfg);
    let key = |ds: &[Diag]| {
        ds.iter()
            .map(|d| (d.path.clone(), d.line, d.id.clone()))
            .collect::<Vec<_>>()
    };
    assert_eq!(key(&a), key(&b));
    assert_eq!(
        key(&a),
        vec![
            ("a.py".to_string(), 2, "r1".to_string()),
            ("a.py".to_string(), 2, "r2".to_string()),
            ("a.py".to_string(), 9, "r2".to_string()),
            ("b.py".to_string(), 3, "r1".to_string()),
        ]
    );
}

#[test]
fn post_processing_flags_inline_suppressions() {
    let td = tempfile::tempdir().unwrap();
    let file = td.path().join("server.jsx");
    std::fs::write(&file, "exec(cmd); // nyx:ignore js.cmdi.exec\nexec(cmd);\n").unwrap();
    let path = file.to_string_lossy().into_owned();
    let mut diags: Vec<Diag> = [1, 2]
        .into_iter()
        .map(|line| Diag {
            path: path.clone(),
            line,
            col: 1,
            id: "js.cmdi.exec".into(),
            ..Default::default()
        })
        .collect();
    post_process_diags(&mut diags, &Config::default());
    let flagged: Vec<(usize, bool)> = diags.iter().map(|d| (d.line, d.suppressed)).collect();
    assert_eq!(flagged, vec![(1, true), (2, false)]);
}

#[test]
fn scan_with_index_parallel_clears_stale_issues_when_file_becomes_clean() {
    let mut cfg = Config::default();
    cfg.performance.worker_threads = Some(1);
    cfg.performance.channel_multiplier = 1;
    cfg.performance.batch_size = 2;

    let td = tempfile::tempdir().unwrap();
    let project_dir = td.path().join("proj");
    std::fs::create_dir(&project_dir).unwrap();
    let app = project_dir.join("app.js");
    std::fs::write(
        &app,
        r#"
function run() {
  const cmd = process.env.CMD;
  eval(cmd);
}
"#,
    )
    .unwrap();

    let (project_name, db_path) = get_project_info(&project_dir, td.path()).unwrap();
    crate::commands::index::build_index(&project_name, &project_dir, &db_path, &cfg, false)
        .unwrap();

    let pool = Indexer::init(&db_path).unwrap();
    let idx = Indexer::from_pool(&project_name, &pool).unwrap();
    assert!(
        !idx.get_issues_from_file(&app).unwrap().is_empty(),
        "the initial indexed build should persist at least one issue"
    );

    std::fs::write(
        &app,
        r#"
function run() {
  const cmd = "safe";
  console.log(cmd);
}
"#,
    )
    .unwrap();

    let diags =
        scan_with_index_parallel(&project_name, Arc::clone(&pool), &cfg, false, &project_dir)
            .expect("scan should succeed");
    assert!(
        diags.is_empty(),
        "the cleaned file should no longer report findings"
    );

    let idx = Indexer::from_pool(&project_name, &pool).unwrap();
    assert!(
        idx.get_issues_from_file(&app).unwrap().is_empty(),
        "DB issues should be cleared when a file becomes clean"
    );
}

#[test]
fn severity_filter_applied_at_output_stage() {
    // Simulate: findings start as High, get downgraded to Medium by nonprod logic,
    // then --severity HIGH should filter them out.
    let diags = vec![
        Diag {
            path: "tests/test.py".into(),
            line: 1,
            col: 1,
            severity: Severity::Medium, // was High, downgraded
            id: "taint-unsanitised-flow".into(),
            category: FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        },
        Diag {
            path: "src/main.rs".into(),
            line: 10,
            col: 5,
            severity: Severity::High,
            id: "taint-unsanitised-flow".into(),
            category: FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        },
    ];

    let filter = SeverityFilter::parse("HIGH").unwrap();
    let filtered: Vec<_> = diags
        .into_iter()
        .filter(|d| filter.matches(d.severity))
        .collect();

    assert_eq!(filtered.len(), 1);
    assert_eq!(filtered[0].severity, Severity::High);
    assert_eq!(filtered[0].path, "src/main.rs");
}

//  Prioritization pipeline tests

#[cfg(test)]
mod prioritize_tests {
    use super::*;
    use crate::utils::config::OutputConfig;

    fn make_diag(
        path: &str,
        line: usize,
        severity: Severity,
        id: &str,
        cat: FindingCategory,
    ) -> Diag {
        Diag {
            path: path.into(),
            line,
            col: 1,
            severity,
            id: id.into(),
            category: cat,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        }
    }

    fn default_config() -> OutputConfig {
        OutputConfig::default()
    }

    #[test]
    fn quality_dropped_by_default() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                2,
                Severity::High,
                "taint-flow",
                FindingCategory::Security,
            ),
        ];
        let stats = prioritize(&mut diags, &default_config(), None);
        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].id, "taint-flow");
        assert_eq!(stats.quality_dropped, 1);
    }

    #[test]
    fn output_filter_footer_counts_only_findings_removed_at_each_stage() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "quality",
                FindingCategory::Quality,
            ),
            make_diag("a.rs", 2, Severity::High, "high", FindingCategory::Security),
            make_diag(
                "a.rs",
                3,
                Severity::Medium,
                "medium",
                FindingCategory::Security,
            ),
            make_diag("a.rs", 4, Severity::Low, "low", FindingCategory::Security),
        ];
        let mut config = default_config();
        config.max_low = 0;
        config.max_results = Some(1);
        let stats = prioritize(&mut diags, &config, None);

        assert_eq!(diags.len(), 1);
        assert_eq!(diags[0].id, "high");
        assert_eq!(stats.max_results_dropped, 1);
        let output = crate::fmt::render_console(&diags, "project", Some(&stats), &[]);
        assert_eq!(
            console::strip_ansi_codes(&output).lines().last(),
            Some(
                "Output filters  ·  3 hidden  ·  1 quality  ·  1 from low-severity limits  ·  1 from the result limit"
            )
        );
    }

    #[test]
    fn quality_kept_with_include_quality() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                2,
                Severity::High,
                "taint-flow",
                FindingCategory::Security,
            ),
        ];
        let mut cfg = default_config();
        cfg.include_quality = true;
        let stats = prioritize(&mut diags, &cfg, None);
        assert_eq!(diags.len(), 2);
        assert_eq!(stats.quality_dropped, 0);
    }

    #[test]
    fn show_all_disables_everything() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                2,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                3,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
        ];
        let mut cfg = default_config();
        cfg.show_all = true;
        let stats = prioritize(&mut diags, &cfg, None);
        assert_eq!(diags.len(), 3); // no filtering, no rollup
        assert_eq!(stats.quality_dropped, 0);
        assert_eq!(stats.low_budget_dropped, 0);
        assert!(diags.iter().all(|d| d.rollup.is_none()));
    }

    #[test]
    fn rollup_groups_by_file_and_rule() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                10,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                20,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                30,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "b.rs",
                5,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "b.rs",
                15,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
        ];
        let mut cfg = default_config();
        cfg.include_quality = true;
        let _stats = prioritize(&mut diags, &cfg, None);

        // Should have 2 rollup diags (one per file)
        let rollups: Vec<_> = diags.iter().filter(|d| d.rollup.is_some()).collect();
        assert_eq!(rollups.len(), 2);

        let a_rollup = rollups.iter().find(|d| d.path == "a.rs").unwrap();
        assert_eq!(a_rollup.rollup.as_ref().unwrap().count, 3);

        let b_rollup = rollups.iter().find(|d| d.path == "b.rs").unwrap();
        assert_eq!(b_rollup.rollup.as_ref().unwrap().count, 2);
    }

    #[test]
    fn rollup_examples_limited() {
        let mut diags: Vec<Diag> = (1..=20)
            .map(|i| {
                make_diag(
                    "a.rs",
                    i,
                    Severity::Low,
                    "rs.quality.unwrap",
                    FindingCategory::Quality,
                )
            })
            .collect();
        let mut cfg = default_config();
        cfg.include_quality = true;
        cfg.rollup_examples = 3;
        let _stats = prioritize(&mut diags, &cfg, None);

        let rollup = diags.iter().find(|d| d.rollup.is_some()).unwrap();
        assert_eq!(rollup.rollup.as_ref().unwrap().count, 20);
        assert_eq!(rollup.rollup.as_ref().unwrap().occurrences.len(), 3);
    }

    #[test]
    fn rollup_canonical_is_first_sorted() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                50,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                10,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                30,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
        ];
        let mut cfg = default_config();
        cfg.include_quality = true;
        let _stats = prioritize(&mut diags, &cfg, None);

        let rollup = diags.iter().find(|d| d.rollup.is_some()).unwrap();
        assert_eq!(rollup.line, 10); // canonical = first sorted
    }

    #[test]
    fn low_budget_per_file() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "some-rule",
                FindingCategory::Security,
            ),
            make_diag(
                "a.rs",
                2,
                Severity::Low,
                "some-rule-2",
                FindingCategory::Security,
            ),
            make_diag(
                "b.rs",
                1,
                Severity::Low,
                "some-rule",
                FindingCategory::Security,
            ),
        ];
        let mut cfg = default_config();
        cfg.max_low_per_file = 1;
        cfg.max_low = 100;
        cfg.max_low_per_rule = 100;
        let stats = prioritize(&mut diags, &cfg, None);
        // a.rs: only 1 LOW kept, b.rs: 1 LOW kept
        assert_eq!(diags.len(), 2);
        assert_eq!(stats.low_budget_dropped, 1);
    }

    #[test]
    fn low_budget_per_rule() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "rule-x",
                FindingCategory::Security,
            ),
            make_diag(
                "b.rs",
                1,
                Severity::Low,
                "rule-x",
                FindingCategory::Security,
            ),
            make_diag(
                "c.rs",
                1,
                Severity::Low,
                "rule-x",
                FindingCategory::Security,
            ),
        ];
        let mut cfg = default_config();
        cfg.max_low_per_file = 100;
        cfg.max_low = 100;
        cfg.max_low_per_rule = 2;
        let stats = prioritize(&mut diags, &cfg, None);
        assert_eq!(diags.len(), 2);
        assert_eq!(stats.low_budget_dropped, 1);
    }

    #[test]
    fn low_budget_total() {
        let mut diags: Vec<Diag> = (1..=5)
            .map(|i| {
                make_diag(
                    &format!("f{i}.rs"),
                    1,
                    Severity::Low,
                    &format!("rule-{i}"),
                    FindingCategory::Security,
                )
            })
            .collect();
        let mut cfg = default_config();
        cfg.max_low_per_file = 100;
        cfg.max_low_per_rule = 100;
        cfg.max_low = 3;
        let stats = prioritize(&mut diags, &cfg, None);
        assert_eq!(diags.len(), 3);
        assert_eq!(stats.low_budget_dropped, 2);
    }

    #[test]
    fn high_medium_never_dropped_by_low_budget() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::High,
                "vuln-1",
                FindingCategory::Security,
            ),
            make_diag(
                "a.rs",
                2,
                Severity::Medium,
                "vuln-2",
                FindingCategory::Security,
            ),
            make_diag(
                "a.rs",
                3,
                Severity::Low,
                "vuln-3",
                FindingCategory::Security,
            ),
        ];
        let mut cfg = default_config();
        cfg.max_low = 0;
        cfg.max_low_per_file = 0;
        cfg.max_low_per_rule = 0;
        let stats = prioritize(&mut diags, &cfg, None);
        assert_eq!(diags.len(), 2); // High + Medium kept
        assert!(diags.iter().all(|d| d.severity != Severity::Low));
        assert_eq!(stats.low_budget_dropped, 1);
    }

    #[test]
    fn rollup_counts_as_one_for_budget() {
        // 10 unwrap findings in same file → 1 rollup → counts as 1 LOW
        let mut diags: Vec<Diag> = (1..=10)
            .map(|i| {
                make_diag(
                    "a.rs",
                    i,
                    Severity::Low,
                    "rs.quality.unwrap",
                    FindingCategory::Quality,
                )
            })
            .collect();
        // Add another LOW finding from a different rule
        diags.push(make_diag(
            "a.rs",
            100,
            Severity::Low,
            "other-rule",
            FindingCategory::Security,
        ));

        let mut cfg = default_config();
        cfg.include_quality = true;
        cfg.max_low_per_file = 2; // allow 2 per file
        cfg.max_low = 100;
        cfg.max_low_per_rule = 100;
        let _stats = prioritize(&mut diags, &cfg, None);

        // Should have rollup (1) + other-rule (1) = 2
        assert_eq!(diags.len(), 2);
    }

    #[test]
    fn show_instances_bypasses_rollup_for_rule() {
        let mut diags = vec![
            make_diag(
                "a.rs",
                1,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                2,
                Severity::Low,
                "rs.quality.unwrap",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                3,
                Severity::Low,
                "rs.quality.expect",
                FindingCategory::Quality,
            ),
            make_diag(
                "a.rs",
                4,
                Severity::Low,
                "rs.quality.expect",
                FindingCategory::Quality,
            ),
        ];
        let mut cfg = default_config();
        cfg.include_quality = true;
        cfg.max_low = 100;
        cfg.max_low_per_file = 100;
        cfg.max_low_per_rule = 100;
        let _stats = prioritize(&mut diags, &cfg, Some("rs.quality.unwrap"));

        // unwrap not rolled up (2 individual), expect rolled up (1 rollup)
        let unwrap_count = diags.iter().filter(|d| d.id == "rs.quality.unwrap").count();
        let expect_rollup = diags
            .iter()
            .find(|d| d.id == "rs.quality.expect" && d.rollup.is_some());
        assert_eq!(unwrap_count, 2);
        assert!(expect_rollup.is_some());
    }

    #[test]
    fn json_includes_rollup_data() {
        let d = Diag {
            path: "a.rs".into(),
            line: 10,
            col: 1,
            severity: Severity::Low,
            id: "rs.quality.unwrap".into(),
            category: FindingCategory::Quality,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: None,
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: Some(RollupData {
                count: 38,
                occurrences: vec![Location { line: 10, col: 1 }, Location { line: 20, col: 5 }],
            }),
            finding_id: String::new(),
            alternative_finding_ids: Vec::new(),
            stable_hash: 0,
        };
        let json = serde_json::to_string(&d).unwrap();
        assert!(json.contains("\"rollup\""));
        assert!(json.contains("\"count\":38"));
        assert!(json.contains("\"occurrences\""));
    }

    #[test]
    fn deterministic_output() {
        let make_diags = || {
            vec![
                make_diag(
                    "b.rs",
                    5,
                    Severity::Low,
                    "rs.quality.unwrap",
                    FindingCategory::Quality,
                ),
                make_diag(
                    "a.rs",
                    10,
                    Severity::Low,
                    "rs.quality.unwrap",
                    FindingCategory::Quality,
                ),
                make_diag(
                    "a.rs",
                    3,
                    Severity::Low,
                    "rs.quality.unwrap",
                    FindingCategory::Quality,
                ),
                make_diag(
                    "b.rs",
                    1,
                    Severity::Low,
                    "rs.quality.unwrap",
                    FindingCategory::Quality,
                ),
            ]
        };
        let mut cfg = default_config();
        cfg.include_quality = true;

        let mut d1 = make_diags();
        let mut d2 = make_diags();
        let _s1 = prioritize(&mut d1, &cfg, None);
        let _s2 = prioritize(&mut d2, &cfg, None);

        let j1 = serde_json::to_string(&d1).unwrap();
        let j2 = serde_json::to_string(&d2).unwrap();
        assert_eq!(j1, j2, "same input should produce same output");
    }
}

#[cfg(test)]
mod stable_hash_tests {
    use super::*;
    use crate::evidence::Evidence;
    use crate::labels::Cap;
    use crate::patterns::{FindingCategory, Severity};

    fn base_diag() -> Diag {
        Diag {
            path: "src/handler.rs".into(),
            line: 42,
            col: 5,
            severity: Severity::High,
            id: "taint-unsanitised-flow".into(),
            category: FindingCategory::Security,
            path_validated: false,
            guard_kind: None,
            message: None,
            labels: vec![],
            confidence: None,
            evidence: Some(Evidence {
                sink_caps: Cap::SQL_QUERY.bits(),
                ..Default::default()
            }),
            rank_score: None,
            rank_reason: None,
            exposure: None,
            suppressed: false,
            suppression: None,
            triage_state: "open".to_string(),
            triage_note: String::new(),
            rollup: None,
            finding_id: String::new(),
            alternative_finding_ids: vec![],
            stable_hash: 0,
        }
    }

    #[test]
    fn compute_stable_hash_is_deterministic() {
        let d = base_diag();
        let h1 = compute_stable_hash(&d);
        let h2 = compute_stable_hash(&d);
        assert_eq!(h1, h2);
        assert_ne!(h1, 0);
    }

    #[test]
    fn compute_stable_hash_sensitive_to_rule_id() {
        let d1 = base_diag();
        let mut d2 = base_diag();
        d2.id = "taint-unsanitised-flow (source 5:1)".into();
        assert_ne!(compute_stable_hash(&d1), compute_stable_hash(&d2));
    }

    #[test]
    fn compute_stable_hash_sensitive_to_path() {
        let d1 = base_diag();
        let mut d2 = base_diag();
        d2.path = "src/other.rs".into();
        assert_ne!(compute_stable_hash(&d1), compute_stable_hash(&d2));
    }

    #[test]
    fn compute_stable_hash_sensitive_to_line() {
        let d1 = base_diag();
        let mut d2 = base_diag();
        d2.line = 43;
        assert_ne!(compute_stable_hash(&d1), compute_stable_hash(&d2));
    }

    #[test]
    fn compute_stable_hash_sensitive_to_col() {
        let d1 = base_diag();
        let mut d2 = base_diag();
        d2.col = 6;
        assert_ne!(compute_stable_hash(&d1), compute_stable_hash(&d2));
    }

    #[test]
    fn compute_stable_hash_sensitive_to_sink_caps() {
        let d1 = base_diag();
        let mut d2 = base_diag();
        d2.evidence = Some(Evidence {
            sink_caps: Cap::CODE_EXEC.bits(),
            ..Default::default()
        });
        assert_ne!(compute_stable_hash(&d1), compute_stable_hash(&d2));
    }

    #[test]
    fn compute_stable_hash_collision_resistance() {
        let d1 = Diag {
            path: "src/a.rs".into(),
            line: 1,
            col: 0,
            id: "rule-x".into(),
            ..base_diag()
        };
        let d2 = Diag {
            path: "src/b.rs".into(),
            line: 1,
            col: 0,
            id: "rule-x".into(),
            ..base_diag()
        };
        let d3 = Diag {
            path: "src/a.rs".into(),
            line: 2,
            col: 0,
            id: "rule-x".into(),
            ..base_diag()
        };
        let h1 = compute_stable_hash(&d1);
        let h2 = compute_stable_hash(&d2);
        let h3 = compute_stable_hash(&d3);
        assert_ne!(h1, h2);
        assert_ne!(h1, h3);
        assert_ne!(h2, h3);
    }
}
