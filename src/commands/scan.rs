//! Scan-pipeline orchestration: the two-pass + topo-batch driver behind
//! `nyx scan`.
//!
//! Coordinates summary extraction (pass 1), SCC-ordered taint analysis with a
//! bounded fixpoint (pass 2, `run_topo_batches`), the indexed parallel scan path
//! (`scan_with_index_parallel_observer`), suppression application, and per-file
//! panic isolation (`recover_or_propagate`).

mod filesystem;
mod findings;
mod indexed;
mod topo;

pub(crate) use filesystem::{
    scan_filesystem, scan_filesystem_with_observer, scan_filesystem_with_surface_map,
};
pub use findings::retain_converged_findings;
pub(crate) use findings::{deduplicate_taint_flows, post_process_diags, prioritize};
pub use indexed::{scan_with_index_parallel, scan_with_index_parallel_observer};
pub use topo::{
    SCC_UNCONVERGED_CROSS_FILE_NOTE_PREFIX, SCC_UNCONVERGED_NOTE_PREFIX, last_scc_max_iterations,
    last_topo_nonrecursive_refinements, set_scc_fixpoint_cap_override,
};

pub(crate) use crate::ast::{
    analyse_file_fused, extract_summaries_with_cfg_node_count, run_rules_on_bytes,
    run_rules_on_file,
};
use crate::cli::{IndexMode, OutputFormat};
use crate::database::index::Indexer;
use crate::errors::NyxResult;
use crate::patterns::{FindingCategory, Severity, SeverityFilter};
#[cfg(feature = "dynamic")]
use crate::server::progress::ScanProgress;
use crate::server::scan_log::ScanLogCollector;
use crate::utils::config::Config;
use crate::utils::project::get_project_info;
use console::{Style, style};
use indicatif::{ProgressBar, ProgressStyle};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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

/// Resolve request contracts from the files this scan will analyze. Rebuild
/// them on every scan so a changed parser or mount invalidates cached facts
/// for handlers whose own bytes did not change.
pub(crate) fn with_source_contracts(
    root: &Path,
    files: &[std::path::PathBuf],
    cfg: &Config,
) -> Option<Config> {
    let routes = cfg
        .module_graph
        .as_deref()
        .filter(|_| cfg.scanner.mode != crate::utils::config::AnalysisMode::Ast)
        .map(|graph| crate::cfg::collect_js_http_contracts(root, files, graph))
        .filter(|routes| !routes.is_empty());
    let mongo = (cfg.scanner.mode != crate::utils::config::AnalysisMode::Ast)
        .then(|| crate::cfg::MongoPackages::collect(root, files))
        .flatten();
    #[cfg(not(feature = "dynamic"))]
    let flask = (cfg.scanner.mode != crate::utils::config::AnalysisMode::Ast)
        .then(|| crate::cfg::FlaskRegistrations::collect(root, files))
        .flatten();
    #[cfg(not(feature = "dynamic"))]
    let same_flask = flask.is_none() && cfg.flask_registrations.is_none();
    #[cfg(feature = "dynamic")]
    let same_flask = true;
    let cpp_defaults = (cfg.scanner.mode != crate::utils::config::AnalysisMode::Ast)
        .then(|| crate::cfg::CppVariadicDefaults::collect(files))
        .flatten();
    let (rust_includes, rust_crates) = crate::rust_resolve::rust_source_scopes(root, files)
        .map(|(includes, crates)| (Some(includes), crates))
        .unwrap_or_default();
    if same_flask
        && rust_includes.is_none()
        && cfg.rust_include_paths.is_none()
        && cfg.rust_crate_scopes.is_none()
        && routes.is_none()
        && cpp_defaults.is_none()
        && cfg.cpp_variadic_defaults.is_none()
        && cfg.js_http_contracts.is_none()
        && mongo.is_none()
        && cfg.go_mongo_packages.is_none()
    {
        return None;
    }
    let mut cfg = cfg.clone();
    cfg.rust_crate_scopes = rust_crates.map(std::sync::Arc::new);
    cfg.rust_include_paths = rust_includes.map(std::sync::Arc::new);
    cfg.js_http_contracts = routes.map(std::sync::Arc::new);
    cfg.go_mongo_packages = mongo.map(std::sync::Arc::new);
    cfg.cpp_variadic_defaults = cpp_defaults.map(std::sync::Arc::new);
    #[cfg(not(feature = "dynamic"))]
    {
        cfg.flask_registrations = flask.map(std::sync::Arc::new);
    }
    Some(cfg)
}

/// Snapshot classpath resources admitted by the same walk as the Java sources.
pub(crate) fn with_java_resources(paths: &[PathBuf], cfg: &Config) -> Option<Config> {
    let resources = crate::utils::java_resources::JavaResources::from_paths(paths);
    if resources.is_none() && cfg.java_resources.is_none() {
        return None;
    }
    let mut owned = cfg.clone();
    owned.java_resources = resources.map(Arc::new);
    Some(owned)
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
