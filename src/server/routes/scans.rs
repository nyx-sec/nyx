#![allow(clippy::redundant_closure)]

use crate::commands::scan::Diag;
use crate::database::index::{Indexer, ScanRecord};
use crate::evidence::FlowStep;
use crate::server::app::AppState;
use crate::server::models::{
    self, ChangedFinding, CompareResponse, CompareScanInfo, CompareSummary, ComparedFinding,
    FieldChange, FindingScope, FindingView, ScanView,
};
use crate::server::progress::ScanMetricsSnapshot;
use crate::server::scan_log::ScanLogEntry;
use crate::utils::targets::{TargetTouch, remember_target};
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/scans", post(start_scan).get(list_scans))
        .route("/scans/active", get(active_scan))
        .route("/scans/compare", get(compare_scans))
        .route("/scans/{id}", get(get_scan).delete(delete_scan))
        .route("/scans/{id}/findings", get(get_scan_findings))
        .route("/scans/{id}/logs", get(get_scan_logs))
        .route("/scans/{id}/metrics", get(get_scan_metrics))
}

#[derive(serde::Deserialize, Default)]
struct StartScanRequest {
    scan_root: Option<String>,
    /// Analysis mode: "full" | "ast" | "cfg" | "taint".
    mode: Option<String>,
    /// Engine-depth profile: "fast" | "balanced" | "deep".
    engine_profile: Option<String>,
    /// Override dynamic verification for this scan.
    ///
    /// `true`  - force on even if config says off.
    /// `false` - force off even if config says on.
    /// absent  - inherit config default.
    ///
    /// Included in default builds; custom builds without `dynamic` return 400
    /// when verification is requested.
    verify: Option<bool>,
    /// Also verify `Confidence < Medium` findings. Default false.
    verify_all_confidence: Option<bool>,
    /// Dynamic verification backend: "auto" | "docker" | "process" | "firecracker".
    verify_backend: Option<String>,
    /// Process-backend hardening profile: "standard" | "strict".
    harden_profile: Option<String>,
    /// Restrict the scan to these language slugs (e.g. `["java", "python"]`).
    /// An unknown slug returns 400.
    languages: Option<Vec<String>>,
    /// Whitelist: scan only files under these paths (relative to the scan root
    /// or absolute).
    include_paths: Option<Vec<String>>,
    /// Exclude these directories/files from the scan.
    exclude_paths: Option<Vec<String>>,
}

fn apply_mode(
    config: &mut crate::utils::config::Config,
    mode: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    use crate::utils::config::AnalysisMode;
    config.scanner.mode = match mode.to_ascii_lowercase().as_str() {
        "full" => AnalysisMode::Full,
        "ast" => AnalysisMode::Ast,
        "cfg" => AnalysisMode::Cfg,
        "taint" => AnalysisMode::Taint,
        _ => {
            return Err(bad_request("mode must be one of: full, ast, cfg, taint"));
        }
    };
    Ok(())
}

fn apply_engine_profile(
    config: &mut crate::utils::config::Config,
    profile: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    use crate::cli::EngineProfile;
    let prof = match profile.to_ascii_lowercase().as_str() {
        "fast" => EngineProfile::Fast,
        "balanced" => EngineProfile::Balanced,
        "deep" => EngineProfile::Deep,
        _ => {
            return Err(bad_request(
                "engine_profile must be one of: fast, balanced, deep",
            ));
        }
    };
    config.analysis.engine = prof.apply(config.analysis.engine);
    Ok(())
}

fn apply_verify_backend(
    config: &mut crate::utils::config::Config,
    backend: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let backend = backend.to_ascii_lowercase();
    match backend.as_str() {
        "auto" | "docker" | "process" | "firecracker" => {
            config.scanner.verify_backend = backend;
            Ok(())
        }
        _ => Err(bad_request(
            "verify_backend must be one of: auto, docker, process, firecracker",
        )),
    }
}

fn apply_harden_profile(
    config: &mut crate::utils::config::Config,
    profile: &str,
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    let profile = profile.to_ascii_lowercase();
    match profile.as_str() {
        "standard" | "strict" => {
            config.scanner.harden_profile = profile;
            Ok(())
        }
        _ => Err(bad_request(
            "harden_profile must be one of: standard, strict",
        )),
    }
}

/// Restrict the scan to the requested language slugs by excluding the file
/// extensions of every *other* supported language. Returns 400 on an unknown
/// slug. No-op when `languages` is empty.
fn apply_language_filter(
    config: &mut crate::utils::config::Config,
    languages: &[String],
) -> Result<(), (StatusCode, Json<serde_json::Value>)> {
    if languages.is_empty() {
        return Ok(());
    }
    let mut selected: HashSet<&'static str> = HashSet::new();
    for lang in languages {
        let exts = crate::ast::extensions_for_lang(lang);
        if exts.is_empty() {
            return Err(bad_request(&format!("unknown language: {lang}")));
        }
        selected.extend(exts.iter().copied());
    }
    for (_slug, exts) in crate::ast::SUPPORTED_LANGUAGE_EXTENSIONS {
        for ext in *exts {
            if !selected.contains(ext) {
                config.scanner.excluded_extensions.push((*ext).to_string());
            }
        }
    }
    Ok(())
}

async fn start_scan(
    State(state): State<AppState>,
    body: Option<Json<StartScanRequest>>,
) -> Result<(StatusCode, Json<serde_json::Value>), (StatusCode, Json<serde_json::Value>)> {
    let req = body.map(|b| b.0).unwrap_or_default();
    let active_root = state.active_scan_root();
    let scan_root = resolve_requested_scan_root(req.scan_root.as_deref(), &active_root)?;
    let _ = remember_target(&state.database_dir, &scan_root, TargetTouch::Scanned);
    state.set_active_scan_root(scan_root.clone());

    let mut config = state.config.read().clone();
    if let Some(ref mode) = req.mode {
        apply_mode(&mut config, mode)?;
    }
    if let Some(ref profile) = req.engine_profile {
        apply_engine_profile(&mut config, profile)?;
    }

    match req.verify {
        Some(true) => {
            #[cfg(feature = "dynamic")]
            {
                config.scanner.verify = true;
            }
            #[cfg(not(feature = "dynamic"))]
            {
                return Err(bad_request(
                    "binary built without --features dynamic; cannot use verify",
                ));
            }
        }
        Some(false) => {
            config.scanner.verify = false;
        }
        None => {}
    }
    if req.verify_all_confidence == Some(true) {
        config.scanner.verify_all_confidence = true;
    }
    if let Some(ref backend) = req.verify_backend {
        apply_verify_backend(&mut config, backend)?;
    }
    if let Some(ref profile) = req.harden_profile {
        apply_harden_profile(&mut config, profile)?;
    }

    if let Some(ref include) = req.include_paths {
        config
            .scanner
            .included_paths
            .extend(include.iter().cloned());
    }
    if let Some(ref exclude) = req.exclude_paths {
        for p in exclude {
            // A path may name a directory subtree or a single file; cover both.
            config.scanner.excluded_directories.push(p.clone());
            config.scanner.excluded_files.push(p.clone());
        }
    }
    if let Some(ref langs) = req.languages {
        apply_language_filter(&mut config, langs)?;
    }

    #[cfg(not(feature = "dynamic"))]
    if config.scanner.verify || config.scanner.verify_all_confidence {
        return Err(bad_request(
            "dynamic verification is enabled, but this binary was built without dynamic support; rebuild with `cargo build --features dynamic` or skip dynamic verification for this scan",
        ));
    }

    let event_tx = state.event_tx.clone();
    let db_pool = state.db_pool_for(&scan_root);
    let database_dir = state.database_dir.clone();

    match state
        .job_manager
        .start_scan(scan_root, config, event_tx, db_pool, database_dir)
    {
        Ok(job_id) => Ok((
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "job_id": job_id })),
        )),
        Err(msg) => Err((
            StatusCode::CONFLICT,
            Json(serde_json::json!({ "error": msg })),
        )),
    }
}

fn resolve_requested_scan_root(
    requested_root: Option<&str>,
    active_root: &Path,
) -> Result<PathBuf, (StatusCode, Json<serde_json::Value>)> {
    if let Some(root) = requested_root {
        let requested = Path::new(root)
            .canonicalize()
            .map_err(|_| bad_request("invalid scan_root"))?;
        if !requested.is_dir() {
            return Err(bad_request("scan_root must be a directory"));
        }
        return Ok(requested);
    }

    Ok(active_root.to_path_buf())
}

fn bad_request(message: &str) -> (StatusCode, Json<serde_json::Value>) {
    (
        StatusCode::BAD_REQUEST,
        Json(serde_json::json!({ "error": message })),
    )
}

async fn list_scans(State(state): State<AppState>) -> Json<Vec<ScanView>> {
    let scan_root = state.active_scan_root();
    let mut views: Vec<ScanView> = state
        .job_manager
        .list_jobs()
        .into_iter()
        .filter(|j| j.scan_root == scan_root)
        .map(|j| job_to_view(&j))
        .collect();

    // Merge historical scans from DB (deduplicate by ID)
    if let Some(pool) = state.db_pool_for(&scan_root) {
        if let Ok(idx) = Indexer::from_pool("_scans", &pool) {
            if let Ok(records) = idx.list_scan_metadata_for_root(&scan_root, 100) {
                let in_memory_ids: HashSet<String> = views.iter().map(|v| v.id.clone()).collect();
                for record in records {
                    if !in_memory_ids.contains(&record.id) {
                        views.push(scan_record_to_view(&record));
                    }
                }
            }
        }
    }

    // Sort by started_at descending
    views.sort_by(|a, b| b.started_at.cmp(&a.started_at));

    Json(views)
}

async fn active_scan(State(state): State<AppState>) -> Result<Json<ScanView>, StatusCode> {
    let scan_root = state.active_scan_root();
    let job = state
        .job_manager
        .active_job()
        .filter(|job| job.scan_root == scan_root)
        .ok_or(StatusCode::NOT_FOUND)?;
    Ok(Json(job_to_view(&job)))
}

async fn get_scan(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<ScanView>, StatusCode> {
    let scan_root = state.active_scan_root();
    // Check in-memory first
    if let Some(job) = state.job_manager.get_job(&id) {
        if job.scan_root == scan_root {
            return Ok(Json(job_to_view(&job)));
        }
    }

    // Fall back to DB
    if let Some(pool) = state.db_pool_for(&scan_root) {
        if let Ok(idx) = Indexer::from_pool("_scans", &pool) {
            if let Ok(Some(record)) = idx.get_scan(&id)
                && Path::new(&record.scan_root) == scan_root
            {
                let mut view = scan_record_to_view(&record);
                // Load metrics from DB
                if let Ok(Some(metrics)) = idx.get_scan_metrics(&id) {
                    view.metrics = Some(metrics);
                }
                return Ok(Json(view));
            }
        }
    }

    Err(StatusCode::NOT_FOUND)
}

async fn delete_scan(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    // Remove from in-memory jobs (rejects if running)
    if let Err(msg) = state.job_manager.remove_job(&id) {
        if msg.contains("running") {
            return Err((
                StatusCode::CONFLICT,
                Json(serde_json::json!({ "error": msg })),
            ));
        }
        // "Scan not found" in memory is fine, may be DB-only
    }

    // Delete from DB (CASCADE handles metrics + logs)
    if let Some(pool) = state.active_db_pool() {
        if let Ok(idx) = Indexer::from_pool("_scans", &pool) {
            let _ = idx.delete_scan(&id);
        }
    }

    Ok(Json(serde_json::json!({ "status": "deleted", "id": id })))
}

#[derive(serde::Deserialize, Default)]
struct FindingsQuery {
    page: Option<usize>,
    per_page: Option<usize>,
    severity: Option<String>,
    category: Option<String>,
    search: Option<String>,
}

/// Return a single scan's diagnostics and header from the same project.
pub(super) fn load_scan_snapshot(
    state: &AppState,
    root: &Path,
    id: &str,
) -> Result<(CompareScanInfo, Arc<Vec<Diag>>), StatusCode> {
    if let Some(job) = state.job_manager.get_job(id)
        && job.scan_root == root
    {
        let findings = job.findings.unwrap_or_default();
        let info = CompareScanInfo {
            id: job.id,
            status: format!("{:?}", job.status).to_ascii_lowercase(),
            started_at: job.started_at.map(crate::utils::time::rfc3339),
            finding_count: findings.len(),
        };
        return Ok((info, findings));
    }
    let pool = state
        .db_pool_for(root)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let idx = Indexer::from_pool("_scans", &pool).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    let record = idx
        .get_scan(id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .filter(|record| Path::new(&record.scan_root) == root)
        .ok_or(StatusCode::NOT_FOUND)?;
    let findings: Vec<Diag> = record
        .findings_json
        .as_deref()
        .map(serde_json::from_str)
        .transpose()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .unwrap_or_default();
    let info = CompareScanInfo {
        id: record.id,
        status: record.status,
        started_at: record.started_at,
        finding_count: record
            .finding_count
            .map(|count| count as usize)
            .unwrap_or(findings.len()),
    };
    Ok((info, Arc::new(findings)))
}

pub(super) fn load_scan_findings(
    state: &AppState,
    root: &Path,
    id: &str,
) -> Result<Arc<Vec<Diag>>, StatusCode> {
    Ok(load_scan_snapshot(state, root, id)?.1)
}

async fn get_scan_findings(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(query): Query<FindingsQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let scan_root = state.active_scan_root();
    let findings = load_scan_findings(&state, &scan_root, &id)?;
    let scope = FindingScope::new(&scan_root, &id);

    // Apply filters
    let mut filtered: Vec<_> = findings.iter().enumerate().collect();
    if let Some(ref sev) = query.severity {
        filtered.retain(|(_, d)| d.severity.as_db_str().eq_ignore_ascii_case(sev));
    }
    if let Some(ref cat) = query.category {
        filtered.retain(|(_, d)| d.category.to_string().eq_ignore_ascii_case(cat));
    }
    if let Some(ref search) = query.search {
        let s = search.to_ascii_lowercase();
        filtered.retain(|(_, d)| {
            d.path.to_ascii_lowercase().contains(&s)
                || d.id.to_ascii_lowercase().contains(&s)
                || d.message
                    .as_deref()
                    .map(|m| m.to_ascii_lowercase().contains(&s))
                    .unwrap_or(false)
        });
    }

    let total = filtered.len();
    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 200);
    let start = (page - 1).saturating_mul(per_page);

    let page_findings: Vec<FindingView> = filtered
        .into_iter()
        .skip(start)
        .take(per_page)
        .map(|(i, d)| {
            let mut view = models::finding_from_diag_with_context(i, d, &scan_root);
            view.scope = Some(scope.clone());
            view
        })
        .collect();

    Ok(Json(serde_json::json!({
        "findings": page_findings,
        "total": total,
        "page": page,
        "per_page": per_page,
    })))
}

// ── Scan Comparison ─────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
struct CompareQuery {
    left: String,
    right: String,
}

pub(super) type FingerprintIndex = HashMap<String, Vec<usize>>;

pub(super) fn fingerprint_index(findings: &[Diag]) -> FingerprintIndex {
    let mut groups = FingerprintIndex::new();
    for (index, diag) in findings.iter().enumerate() {
        groups
            .entry(models::compute_fingerprint(diag))
            .or_default()
            .push(index);
    }
    groups
}

/// Match repeated fingerprints in scan order, leaving excess occurrences on
/// either side. Overview uses the same groups as the detailed comparison.
pub(super) fn visit_finding_groups(
    left: &FingerprintIndex,
    right: &FingerprintIndex,
    mut visit: impl FnMut(&str, &[usize], &[usize], usize),
) {
    for (fingerprint, right_group) in right {
        let left_group = left.get(fingerprint).map(Vec::as_slice).unwrap_or_default();
        visit(
            fingerprint,
            left_group,
            right_group,
            left_group.len().min(right_group.len()),
        );
    }
    for (fingerprint, left_group) in left {
        if !right.contains_key(fingerprint) {
            visit(fingerprint, left_group, &[], 0);
        }
    }
}

async fn compare_scans(
    State(state): State<AppState>,
    Query(query): Query<CompareQuery>,
) -> Result<Json<CompareResponse>, StatusCode> {
    let scan_root = state.active_scan_root();
    let (left_info, left_findings) = load_scan_snapshot(&state, &scan_root, &query.left)?;
    let (right_info, right_findings) = load_scan_snapshot(&state, &scan_root, &query.right)?;
    let left_scope = FindingScope::new(&scan_root, &query.left);
    let right_scope = FindingScope::new(&scan_root, &query.right);
    let scoped_view = |index, diag: &Diag, scope: &FindingScope| {
        let mut view = models::finding_from_diag_with_context(index, diag, &scan_root);
        view.scope = Some(scope.clone());
        view
    };

    let mut new_findings = Vec::new();
    let mut fixed_findings = Vec::new();
    let mut changed_findings = Vec::new();
    let mut unchanged_findings = Vec::new();
    let completed_pair = left_info.status == "completed"
        && right_info.status == "completed"
        && left_info.id != right_info.id;
    visit_finding_groups(
        &fingerprint_index(&left_findings),
        &fingerprint_index(&right_findings),
        |fp, left, right, matched| {
            for (&li, &ri) in left.iter().zip(right) {
                // Duplicate fingerprints still contribute to the existing counts, but
                // their scan-order pairing cannot identify corresponding traces.
                let before = &left_findings[li];
                let after = &right_findings[ri];
                let trace_pair = before
                    .evidence
                    .as_ref()
                    .zip(after.evidence.as_ref())
                    .map(|(a, b)| (&a.flow_steps, &b.flow_steps))
                    .filter(|(a, b)| {
                        completed_pair
                            && left.len() == 1
                            && right.len() == 1
                            && !a.is_empty()
                            && !b.is_empty()
                    });
                let trace_baseline_index = trace_pair.map(|_| li);
                let trace_changed =
                    trace_pair.is_some_and(|(a, b)| saved_trace_changed(a, b, &scan_root));
                let finding = scoped_view(ri, after, &right_scope);
                let changes = compute_field_changes(before, after);
                if changes.is_empty() && !trace_changed {
                    unchanged_findings.push(ComparedFinding {
                        fingerprint: fp.to_owned(),
                        trace_baseline_index,
                        finding,
                    });
                } else {
                    changed_findings.push(ChangedFinding {
                        fingerprint: fp.to_owned(),
                        trace_baseline_index,
                        trace_changed,
                        finding,
                        changes,
                    });
                }
            }
            for &i in &right[matched..] {
                new_findings.push(ComparedFinding {
                    fingerprint: fp.to_owned(),
                    trace_baseline_index: None,
                    finding: scoped_view(i, &right_findings[i], &right_scope),
                });
            }
            for &i in &left[matched..] {
                fixed_findings.push(ComparedFinding {
                    fingerprint: fp.to_owned(),
                    trace_baseline_index: None,
                    finding: scoped_view(i, &left_findings[i], &left_scope),
                });
            }
        },
    );

    // Compute severity delta: right counts - left counts
    let mut severity_delta: HashMap<String, i64> = HashMap::new();
    for d in right_findings.iter() {
        *severity_delta
            .entry(d.severity.as_db_str().to_string())
            .or_insert(0) += 1;
    }
    for d in left_findings.iter() {
        *severity_delta
            .entry(d.severity.as_db_str().to_string())
            .or_insert(0) -= 1;
    }

    let summary = CompareSummary {
        new_count: new_findings.len(),
        fixed_count: fixed_findings.len(),
        changed_count: changed_findings.len(),
        unchanged_count: unchanged_findings.len(),
        severity_delta,
    };

    // Build verdict diff from left (baseline) → right (current) using stable_hash.
    let left_baseline = crate::baseline::diags_to_baseline_entries(&left_findings);
    let verdict_diff_result =
        crate::baseline::compute_verdict_diff(&left_baseline, &right_findings);

    // The diff uses the last diagnostic per stable hash, preferring the
    // current side whenever it exists. Preserve that exact array position.
    let mut verdict_locations = HashMap::new();
    for (findings, scope) in [
        (&left_findings, &left_scope),
        (&right_findings, &right_scope),
    ] {
        for (index, diag) in findings
            .iter()
            .enumerate()
            .filter(|(_, d)| d.stable_hash != 0)
        {
            verdict_locations.insert(diag.stable_hash, (scope, index, diag.line));
        }
    }
    let verdict_diff = verdict_diff_result
        .entries
        .into_iter()
        .filter_map(|mut entry| {
            let &(scope, index, line) = verdict_locations.get(&entry.stable_hash)?;
            entry.line = line;
            Some(models::ComparedVerdict {
                entry,
                scope: scope.clone(),
                index,
            })
        })
        .collect();

    Ok(Json(CompareResponse {
        scan_root: scan_root.to_string_lossy().into_owned(),
        left_scan: left_info,
        right_scan: right_info,
        summary,
        new_findings,
        fixed_findings,
        changed_findings,
        unchanged_findings,
        verdict_diff,
    }))
}

/// Compare ordered content in a single pass, including traces too long for
/// side-by-side alignment. Coordinate shifts alone are not content edits.
fn saved_trace_changed(left: &[FlowStep], right: &[FlowStep], root: &Path) -> bool {
    fn file<'a>(path: &'a str, root: &Path) -> &'a Path {
        let path = Path::new(path);
        path.strip_prefix(root)
            .or_else(|_| path.strip_prefix("."))
            .unwrap_or(path)
    }
    left.len() != right.len()
        || left.iter().zip(right).any(|(a, b)| {
            std::mem::discriminant(&a.kind) != std::mem::discriminant(&b.kind)
                || file(&a.file, root) != file(&b.file, root)
                || a.snippet.as_deref().unwrap_or_default().trim()
                    != b.snippet.as_deref().unwrap_or_default().trim()
                || a.function.as_deref().unwrap_or_default()
                    != b.function.as_deref().unwrap_or_default()
                || a.variable.as_deref().unwrap_or_default()
                    != b.variable.as_deref().unwrap_or_default()
                || a.callee.as_deref().unwrap_or_default()
                    != b.callee.as_deref().unwrap_or_default()
                || a.is_cross_file != b.is_cross_file
        })
}

/// Compare two Diags with the same fingerprint and return field-level changes.
fn compute_field_changes(left: &Diag, right: &Diag) -> Vec<FieldChange> {
    let mut changes = Vec::new();

    if left.line != right.line {
        changes.push(FieldChange {
            field: "line".into(),
            old_value: left.line.to_string(),
            new_value: right.line.to_string(),
        });
    }
    if left.col != right.col {
        changes.push(FieldChange {
            field: "col".into(),
            old_value: left.col.to_string(),
            new_value: right.col.to_string(),
        });
    }
    if left.severity != right.severity {
        changes.push(FieldChange {
            field: "severity".into(),
            old_value: left.severity.as_db_str().to_string(),
            new_value: right.severity.as_db_str().to_string(),
        });
    }
    if left.confidence != right.confidence {
        changes.push(FieldChange {
            field: "confidence".into(),
            old_value: left
                .confidence
                .map(|c| format!("{c:?}"))
                .unwrap_or_else(|| "-".into()),
            new_value: right
                .confidence
                .map(|c| format!("{c:?}"))
                .unwrap_or_else(|| "-".into()),
        });
    }

    changes
}

#[derive(serde::Deserialize, Default)]
struct LogsQuery {
    level: Option<String>,
}

async fn get_scan_logs(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
    Query(query): Query<LogsQuery>,
) -> Result<Json<Vec<ScanLogEntry>>, StatusCode> {
    let scan_root = state.active_scan_root();
    // Check in-memory (running scan)
    if let Some(job) = state.job_manager.get_job(&id) {
        if job.scan_root == scan_root
            && let Some(ref collector) = job.log_collector
        {
            let mut logs = collector.snapshot();
            if let Some(ref level) = query.level {
                logs.retain(|l| l.level.to_string().eq_ignore_ascii_case(level));
            }
            return Ok(Json(logs));
        }
    }

    // Fall back to DB
    if let Some(pool) = state.active_db_pool() {
        if let Ok(idx) = Indexer::from_pool("_scans", &pool) {
            if let Ok(logs) = idx.get_scan_logs(&id, query.level.as_deref()) {
                return Ok(Json(logs));
            }
        }
    }

    Ok(Json(vec![]))
}

async fn get_scan_metrics(
    State(state): State<AppState>,
    axum::extract::Path(id): axum::extract::Path<String>,
) -> Result<Json<ScanMetricsSnapshot>, StatusCode> {
    let scan_root = state.active_scan_root();
    // Check in-memory (running scan)
    if let Some(job) = state.job_manager.get_job(&id) {
        if job.scan_root == scan_root
            && let Some(ref metrics) = job.metrics
        {
            return Ok(Json(metrics.snapshot()));
        }
    }

    // Fall back to DB
    if let Some(pool) = state.active_db_pool() {
        if let Ok(idx) = Indexer::from_pool("_scans", &pool) {
            if let Ok(Some(metrics)) = idx.get_scan_metrics(&id) {
                return Ok(Json(metrics));
            }
        }
    }

    Err(StatusCode::NOT_FOUND)
}

fn job_to_view(job: &crate::server::jobs::ScanJob) -> ScanView {
    let (timing, metrics_snap) = if let Some(ref progress) = job.progress {
        let snap = progress.snapshot();
        (
            Some(snap.timing),
            job.metrics.as_ref().map(|m| m.snapshot()),
        )
    } else {
        (job.timing.clone(), None)
    };

    ScanView {
        id: job.id.clone(),
        status: format!("{:?}", job.status).to_ascii_lowercase(),
        scan_root: job.scan_root.display().to_string(),
        started_at: job.started_at.map(crate::utils::time::rfc3339),
        finished_at: job.finished_at.map(crate::utils::time::rfc3339),
        duration_secs: job.duration_secs,
        finding_count: job.findings.as_ref().map(|f| f.len()),
        error: job.error.clone(),
        engine_version: job.engine_version.clone(),
        languages: job.languages.clone(),
        files_scanned: job.files_scanned,
        timing,
        metrics: metrics_snap,
    }
}

fn scan_record_to_view(record: &ScanRecord) -> ScanView {
    let timing: Option<crate::server::progress::TimingBreakdown> = record
        .timing_json
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok());

    let languages: Option<Vec<String>> = record
        .languages
        .as_deref()
        .and_then(|j| serde_json::from_str(j).ok());

    ScanView {
        id: record.id.clone(),
        status: record.status.clone(),
        scan_root: record.scan_root.clone(),
        started_at: record.started_at.clone(),
        finished_at: record.finished_at.clone(),
        duration_secs: record.duration_secs,
        finding_count: record.finding_count.map(|c| c as usize),
        error: record.error.clone(),
        engine_version: record.engine_version.clone(),
        languages,
        files_scanned: record.files_scanned.map(|c| c as u64),
        timing,
        metrics: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolve_requested_scan_root_defaults_to_configured_root() {
        let dir = tempfile::tempdir().unwrap();
        let configured = dir.path().canonicalize().unwrap();

        let resolved = resolve_requested_scan_root(None, &configured).unwrap();

        assert_eq!(resolved, configured);
    }

    #[test]
    fn resolve_requested_scan_root_accepts_matching_root() {
        let dir = tempfile::tempdir().unwrap();
        let configured = dir.path().canonicalize().unwrap();
        let requested = dir.path().join(".");

        let resolved =
            resolve_requested_scan_root(Some(requested.to_string_lossy().as_ref()), &configured)
                .unwrap();

        assert_eq!(resolved, configured);
    }

    #[test]
    fn resolve_requested_scan_root_accepts_different_root() {
        let configured_dir = tempfile::tempdir().unwrap();
        let other_dir = tempfile::tempdir().unwrap();
        let configured = configured_dir.path().canonicalize().unwrap();

        let resolved = resolve_requested_scan_root(
            Some(other_dir.path().to_string_lossy().as_ref()),
            &configured,
        )
        .unwrap();

        assert_eq!(resolved, other_dir.path().canonicalize().unwrap());
    }
}
