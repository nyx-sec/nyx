use crate::commands::scan::Diag;
use crate::database::index::{Indexer, SuppressionRule};
use crate::server::app::AppState;
use crate::server::error::{ApiError, ApiResult};
use crate::server::models::{compute_fingerprint, finding_from_diag, is_valid_triage_state};
use crate::server::routes::findings::load_latest_for_root;
use crate::server::routes::targets::resolve_target_root;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use std::collections::HashMap;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/triage", get(list_triage).post(set_triage))
        .route("/triage/audit", get(get_audit_log))
        .route(
            "/triage/suppress",
            get(list_suppressions)
                .post(add_suppression)
                .delete(remove_suppression),
        )
        .route("/triage/export", post(export_triage_file))
        .route("/triage/import", post(import_triage_file))
        .route("/triage/sync-status", get(get_sync_status))
}

// ── POST /api/triage ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct SetTriageRequest {
    fingerprints: Vec<String>,
    state: Option<String>,
    note: Option<String>,
    target_id: Option<String>,
    scan_id: Option<String>,
}

/// Scoped requests must not write to a legacy triage table shared between
/// multiple targets. Its fingerprints, rules and audit entries have no owner.
fn ensure_exclusive_triage_target(
    state: &AppState,
    idx: &Indexer,
    root: &std::path::Path,
    target_id: Option<&str>,
) -> ApiResult<()> {
    let Some(target_id) = target_id else {
        return Ok(());
    };
    let (_, db_path) = crate::utils::project::get_project_info(root, &state.database_dir)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let targets = crate::utils::targets::load_targets(&state.database_dir)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let shared = targets
        .iter()
        .any(|target| target.id != target_id && std::path::Path::new(&target.db_path) == db_path);
    if shared
        || idx
            .has_scans_outside_root(root)
            .map_err(|e| ApiError::internal(e.to_string()))?
    {
        return Err(ApiError::conflict(
            "Multiple projects share this legacy triage database. The decision cannot be saved for just this project.",
        ));
    }
    Ok(())
}

async fn set_triage(
    State(state): State<AppState>,
    Json(body): Json<SetTriageRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    if let Some(status) = &body.state {
        if !is_valid_triage_state(status) {
            return Err(ApiError::bad_request(format!("invalid state: {status}")));
        }
    } else if body.note.is_none() || body.fingerprints.len() != 1 {
        return Err(ApiError::bad_request(
            "A note-only edit requires one fingerprint and a note.",
        ));
    }
    if body.fingerprints.is_empty() {
        return Err(ApiError::bad_request("fingerprints must not be empty"));
    }

    let scan_root = resolve_target_root(&state, body.target_id.as_deref())?;
    let pool = state
        .db_pool_for(&scan_root)
        .ok_or_else(|| ApiError::service_unavailable("database not available"))?;
    let idx =
        Indexer::from_pool("_triage", &pool).map_err(|e| ApiError::internal(e.to_string()))?;
    ensure_exclusive_triage_target(&state, &idx, &scan_root, body.target_id.as_deref())?;

    let snapshot = if let Some(scan_id) = body.scan_id.as_deref() {
        Some(super::scans::load_scan_findings(
            &state, &scan_root, scan_id,
        )?)
    } else {
        None
    };

    let Some(status) = body.state.as_deref() else {
        let findings =
            snapshot.unwrap_or_else(|| load_latest_for_root(&state, &scan_root).findings);
        let fingerprint = &body.fingerprints[0];
        let finding = findings
            .iter()
            .find(|d| compute_fingerprint(d) == *fingerprint)
            .ok_or_else(|| ApiError::not_found("A selected finding is absent from this scan."))?;
        idx.set_triage_note(
            fingerprint,
            finding,
            &scan_root,
            body.note.as_deref().unwrap(),
            "edit_note",
        )
        .map_err(|e| ApiError::internal(e.to_string()))?;
        drop(idx);
        auto_sync_to_file(&state, &scan_root);
        return Ok(Json(serde_json::json!({ "updated": 1 })));
    };

    if let Some(findings) = &snapshot {
        let mut missing: std::collections::HashSet<_> =
            body.fingerprints.iter().map(String::as_str).collect();
        for diag in findings.iter() {
            missing.remove(compute_fingerprint(diag).as_str());
            if missing.is_empty() {
                break;
            }
        }
        if !missing.is_empty() {
            return Err(ApiError::not_found(
                "A selected finding is absent from this scan.",
            ));
        }
    }

    let inherited = if body.note.is_none() {
        let findings =
            snapshot.unwrap_or_else(|| load_latest_for_root(&state, &scan_root).findings);
        let rules = idx
            .get_suppression_rules()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        inherited_notes(&findings, &rules)
    } else {
        HashMap::new()
    };

    apply_decisions(
        &idx,
        &body.fingerprints,
        &inherited,
        status,
        body.note.as_deref(),
        if body.fingerprints.len() > 1 {
            "bulk_set_state"
        } else {
            "set_state"
        },
    )?;

    drop(idx);
    auto_sync_to_file(&state, &scan_root);

    Ok(Json(serde_json::json!({
        "updated": body.fingerprints.len(),
        "state": body.state,
    })))
}

/// The note shown before a finding receives its first explicit triage decision.
fn inherited_notes(findings: &[Diag], rules: &[SuppressionRule]) -> HashMap<String, String> {
    let no_explicit_states = HashMap::new();
    let mut notes = HashMap::new();
    for diag in findings {
        if rules.is_empty() && diag.triage_note.is_empty() {
            continue;
        }
        let fp = compute_fingerprint(diag);
        let note = crate::server::models::triage_override(
            &fp,
            &diag.id,
            &diag.path,
            &no_explicit_states,
            rules,
        )
        .map_or(diag.triage_note.as_str(), |(_, note)| note);
        if !note.is_empty() {
            notes.insert(fp, note.to_owned());
        }
    }
    notes
}

fn apply_decisions(
    idx: &Indexer,
    fingerprints: &[String],
    inherited: &HashMap<String, String>,
    state: &str,
    note: Option<&str>,
    action: &str,
) -> ApiResult<()> {
    let findings = fingerprints.iter().map(|fp| {
        (
            fp.as_str(),
            inherited.get(fp).map(String::as_str).unwrap_or_default(),
        )
    });
    idx.update_triage_states(findings, state, note, action)
        .map_err(|e| ApiError::internal(e.to_string()))?;
    Ok(())
}

// ── GET /api/triage ─────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct ListTriageQuery {
    state: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

async fn list_triage(
    State(state): State<AppState>,
    Query(query): Query<ListTriageQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let scan_root = state.active_scan_root();
    let pool = state
        .db_pool_for(&scan_root)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let idx =
        Indexer::from_pool("_triage", &pool).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 500);
    let offset = ((page - 1) * per_page) as i64;

    let (rows, total) = idx
        .list_triage_states(query.state.as_deref(), per_page as i64, offset)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // Enrich with finding data if available
    let snapshot = load_latest_for_root(&state, &scan_root);
    let findings = &snapshot.findings;
    let mut enriched_views = Vec::new();
    // Build fingerprint → diag index for lookup
    let fp_map: std::collections::HashMap<String, usize> = findings
        .iter()
        .enumerate()
        .map(|(i, d)| (compute_fingerprint(d), i))
        .collect();

    for (fp, ts_state, note, updated_at) in &rows {
        let finding_info = fp_map.get(fp).map(|&i| {
            let d = &findings[i];
            serde_json::json!({
                "index": i,
                "target_id": snapshot.scope.as_ref().map(|s| &s.target_id),
                "scan_id": snapshot.scope.as_ref().map(|s| &s.scan_id),
                "rule_id": d.id,
                "path": d.path,
                "line": d.line,
                "severity": d.severity.as_db_str(),
                "category": d.category.to_string(),
            })
        });

        enriched_views.push(serde_json::json!({
            "fingerprint": fp,
            "state": ts_state,
            "note": note,
            "updated_at": updated_at,
            "finding": finding_info,
        }));
    }

    Ok(Json(serde_json::json!({
        "entries": enriched_views,
        "total": total,
        "page": page,
        "per_page": per_page,
    })))
}

// ── GET /api/triage/audit ───────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct AuditQuery {
    fingerprint: Option<String>,
    page: Option<usize>,
    per_page: Option<usize>,
}

async fn get_audit_log(
    State(state): State<AppState>,
    Query(query): Query<AuditQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let pool = state
        .active_db_pool()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let idx =
        Indexer::from_pool("_triage", &pool).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let page = query.page.unwrap_or(1).max(1);
    let per_page = query.per_page.unwrap_or(50).clamp(1, 500);
    let offset = ((page - 1) * per_page) as i64;

    let (entries, total) = idx
        .get_audit_log(query.fingerprint.as_deref(), per_page as i64, offset)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(serde_json::json!({
        "entries": entries,
        "total": total,
        "page": page,
        "per_page": per_page,
    })))
}

// ── POST /api/triage/suppress ───────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct AddSuppressionRequest {
    by: String,
    value: String,
    note: Option<String>,
    target_id: Option<String>,
}

async fn add_suppression(
    State(state): State<AppState>,
    Json(body): Json<AddSuppressionRequest>,
) -> ApiResult<Json<serde_json::Value>> {
    let valid_by = ["fingerprint", "rule", "rule_in_file", "file"];
    if !valid_by.contains(&body.by.as_str()) {
        return Err(ApiError::bad_request(format!(
            "invalid 'by' value: {}",
            body.by
        )));
    }

    let scan_root = resolve_target_root(&state, body.target_id.as_deref())?;
    let pool = state
        .db_pool_for(&scan_root)
        .ok_or_else(|| ApiError::service_unavailable("database not available"))?;
    let idx =
        Indexer::from_pool("_triage", &pool).map_err(|e| ApiError::internal(e.to_string()))?;
    ensure_exclusive_triage_target(&state, &idx, &scan_root, body.target_id.as_deref())?;

    let findings = load_latest_for_root(&state, &scan_root).findings;
    let inherited = if body.note.is_none() {
        let rules = idx
            .get_suppression_rules()
            .map_err(|e| ApiError::internal(e.to_string()))?;
        inherited_notes(&findings, &rules)
    } else {
        HashMap::new()
    };
    let rule_id = idx
        .upsert_suppression_rule(&body.by, &body.value, "suppressed", body.note.as_deref())
        .map_err(|e| ApiError::internal(e.to_string()))?;
    let views: Vec<_> = findings
        .iter()
        .enumerate()
        .map(|(i, d)| finding_from_diag(i, d))
        .collect();

    // Find matching fingerprints
    let matching_fps: Vec<String> = views
        .iter()
        .filter(|v| match body.by.as_str() {
            "fingerprint" => v.fingerprint == body.value,
            "rule" => v.rule_id == body.value,
            "rule_in_file" => {
                let key = format!("{}:{}", v.rule_id, v.path);
                key == body.value
            }
            "file" => v.path == body.value,
            _ => false,
        })
        .map(|v| v.fingerprint.clone())
        .collect();

    let affected = matching_fps.len();
    if !matching_fps.is_empty() {
        apply_decisions(
            &idx,
            &matching_fps,
            &inherited,
            "suppressed",
            body.note.as_deref(),
            "suppress_pattern",
        )?;
    }
    drop(views);

    // Auto-sync to .nyx/triage.json
    drop(idx);
    auto_sync_to_file(&state, &scan_root);

    Ok(Json(serde_json::json!({
        "rule_id": rule_id,
        "findings_affected": affected,
    })))
}

// ── GET /api/triage/suppress ────────────────────────────────────────────────

async fn list_suppressions(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let pool = state
        .active_db_pool()
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let idx =
        Indexer::from_pool("_triage", &pool).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let rules = idx
        .get_suppression_rules()
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(serde_json::json!({ "rules": rules })))
}

// ── DELETE /api/triage/suppress ─────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct DeleteSuppressionQuery {
    id: i64,
}

async fn remove_suppression(
    State(state): State<AppState>,
    Query(query): Query<DeleteSuppressionQuery>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let scan_root = state.active_scan_root();
    let pool = state
        .db_pool_for(&scan_root)
        .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
    let idx =
        Indexer::from_pool("_triage", &pool).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let deleted = idx
        .delete_suppression_rule(query.id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    // Auto-sync to .nyx/triage.json
    drop(idx);
    auto_sync_to_file(&state, &scan_root);

    Ok(Json(serde_json::json!({ "deleted": deleted })))
}

// ── Auto-sync helper ────────────────────────────────────────────────────────

fn auto_sync_to_file(state: &AppState, scan_root: &std::path::Path) {
    let sync_enabled = state.config.read().server.triage_sync;
    if !sync_enabled {
        return;
    }
    if let Some(pool) = state.db_pool_for(scan_root) {
        let findings = load_latest_for_root(state, scan_root).findings;
        let _ = crate::server::triage_sync::sync_to_file(&pool, &findings, scan_root);
    }
}

// ── POST /api/triage/export ─────────────────────────────────────────────────

async fn export_triage_file(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let scan_root = state.active_scan_root();
    let pool = state.db_pool_for(&scan_root).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "error": "database not available" })),
    ))?;

    let findings = load_latest_for_root(&state, &scan_root).findings;
    let file = crate::server::triage_sync::save_current_triage(&pool, &findings, &scan_root)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e })),
            )
        })?;

    let path = crate::server::triage_sync::triage_file_path(&scan_root).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "error": e })),
        )
    })?;
    Ok(Json(serde_json::json!({
        "exported": file.decisions.len(),
        "suppression_rules": file.suppression_rules.len(),
        "path": path.to_string_lossy(),
    })))
}

// ── POST /api/triage/import ─────────────────────────────────────────────────

async fn import_triage_file(
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, (StatusCode, Json<serde_json::Value>)> {
    let scan_root = state.active_scan_root();
    let pool = state.db_pool_for(&scan_root).ok_or((
        StatusCode::SERVICE_UNAVAILABLE,
        Json(serde_json::json!({ "error": "database not available" })),
    ))?;

    let file = crate::server::triage_sync::load_triage_file_checked(&scan_root)
        .map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({ "error": e })),
            )
        })?
        .ok_or((
            StatusCode::NOT_FOUND,
            Json(serde_json::json!({ "error": ".nyx/triage.json not found" })),
        ))?;

    let findings = load_latest_for_root(&state, &scan_root).findings;
    let applied = crate::server::triage_sync::import_triage(&pool, &findings, &scan_root, &file)
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e })),
            )
        })?;

    Ok(Json(serde_json::json!({
        "imported": applied,
        "total_in_file": file.decisions.len(),
        "suppression_rules": file.suppression_rules.len(),
    })))
}

// ── GET /api/triage/sync-status ─────────────────────────────────────────────

async fn get_sync_status(State(state): State<AppState>) -> Json<serde_json::Value> {
    let scan_root = state.active_scan_root();
    let path = crate::server::triage_sync::triage_file_path(&scan_root).ok();
    let file = crate::server::triage_sync::load_triage_file(&scan_root);
    let sync_enabled = state.config.read().server.triage_sync;

    Json(serde_json::json!({
        "file_path": path.as_ref().map(|p| p.to_string_lossy().to_string()),
        "file_exists": path.as_ref().map(|p| p.exists()).unwrap_or(false),
        "sync_enabled": sync_enabled,
        "decisions": file.as_ref().map(|f| f.decisions.len()).unwrap_or(0),
        "suppression_rules": file.as_ref().map(|f| f.suppression_rules.len()).unwrap_or(0),
    }))
}
