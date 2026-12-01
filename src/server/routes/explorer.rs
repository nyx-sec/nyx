use crate::commands::scan::Diag;
use crate::database::index::Indexer;
use crate::server::app::AppState;
use crate::server::models::{FindingScope, lang_for_finding_path};
use crate::server::routes::findings::load_latest_for_root;
use crate::utils::path::{RepoPathError, ResolvedRepoPath, resolve_repo_dir, resolve_repo_path};
use crate::utils::project::get_project_info;
use crate::utils::targets::target_id_for_path;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::routing::get;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::patterns::Severity;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/explorer/tree", get(get_tree))
        .route("/explorer/hotspots", get(get_hotspots))
        .route("/explorer/symbols", get(get_symbols))
        .route("/explorer/return-inputs", get(get_return_inputs))
        .route("/explorer/findings", get(get_findings))
}

// ── Query params ─────────────────────────────────────────────────────────────

#[derive(Debug, Deserialize)]
struct TreeQuery {
    path: Option<String>,
}

#[derive(Debug, Deserialize)]
struct HotspotsQuery {
    target_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct SymbolsQuery {
    path: String,
    target_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct ReturnInputsQuery {
    path: String,
    target_id: Option<String>,
    summary_id: i64,
}

#[derive(Debug, Deserialize)]
struct ExplorerFindingsQuery {
    path: String,
}

// ── Response types ───────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct TreeEntry {
    name: String,
    entry_type: String,
    path: String,
    language: Option<String>,
    finding_count: usize,
    severity_max: Option<String>,
}

#[derive(Debug, Serialize)]
struct SymbolEntry {
    summary_id: String,
    disambig: Option<u32>,
    name: String,
    /// Legacy display kind (`"function"` / `"method"`) used by existing CSS
    /// classes in the frontend.  Kept for backward-compat, new consumers
    /// should prefer `func_kind`.
    kind: String,
    /// Structural [`crate::symbol::FuncKind`] slug (`"fn"`, `"method"`,
    /// `"closure"`, `"ctor"`, `"getter"`, `"setter"`, `"toplevel"`).  Lets
    /// the UI distinguish anonymous closures (`<anon#N>`) from named
    /// functions and offer a default-hide toggle.
    func_kind: String,
    /// Enclosing container path (class / impl / module / outer function).
    /// Empty for free top-level functions.  Surfaced so the UI can render
    /// closures as `<anon#N> [in outer_fn]`.
    container: String,
    line: Option<usize>,
    finding_count: usize,
    namespace: Option<String>,
    arity: Option<usize>,
}

#[derive(Debug, Serialize)]
struct ExplorerFinding {
    #[serde(flatten)]
    scope: Option<FindingScope>,
    index: usize,
    line: usize,
    col: usize,
    severity: String,
    rule_id: String,
    category: String,
    message: Option<String>,
    confidence: Option<String>,
}

// ── Helpers ──────────────────────────────────────────────────────────────────

/// Scans may store absolute paths or paths relative to the repository.
fn relative_finding_path<'a>(
    diag_path: &'a str,
    root: &Path,
    canonical_root: &Path,
) -> Option<&'a Path> {
    let path = Path::new(diag_path);
    let relative = if path.is_absolute() {
        path.strip_prefix(root)
            .or_else(|_| path.strip_prefix(canonical_root))
            .ok()?
    } else {
        path.strip_prefix(".").unwrap_or(path)
    };
    (!relative.as_os_str().is_empty()
        && relative
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_))))
    .then_some(relative)
}

fn file_counts<'a>(
    findings: &'a [Diag],
    root: &Path,
    canonical_root: &Path,
) -> HashMap<&'a Path, (usize, Severity)> {
    let mut counts = HashMap::new();
    for diag in findings {
        if let Some(path) = relative_finding_path(&diag.path, root, canonical_root) {
            let entry = counts.entry(path).or_insert((0, diag.severity));
            entry.0 += 1;
            // Severity is ordered from High to Low.
            entry.1 = entry.1.min(diag.severity);
        }
    }
    counts
}

#[derive(Serialize)]
struct Hotspot {
    path: String,
    finding_count: usize,
    severity_max: Severity,
}

async fn get_hotspots(
    State(state): State<AppState>,
    Query(query): Query<HotspotsQuery>,
) -> Result<Json<Vec<Hotspot>>, StatusCode> {
    let root = state.active_scan_root();
    if query
        .target_id
        .is_some_and(|id| id != target_id_for_path(&root))
    {
        return Err(StatusCode::CONFLICT);
    }
    let findings = load_latest_for_root(&state, &root).findings;
    let canonical_root = root.canonicalize().unwrap_or_else(|_| root.clone());
    let mut rows: Vec<_> = file_counts(&findings, &root, &canonical_root)
        .into_iter()
        .map(|(path, (finding_count, severity_max))| Hotspot {
            path: path.to_string_lossy().into_owned(),
            finding_count,
            severity_max,
        })
        .collect();
    rows.sort_unstable_by(|a, b| {
        b.finding_count
            .cmp(&a.finding_count)
            .then_with(|| a.path.cmp(&b.path))
    });
    Ok(Json(rows))
}

// ── GET /api/explorer/tree ───────────────────────────────────────────────────

async fn get_tree(
    State(state): State<AppState>,
    Query(query): Query<TreeQuery>,
) -> Result<Json<Vec<TreeEntry>>, StatusCode> {
    let scan_root = state.active_scan_root();
    let resolved = resolve_repo_dir(&scan_root, query.path.as_deref()).map_err(map_path_error)?;
    let canonical = resolved.canonical;

    // Load findings and pre-compute per-file and per-directory aggregates
    let findings = load_latest_for_root(&state, &scan_root).findings;
    let canonical_root = resolved.root;
    let files = file_counts(&findings, &scan_root, &canonical_root);
    let mut dirs = HashMap::new();
    for (path, &(count, sev)) in &files {
        for parent in path.ancestors().skip(1) {
            let entry = dirs.entry(parent).or_insert((0, sev));
            entry.0 += count;
            entry.1 = entry.1.min(sev);
        }
    }

    let mut entries = Vec::new();
    let read_dir = fs::read_dir(&canonical).map_err(|_| StatusCode::NOT_FOUND)?;

    for entry in read_dir {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let name = entry.file_name().to_string_lossy().to_string();

        // Skip hidden files/directories
        if name.starts_with('.') {
            continue;
        }

        let entry_path = entry.path();
        let is_dir = entry_path.is_dir();

        // Compute relative path from scan_root
        let canonical_entry = match fs::canonicalize(&entry_path) {
            Ok(c) => c,
            Err(_) => continue,
        };
        if !canonical_entry.starts_with(&canonical_root) {
            continue;
        }
        let rel_path = canonical_entry
            .strip_prefix(&canonical_root)
            .unwrap_or(&canonical_entry)
            .to_string_lossy()
            .to_string();

        let (finding_count, severity_max) = if is_dir {
            match dirs.get(Path::new(&rel_path)) {
                Some(&(count, sev)) => (count, Some(sev.as_db_str().to_string())),
                None => (0, None),
            }
        } else {
            match files.get(Path::new(&rel_path)) {
                Some(&(count, sev)) => (count, Some(sev.as_db_str().to_string())),
                None => (0, None),
            }
        };

        let language = if is_dir {
            None
        } else {
            lang_for_finding_path(&rel_path)
        };

        entries.push(TreeEntry {
            name,
            entry_type: if is_dir {
                "dir".to_string()
            } else {
                "file".to_string()
            },
            path: rel_path,
            language,
            finding_count,
            severity_max,
        });
    }

    // Sort: dirs first (alpha), then files (alpha)
    entries.sort_by(|a, b| {
        let a_is_dir = a.entry_type == "dir";
        let b_is_dir = b.entry_type == "dir";
        b_is_dir
            .cmp(&a_is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok(Json(entries))
}

// ── GET /api/explorer/symbols ────────────────────────────────────────────────

async fn get_symbols(
    State(state): State<AppState>,
    Query(query): Query<SymbolsQuery>,
) -> Result<Json<Vec<SymbolEntry>>, StatusCode> {
    let resolved = indexed_file(&state, &query.path, query.target_id.as_deref())?;
    let Some(idx) = file_index(&state, &resolved)? else {
        return Ok(Json(vec![]));
    };
    // Two roots with the same basename can share a database and project key.
    // Indexed paths are absolute, so only the resolved file belongs here.
    let symbols = idx
        .indexed_symbols_for_file(&resolved.canonical.to_string_lossy())
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    drop(idx);
    if symbols.is_empty() {
        return Ok(Json(vec![]));
    }

    let findings = load_latest_for_root(&state, &resolved.root).findings;
    let is_selected_file = |path: &str| {
        let path = Path::new(path);
        path == resolved.canonical
            || path.strip_prefix(".").unwrap_or(path) == Path::new(&resolved.relative)
    };
    // Flow steps identify the enclosing function by name only. Duplicate
    // declarations (e.g. methods on different types) cannot be distinguished.
    let mut counts = HashMap::new();
    for symbol in &symbols {
        counts
            .entry(symbol.name.clone())
            .and_modify(|n| *n = None)
            .or_insert(Some(0));
    }
    let mut seen = HashSet::new();
    for d in findings.iter() {
        if !is_selected_file(&d.path) {
            continue;
        }
        if let Some(ref ev) = d.evidence {
            seen.clear();
            for step in &ev.flow_steps {
                if let Some(name) = step.function.as_deref()
                    && is_selected_file(&step.file)
                    && seen.insert(name)
                    && let Some(Some(count)) = counts.get_mut(name)
                {
                    *count += 1;
                }
            }
        }
    }

    let entries: Vec<SymbolEntry> = symbols
        .into_iter()
        .map(|symbol| {
            let kind = match symbol.kind.as_str() {
                "method" | "ctor" | "getter" | "setter" => "method",
                _ => "function",
            };
            let finding_count = counts.remove(&symbol.name).flatten().unwrap_or(0);
            SymbolEntry {
                summary_id: symbol.id.to_string(),
                disambig: symbol.disambig,
                name: symbol.name,
                kind: kind.to_owned(),
                func_kind: symbol.kind,
                container: symbol.container,
                line: None,
                finding_count,
                namespace: (!symbol.namespace.is_empty()).then_some(symbol.namespace),
                arity: usize::try_from(symbol.arity).ok(),
            }
        })
        .collect();

    Ok(Json(entries))
}

fn indexed_file(
    state: &AppState,
    path: &str,
    target_id: Option<&str>,
) -> Result<ResolvedRepoPath, StatusCode> {
    let root = state.active_scan_root();
    if target_id.is_some_and(|id| id != target_id_for_path(&root)) {
        return Err(StatusCode::CONFLICT);
    }
    resolve_repo_path(&root, path).map_err(map_path_error)
}

fn file_index(state: &AppState, file: &ResolvedRepoPath) -> Result<Option<Indexer>, StatusCode> {
    let Some(pool) = state.db_pool_for(&file.root) else {
        return Ok(None);
    };
    let (project, _) = get_project_info(&file.root, &state.database_dir)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Indexer::from_pool(&project, &pool)
        .map(Some)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

#[derive(Debug, Serialize)]
struct ReturnInputs {
    inputs: Vec<ReturnInput>,
}

#[derive(Debug, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum ReturnInput {
    Receiver,
    Parameter { index: usize, name: Option<String> },
}

impl ReturnInputs {
    fn from_index(ssa: &str, arity: i64, declaration: Option<&str>) -> Option<Self> {
        // Read just the return channels; older payloads may use different
        // representations for unrelated fields. Missing data is not an empty flow.
        #[derive(Deserialize)]
        struct ReturnChannels {
            param_to_return: Vec<(usize, serde::de::IgnoredAny)>,
            receiver_to_return: Option<serde::de::IgnoredAny>,
        }
        #[derive(Deserialize)]
        struct Declaration {
            param_names: Vec<String>,
        }

        let mut channels: ReturnChannels = serde_json::from_str(ssa).ok()?;
        let names = declaration
            .and_then(|json| serde_json::from_str::<Declaration>(json).ok())
            .map(|def| def.param_names)
            .filter(|names| Some(names.len()) == usize::try_from(arity).ok())
            .unwrap_or_default();
        channels.param_to_return.sort_unstable_by_key(|&(i, _)| i);
        channels.param_to_return.dedup_by_key(|(i, _)| *i);
        let mut inputs = Vec::new();
        if channels.receiver_to_return.is_some() {
            inputs.push(ReturnInput::Receiver);
        }
        for (index, _) in channels.param_to_return {
            inputs.push(ReturnInput::Parameter {
                index,
                name: names.get(index).filter(|n| !n.trim().is_empty()).cloned(),
            });
        }
        Some(Self { inputs })
    }
}

async fn get_return_inputs(
    State(state): State<AppState>,
    Query(query): Query<ReturnInputsQuery>,
) -> Result<Json<Option<ReturnInputs>>, StatusCode> {
    let resolved = indexed_file(&state, &query.path, query.target_id.as_deref())?;
    let Some(idx) = file_index(&state, &resolved)? else {
        return Ok(Json(None));
    };
    let row = idx
        .indexed_symbol_summaries(&resolved.canonical.to_string_lossy(), query.summary_id)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
    Ok(Json(row.and_then(|(ssa, arity, declaration)| {
        ReturnInputs::from_index(&ssa, arity, declaration.as_deref())
    })))
}

// ── GET /api/explorer/findings ───────────────────────────────────────────────

async fn get_findings(
    State(state): State<AppState>,
    Query(query): Query<ExplorerFindingsQuery>,
) -> Result<Json<Vec<ExplorerFinding>>, StatusCode> {
    let scan_root = state.active_scan_root();
    let resolved = resolve_repo_path(&scan_root, &query.path).map_err(map_path_error)?;

    let snapshot = load_latest_for_root(&state, &scan_root);

    let mut results: Vec<ExplorerFinding> = snapshot
        .findings
        .iter()
        .enumerate()
        .filter(|(_, d)| {
            relative_finding_path(&d.path, &scan_root, &resolved.root)
                == Some(Path::new(&resolved.relative))
        })
        .map(|(i, d)| ExplorerFinding {
            scope: snapshot.scope.clone(),
            index: i,
            line: d.line,
            col: d.col,
            severity: d.severity.as_db_str().to_string(),
            rule_id: d.id.clone(),
            category: d.category.to_string(),
            message: d.message.clone(),
            confidence: d.confidence.map(|c| c.to_string()),
        })
        .collect();

    results.sort_by_key(|f| f.line);

    Ok(Json(results))
}

fn map_path_error(err: RepoPathError) -> StatusCode {
    match err {
        RepoPathError::InvalidPath | RepoPathError::OutsideRoot => StatusCode::FORBIDDEN,
        RepoPathError::NotFound => StatusCode::NOT_FOUND,
        RepoPathError::NotDirectory => StatusCode::BAD_REQUEST,
        RepoPathError::NotFile | RepoPathError::TooLarge | RepoPathError::InvalidText => {
            StatusCode::BAD_REQUEST
        }
        RepoPathError::Io => StatusCode::INTERNAL_SERVER_ERROR,
    }
}
