//! Run the project's two-pass scan against the persistent index.

use super::topo::{
    build_and_analyse_call_graph, log_unresolved_callees, run_topo_batches, topo_refine_enabled,
};
use super::{
    Diag, ensure_framework_ctx, ensure_module_graph, extract_summaries_with_cfg_node_count,
    fill_cross_file_trace_hashes, is_preview_tier_path, make_progress_bar, post_process_diags,
    recover_or_propagate, run_rules_on_bytes, run_rules_on_file,
};
use crate::commands::incremental::{self, Pass2Cache};
use crate::database::index::{IndexWriteQueue, Indexer, IssueRow};
use crate::errors::NyxResult;
use crate::server::progress::{ScanMetrics, ScanProgress, ScanStage};
use crate::server::scan_log::ScanLogCollector;
use crate::summary::{self, GlobalSummaries};
use crate::utils::config::Config;
use crate::walk::spawn_file_walker;
use dashmap::DashMap;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rayon::prelude::*;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

fn record_persist_error(errors: &Arc<Mutex<Vec<String>>>, message: String) {
    // Recover from a poisoned mutex rather than panicking: a panic in another
    // rayon worker must not brick the whole scan's error-reporting channel.
    let mut guard = errors.lock().unwrap_or_else(|p| p.into_inner());
    guard.push(message);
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
    let owned_cfg_with_routes = super::with_source_contracts(scan_root, &files, cfg);
    let cfg = owned_cfg_with_routes.as_ref().unwrap_or(cfg);
    let owned_cfg_with_keys = super::with_go_private_keys(&files, cfg);
    let cfg = owned_cfg_with_keys.as_ref().unwrap_or(cfg);
    let owned_cfg_with_resources = super::with_java_resources(&files, cfg);
    let cfg = owned_cfg_with_resources.as_ref().unwrap_or(cfg);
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
                                            key.variadic_min_arity,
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
                                            key.variadic_min_arity,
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
            for (
                file_path,
                name,
                lang_str,
                arity,
                namespace,
                container,
                disambig,
                kind,
                variadic_min_arity,
                ssa_sum,
            ) in ssa_rows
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
                )
                .with_variadic_min_arity(variadic_min_arity);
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
                        variadic_min_arity,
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
                        )
                        .with_variadic_min_arity(variadic_min_arity);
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
                variadic_min_arity,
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
                )
                .with_variadic_min_arity(variadic_min_arity);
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
