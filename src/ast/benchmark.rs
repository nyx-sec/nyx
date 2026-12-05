//! Measure individual parse stages while the parsed source's thread-local guard is in scope.

use super::parsed_file::ParsedFile;
use super::source::ParsedSource;
use super::suppression::TaintSuppressionCtx;
use crate::commands::scan::Diag;
use crate::utils::Config;
use std::hint::black_box;
use std::path::Path;
use std::time::{Duration, Instant};

fn source<'a>(bytes: &'a [u8], path: &'a Path) -> ParsedSource<'a> {
    ParsedSource::try_new(bytes, path, None)
        .expect("parse benchmark fixture")
        .expect("expected a supported source file")
}

// Read the clock before dropping the output. CFG and query samples can then
// exclude both parsing and tree destruction from their measured interval.
fn elapsed<T>(run: impl FnOnce() -> T) -> Duration {
    let start = Instant::now();
    let output = black_box(run());
    let time = start.elapsed();
    drop(output);
    time
}

pub fn parse(bytes: &[u8], path: &Path) -> Duration {
    elapsed(|| source(bytes, path))
}

pub fn build_cfg(bytes: &[u8], path: &Path, cfg: &Config) -> Duration {
    let parsed = source(bytes, path);
    elapsed(|| ParsedFile::from_source(parsed, cfg))
}

pub fn ast_queries(bytes: &[u8], path: &Path, cfg: &Config) -> Duration {
    let parsed = source(bytes, path);
    elapsed(|| parsed.run_ast_queries(cfg, None, None))
}

/// Fused analysis stage durations, followed by the lowering profiler's µs counters.
pub fn fused_stages(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&crate::summary::GlobalSummaries>,
    scan_root: Option<&Path>,
) -> Option<([Duration; 8], [u128; 7])> {
    let s_parse = Instant::now();
    let source = ParsedSource::try_new(bytes, path, scan_root).ok()??;
    let parsed = ParsedFile::from_source(source, cfg);
    let t_parse_cfg = s_parse.elapsed();

    crate::taint::ssa_transfer::reset_path_safe_suppressed_spans();
    crate::taint::ssa_transfer::reset_all_validated_spans();
    crate::taint::perf_lower_timings_start();

    let s_lower = Instant::now();
    let (lowered_summaries, lowered_bodies) =
        parsed.lower_ssa_for_fused(global_summaries, scan_root, cfg.module_graph.as_deref());
    let t_lower = s_lower.elapsed();
    let lower_breakdown = crate::taint::perf_lower_timings_take().unwrap_or([0; 7]);

    let s_taint = Instant::now();
    let taint_diags = parsed.run_cfg_analyses_with_lowered(
        cfg,
        global_summaries,
        scan_root,
        &lowered_summaries,
        &lowered_bodies,
    );
    let t_taint_flow = s_taint.elapsed();

    let s_eligible = Instant::now();
    let _ = crate::taint::build_eligible_bodies(&parsed.file_cfg, lowered_bodies);
    let t_eligible = s_eligible.elapsed();

    let s_ast = Instant::now();
    let ast_findings = parsed
        .source
        .run_ast_queries(cfg, global_summaries, scan_root);
    let t_ast = s_ast.elapsed();

    let s_suppr = Instant::now();
    let suppression = TaintSuppressionCtx::build(&parsed, &taint_diags);
    let _filtered: Vec<_> = ast_findings
        .into_iter()
        .filter(|d| suppression.keeps(&parsed, d))
        .collect();
    let t_suppr = s_suppr.elapsed();

    let s_auth = Instant::now();
    let _ = parsed.run_auth_analyses(cfg, global_summaries, scan_root);
    let t_auth = s_auth.elapsed();

    // 8th slot reserved (state-analysis breakdown if needed later);
    // currently included in t_taint_flow.
    let t_state = Duration::ZERO;

    Some((
        [
            t_parse_cfg,
            t_lower,
            t_taint_flow,
            t_eligible,
            t_ast,
            t_suppr,
            t_auth,
            t_state,
        ],
        lower_breakdown,
    ))
}

/// Benchmark/test hook: parse `bytes` and run only the AST pattern-query pass.
///
/// Isolates the query pass — the combined-vs-legacy traversal switchable via
/// `NYX_DISABLE_QUERY_COMBINE` — from the rest of the per-file pipeline so a
/// criterion bench can measure it directly. Returns an empty vec for binary
/// files / unsupported languages.
#[doc(hidden)]
pub fn bench_run_ast_queries(bytes: &[u8], path: &Path, cfg: &Config) -> Vec<Diag> {
    match ParsedSource::try_new(bytes, path, None) {
        Ok(Some(source)) => source.run_ast_queries(cfg, None, None),
        _ => Vec::new(),
    }
}

/// Benchmark hook isolating the node-text extraction path: parse `bytes` (which
/// installs the [`crate::cfg::ValidSourceGuard`] fast path) then decode every
/// node's text via `slice_str`, returning a checksum of the total decoded
/// length. Exercises exactly the `from_utf8` / `str::get` primitive that the
/// pre-validated source cache optimises. `NYX_DISABLE_SRC_STR_CACHE=1` forces
/// the checked baseline for a single-binary A/B. Returns 0 for binary /
/// unsupported files.
#[doc(hidden)]
pub fn bench_node_text_walk(bytes: &[u8], path: &Path) -> usize {
    let Ok(Some(source)) = ParsedSource::try_new(bytes, path, None) else {
        return 0;
    };
    fn walk(n: tree_sitter::Node, code: &[u8], total: &mut usize) {
        if let Some(s) = crate::cfg::slice_str(code, n.start_byte(), n.end_byte()) {
            *total = total.wrapping_add(s.len());
        }
        let mut c = n.walk();
        for child in n.children(&mut c) {
            walk(child, code, total);
        }
    }
    let mut total = 0usize;
    walk(source.tree.root_node(), source.bytes, &mut total);
    total
}

/// Production-equivalent fused-path stage timing.
///
/// Returns `[parse+CFG, shared_lower, taint_flow, build_eligible,
///           ast_queries, suppression, auth, run_cfg_state]` in µs, plus
/// the per-substage breakdown of `shared_lower` from the thread-local
/// timers in `taint::perf_lower_timings_*`.
///
/// Mirrors `analyse_file_fused`'s control flow so each chunk is timed
/// without the double-lowering overcount that `perf_stage_breakdown`
/// suffers (the latter calls `run_cfg_analyses` and
/// `extract_ssa_artifacts` separately, both of which lower).
#[doc(hidden)]
pub fn perf_stage_breakdown_fused(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&crate::summary::GlobalSummaries>,
    scan_root: Option<&Path>,
) -> Option<([u128; 8], [u128; 7])> {
    let (stages, lower) = fused_stages(bytes, path, cfg, global_summaries, scan_root)?;
    Some((stages.map(|time| time.as_micros()), lower))
}

/// Diagnostic stage-timing helper for the perf audit.
///
/// Times each stage of pass 2 internally and returns µs counts.  Returns
/// `None` for unsupported languages.  Not used in production, just for
/// `tests/perf_breakdown.rs` to attribute time inside `run_rules_on_bytes`
/// without touching the hot path.
#[doc(hidden)]
pub fn perf_stage_breakdown(
    bytes: &[u8],
    path: &Path,
    cfg: &Config,
    global_summaries: Option<&crate::summary::GlobalSummaries>,
    scan_root: Option<&Path>,
) -> Option<[u128; 6]> {
    use std::time::Instant;
    let s_parse = Instant::now();
    let source = ParsedSource::try_new(bytes, path, scan_root).ok()??;
    let parsed = ParsedFile::from_source(source, cfg);
    let t_parse_cfg = s_parse.elapsed().as_micros();

    let s_taint = Instant::now();
    let taint = parsed.run_cfg_analyses(cfg, global_summaries, scan_root);
    let t_taint = s_taint.elapsed().as_micros();

    let s_suppr = Instant::now();
    let _ = TaintSuppressionCtx::build(&parsed, &taint);
    let t_suppr = s_suppr.elapsed().as_micros();

    let s_ast = Instant::now();
    let _ast_findings = parsed
        .source
        .run_ast_queries(cfg, global_summaries, scan_root);
    let t_ast = s_ast.elapsed().as_micros();

    let s_auth = Instant::now();
    let _ = parsed.run_auth_analyses(cfg, global_summaries, scan_root);
    let t_auth = s_auth.elapsed().as_micros();

    let s_ssa = Instant::now();
    let _ = parsed.extract_ssa_artifacts(global_summaries, scan_root, cfg.module_graph.as_deref());
    let t_ssa = s_ssa.elapsed().as_micros();

    Some([t_parse_cfg, t_taint, t_suppr, t_ast, t_auth, t_ssa])
}
