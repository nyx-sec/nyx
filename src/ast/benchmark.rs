//! Measure individual parse stages while the parsed source's thread-local guard is in scope.

use super::{Config, ParsedFile, ParsedSource, Path, TaintSuppressionCtx};
use std::hint::black_box;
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
    elapsed(|| parsed.run_ast_queries(cfg))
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
    let ast_findings = parsed.source.run_ast_queries(cfg);
    let t_ast = s_ast.elapsed();

    let s_suppr = Instant::now();
    let suppression = TaintSuppressionCtx::build(&parsed, &taint_diags);
    let _filtered: Vec<_> = ast_findings
        .into_iter()
        .filter(|d| {
            !suppression.should_suppress(&d.id, d.line)
                && !suppression.is_redundant_ast_pattern(&d.id, d.line)
        })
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
