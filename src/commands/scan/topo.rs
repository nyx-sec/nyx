//! Analyze file batches in call-graph order and converge recursive summaries.

use super::{Diag, recover_or_propagate};
use crate::ast::preparation::{Preparation, PreparedFiles};
use crate::ast::{analyse_file_fused_with_preparation, run_pass2_rules_on_file};
use crate::callgraph::{CallGraph, FileBatch};
use crate::commands::incremental::{
    self, GsOp, Pass2Cache, UnitKind, UnitOutputs, UnitOutputsView,
};
use crate::server::progress::ScanProgress;
use crate::server::scan_log::ScanLogCollector;
use crate::summary::GlobalSummaries;
use crate::utils::config::Config;
use indicatif::ProgressBar;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Build the call graph from global summaries and run SCC/topo analysis.
pub(super) fn build_and_analyse_call_graph(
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
pub(super) fn log_unresolved_callees(call_graph: &CallGraph) {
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
/// [`super::run_rules_on_file`] without persisting refined SSA / body / auth
/// artifacts to `global_summaries`.
pub(super) fn topo_refine_enabled() -> bool {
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
pub(super) fn run_topo_batches(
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

#[cfg(test)]
mod scc_tagging_tests;
