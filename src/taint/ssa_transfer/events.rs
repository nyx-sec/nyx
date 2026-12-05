//! Taint event emission and conversion to [`crate::taint::Finding`].
//!
//! Extracted from the monolithic `ssa_transfer.rs`.  Contains:
//! * [`SsaTaintEvent`], the raw event struct produced by the block-level
//!   worklist each time a tainted value reaches a sink.
//! * [`ssa_events_to_findings`], event → `Finding` conversion with the
//!   `primary_location` invariant and dedup.
//! * Flow-path reconstruction helpers ([`reconstruct_flow_path`] and
//!   operand pickers).
//! * Small post-hoc utilities ([`block_distance`],
//!   [`extract_sink_arg_positions`], [`compute_path_hash`]).

use crate::cfg::Cfg;
use crate::labels::Cap;
use crate::ssa::ir::{SsaBody, SsaOp, SsaValue};
use crate::summary::SinkSite;
use crate::taint::domain::TaintOrigin;
use crate::taint::path_state::PredicateKind;
use petgraph::graph::NodeIndex;
use smallvec::SmallVec;
use std::collections::{HashSet, VecDeque};

/// Event emitted when taint reaches a sink in SSA analysis.
#[derive(Clone, Debug)]
pub struct SsaTaintEvent {
    pub sink_node: NodeIndex,
    pub tainted_values: Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
    pub sink_caps: Cap,
    pub all_validated: bool,
    pub guard_kind: Option<PredicateKind>,
    /// Whether any callee in this event's taint path was resolved via a
    /// function summary (SSA, local, or global) rather than direct label.
    pub uses_summary: bool,
    /// Primary (callee-internal) sink location for cross-file attribution.
    ///
    /// Populated when this event was emitted via summary resolution and the
    /// callee summary carried a [`SinkSite`] whose `cap` intersects
    /// `sink_caps`.  When multiple [`SinkSite`]s for the same `(param_idx,
    /// cap mask)` match, the emission site produces one event per
    /// [`SinkSite`] so each downstream [`crate::taint::Finding`] carries a
    /// single primary attribution, the multi-primary case collapses to
    /// multiple single-primary events.
    ///
    /// `None` for:
    /// * intra-procedural sinks (`uses_summary == false`), where the
    ///   caller's sink span already names the dangerous instruction;
    /// * summary-resolved sinks whose callee summary carried only cap-only
    ///   [`SinkSite`]s (no source coordinates, e.g. pass-2 transient
    ///   summaries or local `LocalFuncSummary`-only callees).
    pub primary_sink_site: Option<SinkSite>,
    /// The tainted entries stand for source calls nested in the sink call's
    /// own arguments (`exec(getCmd())`).  They ride on the sink op's value,
    /// which has no def chain back to the source, so no flow path is
    /// reconstructed and the finding is located at the origin's span.
    pub inline_source: bool,
}

pub(super) fn block_distance(ssa: &SsaBody, source_node: NodeIndex, sink_node: NodeIndex) -> u16 {
    let src_block = match ssa.cfg_node_map.get(&source_node) {
        Some(v) => ssa.def_of(*v).block,
        None => return 0,
    };
    let sink_block = match ssa.cfg_node_map.get(&sink_node) {
        Some(v) => ssa.def_of(*v).block,
        None => return 0,
    };
    if src_block == sink_block {
        return 0;
    }

    // BFS from src_block to sink_block
    let mut visited = HashSet::new();
    let mut queue = VecDeque::new();
    visited.insert(src_block);
    queue.push_back((src_block, 0u16));

    while let Some((blk, dist)) = queue.pop_front() {
        for &succ in &ssa.block(blk).succs {
            if succ == sink_block {
                return (dist + 1).min(255);
            }
            if visited.insert(succ) && dist + 1 < 255 {
                queue.push_back((succ, dist + 1));
            }
        }
    }
    0 // unreachable or not connected, conservative default
}

// ── Flow Path Reconstruction ─────────────────────────────────────────────

/// Reconstruct the taint flow path from source to sink by walking backward
/// through the SSA def-use chain.
///
/// Returns steps in source→sink order.
pub(super) fn reconstruct_flow_path(
    tainted_val: SsaValue,
    origin: &crate::taint::domain::TaintOrigin,
    sink_node: NodeIndex,
    ssa: &SsaBody,
    cfg: &Cfg,
) -> Vec<crate::taint::FlowStepRaw> {
    use crate::evidence::FlowStepKind;
    use crate::taint::FlowStepRaw;

    const MAX_STEPS: usize = 64;

    let mut steps = Vec::new();
    let mut visited = HashSet::new();

    // 1. Add sink step
    steps.push(FlowStepRaw {
        cfg_node: sink_node,
        var_name: cfg
            .node_weight(sink_node)
            .and_then(|n| n.call.callee.clone()),
        op_kind: FlowStepKind::Sink,
    });

    // 2. Walk backward from tainted_val
    let mut current = tainted_val;
    for _ in 0..MAX_STEPS {
        if !visited.insert(current) {
            break;
        }

        let def = ssa.def_of(current);
        let block = ssa.block(def.block);

        // Find the instruction for this value
        let inst = block
            .phis
            .iter()
            .chain(block.body.iter())
            .find(|i| i.value == current);

        let inst = match inst {
            Some(i) => i,
            None => break,
        };

        // The response bytes originate at the HTTP call. Its receiver and URL
        // select the request but cannot precede it on this source's trace.
        if origin.source_kind == crate::labels::SourceKind::RemoteContent
            && inst.cfg_node == origin.node
        {
            if steps.last().is_none_or(|s| s.cfg_node != origin.node) {
                steps.push(FlowStepRaw {
                    cfg_node: origin.node,
                    var_name: inst.var_name.clone(),
                    op_kind: FlowStepKind::Source,
                });
            }
            break;
        }

        // Skip if same cfg_node as previous step (dedup consecutive same-line)
        if let Some(prev) = steps.last() {
            if prev.cfg_node == inst.cfg_node {
                // Still follow the chain, just don't add a duplicate step
                match &inst.op {
                    SsaOp::Source | SsaOp::Param { .. } | SsaOp::SelfParam | SsaOp::CatchParam => {
                        break;
                    }
                    SsaOp::Assign(uses) => match pick_tainted_operand(uses, origin, ssa) {
                        Some(v) => {
                            current = v;
                            continue;
                        }
                        None => break,
                    },
                    SsaOp::Call { args, receiver, .. } => {
                        match pick_tainted_operand_call(args, receiver, origin, ssa) {
                            Some(v) => {
                                current = v;
                                continue;
                            }
                            None => break,
                        }
                    }
                    SsaOp::Phi(operands) => {
                        let vals: SmallVec<[SsaValue; 4]> =
                            operands.iter().map(|(_, v)| *v).collect();
                        match pick_phi_operand(&vals, origin, ssa) {
                            Some(v) => {
                                current = v;
                                continue;
                            }
                            None => break,
                        }
                    }
                    // NOTE: deliberately NOT continuing through
                    // `SsaOp::FieldProj` in this dedup arm.  Walking the
                    // receiver chain of a member-access source
                    // (`req.body.path`) advances the backward walk past the
                    // meaningful taint-read node (the `.body.path` access) all
                    // the way to the bare parameter (`req`), regressing the
                    // reported source line from the member access (line 9) to
                    // the function signature (line 8).  The recall corpus
                    // (`tests/recall_gaps.rs` fs_promises_*) and
                    // `real_world_tests` pin the member-access source line, so
                    // the FieldProj node terminates the walk here.
                    _ => break,
                }
            }
        }

        match &inst.op {
            SsaOp::Source | SsaOp::Param { .. } | SsaOp::SelfParam | SsaOp::CatchParam => {
                steps.push(FlowStepRaw {
                    cfg_node: inst.cfg_node,
                    var_name: inst.var_name.clone(),
                    op_kind: FlowStepKind::Source,
                });
                break;
            }
            SsaOp::Assign(uses) => {
                steps.push(FlowStepRaw {
                    cfg_node: inst.cfg_node,
                    var_name: inst.var_name.clone(),
                    op_kind: FlowStepKind::Assignment,
                });
                match pick_tainted_operand(uses, origin, ssa) {
                    Some(v) => current = v,
                    None => break,
                }
            }
            SsaOp::Call { args, receiver, .. } => {
                steps.push(FlowStepRaw {
                    cfg_node: inst.cfg_node,
                    var_name: inst.var_name.clone(),
                    op_kind: FlowStepKind::Call,
                });
                // A call without operands (a source call such as
                // `env::var("X")`) is where the taint starts.
                match pick_tainted_operand_call(args, receiver, origin, ssa) {
                    Some(v) => current = v,
                    None => break,
                }
            }
            SsaOp::Phi(operands) => {
                steps.push(FlowStepRaw {
                    cfg_node: inst.cfg_node,
                    var_name: inst.var_name.clone(),
                    op_kind: FlowStepKind::Phi,
                });
                let vals: SmallVec<[SsaValue; 4]> = operands.iter().map(|(_, v)| *v).collect();
                match pick_phi_operand(&vals, origin, ssa) {
                    Some(v) => current = v,
                    None => break,
                }
            }
            SsaOp::FieldProj { receiver, .. } => {
                // Treat field projection as a one-step assignment for
                // flow-step reconstruction: taint reaching `obj.f` came
                // from `obj`.  the analysis may refine the witness rendering
                // to include the field name in the step.
                steps.push(FlowStepRaw {
                    cfg_node: inst.cfg_node,
                    var_name: inst.var_name.clone(),
                    op_kind: FlowStepKind::Assignment,
                });
                current = *receiver;
            }
            SsaOp::Const(_) | SsaOp::Nop | SsaOp::Undef => break,
        }
    }

    #[cfg(not(feature = "dynamic"))]
    // A source that reports only a status and fills an output argument
    // (`archive_read_next_header(a, &entry)`) taints the argument's existing
    // value, whose definition is the uninitialised declaration, so the walk
    // above stops without reaching the call.  The call is where the data
    // enters: name it as the source step.
    if steps
        .last()
        .is_some_and(|s| !matches!(s.op_kind, FlowStepKind::Source))
        && !steps.iter().any(|s| s.cfg_node == origin.node)
        && let Some(info) = cfg.node_weight(origin.node)
        && info
            .call
            .callee
            .as_deref()
            .is_some_and(crate::labels::is_status_return_output_source)
    {
        steps.push(FlowStepRaw {
            cfg_node: origin.node,
            var_name: info.call.callee.clone(),
            op_kind: FlowStepKind::Source,
        });
    }

    // 3. Reverse: was built sink→source, need source→sink
    steps.reverse();
    steps
}

/// Pick the operand whose definition is closest to the origin node (direct
/// match preferred).  `None` when there is no operand: `SsaValue(0)` is a real
/// value (often a phi), so it cannot stand in for "nothing to follow".
fn pick_tainted_operand(
    operands: &[SsaValue],
    origin: &crate::taint::domain::TaintOrigin,
    ssa: &SsaBody,
) -> Option<SsaValue> {
    // Prefer operand defined at the origin node
    for &op in operands {
        if ssa.def_of(op).cfg_node == origin.node {
            return Some(op);
        }
    }
    // Fallback: pick first (heuristic)
    operands.first().copied()
}

/// Pick the phi operand to follow.  Only one operand flows on a given path,
/// so prefer one whose definitions lead back to the origin: a phi joining a
/// constant arm and a tainted arm must follow the tainted one.  Assignments
/// and calls combine their operands and keep the choice of
/// [`pick_tainted_operand`], which also decides the source a flow from
/// several sources is shown with.
fn pick_phi_operand(
    operands: &[SsaValue],
    origin: &crate::taint::domain::TaintOrigin,
    ssa: &SsaBody,
) -> Option<SsaValue> {
    let direct = operands
        .iter()
        .copied()
        .find(|&op| ssa.def_of(op).cfg_node == origin.node);
    direct
        .or_else(|| {
            operands
                .iter()
                .copied()
                .find(|&op| reaches_origin(op, origin.node, ssa))
        })
        .or_else(|| operands.first().copied())
}

/// Whether following definitions back from `start` reaches `origin`.
/// Bounded, like the walk in [`reconstruct_flow_path`].
fn reaches_origin(start: SsaValue, origin: NodeIndex, ssa: &SsaBody) -> bool {
    const MAX_VALUES: usize = 64;
    let mut seen = HashSet::new();
    let mut stack = vec![start];
    while let Some(v) = stack.pop() {
        if seen.len() >= MAX_VALUES {
            return false;
        }
        if !seen.insert(v) {
            continue;
        }
        let def = ssa.def_of(v);
        if def.cfg_node == origin {
            return true;
        }
        let block = ssa.block(def.block);
        let Some(inst) = block
            .phis
            .iter()
            .chain(block.body.iter())
            .find(|i| i.value == v)
        else {
            continue;
        };
        match &inst.op {
            SsaOp::Assign(uses) => stack.extend(uses.iter().copied()),
            SsaOp::Call { args, receiver, .. } => {
                stack.extend(args.iter().flatten().copied());
                stack.extend(receiver.iter().copied());
            }
            SsaOp::Phi(operands) => stack.extend(operands.iter().map(|(_, v)| *v)),
            SsaOp::FieldProj { receiver, .. } => stack.push(*receiver),
            _ => {}
        }
    }
    false
}

/// Pick tainted operand for Call instructions (flatten args + receiver).
fn pick_tainted_operand_call(
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    origin: &crate::taint::domain::TaintOrigin,
    ssa: &SsaBody,
) -> Option<SsaValue> {
    let mut all_vals: SmallVec<[SsaValue; 8]> = SmallVec::new();
    for arg in args {
        all_vals.extend_from_slice(arg);
    }
    if let Some(r) = receiver {
        all_vals.push(*r);
    }
    pick_tainted_operand(&all_vals, origin, ssa)
}

/// Convert SSA taint events to the standard Finding struct.
///
/// # Invariants enforced by debug_assert!
///
/// The `primary_location` field carries the primary sink-location
/// attribution.  One invariant must hold across every emitted Finding:
///
/// * A populated `primary_location` implies the attribution came from a
///   [`SinkSite`] with resolved coordinates (`line != 0` AND `file_rel`
///   non-empty).  Cap-only sites are filtered to `None` here; they never
///   reach downstream formatters claiming a `(0, 0)` origin.
///
/// Note: this invariant is intentionally independent of `uses_summary`.
/// The taint-chain flag tracks summary-propagated *taint*, not summary-
/// resolved *sinks*, a local source can reach a cross-file sink, so
/// `primary_location.is_some()` does not imply `uses_summary == true`.
pub fn ssa_events_to_findings(
    events: &[SsaTaintEvent],
    ssa: &SsaBody,
    cfg: &Cfg,
) -> Vec<crate::taint::Finding> {
    // The dedup key includes `cap_bits` so the multi-gate dispatch can
    // co-emit separate findings for distinct capabilities at the same
    // (origin, sink) pair (e.g. PHP `header("Location: " . $url)` fires
    // both HEADER_INJECTION and OPEN_REDIRECT, attributed by the gate
    // filters' per-cap masks).  Single-cap call sites are unaffected:
    // every event in that case carries the same `sink_caps`, so the key
    // collapses identically with or without the extra component.
    type FindingDedupKey = (usize, usize, Option<(String, u32, u32)>, u32);
    let mut findings = Vec::new();
    let mut seen: HashSet<FindingDedupKey> = HashSet::new();

    for event in events {
        // Suppress findings where all tainted variables were validated
        // (passed through an allowlist, type-check, or validation branch).
        if event.all_validated {
            let span = cfg[event.sink_node].ast.span;
            // Cap-agnostic: record the validated sink span so the
            // AST-pattern suppression gate (`TaintSuppressionCtx`) has
            // positive evidence that the SSA engine reached this sink
            // and proved safety.  Without this, validation/dominator/
            // early-return-style safe code is indistinguishable from
            // silent engine failure when the function emitted no
            // findings and contains no labelled Sanitizer.
            crate::taint::ssa_transfer::state::record_all_validated_span(span);

            // Mirror the path-safety pathway: when the SSA engine has
            // already proved every tainted input to a privileged sink
            // passed through validation, publish the sink span so the
            // state-analysis pass suppresses `state-unauthed-access`
            // on the same span.  Trust here matches the trust the
            // engine already extends when dropping the taint flow
            // finding.  Covers the privileged sink classes
            // [`is_privileged_sink`] keys on (FILE_IO + SHELL_ESCAPE);
            // broadening past those would stretch the validator-trust
            // heuristic into unrelated finding classes.
            if event.sink_caps.intersects(Cap::FILE_IO | Cap::SHELL_ESCAPE) {
                crate::taint::ssa_transfer::state::record_path_safe_suppressed_span(span);
            }
            continue;
        }

        let primary_location = event.primary_sink_site.as_ref().and_then(|s| {
            // Only promote to a Finding.primary_location when the site has
            // resolved coordinates (cap-only sites at (0, 0) carry no
            // attribution and would just add noise).
            if s.line == 0 {
                None
            } else {
                Some(crate::taint::SinkLocation {
                    file_rel: s.file_rel.clone(),
                    line: s.line,
                    col: s.col,
                    snippet: s.snippet.clone(),
                })
            }
        });

        // Data-integrity invariant: a populated primary_location must at least
        // carry resolved line coordinates.  `file_rel` may legitimately be
        // empty, when the scan root is the caller file itself (single-file
        // scans), every namespace normalizes to `""` and the callee's site
        // inherits that empty path; consumers resolve it against the file
        // under analysis.  Line==0 is the only filter-worthy invariant.
        debug_assert!(
            primary_location.as_ref().is_none_or(|l| l.line != 0),
            "primary_location must carry a resolved line coordinate",
        );

        // Dedup key includes primary location so multi-site events that
        // share a single (source, sink) pair still produce distinct findings
        //, one per resolved callee-internal site.
        let loc_key = primary_location
            .as_ref()
            .map(|l| (l.file_rel.clone(), l.line, l.col));
        for (val, caps, origins) in &event.tainted_values {
            let effective_caps = event.sink_caps & *caps;
            let cap_specificity = effective_caps.bits().count_ones() as u8;
            for origin in origins {
                // A joined value can carry capabilities introduced by different
                // sources. Attribute a finding only to a source that can supply
                // the sink capability when the source's label is known here.
                if origin.source_kind == crate::labels::SourceKind::EnvironmentConfig
                    && !effective_caps.intersects(Cap::OPERATOR_CONFIG)
                    && cfg.node_weight(origin.node).is_some_and(|node| {
                        let mut source = Cap::empty();
                        for label in &node.taint.labels {
                            if let crate::labels::DataLabel::Source(bits) = label {
                                source |= *bits;
                            }
                        }
                        source == Cap::OPERATOR_CONFIG
                    })
                {
                    continue;
                }
                if seen.insert((
                    origin.node.index(),
                    event.sink_node.index(),
                    loc_key.clone(),
                    effective_caps.bits(),
                )) {
                    let hop_count = block_distance(ssa, origin.node, event.sink_node);
                    let flow_steps = if event.inline_source {
                        Vec::new()
                    } else {
                        reconstruct_flow_path(*val, origin, event.sink_node, ssa, cfg)
                    };
                    let path_hash = compute_path_hash(&flow_steps);
                    findings.push(crate::taint::Finding {
                        body_id: crate::cfg::BodyId(0), // set by caller
                        sink: event.sink_node,
                        source: origin.node,
                        path: vec![origin.node, event.sink_node],
                        source_kind: origin.source_kind,
                        path_validated: event.all_validated,
                        guard_kind: event.guard_kind,
                        hop_count,
                        cap_specificity,
                        uses_summary: event.uses_summary,
                        flow_steps,
                        symbolic: None,
                        source_span: origin.source_span.map(|(start, _)| start),
                        primary_location: primary_location.clone(),
                        engine_notes: smallvec::SmallVec::new(),
                        path_hash,
                        finding_id: String::new(),
                        alternative_finding_ids: smallvec::SmallVec::new(),
                        // Per-event mask from the multi-gate dispatch, picks
                        // exactly the cap that fired (e.g. `Cap::DATA_EXFIL`
                        // for a `fetch` body-flow finding versus `Cap::SSRF`
                        // for a URL-flow finding on the same call).
                        effective_sink_caps: event.sink_caps & *caps,
                    });
                }
            }
        }
    }

    findings
}

/// Compute a stable hash over the sequence of intermediate CFG nodes
/// that a tainted value traversed from source to sink.  Used as part of
/// the dedup key so two flows that share `(body_id, sink, source)` but
/// cross different intermediate variables are preserved as distinct
/// findings rather than collapsed to one.
///
/// Hashes the `(cfg_node.index(), op_kind-tag, var_name)` tuple per
/// step.  `op_kind` is captured as a small integer tag so changes in
/// enum encoding do not silently alter the hash; `var_name` is included
/// because two flows may touch the same cfg_node via different phi
/// operands (same node, different variable).
fn compute_path_hash(steps: &[crate::taint::FlowStepRaw]) -> u64 {
    use std::collections::hash_map::DefaultHasher;
    use std::hash::{Hash, Hasher};
    let mut hasher = DefaultHasher::new();
    for step in steps {
        step.cfg_node.index().hash(&mut hasher);
        // Encode FlowStepKind as a stable small integer.  Using the
        // discriminant directly would tie us to enum ordering; an
        // explicit tag is more resilient to reordering.
        let kind_tag: u8 = match step.op_kind {
            crate::evidence::FlowStepKind::Source => 0,
            crate::evidence::FlowStepKind::Assignment => 1,
            crate::evidence::FlowStepKind::Call => 2,
            crate::evidence::FlowStepKind::Phi => 3,
            crate::evidence::FlowStepKind::Sink => 4,
        };
        kind_tag.hash(&mut hasher);
        step.var_name.hash(&mut hasher);
    }
    hasher.finish()
}

/// Given an SSA taint event at a sink, find which argument positions of the
/// sink call instruction were tainted.
pub(super) fn extract_sink_arg_positions(event: &SsaTaintEvent, ssa: &SsaBody) -> Vec<usize> {
    let ssa_val = match ssa.cfg_node_map.get(&event.sink_node) {
        Some(v) => *v,
        None => return vec![],
    };

    let def = ssa.def_of(ssa_val);
    let block = &ssa.blocks[def.block.0 as usize];

    let inst = block
        .phis
        .iter()
        .chain(block.body.iter())
        .find(|i| i.value == ssa_val);

    let inst = match inst {
        Some(i) => i,
        None => return vec![],
    };

    if let SsaOp::Call { args, .. } = &inst.op {
        let tainted_vals: HashSet<SsaValue> =
            event.tainted_values.iter().map(|(v, _, _)| *v).collect();

        let mut positions = Vec::new();
        for (i, arg_vals) in args.iter().enumerate() {
            if arg_vals.iter().any(|v| tainted_vals.contains(v)) {
                positions.push(i);
            }
        }
        positions
    } else {
        vec![]
    }
}
