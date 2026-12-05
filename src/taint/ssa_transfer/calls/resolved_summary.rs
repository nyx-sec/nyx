use crate::taint::ssa_transfer::*;

// ── Callee Resolution (mirrors TaintTransfer::resolve_callee) ───────────

pub(in crate::taint::ssa_transfer) struct ResolvedSummary {
    pub(in crate::taint::ssa_transfer) source_caps: Cap,
    pub(in crate::taint::ssa_transfer) sanitizer_caps: Cap,
    pub(in crate::taint::ssa_transfer) sink_caps: Cap,
    /// Per-parameter sink caps: (param_index, caps). When non-empty, only
    /// arguments at these positions flow to internal sinks, enables positional
    /// and capability-aware filtering instead of aggregate-only detection.
    pub(in crate::taint::ssa_transfer) param_to_sink: Vec<(usize, Cap)>,
    /// Per-parameter [`SinkSite`] records mirroring `param_to_sink` by index.
    /// Populated when the underlying summary carried source-coordinate
    /// context (SSA and global `FuncSummary` paths).  Empty for label,
    /// local-summary, and interop paths where no [`SinkSite`] was
    /// retained; in that case `param_to_sink` alone still drives sink
    /// detection.
    pub(in crate::taint::ssa_transfer) param_to_sink_sites: Vec<(usize, SmallVec<[SinkSite; 1]>)>,
    /// Per-parameter gate-filter cap masks lifted from the callee's
    /// inner multi-gate sink call sites.  Mirrors
    /// [`crate::summary::ssa_summary::SsaFuncSummary::param_to_gate_filters`].
    ///
    /// Each `(param_idx, label_caps)` entry says "this caller-side
    /// parameter flows to a callee-internal gated sink whose narrowed
    /// caps are `label_caps`".  When non-empty, the multi-gate dispatch
    /// in [`collect_block_events`] expands one filter pass per entry so
    /// the emitted event's `sink_caps` reflect the gate-specific cap
    /// rather than the aggregate union, preserving SSRF-vs-DATA_EXFIL
    /// (and similar) attribution through wrapper functions.
    ///
    /// Empty for label, local-summary, FuncSummary, and interop paths,
    /// these forms do not retain per-gate cap detail.
    pub(in crate::taint::ssa_transfer) param_to_gate_filters: Vec<(usize, Cap)>,
    pub(in crate::taint::ssa_transfer) propagates_taint: bool,
    pub(in crate::taint::ssa_transfer) propagating_params: Vec<usize>,
    /// Per-parameter sanitizer strip-bits lifted from
    /// `SsaFuncSummary::param_to_return`.  Each `(param_idx, bits)` entry
    /// means "taint flowing through THIS parameter to the return value has
    /// `bits` stripped" (a `StripBits` transform on that param).  Params with
    /// an `Identity` transform contribute no entry.
    ///
    /// Kept per-parameter so the call site can strip a param's sanitizer
    /// only from that param's own taint contribution, instead of unioning
    /// every param's StripBits into one aggregate (`sanitizer_caps`) and
    /// applying it to the union of all propagating args - which bleeds one
    /// param's sanitizer onto an unsanitized sibling arg
    /// (`f(a,b){ return a + escape(b) }` would otherwise strip `a`'s caps).
    pub(in crate::taint::ssa_transfer) param_to_return_strip: Vec<(usize, Cap)>,
    /// Parameter indices whose container identity flows to return value.
    pub(in crate::taint::ssa_transfer) param_container_to_return: Vec<usize>,
    /// (src_param, container_param) pairs: src taint stored into container.
    pub(in crate::taint::ssa_transfer) param_to_container_store: Vec<(usize, usize)>,
    /// Inferred return type from cross-file SSA summary.
    pub(in crate::taint::ssa_transfer) return_type: Option<crate::ssa::type_facts::TypeKind>,
    /// Abstract domain fact for the return value.
    pub(in crate::taint::ssa_transfer) return_abstract:
        Option<crate::abstract_interp::AbstractValue>,
    /// Internal source taint flows to a call of parameter N with these caps.
    pub(in crate::taint::ssa_transfer) source_to_callback: Vec<(usize, Cap)>,
    /// How receiver (`self`/`this`) taint flows to the return value.
    /// Matches `SsaFuncSummary::receiver_to_return` semantics.
    #[allow(dead_code)]
    pub(in crate::taint::ssa_transfer) receiver_to_return:
        Option<crate::summary::ssa_summary::TaintTransform>,
    /// Caps that receiver taint reaches at internal sinks.
    #[allow(dead_code)]
    pub(in crate::taint::ssa_transfer) receiver_to_sink: Cap,
    /// Per-parameter abstract-domain transfer channels.
    ///
    /// Populated only when the callee was resolved via an SSA summary
    /// (`convert_ssa_to_resolved`).  The label, local-summary, interop
    /// and coarse `FuncSummary` paths carry `Vec::new()` because those
    /// forms do not record abstract-domain behaviour.  Applied at the
    /// call site to synthesise an abstract return value from the
    /// caller's knowledge of each argument.
    pub(in crate::taint::ssa_transfer) abstract_transfer:
        Vec<(usize, crate::abstract_interp::AbstractTransfer)>,
    /// Per-parameter return-path decomposition.
    ///
    /// Populated only when the callee was resolved via an SSA summary
    /// and the summary carries ≥2 distinct return-path predicate gates.
    /// When present, summary application at the call site consults the
    /// caller's [`SsaTaintState::predicates`] and applies only entries
    /// whose predicate gate is consistent with the caller's validated
    /// set, recovering callee-internal path splits that the aggregate
    /// [`Self::sanitizer_caps`] / [`Self::propagating_params`] view
    /// otherwise erases.  Empty for non-SSA resolution paths.
    pub(in crate::taint::ssa_transfer) param_return_paths: Vec<(
        usize,
        smallvec::SmallVec<[crate::summary::ssa_summary::ReturnPathTransform; 2]>,
    )>,
    /// Parameter-granularity points-to summary.
    ///
    /// Populated only via `convert_ssa_to_resolved`; other resolution
    /// paths leave it empty (they do not derive alias edges).  Empty /
    /// default means "no aliasing beyond what param_to_container_store
    /// already captures", the caller treats the call as a pure
    /// taint-through-signature edge.
    pub(in crate::taint::ssa_transfer) points_to: crate::summary::points_to::PointsToSummary,
    /// Field-granularity per-parameter points-to summary. Populated
    /// only via `convert_ssa_to_resolved` when the SSA summary carries
    /// `field_points_to` records. Applied at the caller call site by
    /// `apply_field_points_to_writes`.
    pub(in crate::taint::ssa_transfer) field_points_to:
        crate::summary::points_to::FieldPointsToSummary,
    /// Parameter indices whose taint flow to the return is fully
    /// validated by a dominating predicate inside the callee on every
    /// return path.  Mirrors
    /// [`crate::summary::ssa_summary::SsaFuncSummary::validated_params_to_return`].
    /// Populated only via `convert_ssa_to_resolved`; other resolution
    /// paths leave it empty (label / coarse-FuncSummary forms cannot
    /// express per-path predicate validation).
    pub(in crate::taint::ssa_transfer) validated_params_to_return: Vec<usize>,
    #[cfg(not(feature = "dynamic"))]
    /// Accessor facts of the callee.  Mirrors
    /// [`crate::summary::ssa_summary::SsaFuncSummary::field_flow`];
    /// populated only via `convert_ssa_to_resolved`.
    pub(in crate::taint::ssa_transfer) field_flow: crate::summary::field_flow::FieldFlowSummary,
    #[cfg(not(feature = "dynamic"))]
    /// Mirrors [`crate::summary::ssa_summary::SsaFuncSummary::forwarded_filter`].
    pub(in crate::taint::ssa_transfer) forwarded_filter:
        Option<crate::summary::field_flow::ForwardedFilter>,
}

#[cfg(not(feature = "dynamic"))]
/// A coarse [`crate::summary::FuncSummary`] as a call-site summary.
pub(in crate::taint::ssa_transfer) fn func_summary_to_resolved(
    fs: &crate::summary::FuncSummary,
) -> ResolvedSummary {
    ResolvedSummary {
        source_caps: fs.source_caps(),
        sanitizer_caps: fs.sanitizer_caps(),
        sink_caps: fs.sink_caps(),
        param_to_sink: fs
            .tainted_sink_params
            .iter()
            .map(|&i| (i, fs.sink_caps()))
            .collect(),
        // Carry [`SinkSite`]s from the global FuncSummary
        // so cross-file findings can attribute to the
        // callee-internal dangerous instruction.
        param_to_sink_sites: fs.param_to_sink.clone(),
        propagates_taint: fs.propagates_any(),
        propagating_params: fs.propagating_params.clone(),
        param_to_return_strip: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        source_to_callback: vec![],
        receiver_to_return: None,
        receiver_to_sink: Cap::empty(),
        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        param_to_gate_filters: vec![],
        validated_params_to_return: vec![],
        field_flow: Default::default(),
        forwarded_filter: None,
    }
}

/// Strip bits recorded for a single parameter (`param_to_return_strip`),
/// or `Cap::empty()` when this parameter has no `StripBits` transform.
///
/// This is the per-parameter sanitizer.  When per-parameter decomposition
/// EXISTS (`param_to_return_strip` non-empty) it deliberately does NOT
/// consult the cross-param aggregate (`resolved.sanitizer_caps`), so one
/// parameter's sanitizer cannot bleed onto a sibling argument's taint
/// (`f(a,b){ return a + escape(b) }`).
///
/// When `param_to_return_strip` is ENTIRELY empty, the summary carries no
/// per-param decomposition at all — this is the coarse cross-file tier
/// (`ResolvedSummary` built from a `FuncSummary`/`LocalFuncSummary` where
/// only the aggregate `sanitizer_caps` is known, e.g. cross-file resolution
/// in [`resolve_callee_full`]).  There is no sibling param to bleed from, so
/// fall back to the aggregate — matching the pre-#37 behaviour and keeping
/// cross-file sanitizers (`clean(input)` in another file) effective.
fn param_strip_bits(resolved: &ResolvedSummary, param_idx: usize) -> Cap {
    if resolved.param_to_return_strip.is_empty() {
        return resolved.sanitizer_caps;
    }
    resolved
        .param_to_return_strip
        .iter()
        .find(|(i, _)| *i == param_idx)
        .map(|(_, caps)| *caps)
        .unwrap_or_else(Cap::empty)
}

/// Compute the effective sanitizer bits that apply at the call site for a
/// specific parameter, narrowed by the caller's predicate state.
///
/// When the resolved summary carries `param_return_paths` for `param_idx`:
/// filter the entries by predicate consistency with the caller's current
/// `SsaTaintState` (`validated_must` + `predicates`).  Compatible entries
/// are joined with the **intersection-of-strip-bits** rule: the caller does
/// not know which return path the callee took, so only bits stripped on
/// EVERY compatible path can be considered cleared.
///
/// Falls back to the parameter's own `param_to_return_strip` bits (see
/// [`param_strip_bits`], NOT the cross-param aggregate) when:
///   * the summary has no per-path data for this parameter;
///   * every path is predicate-compatible (the narrowing adds no information);
///   * no path is predicate-compatible (conservative: keep the per-param bits).
pub(in crate::taint::ssa_transfer) fn effective_param_sanitizer(
    resolved: &ResolvedSummary,
    param_idx: usize,
    state: &SsaTaintState,
) -> Cap {
    use crate::summary::ssa_summary::TaintTransform;

    let paths = match resolved
        .param_return_paths
        .iter()
        .find(|(i, _)| *i == param_idx)
    {
        Some((_, p)) => p,
        None => {
            // No per-return-path decomposition for this param: fall back to
            // THIS parameter's own strip bits, NOT the cross-param aggregate
            // (`resolved.sanitizer_caps`).  Using the aggregate here bleeds a
            // sibling param's sanitizer onto this param's taint
            // (`f(a,b){ return a + escape(b) }`).
            return param_strip_bits(resolved, param_idx);
        }
    };

    // Caller-side predicate envelope: union of known_true / known_false bits
    // observed across the caller's tracked variables.  A path is
    // compatible if its required bits (known_true / known_false) do not
    // contradict this envelope.
    let mut caller_kt: u8 = 0;
    let mut caller_kf: u8 = 0;
    for (_, pred) in &state.predicates {
        caller_kt |= pred.known_true & crate::taint::domain::INTERPROC_PREDICATE_BITS;
        caller_kf |= pred.known_false & crate::taint::domain::INTERPROC_PREDICATE_BITS;
    }

    let mut compatible: smallvec::SmallVec<[&_; 2]> = smallvec::SmallVec::new();
    for path in paths {
        // Contradiction tests:
        //   * path demands bit B true while caller has evidence B is false
        //   * path demands bit B false while caller has evidence B is true
        // In either case the caller cannot possibly be on this return path.
        if path.known_true & caller_kf != 0 {
            continue;
        }
        if path.known_false & caller_kt != 0 {
            continue;
        }
        compatible.push(path);
    }

    if compatible.is_empty() {
        // No path applies, the caller's predicate state contradicts every
        // recorded return.  Fall back to THIS parameter's own strip bits
        // rather than the cross-param aggregate (which would bleed a sibling
        // param's sanitizer onto this param's taint).
        return param_strip_bits(resolved, param_idx);
    }

    // Intersection of strip-bits across compatible paths.  Identity
    // contributes the empty set (nothing stripped); AddBits contributes
    // nothing to the sanitiser either.
    let mut common = Cap::all();
    let mut saw_any = false;
    for path in &compatible {
        match &path.transform {
            TaintTransform::StripBits(bits) => {
                common &= *bits;
                saw_any = true;
            }
            TaintTransform::Identity => {
                common = Cap::empty();
                saw_any = true;
            }
            TaintTransform::AddBits(_) => {
                // AddBits doesn't contribute to sanitation; the intersection
                // is still taken over zero strip contribution.
                common = Cap::empty();
                saw_any = true;
            }
        }
    }
    if !saw_any {
        param_strip_bits(resolved, param_idx)
    } else {
        common
    }
}

/// Convert an `SsaFuncSummary` to the existing `ResolvedSummary` format.
pub(in crate::taint::ssa_transfer) fn convert_ssa_to_resolved(
    ssa_sum: &crate::summary::ssa_summary::SsaFuncSummary,
) -> ResolvedSummary {
    convert_ssa_to_resolved_for_caller(ssa_sum, None)
}

pub(in crate::taint::ssa_transfer) fn convert_ssa_to_resolved_for_caller(
    ssa_sum: &crate::summary::ssa_summary::SsaFuncSummary,
    caller_namespace: Option<&str>,
) -> ResolvedSummary {
    use crate::summary::ssa_summary::TaintTransform;

    let propagating_params: Vec<usize> = ssa_sum
        .param_to_return
        .iter()
        .map(|(idx, _)| *idx)
        .collect();

    // Compute effective sanitizer caps: union of StripBits across all params.
    // Retained for the aggregate fallback / non-positional resolution paths,
    // but the per-parameter `param_to_return_strip` below is what the call
    // site should prefer so one param's sanitizer does not bleed onto a
    // sibling arg's taint.
    let mut sanitizer_caps = Cap::empty();
    let mut param_to_return_strip: Vec<(usize, Cap)> = Vec::new();
    for (idx, transform) in &ssa_sum.param_to_return {
        if let TaintTransform::StripBits(bits) = transform {
            sanitizer_caps |= *bits;
            if !bits.is_empty() {
                param_to_return_strip.push((*idx, *bits));
            }
        }
    }

    // Compute effective sink caps: union across all params
    let sink_caps = ssa_sum.total_param_sink_caps();
    let param_to_sink = ssa_sum.param_to_sink_caps();
    // Carry the full SinkSite lists through so the taint engine can
    // attribute cross-file findings to the callee-internal sink.  Sites
    // with coordinates of `(0, 0)` (cap-only, no tree/bytes context at
    // extraction time) remain in the list but contribute no primary
    // location, the emission site filters by `SinkSite::line != 0`.
    //
    // Strip same-file, non-chain sites when `caller_namespace` is
    // supplied: a single-hop intra-file helper's own sink coordinates
    // collide with the caller's pass-2 intraprocedural finding under
    // [`crate::commands::scan::deduplicate_taint_flows`], silently
    // dropping the call-site flow finding.  Sites with `from_chain=true`
    // are chain-hop markers from a deeper callee and have no matching
    // intermediate finding to dedup with — keep them so multi-hop
    // chains surface the deepest sink line.  Cross-file sites are
    // preserved (the other file's analysis can't be deduped against
    // this one).  Mirrors the gate in [`should_promote_sink_site`].
    let param_to_sink_sites = if let Some(caller_ns) = caller_namespace {
        ssa_sum
            .param_to_sink
            .iter()
            .map(|(idx, sites)| {
                let filtered: SmallVec<[crate::summary::SinkSite; 1]> = sites
                    .iter()
                    .filter(|s| s.from_chain || s.file_rel.is_empty() || s.file_rel != caller_ns)
                    .cloned()
                    .collect();
                (*idx, filtered)
            })
            .filter(|(_, sites)| !sites.is_empty())
            .collect()
    } else {
        ssa_sum.param_to_sink.clone()
    };

    #[cfg(feature = "dynamic")]
    {
        ResolvedSummary {
            source_caps: ssa_sum.source_caps,
            sanitizer_caps,
            sink_caps,
            param_to_sink,
            param_to_sink_sites,
            propagates_taint: !propagating_params.is_empty(),
            propagating_params,
            param_to_return_strip,
            param_container_to_return: ssa_sum.param_container_to_return.clone(),
            param_to_container_store: ssa_sum.param_to_container_store.clone(),
            return_type: ssa_sum.return_type.clone(),
            return_abstract: ssa_sum.return_abstract.clone(),
            source_to_callback: ssa_sum.source_to_callback.clone(),
            receiver_to_return: ssa_sum.receiver_to_return.clone(),
            receiver_to_sink: ssa_sum.receiver_to_sink,
            abstract_transfer: ssa_sum.abstract_transfer.clone(),
            param_return_paths: ssa_sum.param_return_paths.clone(),
            points_to: ssa_sum.points_to.clone(),
            field_points_to: ssa_sum.field_points_to.clone(),
            param_to_gate_filters: ssa_sum.param_to_gate_filters.clone(),
            validated_params_to_return: ssa_sum.validated_params_to_return.to_vec(),
        }
    }

    #[cfg(not(feature = "dynamic"))]
    // Field-sink sites follow the same same-file rule as `param_to_sink`.
    let mut field_flow = (*ssa_sum.field_flow).clone();

    #[cfg(not(feature = "dynamic"))]
    if let Some(caller_ns) = caller_namespace {
        for entry in &mut field_flow.param_field_to_sink {
            entry
                .sites
                .retain(|s| s.from_chain || s.file_rel.is_empty() || s.file_rel != caller_ns);
        }
    }

    #[cfg(not(feature = "dynamic"))]
    {
        ResolvedSummary {
            source_caps: ssa_sum.source_caps,
            sanitizer_caps,
            sink_caps,
            param_to_sink,
            param_to_sink_sites,
            propagates_taint: !propagating_params.is_empty(),
            propagating_params,
            param_to_return_strip,
            param_container_to_return: ssa_sum.param_container_to_return.clone(),
            param_to_container_store: ssa_sum.param_to_container_store.clone(),
            return_type: ssa_sum.return_type.clone(),
            return_abstract: ssa_sum.return_abstract.clone(),
            source_to_callback: ssa_sum.source_to_callback.clone(),
            receiver_to_return: ssa_sum.receiver_to_return.clone(),
            receiver_to_sink: ssa_sum.receiver_to_sink,
            abstract_transfer: ssa_sum.abstract_transfer.clone(),
            param_return_paths: ssa_sum.param_return_paths.clone(),
            points_to: ssa_sum.points_to.clone(),
            field_points_to: ssa_sum.field_points_to.clone(),
            param_to_gate_filters: ssa_sum.param_to_gate_filters.clone(),
            validated_params_to_return: ssa_sum.validated_params_to_return.to_vec(),
            field_flow,
            forwarded_filter: ssa_sum.forwarded_filter,
        }
    }
}

/// Merge two [`ResolvedSummary`] values into a single "any-implementer"
/// summary suitable for use at a virtual-dispatch call site whose
/// receiver static type fans out to multiple concrete implementers via
/// [`crate::callgraph::TypeHierarchyIndex`].
///
/// Semantics, designed to keep the engine sound under fan-out:
///
/// * **Caps that *grow* the taint signal**
///   (`source_caps`, `sink_caps`, `receiver_to_sink`,
///   `propagates_taint`), **OR**.  Any implementer that introduces
///   the cap is a valid runtime target, so the union conservatively
///   covers every dispatch outcome.
/// * **`sanitizer_caps`**, **AND**.  Only bits sanitized by *every*
///   implementer can be considered cleared at the call site, since
///   the dispatch could land on the implementer that doesn't
///   sanitize.
/// * **Per-parameter vectors** (`param_to_sink`, `propagating_params`,
///   `param_container_to_return`, `param_to_container_store`,
///   `source_to_callback`), **union**.  An impl that contributes a
///   propagation/sink at parameter N is a valid runtime path; missing
///   impls do not subtract.
/// * **`param_to_sink_sites`**, concatenated per-parameter (dedup
///   on `SinkSite::PartialEq`).  Each site is independently
///   emittable; the dedup avoids reporting the same callee-internal
///   sink twice.
/// * **SSA-precision fields** (`return_type`, `return_abstract`,
///   `receiver_to_return`, `abstract_transfer`, `param_return_paths`,
///   `points_to`), **drop on disagreement**.  These describe the
///   precise behavior of *one* function body; merging two
///   incompatible bodies yields a meaningless composite.  Identity
///   is preserved when both sides agree exactly (string equality or
///   PartialEq), keeping single-impl cases lossless.
pub(in crate::taint::ssa_transfer) fn merge_resolved_summaries_fanout(
    mut acc: ResolvedSummary,
    r: ResolvedSummary,
) -> ResolvedSummary {
    // Caps + booleans
    acc.source_caps |= r.source_caps;
    acc.sanitizer_caps &= r.sanitizer_caps;
    acc.sink_caps |= r.sink_caps;
    acc.propagates_taint |= r.propagates_taint;
    acc.receiver_to_sink |= r.receiver_to_sink;
    #[cfg(not(feature = "dynamic"))]
    acc.field_flow.merge(&r.field_flow);

    #[cfg(not(feature = "dynamic"))]
    if acc.forwarded_filter != r.forwarded_filter {
        acc.forwarded_filter = None;
    }

    // param_to_sink: union per-parameter caps
    for (idx, caps) in r.param_to_sink {
        if let Some(slot) = acc.param_to_sink.iter_mut().find(|(i, _)| *i == idx) {
            slot.1 |= caps;
        } else {
            acc.param_to_sink.push((idx, caps));
        }
    }

    // param_to_sink_sites: union per-parameter site lists with PartialEq
    // dedup, so the same callee-internal sink isn't reported twice when
    // multiple impls share an inherited definition.
    for (idx, sites) in r.param_to_sink_sites {
        if let Some(slot) = acc.param_to_sink_sites.iter_mut().find(|(i, _)| *i == idx) {
            for site in sites {
                if !slot.1.iter().any(|s| s == &site) {
                    slot.1.push(site);
                }
            }
        } else {
            acc.param_to_sink_sites.push((idx, sites));
        }
    }

    // propagating_params: union (any propagator wins)
    for p in r.propagating_params {
        if !acc.propagating_params.contains(&p) {
            acc.propagating_params.push(p);
        }
    }
    for p in r.param_container_to_return {
        if !acc.param_container_to_return.contains(&p) {
            acc.param_container_to_return.push(p);
        }
    }
    for pair in r.param_to_container_store {
        if !acc.param_to_container_store.contains(&pair) {
            acc.param_to_container_store.push(pair);
        }
    }

    // source_to_callback: union per-parameter caps (mirrors param_to_sink)
    for (idx, caps) in r.source_to_callback {
        if let Some(slot) = acc.source_to_callback.iter_mut().find(|(i, _)| *i == idx) {
            slot.1 |= caps;
        } else {
            acc.source_to_callback.push((idx, caps));
        }
    }

    // param_to_gate_filters: dedup-union (idx, caps) pairs.  Each
    // implementer may carry its own per-position cap split; the union
    // preserves cap attribution from any implementer reachable via
    // virtual dispatch.
    for (idx, caps) in r.param_to_gate_filters {
        if !acc
            .param_to_gate_filters
            .iter()
            .any(|&(i, c)| i == idx && c == caps)
        {
            acc.param_to_gate_filters.push((idx, caps));
        }
    }

    // param_to_return_strip: intersect per-parameter strip bits, mirroring
    // the `sanitizer_caps` AND rule.  Only bits stripped by EVERY
    // implementer for a given parameter can be considered cleared, since the
    // virtual dispatch could land on an implementer that does not sanitize
    // that parameter.  A param present in only one side is dropped (the
    // other implementer strips nothing for it).
    let mut merged_strip: Vec<(usize, Cap)> = Vec::new();
    for (idx, caps) in &acc.param_to_return_strip {
        if let Some((_, other)) = r.param_to_return_strip.iter().find(|(i, _)| i == idx) {
            let inter = *caps & *other;
            if !inter.is_empty() {
                merged_strip.push((*idx, inter));
            }
        }
    }
    acc.param_to_return_strip = merged_strip;

    // SSA-precision fields: drop on any disagreement.
    if acc.return_type != r.return_type {
        acc.return_type = None;
    }
    if acc.return_abstract != r.return_abstract {
        acc.return_abstract = None;
    }
    if acc.receiver_to_return != r.receiver_to_return {
        acc.receiver_to_return = None;
    }
    if acc.abstract_transfer != r.abstract_transfer {
        acc.abstract_transfer = Vec::new();
    }
    if acc.param_return_paths != r.param_return_paths {
        acc.param_return_paths = Vec::new();
    }
    if acc.points_to != r.points_to {
        acc.points_to = Default::default();
    }

    acc
}
