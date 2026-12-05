use crate::taint::ssa_transfer::branch::validation::clear_cap_alias_aware;
use crate::taint::ssa_transfer::flow::abstract_values::has_source_label_on_node;
use crate::taint::ssa_transfer::*;

/// Same-host guard on a parsed URL: `const u = new URL(x, base); if (u.host
/// === Y) { sink(x) }`.
///
/// On the edge where the hosts are equal, the parsed URL resolves to the host
/// `Y`, so neither `u` nor the string `x` it was parsed from can steer a
/// request or a redirect to another host.  Clears `Cap::OPEN_REDIRECT` and
/// `Cap::SSRF` from both there; every other capability keeps its taint.
///
/// The guard only counts when
/// * the subject's reaching definition is a call to the `URL` constructor
///   (a bare `.host` field comparison proves nothing), and
/// * the compared operand `Y` cannot be attacker data: no tainted variable
///   in it and no source-labelled member path (`req.query.host`).
///
/// The narrowing is skipped when either condition is unproven.
pub(in crate::taint::ssa_transfer) fn apply_url_host_compare_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    exit_state: &SsaTaintState,
    hc: &crate::taint::path_state::UrlHostCompare,
    cond_info: &NodeInfo,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
    transfer: &SsaTaintTransfer,
) {
    const CAPS: Cap = Cap::OPEN_REDIRECT.union(Cap::SSRF);
    let Some(subject_val) = reaching_def_at_block_end(&hc.subject, ssa, block) else {
        return;
    };
    let Some(def_inst) = find_inst_for_value(subject_val, ssa) else {
        return;
    };
    let SsaOp::Call { callee, args, .. } = &def_inst.op else {
        return;
    };
    if !matches!(
        callee.as_str(),
        "URL" | "new URL" | "window.URL" | "globalThis.URL" | "self.URL" | "URL.parse"
    ) {
        return;
    }

    // The other operand must not be attacker-controlled.
    let lang = transfer.lang.as_str();
    for word in hc
        .rhs
        .split(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '.')))
        .filter(|w| !w.is_empty())
    {
        let mut candidate = word;
        loop {
            if matches!(
                crate::labels::classify(lang, candidate, transfer.extra_labels),
                Some(DataLabel::Source(_))
            ) {
                return;
            }
            match candidate.rsplit_once('.') {
                Some((prefix, _)) => candidate = prefix,
                None => break,
            }
        }
        let root = word.split('.').next().unwrap_or(word);
        if let Some(v) = reaching_def_at_block_end(root, ssa, block)
            && exit_state.get(v).is_some_and(|t| !t.caps.is_empty())
        {
            return;
        }
    }

    // Edge on which the comparison held.
    let eq_on_true = hc.is_eq != cond_info.condition_negated;
    let state = if eq_on_true { true_state } else { false_state };

    let mut targets: SmallVec<[SsaValue; 4]> = smallvec::smallvec![subject_val];
    // The string the URL was parsed from is pinned only when it is passed as
    // a bare name: `new URL('./' + basename(x), base)` says nothing about x.
    if let Some(parsed) = bare_name_arg(&cfg[def_inst.cfg_node], callee, args, 0) {
        targets.push(parsed);
    }
    if !host_pinned_uses_are_forwarding(&targets, def_inst.value, ssa, cfg, CAPS) {
        return;
    }
    for val in targets {
        if let Some(name) = ssa
            .value_defs
            .get(val.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
        {
            clear_cap_alias_aware(state, name, CAPS, ssa, transfer.base_aliases);
        }
        if let Some(taint) = state.get(val).cloned() {
            let caps = taint.caps & !CAPS;
            if caps.is_empty() {
                state.remove(val);
            } else {
                state.set(val, VarTaint { caps, ..taint });
            }
        }
    }
}

/// Whether `seed`, or any value computed from it, is an argument or receiver
/// of a call labelled as a sink for `caps`.
fn value_reaches_sink(seed: SsaValue, ssa: &SsaBody, cfg: &Cfg, caps: Cap) -> bool {
    let mut derived: HashSet<SsaValue> = HashSet::new();
    derived.insert(seed);
    let mut changed = true;
    while changed {
        changed = false;
        for b in &ssa.blocks {
            for inst in b.phis.iter().chain(b.body.iter()) {
                if derived.contains(&inst.value)
                    || !inst.uses_iter().iter().any(|v| derived.contains(v))
                {
                    continue;
                }
                if matches!(inst.op, SsaOp::Call { .. })
                    && cfg[inst.cfg_node]
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(caps)))
                {
                    return true;
                }
                derived.insert(inst.value);
                changed = true;
            }
        }
    }
    false
}

/// Whether every later use of the host-checked values only forwards them
/// unchanged to a request or redirect.
///
/// The host check pins the string that was parsed, not strings built from it:
/// `raw + '@evil.com'` after `new URL(raw)` passed the check can name another
/// host.  Because the narrowing clears taint on the checked values, any value
/// derived from them afterwards would inherit the cleared state.  So the
/// narrowing holds only when each use of a checked value (or of another SSA
/// value of the same variable) is one of
/// * the `URL` constructor call that parsed it,
/// * a phi (it only selects an operand),
/// * a property read of the parsed URL itself (`u.href`), or
/// * a call argument spelled as the checked variable's own name (never the
///   receiver) of a call that is a redirect/SSRF sink, or whose result
///   nothing consumes.
///   Concatenation, templates, method calls on the value and helper calls whose
///   result is used keep the taint.
fn host_pinned_uses_are_forwarding(
    targets: &[SsaValue],
    url_value: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    caps: Cap,
) -> bool {
    let mut names: SmallVec<[&str; 4]> = SmallVec::new();
    for t in targets {
        if let Some(n) = ssa
            .value_defs
            .get(t.0 as usize)
            .and_then(|d| d.var_name.as_deref())
            && !names.contains(&n)
        {
            names.push(n);
        }
    }
    let is_checked = |v: SsaValue| {
        targets.contains(&v)
            || ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|d| d.var_name.as_deref())
                .is_some_and(|n| names.contains(&n))
    };
    let result_consumed = |res: SsaValue| {
        ssa.blocks.iter().any(|b| {
            b.phis
                .iter()
                .chain(b.body.iter())
                .any(|i| i.uses_iter().contains(&res))
        })
    };
    for b in &ssa.blocks {
        for inst in b.phis.iter().chain(b.body.iter()) {
            if inst.value == url_value || !inst.uses_iter().iter().any(|v| is_checked(*v)) {
                continue;
            }
            match &inst.op {
                // A phi only selects one of its operands.
                SsaOp::Phi(_) => {}
                // A property of the parsed URL (`u.href`) stays on its host.
                SsaOp::FieldProj { receiver, .. } if *receiver == url_value => {}
                SsaOp::Call {
                    callee,
                    args,
                    receiver,
                    ..
                } => {
                    if *receiver == Some(url_value) {
                        // A method on the parsed URL (`u.searchParams.get(k)`)
                        // yields data read from it; that data must not end up
                        // as a redirect or request target.
                        if value_reaches_sink(inst.value, ssa, cfg, caps) {
                            return false;
                        }
                        continue;
                    }
                    if receiver.is_some_and(&is_checked) {
                        return false;
                    }
                    let info = &cfg[inst.cfg_node];
                    // Each checked value must be passed as a bare name that is
                    // the checked variable itself.  A copy-propagated
                    // `const x = raw + '@evil.com'` shows up as the value of
                    // `raw` but is spelled `x` at the call.
                    for (i, group) in args.iter().enumerate() {
                        if !group.iter().any(|v| is_checked(*v)) {
                            continue;
                        }
                        let is_bare = i < 64
                            && info.call.arg_bare_names & (1u64 << i) != 0
                            && node_describes_call(info, callee);
                        let spelled_checked = info.call.arg_uses.get(i).is_some_and(|u| {
                            u.first().is_some_and(|first| {
                                names.contains(&first.split('.').next().unwrap_or(first))
                            })
                        });
                        if !is_bare || !spelled_checked {
                            return false;
                        }
                    }
                    let is_sink = info
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, DataLabel::Sink(c) if c.intersects(caps)));
                    if !is_sink
                        && (info.kind == crate::cfg::StmtKind::Return
                            || result_consumed(inst.value))
                    {
                        return false;
                    }
                }
                _ => return false,
            }
        }
    }
    true
}

/// Look up the path-confinement positions of a callee by bare name in the
/// intra-file SSA summary map.
///
/// Returns the callee's [`SsaFuncSummary::confines_path_params`] when a
/// same-language summary whose `FuncKey.name` matches `bare_name` records at
/// least one confined parameter.  Intra-file only: confinement helpers
/// (`isSafePath`, `isOptimizedDepFile`) overwhelmingly live in the same
/// module as their caller, so the per-file `ssa_summaries` map carries them.
/// A cross-file extension would index `GlobalSummaries` by `(lang, name)`.
pub(in crate::taint::ssa_transfer) fn summary_confined_positions<'b>(
    transfer: &'b SsaTaintTransfer,
    bare_name: &str,
) -> Option<&'b [usize]> {
    let map = transfer.ssa_summaries?;
    for (key, sum) in map.iter() {
        if key.lang == transfer.lang
            && key.name == bare_name
            && !sum.confines_path_params.is_empty()
        {
            return Some(sum.confines_path_params.as_slice());
        }
    }
    None
}

/// Confined argument positions for an *assert-guard* path-confinement helper.
///
/// Mirrors [`summary_confined_positions`] but reads
/// [`crate::summary::ssa_summary::SsaFuncSummary::asserts_path_confined_params`]:
/// the callee is a `void` guard (`Assert.isTrue(p.startsWith(base))`) whose
/// *normal completion* proves the argument at each returned position is
/// contained under a fixed prefix.  Intra-file only — a path-check helper lives
/// in the same class as the handler it guards.  Motivated by CVE-2021-21234.
pub(in crate::taint::ssa_transfer) fn summary_asserts_confined_positions<'b>(
    transfer: &'b SsaTaintTransfer,
    bare_name: &str,
) -> Option<&'b [usize]> {
    let map = transfer.ssa_summaries?;
    for (key, sum) in map.iter() {
        if key.lang == transfer.lang
            && key.name == bare_name
            && !sum.asserts_path_confined_params.is_empty()
        {
            return Some(sum.asserts_path_confined_params.as_slice());
        }
    }
    None
}

/// True when the root a path-view guard compares against derives from a
/// source: one of the condition's other variables reaches a source, a tainted
/// parameter or a field of one through copies, phis, constructors and path
/// methods.  A call that is none of those (`servlet.getModule(name).getPath()`)
/// is a lookup whose result the caller does not choose, so it ends the walk.
pub(in crate::taint::ssa_transfer) fn path_view_root_from_source(
    class: &PathBranchClass,
    effective_vars: &[String],
    ssa: &SsaBody,
    block: BlockId,
    cfg: &Cfg,
    state: &SsaTaintState,
) -> bool {
    let Some(view) = class.view.as_ref() else {
        return false;
    };
    let mut seen: Vec<SsaValue> = Vec::new();
    effective_vars
        .iter()
        .filter(|name| **name != view.root)
        .filter_map(|name| reaching_def_at_block_end(name, ssa, block))
        .any(|v| value_derives_from_source(v, ssa, cfg, state, &mut seen))
}

/// True when a Rust `p.strip_prefix(root)` test compares against a root the
/// caller may choose: a condition variable other than the receiver `p`
/// carries taint.  Passing such a test proves nothing about `p`.
pub(in crate::taint::ssa_transfer) fn strip_prefix_root_tainted(
    cond_text: &str,
    effective_vars: &[String],
    ssa: &SsaBody,
    block: BlockId,
    state: &SsaTaintState,
) -> bool {
    let receiver = crate::abstract_interp::path_domain::strip_prefix_receiver(cond_text);
    effective_vars
        .iter()
        .filter(|name| Some(name.as_str()) != receiver)
        .filter_map(|name| reaching_def_at_block_end(name, ssa, block))
        .any(|v| state.get(v).is_some_and(|t| !t.caps.is_empty()))
}

fn value_derives_from_source(
    v: SsaValue,
    ssa: &SsaBody,
    cfg: &Cfg,
    state: &SsaTaintState,
    seen: &mut Vec<SsaValue>,
) -> bool {
    if seen.contains(&v) || seen.len() > 64 {
        return false;
    }
    seen.push(v);
    if state.get(v).is_none_or(|t| t.caps.is_empty()) {
        return false;
    }
    let Some(inst) = find_inst_for_value(v, ssa) else {
        return false;
    };
    match &inst.op {
        SsaOp::Source | SsaOp::Param { .. } => true,
        SsaOp::Phi(_) | SsaOp::Assign(_) | SsaOp::FieldProj { .. } => inst
            .uses_iter()
            .into_iter()
            .any(|u| value_derives_from_source(u, ssa, cfg, state, seen)),
        SsaOp::Call { callee, .. } => {
            let info = &cfg[inst.cfg_node];
            if has_source_label_on_node(info) {
                return true;
            }
            let passes_path = info.call.is_constructor
                || matches!(
                    crate::labels::bare_method_name(callee),
                    "get"
                        | "of"
                        | "toPath"
                        | "toFile"
                        | "normalize"
                        | "toAbsolutePath"
                        | "toRealPath"
                        | "getAbsoluteFile"
                        | "getAbsolutePath"
                        | "getCanonicalFile"
                        | "getCanonicalPath"
                        | "resolve"
                        | "getParent"
                        | "toString"
                        | "valueOf"
                        | "trim"
                        | "concat"
                );
            passes_path
                && inst
                    .uses_iter()
                    .into_iter()
                    .any(|u| value_derives_from_source(u, ssa, cfg, state, seen))
        }
        _ => false,
    }
}

/// Apply Rust path-rejection / path-assertion branch narrowing to the
/// true/false branch states produced by `compute_succ_states`.
///
/// Looks up each SSA value in the per-branch `abstract_state` whose
/// `var_name` matches one of the `effective_vars` (the condition's target
/// variables) and updates its [`PathFact`] according to the classified
/// rejection / assertion idiom.
///
/// `negated` reflects the effective negation of `cond_text`: when true,
/// the condition's surface form is `!<cond_text>` (or `not <cond_text>`)
/// and the True/False successor states correspond to the *rejection* /
/// *surviving* arms inverted relative to the unwrapped condition.  The
/// narrowing functions are written against the unwrapped condition; this
/// flag lets the caller route prefix-lock / rejection-axis narrowing to
/// the arm where the unwrapped condition holds.
#[cfg(test)]
pub(in crate::taint::ssa_transfer) fn apply_path_fact_branch_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    cond_text: &str,
    effective_vars: &[String],
    ssa: &SsaBody,
) {
    apply_path_fact_branch_narrowing_with_aliases(
        true_state,
        false_state,
        &classify_path_branch(cond_text),
        effective_vars,
        ssa,
        BlockId(0),
        None,
        false,
    );
}

pub(in crate::taint::ssa_transfer) fn apply_path_fact_branch_narrowing_with_aliases(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    class: &PathBranchClass,
    effective_vars: &[String],
    ssa: &SsaBody,
    block: BlockId,
    base_aliases: Option<&crate::ssa::alias::BaseAliasResult>,
    negated: bool,
) {
    use crate::abstract_interp::PathFact;
    use crate::abstract_interp::path_domain::{PathAssertion, PathRejection};

    // The (state-independent) text classification is precomputed in `class`
    // and memoized per condition node by the caller — see [`classify_path_branch`]
    // / [`BranchCondClass`].
    let rejection_axes = &class.rejection_axes;
    let assertion = &class.assertion;

    if rejection_axes.is_empty()
        && matches!(assertion, PathAssertion::None)
        && class.rejected_separators.is_empty()
    {
        return;
    }

    // Resolve the "safe arm" for the rejection axes.
    //
    // `classify_path_rejection_axes` reports axes that hold on the FALSE
    // branch of `cond_text` AS WRITTEN, with one exception: the
    // `!filepath.IsLocal(...)` Go idiom is matched at the clause level
    // and the classifier consumes the leading `!` itself (the safe arm
    // remains the FALSE branch of the whole condition).
    //
    // For polarity-blind atoms like `!path.contains("..")`, the
    // classifier ignores the leading `!` and still extracts `..`.  In
    // that shape, AST detects the unary `!` and sets
    // `condition_negated = true`, but the rejection axis's *true* safe
    // arm is the TRUE branch of the whole condition.  So when
    // `negated == true` AND no clause is the pre-negated IsLocal idiom,
    // flip the narrow target.
    let rejection_pre_negated = class.rejection_pre_negated;
    let rejection_safe_is_true = negated && !rejection_pre_negated;

    // A path-shape rejection says nothing about SQL, shell, HTML or any
    // other sink class, so it never marks the variable validated.  When
    // the condition rejects both `..` segments and absolute paths, the
    // surviving value is a relative, `..`-free path, which is the same
    // two-axis test `PathFact::is_path_traversal_safe` applies at the
    // sink.  Clear `Cap::FILE_IO` from the taint in that case so the
    // proof survives shapes the abstract state cannot follow (C
    // out-param copies such as `strncpy(buf, path, n)`).  A single axis
    // (`..` only, or `/` only) leaves taint untouched and FILE_IO is
    // decided by the PathFact narrowing below.  Restricted to a single
    // condition variable: with `a.includes("..") || b.startsWith("/")`
    // neither variable is proven safe on both axes.
    //
    // `startswith("..")` rejects the `..` axis only for a lexically
    // normalized value, whose `..` components are all leading; the reaching
    // definition's PathFact says whether that holds.
    let rejects_absolute = rejection_axes
        .iter()
        .any(|a| matches!(a, PathRejection::AbsoluteSlash | PathRejection::IsAbsolute));
    let rejects_dotdot = rejection_axes.contains(&PathRejection::DotDot)
        || (rejection_axes.contains(&PathRejection::LeadingDotDot)
            && effective_vars.len() == 1
            && reaching_def_at_block_end(&effective_vars[0], ssa, block).is_some_and(|v| {
                let safe_state: &SsaTaintState = if rejection_safe_is_true {
                    true_state
                } else {
                    false_state
                };
                safe_state.abstract_state.as_ref().is_some_and(|abs| {
                    abs.get(v).path.normalized == crate::abstract_interp::Tri::Yes
                })
            }));
    if rejects_dotdot && rejects_absolute && effective_vars.len() == 1 {
        let safe_state: &mut SsaTaintState = if rejection_safe_is_true {
            &mut *true_state
        } else {
            &mut *false_state
        };
        clear_cap_alias_aware(
            safe_state,
            &effective_vars[0],
            Cap::FILE_IO,
            ssa,
            base_aliases,
        );
    }

    // Narrow the SSA value of each condition variable that reaches the
    // branch.  A later redefinition (`p = req.query.b` after the check) is
    // a different value and must not inherit the narrowed fact.
    let mut targets: smallvec::SmallVec<[SsaValue; 2]> = smallvec::SmallVec::new();
    for var_name in effective_vars {
        if let Some(v) = reaching_def_at_block_end(var_name, ssa, block) {
            targets.push(v);
        }
    }
    if targets.is_empty() {
        return;
    }

    // Apply rejection: true branch = reject (widen to Top / leave alone),
    // false branch = narrow the axis.  The plan's polarity rule about
    // whether the enclosing block inherits the narrowing when the true
    // branch terminates is enforced by the existing CFG successor graph ,
    // when the true branch returns/panics, only the false state reaches
    // subsequent blocks and the narrowed fact propagates naturally.
    let narrow_false = |fact: &mut PathFact| {
        for axis in rejection_axes.iter() {
            match axis {
                PathRejection::DotDot => {
                    fact.dotdot = crate::abstract_interp::Tri::No;
                }
                PathRejection::AbsoluteSlash | PathRejection::IsAbsolute => {
                    fact.absolute = crate::abstract_interp::Tri::No;
                }
                // Lexical normalisation leaves `..` only at the start of a
                // relative path, so a normalized value that does not start
                // with `..` has none.  Any other value may still hold one
                // in the middle.
                PathRejection::LeadingDotDot => {
                    if fact.normalized == crate::abstract_interp::Tri::Yes {
                        fact.dotdot = crate::abstract_interp::Tri::No;
                    }
                }
                PathRejection::None => {}
            }
        }
    };

    // The confinement of a path-view receiver binds to the chain's root
    // variable alone; the other variables of the condition (the root being
    // compared against) are not narrowed.
    //
    // Confinement under a root proves nothing when the root itself is
    // attacker controlled: `f.toPath().normalize().startsWith(r)` passes for
    // any `f` when the attacker also picks `r`.  The caller sets
    // `view_root_untrusted` when the root derives from a source.
    let view_root_def = class
        .view
        .as_ref()
        .and_then(|view| reaching_def_at_block_end(&view.root, ssa, block));
    let view_clears_dotdot = !class.view_root_untrusted
        && class
            .view
            .as_ref()
            .is_some_and(|v| v.normalizes && v.path_valued);
    let assertion_targets: smallvec::SmallVec<[SsaValue; 2]> = match class.view.as_ref() {
        Some(view) if effective_vars.contains(&view.root) => view_root_def.into_iter().collect(),
        _ => targets.clone(),
    };

    // Apply assertion (positive): the branch where it holds narrows
    // prefix_lock.
    let narrow_assertion = |fact: &mut PathFact| {
        if let PathAssertion::PrefixLock(root) | PathAssertion::PrefixLockUnless(root) = assertion {
            let mut updated = fact.clone().with_prefix_lock(root);
            // A lexically normalized path holds `..` only as leading
            // components, and a path that starts with a root that is not
            // itself `..` has none.
            if updated.normalized == crate::abstract_interp::Tri::Yes && !root.starts_with("..") {
                updated.dotdot = crate::abstract_interp::Tri::No;
            }
            // `f.toPath().normalize().startsWith(root)`: the guard tested the
            // normalized view of this variable, whose `..` components are
            // all leading, so passing it proves the location stays under the
            // root.  Only a `Path` view qualifies (component-wise compare).
            if view_clears_dotdot && !root.starts_with("..") {
                updated.dotdot = crate::abstract_interp::Tri::No;
            }
            *fact = updated;
        }
    };

    // Apply rejection axes to the safe arm.  The rejection classifier
    // (`has_negated_filepath_is_local` + `classify_path_rejection_atom`)
    // reports axes that hold on the FALSE branch of `cond_text` AS
    // WRITTEN, with one exception: the `!filepath.IsLocal(...)` Go idiom
    // is matched at the clause level and the classifier consumes the
    // leading `!` itself (safe arm remains the FALSE branch).
    //
    // For polarity-blind atoms like `!path.contains("..")` the classifier
    // ignores the leading `!` but AST-level negation flips the safe arm
    // to TRUE.  Use the same `rejection_safe_is_true` resolution as the
    // FILE_IO clear above so soundness is consistent.
    let rejection_state: &mut SsaTaintState = if rejection_safe_is_true {
        &mut *true_state
    } else {
        &mut *false_state
    };
    // A rejected separator is recorded as a character the string lacks; a
    // value that holds neither `/` nor `\` has no root on any platform.
    let rejected_separators = class.rejected_separators;
    for v in &targets {
        if let Some(ref mut abs) = rejection_state.abstract_state {
            let mut av = abs.get(*v);
            narrow_false(&mut av.path);
            if !rejected_separators.is_empty() {
                av.string.absent = av.string.absent.union(rejected_separators);
                if av.string.absent.contains('/') && av.string.absent.contains('\\') {
                    av.path.absolute = crate::abstract_interp::Tri::No;
                }
            }
            if !av.is_top() {
                Arc::make_mut(abs).set(*v, av);
            }
        }
    }

    // Apply prefix-lock assertion to the cond-holds branch.  Unlike the
    // rejection classifier, `classify_path_assertion` is naive about
    // leading negation — it just searches cond_text for a
    // `starts_with`-like substring.  When `condition_negated` is true
    // (e.g. `if !target.startsWith(ROOT) { return; }`) the assertion
    // actually holds on the *false* CFG edge, where the sink is reached.
    // Flip the destination state in that case so the lock attaches to
    // the surviving block.
    // `PrefixLockUnless` (`strpos($p, $root) !== 0`) holds on the opposite
    // edge.
    let holds_on_true = !negated ^ matches!(assertion, PathAssertion::PrefixLockUnless(_));
    let assertion_state = if holds_on_true {
        &mut *true_state
    } else {
        &mut *false_state
    };
    for v in &assertion_targets {
        if let Some(ref mut abs) = assertion_state.abstract_state {
            let mut av = abs.get(*v);
            narrow_assertion(&mut av.path);
            if !av.is_top() {
                Arc::make_mut(abs).set(*v, av);
            }
        }
    }
}
