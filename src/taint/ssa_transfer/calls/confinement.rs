use crate::taint::ssa_transfer::branch::path_safety::{
    summary_asserts_confined_positions, summary_confined_positions,
};
use crate::taint::ssa_transfer::branch::validation::{
    clear_cap_alias_aware, resolve_var_to_ssa_value,
};
use crate::taint::ssa_transfer::*;

/// Which of the three per-call *path-confinement* post-conditions can possibly
/// fire for the body under analysis.
///
/// Each of [`apply_call_post_confinement`] (assert-guard, CVE-2021-21234),
/// [`apply_path_validator_confinement`] (`?`-rejection guard, CVE-2026-53956),
/// and [`apply_call_return_confinement`] (`strncmp`-return confiner,
/// CVE-2020-5221) is a *no-op* unless the file's SSA summary map contains a
/// summary that records the corresponding flag: only a callee whose summary was
/// proved a confiner can strip `Cap::FILE_IO`.  But each pass was invoked
/// unconditionally on **every** `Call` instruction in both the dataflow
/// (`transfer_block`) and event (`collect_block_events`) replays, ~5 passes per
/// body — and `apply_path_validator_confinement` in particular runs the
/// `is_path_safety_validator_name` grammar (a `to_snake_lower` allocation plus
/// ~20 substring `contains` scans) on the callee name of every call before it
/// even consults the summary map.  On a body whose file has no path-confiner
/// summary (the overwhelming majority — the whole of Go/most code) that is pure
/// wasted string work; profiling mm/channels/app attributed ≈1000
/// `StrSearcher::new` / `is_contained_in` samples to it alone.
///
/// This gate hoists the loop-invariant "does any summary confine?" existence
/// check out of the per-call loops: it is computed **once per body analysis**
/// by [`compute_confinement_gates`] (a single cheap scan of `ssa_summaries`,
/// no string work) and each pass is skipped entirely when its flag is `false`.
/// Bit-identical: when a flag is `false` the pass could only ever have found
/// nothing (its summary scan returns `None`), so skipping it is output-identical;
/// when `true` the pass runs exactly as before and the per-call name filter
/// still selects which calls actually confine.
#[derive(Clone, Copy, Default)]
pub(in crate::taint) struct ConfinementGates {
    /// A summary records non-empty `asserts_path_confined_params`.
    pub(in crate::taint::ssa_transfer) assert: bool,
    /// A summary records non-empty `result_reject_guard_params`.
    pub(in crate::taint::ssa_transfer) path_validator: bool,
    /// A summary records `confines_path_return`.
    pub(in crate::taint::ssa_transfer) return_confiner: bool,
}

/// Scan `transfer.ssa_summaries` once for path-confiner summaries, producing the
/// per-body [`ConfinementGates`].  O(number of file summaries) cheap flag reads
/// (no string classification — the per-call name grammar stays inside the
/// individual passes and only runs when the gate is open).  All-`false` when
/// `ssa_summaries` is `None`.
pub(in crate::taint) fn compute_confinement_gates(transfer: &SsaTaintTransfer) -> ConfinementGates {
    // Escape hatch: `NYX_DISABLE_CONFINEMENT_GATE=1` forces all three gates open,
    // restoring the pre-hoist behaviour where every per-call confinement pass
    // ran unconditionally.  Used to A/B the gated vs ungated path from a single
    // binary (criterion baseline, differential-correctness check) and as a
    // safety toggle.  Bit-identical to the gated path — an open gate only makes
    // a pass run a scan that finds nothing when no confiner exists.
    if confinement_gate_disabled() {
        return ConfinementGates {
            assert: true,
            path_validator: true,
            return_confiner: true,
        };
    }
    let Some(map) = transfer.ssa_summaries else {
        return ConfinementGates::default();
    };
    if let Some((addr, lang, gates)) = CONFINEMENT_GATES_TLS.get()
        && addr == std::ptr::from_ref(map) as usize
        && lang == transfer.lang
    {
        return gates;
    }
    scan_confinement_gates(map, transfer.lang)
}

/// The scan behind [`compute_confinement_gates`]: one pass over the summary map.
fn scan_confinement_gates(
    map: &HashMap<FuncKey, crate::summary::ssa_summary::SsaFuncSummary>,
    lang: Lang,
) -> ConfinementGates {
    let mut g = ConfinementGates::default();
    for (key, sum) in map.iter() {
        if key.lang != lang {
            continue;
        }
        g.assert |= !sum.asserts_path_confined_params.is_empty();
        g.path_validator |= !sum.result_reject_guard_params.is_empty();
        g.return_confiner |= sum.confines_path_return;
        if g.assert && g.path_validator && g.return_confiner {
            break;
        }
    }
    g
}

thread_local! {
    /// Gates of the summary map held fixed by the innermost
    /// [`ConfinementGatesScope`]: `(address of the map, language, gates)`.
    pub(in crate::taint::ssa_transfer) static CONFINEMENT_GATES_TLS: Cell<Option<(usize, Lang, ConfinementGates)>> =
        const { Cell::new(None) };
}

/// Computes the [`ConfinementGates`] of a summary map once and hands them to
/// every taint run on this thread until the guard drops.
///
/// Without it each run scans the whole map, and a file with F functions makes
/// O(F) runs per extraction (one baseline probe plus one per parameter) over F
/// extractions, so the scans alone grow with F squared. The scope trades the
/// scans for one.
///
/// The map is matched by address, so for as long as the guard lives the map
/// must not change in any field the gates read (`confines_path_return`,
/// `asserts_path_confined_params`, `result_reject_guard_params`) and no key may
/// be added whose summary sets one of them. Most entry points open a scope
/// while holding the map as a shared reference, which rules out any change;
/// the child-sink augment pass grows only sink lists on existing entries.
pub(crate) struct ConfinementGatesScope {
    prev: Option<(usize, Lang, ConfinementGates)>,
}

impl ConfinementGatesScope {
    pub(crate) fn enter(
        summaries: Option<&HashMap<FuncKey, crate::summary::ssa_summary::SsaFuncSummary>>,
        lang: Lang,
    ) -> Self {
        let prev = CONFINEMENT_GATES_TLS.get();
        if let Some(map) = summaries {
            let addr = std::ptr::from_ref(map) as usize;
            // An enclosing scope for the same map already holds the answer.
            if !prev.is_some_and(|(a, l, _)| a == addr && l == lang) {
                CONFINEMENT_GATES_TLS.set(Some((addr, lang, scan_confinement_gates(map, lang))));
            }
        }
        ConfinementGatesScope { prev }
    }
}

impl Drop for ConfinementGatesScope {
    fn drop(&mut self) {
        CONFINEMENT_GATES_TLS.set(self.prev);
    }
}

/// Whether `NYX_DISABLE_CONFINEMENT_GATE=1` is set (forces all confinement
/// gates open — the pre-hoist unconditional behaviour).  Cached so the env read
/// is paid once per process.
fn confinement_gate_disabled() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DISABLED.get_or_init(|| {
        std::env::var("NYX_DISABLE_CONFINEMENT_GATE")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false)
    })
}

/// Apply an assert-guard path confinement as a call post-condition.
///
/// When `inst` is a call to a helper whose SSA summary records
/// `asserts_path_confined_params` (a `void` guard that
/// `Assert.isTrue(p.startsWith(base))`-style throws unless its path arg is
/// contained under a fixed prefix — CVE-2021-21234), strip [`Cap::FILE_IO`]
/// from the SSA values passed at each confined argument position.
/// **Unconditional**: any normal completion of the callee proves the assertion
/// held, so no caller branch is needed (unlike
/// [`apply_summary_confinement_narrowing`], which gates a return-value confiner
/// on the surviving branch).  A no-op when `transfer.ssa_summaries` is `None`
/// or the callee is not a recognised assert-guard.
pub(in crate::taint::ssa_transfer) fn apply_call_post_confinement(
    inst: &SsaInst,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    let SsaOp::Call {
        callee,
        callee_text,
        args,
        ..
    } = &inst.op
    else {
        return;
    };
    let bare = crate::labels::bare_method_name(callee_text.as_deref().unwrap_or(callee.as_str()));
    let Some(positions) = summary_asserts_confined_positions(transfer, bare) else {
        return;
    };
    // Copy the positions out so the immutable borrow of `transfer` is released
    // before `clear_cap_alias_aware` takes `&mut state` (which also reads
    // `transfer.base_aliases`).
    let positions: SmallVec<[usize; 2]> = positions.iter().copied().collect();
    for pos in positions {
        let Some(group) = args.get(pos) else {
            continue;
        };
        for &v in group {
            if let Some(name) = ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|vd| vd.var_name.as_deref())
            {
                clear_cap_alias_aware(state, name, Cap::FILE_IO, ssa, transfer.base_aliases);
            }
        }
    }
}

/// Confined argument positions for a *path-safety-validator* rejection guard.
///
/// Reads [`crate::summary::ssa_summary::SsaFuncSummary::result_reject_guard_params`]
/// — the params the callee rejects via a `Result` `Err` — but **only** for a
/// callee whose bare name matches the path-safety-validator grammar
/// (`ensure_safe_path_component`, `validate_safe_path`, …).  The structural
/// summary gate proves the callee is a rejection guard; the call-site name gate
/// proves it is a *path* rejection guard: the path-traversal sentinels the
/// guard rejects (`".."`, `'/'`) are collapsed out of the SSA body by
/// boolean-expression lowering, so the callee name is the only surviving
/// path-specificity signal (see `detect_result_reject_guard_params`).  Intra-
/// file only — a path-component validator lives in the same module as the
/// cache-key builder it guards.  Motivated by CVE-2026-53956 (rattler).
fn summary_path_validator_confined_positions<'b>(
    transfer: &'b SsaTaintTransfer,
    bare_name: &str,
) -> Option<&'b [usize]> {
    if !summary_extract::is_path_safety_validator_name(bare_name) {
        return None;
    }
    let map = transfer.ssa_summaries?;
    for (key, sum) in map.iter() {
        if key.lang == transfer.lang
            && key.name == bare_name
            && !sum.result_reject_guard_params.is_empty()
        {
            return Some(sum.result_reject_guard_params.as_slice());
        }
    }
    None
}

/// Apply a path-safety-validator rejection confinement as a call post-condition.
///
/// When `inst` calls a path-safety-named validator whose SSA summary records
/// `result_reject_guard_params`, strip [`Cap::FILE_IO`] from the SSA values
/// passed at each rejected position — a normal completion of
/// `ensure_safe_path_component(&segment)?` proves `segment` is a single safe
/// path component that cannot escape its parent directory.  The mirror of
/// [`apply_call_post_confinement`] for the `Result`-guard (`?`-propagated)
/// shape, which is *not* a branch condition and so bypasses the
/// `classify_condition` `ValidationCall` narrowing.  Runs in both the dataflow
/// (`transfer_block`) and event-emission (`collect_block_events`) replays.
/// Motivated by CVE-2026-53956 (rattler package-cache path traversal).
pub(in crate::taint::ssa_transfer) fn apply_path_validator_confinement(
    inst: &SsaInst,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    let SsaOp::Call {
        callee,
        callee_text,
        args,
        ..
    } = &inst.op
    else {
        return;
    };
    let bare = crate::labels::bare_method_name(callee_text.as_deref().unwrap_or(callee.as_str()));
    let Some(positions) = summary_path_validator_confined_positions(transfer, bare) else {
        return;
    };
    let positions: SmallVec<[usize; 2]> = positions.iter().copied().collect();
    for pos in positions {
        let Some(group) = args.get(pos) else {
            continue;
        };
        for &v in group {
            if let Some(name) = ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|vd| vd.var_name.as_deref())
            {
                clear_cap_alias_aware(state, name, Cap::FILE_IO, ssa, transfer.base_aliases);
            }
        }
    }
}

/// Whether the callee (by bare name) is a recognised *return-value path-prefix
/// confiner* whose return value clears [`Cap::FILE_IO`].
///
/// Mirrors [`summary_confines_open_redirect`]: looks the callee up in the
/// intra-file SSA summary map by same-language `FuncKey.name` and returns its
/// [`SsaFuncSummary::confines_path_return`] flag.  Intra-file only — a
/// path-composition helper (`compose_path`) lives in the same module as the
/// handler that consumes its result.  Motivated by CVE-2020-5221 (uftpd).
fn summary_confines_path_return(transfer: &SsaTaintTransfer, bare_name: &str) -> bool {
    let Some(map) = transfer.ssa_summaries else {
        return false;
    };
    map.iter().any(|(key, sum)| {
        key.lang == transfer.lang && key.name == bare_name && sum.confines_path_return
    })
}

/// Apply a return-value path confinement as a call post-condition.
///
/// When `inst` is a call to a helper whose SSA summary records
/// `confines_path_return` (its every non-null return is `strncmp`-confined
/// under a fixed directory prefix — CVE-2020-5221), strip [`Cap::FILE_IO`]
/// from the call *result*.  This is the interprocedural analogue of the
/// intra-function `PathPrefixConfined` narrowing: the confinement proven inside
/// the callee (on a `static` buffer disconnected from the tainted-parameter SSA
/// chain) is carried across the return that otherwise defeats it.  A no-op when
/// `transfer.ssa_summaries` is `None` or the callee is not a recognised
/// return-value confiner.  Runs in both the dataflow (`transfer_block`) and the
/// event-emission (`collect_block_events`) replays so it affects both the
/// computed exit state and the emitted sink findings.
pub(in crate::taint::ssa_transfer) fn apply_call_return_confinement(
    inst: &SsaInst,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    let SsaOp::Call {
        callee,
        callee_text,
        ..
    } = &inst.op
    else {
        return;
    };
    let bare = crate::labels::bare_method_name(callee_text.as_deref().unwrap_or(callee.as_str()));
    if !summary_confines_path_return(transfer, bare) {
        return;
    }
    if let Some(taint) = state.get(inst.value).cloned() {
        let new_caps = taint.caps & !Cap::FILE_IO;
        if new_caps.is_empty() {
            state.remove(inst.value);
        } else {
            state.set(
                inst.value,
                VarTaint {
                    caps: new_caps,
                    origins: taint.origins,
                    uses_summary: taint.uses_summary,
                },
            );
        }
    }
}

/// Whether a callee (by bare name) is a recognised relative-URL confiner
/// whose return value clears [`Cap::OPEN_REDIRECT`].
///
/// Mirrors [`summary_confined_positions`]: looks the callee up in the
/// intra-file SSA summary map by same-language `FuncKey.name` and returns
/// its [`SsaFuncSummary::sanitizes_open_redirect_return`] flag.  Intra-file
/// only — relative-URL confiners (`normalize_relative_url`) live in the same
/// module as the redirect handler.  Motivated by CVE-2026-42259.
pub(in crate::taint::ssa_transfer) fn summary_confines_open_redirect(
    transfer: &SsaTaintTransfer,
    bare_name: &str,
) -> bool {
    let Some(map) = transfer.ssa_summaries else {
        return false;
    };
    map.iter().any(|(key, sum)| {
        key.lang == transfer.lang && key.name == bare_name && sum.sanitizes_open_redirect_return
    })
}

/// Whether an OPEN_REDIRECT sink's argument expression is wrapped by an
/// open-redirect confiner whose call the SSA collapsed away.
///
/// `sink(confiner(source))` in one nested expression (Flask-AppBuilder
/// CVE-2022-24776 `redirect(get_safe_redirect(next_url))`) lowers to
/// `redirect(next_url)` — the SSA drops the unlabeled wrapper `get_safe_redirect`
/// (it carries no source/sink/sanitizer label, so `find_classifiable_inner_call`
/// never preserves it), and the tainted `next_url` flows straight into the sink
/// as a direct arg.  The confiner-return strip in the Call handler therefore has
/// nothing to latch onto.  The wrapper name does survive in the sink node's
/// [`CallMeta::arg_uses`] though, so recover it here: if any argument-expression
/// identifier resolves to a summary that [`SsaFuncSummary::
/// sanitizes_open_redirect_return`], the URL was validated inside that wrapper
/// before reaching the redirect — same-origin, so OPEN_REDIRECT does not apply.
/// Intra-file (mirrors [`summary_confines_open_redirect`]); a no-op when
/// `ssa_summaries` is `None` or no arg identifier names a confiner.
pub(in crate::taint::ssa_transfer) fn sink_arg_wrapped_by_open_redirect_confiner(
    info: &crate::cfg::NodeInfo,
    transfer: &SsaTaintTransfer,
) -> bool {
    info.call
        .arg_uses
        .iter()
        .flatten()
        .chain(info.call.outer_callee.as_ref())
        .any(|ident| {
            summary_confines_open_redirect(transfer, crate::labels::bare_method_name(ident))
        })
}

/// Source-level identifiers whose value flows through an open-redirect confiner
/// wrapper somewhere in this body's call arguments.
///
/// The nested `redirect(get_safe_redirect(next_url))` (CVE-2022-24776) lowers to
/// two `redirect(next_url)` SSA calls — the standalone call node and the
/// `return`-expression duplicate.  Only the standalone node carries the wrapper
/// in [`CallMeta::arg_uses`]; the return node's `arg_uses` is empty, so the
/// per-node [`sink_arg_wrapped_by_open_redirect_confiner`] check misses it.  This
/// harvests every argument identifier that co-occurs with a confiner across the
/// whole body (here `next_url`), so both redirect sinks — matched by their SSA
/// argument's `var_name` — can be recognised as confined.  Empty (fast) for the
/// common case where no call argument names a confiner.
pub(in crate::taint::ssa_transfer) fn open_redirect_confined_arg_names(
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> HashSet<String> {
    let mut out = HashSet::new();
    let mut seen_nodes = HashSet::new();
    for block in &ssa.blocks {
        for inst in &block.body {
            if !seen_nodes.insert(inst.cfg_node) {
                continue;
            }
            for group in &cfg[inst.cfg_node].call.arg_uses {
                let has_confiner = group.iter().any(|id| {
                    summary_confines_open_redirect(transfer, crate::labels::bare_method_name(id))
                });
                if has_confiner {
                    for id in group {
                        if !summary_confines_open_redirect(
                            transfer,
                            crate::labels::bare_method_name(id),
                        ) {
                            out.insert(id.clone());
                        }
                    }
                }
            }
        }
    }
    out
}

/// Extract the bare callee name of an inline call condition.
///
/// Strips leading `!` / `(` / whitespace and a Python `not ` keyword, then
/// returns the identifier token before the first `(` (last segment after a
/// `.`/`::` receiver path).  Returns `None` when the condition is not a call
/// (no `(`) or no identifier precedes it.  Mirrors the callee-token peel in
/// [`crate::taint::path_state::classify_condition`].
fn parse_inline_call_callee(text: &str) -> Option<String> {
    if !text.contains('(') {
        return None;
    }
    let trimmed = text.trim_start_matches(['(', '!', ' ', '\t']);
    let trimmed = trimmed.strip_prefix("not ").unwrap_or(trimmed).trim();
    let callee_part = trimmed.split('(').next().unwrap_or("");
    let bare = callee_part
        .rsplit(['.', ':'])
        .next()
        .unwrap_or(callee_part)
        .trim();
    if bare.is_empty()
        || !bare
            .chars()
            .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
    {
        return None;
    }
    Some(bare.to_string())
}

/// Behaviour-based path-confinement branch narrowing.
///
/// Recognises a downstream truthiness gate on a helper whose
/// [`SsaFuncSummary::confines_path_params`] records that its boolean return
/// value confines an argument to a fixed path prefix, and strips
/// `Cap::FILE_IO` from that argument on the surviving (confined) branch.
///
/// Two condition shapes are handled:
///
/// ```text
/// // inline (Vite CVE-2026-39365)
/// if (!isOptimizedDepFile(sourcemapPath)) return next();
/// fsp.readFile(sourcemapPath);   // confined: FILE_IO stripped on this edge
///
/// // two-statement
/// const ok = isOptimizedDepFile(p);
/// if (!ok) return;
/// fsp.readFile(p);
/// ```
///
/// The predicate is `BooleanTrueIsValid` — a `true` result proves
/// confinement — so the validated edge is where the helper returned `true`:
/// the FALSE edge under a leading `!` (captured by `condition_negated`), the
/// TRUE edge otherwise.  Cap-aware (clears only `Cap::FILE_IO`, mirroring the
/// inline `RelativeUrlValidated`/`ShellMetaValidated` handlers), so a
/// confined value that *also* flows to a SQL/command sink still fires.
///
/// Strict-additive: a no-op when the condition is not a call to a
/// confinement helper, no summary records confinement, or no argument
/// var_name is recoverable.
pub(in crate::taint::ssa_transfer) fn apply_summary_confinement_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    cond_text: &str,
    condition_vars: &[String],
    condition_negated: bool,
    ssa: &SsaBody,
    block: BlockId,
    transfer: &SsaTaintTransfer,
) {
    if condition_vars.is_empty() {
        return;
    }

    let mut confined_names: SmallVec<[String; 2]> = SmallVec::new();

    // Two-statement shape: `const ok = helper(p); if (!ok)`.  The single
    // condition var resolves to the helper's Call result; the confined arg
    // var_names are read off the recorded confined positions.
    if condition_vars.len() == 1
        && let Some(rv) = resolve_var_to_ssa_value(condition_vars[0].as_str(), ssa, block)
        && let Some(def) = ssa
            .blocks
            .iter()
            .flat_map(|b| b.body.iter())
            .find(|i| i.value == rv)
        && let SsaOp::Call { callee, args, .. } = &def.op
    {
        let bare = crate::labels::bare_method_name(callee);
        if let Some(positions) = summary_confined_positions(transfer, bare) {
            for &pos in positions {
                if let Some(group) = args.get(pos) {
                    for &v in group {
                        if let Some(name) = ssa
                            .value_defs
                            .get(v.0 as usize)
                            .and_then(|vd| vd.var_name.as_deref())
                            && !confined_names.iter().any(|s: &String| s == name)
                        {
                            confined_names.push(name.to_string());
                        }
                    }
                }
            }
        }
    }

    // Inline shape: `if (!helper(p))`.  The callee is parsed from the
    // condition text; the confined args are the condition's own variable
    // uses (the call arguments).  Clearing FILE_IO on the condition vars is
    // sound because the gate only confines a path arg, and the value is the
    // one the helper inspected.  Compound conditions (`&&` / `||`) are
    // skipped: the parsed callee is only the first call, so clearing every
    // condition var could over-suppress a sibling clause's taint.
    if confined_names.is_empty()
        && !cond_text.contains("&&")
        && !cond_text.contains("||")
        && let Some(bare) = parse_inline_call_callee(cond_text)
        && summary_confined_positions(transfer, &bare).is_some()
    {
        for name in condition_vars {
            if !confined_names.iter().any(|s: &String| s == name) {
                confined_names.push(name.clone());
            }
        }
    }

    if confined_names.is_empty() {
        return;
    }

    // BooleanTrueIsValid polarity: the confined branch is where the helper
    // returned `true`.  `condition_negated` captures a leading `!`, so a
    // `!helper(x)` condition puts the confined edge on the FALSE branch.
    let confined_state = if condition_negated {
        false_state
    } else {
        true_state
    };
    for name in &confined_names {
        clear_cap_alias_aware(
            confined_state,
            name,
            Cap::FILE_IO,
            ssa,
            transfer.base_aliases,
        );
    }
}

/// JS/TS Array-method validator-callback narrowing.
///
/// `arr.filter(isSafeIdentifier)`, `arr.find(isValidId)`, and the
/// `findLast` variant are gating array methods whose return value is
/// composed of elements that passed the callback.  When the callback
/// argument resolves to a name `classify_input_validator_callee` tags
/// as `BooleanTrueIsValid` (`isValid…`, `isSafe…`, `hasValid…` and
/// snake-case variants), every element of the result satisfies the
/// validator, so the call's downstream sinks see the same flow as
/// validated taint.
///
/// The companion `if (isValidX(x)) use(x)` narrowing already exists in
/// [`apply_input_validator_branch_narrowing`]; this is the same idea
/// lifted to the call site for filter/find chains so taint stops at
/// the gate rather than leaking through subsequent
/// `Array[index]`/template/sink reads.
///
/// Strict-additive: if the callback's name does not match the
/// validator pattern (anonymous arrow, opaque identifier, etc.), the
/// helper is a no-op and the existing default propagation runs
/// unchanged.
///
/// Motivated by CVE-2026-42353 (i18next-http-middleware path
/// traversal): the patched fix is `languages.filter(utils.isSafeIdentifier)`
/// before forwarding `languages` into the backend connector, and the
/// dual deferred TS-side gap CVE-2026-25544 (Payload sqli).
pub(in crate::taint::ssa_transfer) fn try_array_method_validator_callback_narrowing(
    inst: &SsaInst,
    info: &NodeInfo,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    return_bits: &mut Cap,
    return_origins: &mut SmallVec<[TaintOrigin; 2]>,
    state: &mut SsaTaintState,
    transfer: &SsaTaintTransfer,
    ssa: &SsaBody,
) -> bool {
    if !matches!(transfer.lang, Lang::JavaScript | Lang::TypeScript) {
        return false;
    }
    // Method-call shape: callee text contains a `.` and the trailing
    // segment is one of the gating array methods.  `findIndex` /
    // `every` / `some` return scalar shapes (index, boolean) rather
    // than a filtered collection so they are excluded — element-level
    // validation does not apply to a numeric/boolean result.
    let dot = match callee.rfind('.') {
        Some(p) => p,
        None => return false,
    };
    let method = &callee[dot + 1..];
    if !matches!(method, "filter" | "find" | "findLast") {
        return false;
    }
    // The first positional argument's callable name.  Two channels:
    //   1. `info.arg_callees` — populated by `extract_arg_callees`
    //      (`call_ident_of` walks call shapes inside the arg).  Catches
    //      `arr.filter(cb())` and dotted-callback shapes where the
    //      tree-sitter node kind reaches `Kind::CallFn` or
    //      `Kind::CallMethod`.
    //   2. SSA `value_defs[v].var_name` for the arg's first SSA value
    //      — covers the bare-identifier shape (`arr.filter(cb)`)
    //      where the AST node is a plain identifier and
    //      `extract_arg_callees` pushes `None` because there is no
    //      call to recurse into.  This is the shape every patched
    //      CVE fix uses, so it is the dominant source of validator
    //      callbacks in real code.
    let arg0 = match args.first() {
        Some(a) => a,
        None => return false,
    };
    let cb_from_arg_callees = info.arg_callees.first().and_then(|s| s.as_deref());
    let cb_from_ssa = arg0.iter().find_map(|&v| {
        ssa.value_defs
            .get(v.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
    });
    let cb_name = match cb_from_arg_callees.or(cb_from_ssa) {
        Some(n) => n,
        None => return false,
    };
    if crate::ssa::type_facts::classify_input_validator_callee(cb_name)
        != Some(InputValidatorPolarity::BooleanTrueIsValid)
    {
        return false;
    }

    // Strip every cap from the return value: the returned array (or
    // single found element) is composed exclusively of elements the
    // recognised validator approved.  `Cap::all()` is the conservative
    // ceiling because the validator's body is opaque to this layer; a
    // future extension could narrow caps by inspecting the body's
    // rejection patterns.
    *return_bits = Cap::empty();
    return_origins.clear();

    // Mark the result's var_name as validated, mirroring the
    // [`apply_input_validator_branch_narrowing`] insertion.  Useful
    // for direct same-name reads of the rebound array (`arr =
    // arr.filter(p)` then `arr.length`) but does not propagate
    // through Assigns to differently-named bindings (`const lng =
    // arr[0]`); the `return_bits` strip above is what gates those
    // downstream flows.
    if let Some(name) = ssa
        .value_defs
        .get(inst.value.0 as usize)
        .and_then(|vd| vd.var_name.as_deref())
    {
        if let Some(sym) = transfer.interner.get(name) {
            state.validated_must.insert(sym);
            state.validated_may.insert(sym);
        }
    }
    true
}
