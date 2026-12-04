use crate::taint::ssa_transfer::*;

/// Branch on the presence result of a map lookup (`_, ok := allowed[cmd];
/// if !ok { return }`): on the edge where `ok` holds, the key is in the map,
/// which is the same allowlist fact the inline `if !allowed[cmd]` gives.
/// The value binding of `v, ok := allowed[cmd]` is validated too, since it
/// was read out of that map.
///
/// The `ok` definition is the one reaching the branch (the pre-lowered
/// `BoolTest` operand when present), and it must be a CFG node stamped with
/// [`crate::cfg::MembershipLookup`].  A map that carries taint itself
/// (`q := r.URL.Query(); _, ok := q[k]`) is a presence check on request
/// data, not an allowlist, and narrows nothing.
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn apply_membership_result_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    exit_state: &SsaTaintState,
    cond_info: &NodeInfo,
    condition: Option<&constraint::ConditionExpr>,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
    interner: &SymbolInterner,
) {
    let [result_name] = cond_info.condition_vars.as_slice() else {
        return;
    };
    let result_val = match condition {
        Some(constraint::ConditionExpr::BoolTest { var, .. }) => Some(*var),
        _ => reaching_def_at_block_end(result_name, ssa, block),
    };
    let Some(def) = result_val.and_then(|v| ssa.value_defs.get(v.0 as usize)) else {
        return;
    };
    if def.var_name.as_deref() != Some(result_name.as_str()) {
        return;
    }
    let Some(lookup) = cfg
        .node_weight(def.cfg_node)
        .and_then(|n| n.membership_lookup.as_ref())
    else {
        return;
    };
    if lookup.result_var != *result_name {
        return;
    }
    if reaching_def_at_block_end(&lookup.base, ssa, block)
        .is_some_and(|b| exit_state.get(b).is_some())
    {
        return;
    }
    // A map that took request-controlled keys holds whatever the request
    // asked for, so being in it proves nothing.  The map value stays clean
    // when keys are stored (the store reads no operand), so look at the
    // stores themselves.
    if lookup.filled_elsewhere
        || map_has_tainted_key_store(lookup, def.cfg_node, exit_state, ssa, cfg)
    {
        return;
    }
    let present = if cond_info.condition_negated {
        false_state
    } else {
        true_state
    };
    for name in std::iter::once(&lookup.key).chain(lookup.value_var.as_ref()) {
        if let Some(sym) = interner.get(name) {
            present.validated_must.insert(sym);
            present.validated_may.insert(sym);
        }
    }
}

/// Branch on a boolean bound to a Rust per-character allow-list
/// (`let ok = name.chars().all(|c| ...); if !ok { return }`): on the edge
/// where `ok` holds, clear the caps the admitted set makes safe from the
/// value that was tested.
///
/// The `ok` definition must be the one reaching the branch and must be a
/// CFG node stamped with [`crate::cfg::CharsetBinding`].  The tested value
/// is found among the operands of that statement's own instructions, and it
/// must still be the value `name` holds at the branch, so a reassignment
/// between the check and the branch keeps its taint.
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn apply_charset_binding_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    cond_info: &NodeInfo,
    condition: Option<&constraint::ConditionExpr>,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
    base_aliases: Option<&crate::ssa::alias::BaseAliasResult>,
) {
    let [result_name] = cond_info.condition_vars.as_slice() else {
        return;
    };
    // The condition must be the flag itself (`ok`, `!ok`, `!!ok`); its own
    // text says which edge the flag holds on.
    let Some(flag_negated) = cond_info
        .condition_text
        .as_deref()
        .and_then(|t| crate::taint::charset_allowlist::bool_var_test_negated(t, result_name))
    else {
        return;
    };
    let result_val = match condition {
        Some(constraint::ConditionExpr::BoolTest { var, .. }) => Some(*var),
        _ => reaching_def_at_block_end(result_name, ssa, block)
            .filter(|v| no_dropped_redefinition(result_name, *v, cond_info.ast.span.0, ssa, cfg)),
    };
    let Some(def) = result_val.and_then(|v| ssa.value_defs.get(v.0 as usize)) else {
        return;
    };
    if def.var_name.as_deref() != Some(result_name.as_str()) {
        return;
    }
    let Some(binding) = cfg
        .node_weight(def.cfg_node)
        .and_then(|n| n.charset_binding.as_deref())
    else {
        return;
    };
    if binding.result_var != *result_name {
        return;
    }
    let Some(subject) = reaching_def_at_block_end(&binding.subject, ssa, block) else {
        return;
    };
    // Operands read by the binding statement's instructions.
    let stmt = def.cfg_node;
    let tested = ssa.blocks.iter().flat_map(|b| b.body.iter()).any(|inst| {
        ssa.value_defs
            .get(inst.value.0 as usize)
            .is_some_and(|d| d.cfg_node == stmt)
            && inst.uses_iter().contains(&subject)
    });
    if !tested {
        return;
    }
    // `if !ok` on `let ok = scan` and `if bad` on `let bad = !scan` both
    // continue on the false edge.
    let passing = if flag_negated != binding.negated {
        false_state
    } else {
        true_state
    };
    clear_value_and_arm_copies(passing, subject, binding.caps, base_aliases);
}

/// [`clear_value_cap`] on `value` and on every Rust `if` or `match` arm copy
/// of it (`cmd` in `let cmd = if c { s } else { return }`), which holds the
/// same value but is kept apart by copy propagation.
pub(in crate::taint::ssa_transfer) fn clear_value_and_arm_copies(
    state: &mut SsaTaintState,
    value: SsaValue,
    cap: Cap,
    base_aliases: Option<&crate::ssa::alias::BaseAliasResult>,
) {
    let mut stack: SmallVec<[SsaValue; 4]> = smallvec::smallvec![value];
    let mut seen = stack.clone();
    while let Some(v) = stack.pop() {
        clear_value_cap(state, v, cap);
        for copy in base_aliases.into_iter().flat_map(|a| a.arm_copies_of(v)) {
            if !seen.contains(&copy) {
                seen.push(copy);
                stack.push(copy);
            }
        }
    }
}

/// The value a Rust per-character allow-list condition tested, as it stands
/// at the end of `block`: the reaching definition of the scanned name, or
/// for a match guard on the arm binding, of the `let` that receives the
/// binding.  `None` when no definition can be trusted to be that value.
pub(in crate::taint::ssa_transfer) fn charset_tested_value(
    check: &crate::taint::charset_allowlist::CharsetCheck,
    cond_info: &NodeInfo,
    ssa: &SsaBody,
    cfg: &Cfg,
    block: BlockId,
) -> Option<SsaValue> {
    let guard = cond_info.match_guard_alias.as_deref();
    let name = match guard {
        // A name the guarded arm's pattern binds is that binding, not an
        // outer variable of the same name; only the `let` it is copied
        // into can stand for it.
        Some(g) if g.bound.contains(&check.subject) => match &g.alias {
            Some((binding, let_name)) if *binding == check.subject => let_name.as_str(),
            _ => return None,
        },
        _ => check.subject.as_str(),
    };
    let value = reaching_def_at_block_end(name, ssa, block)?;
    if !no_dropped_redefinition(name, value, cond_info.ast.span.0, ssa, cfg) {
        return None;
    }
    if name != check.subject {
        // The `let` whose arm the guard belongs to must define the value.
        let def = cfg.node_weight(ssa.value_defs.get(value.0 as usize)?.cfg_node)?;
        let (g, d) = (cond_info.ast.span, def.ast.span);
        if !(d.0 <= g.0 && g.1 <= d.1) {
            return None;
        }
    }
    Some(value)
}

/// Whether `value`, found for `name` by [`reaching_def_at_block_end`], can
/// stand for what `name` holds there.  Copy propagation folds a plain copy
/// (`let t = w;`) into its source and DCE then drops the copy, so a name
/// lookup walks past that redefinition to an older value of `name`.  Any
/// definition of `name` between `value`'s own (a phi's is its join node)
/// and the use at `use_start` that left no SSA instruction makes the
/// lookup untrustworthy.  A redefinition after the use can only reach it
/// around a loop, through a phi that already holds it.
pub(in crate::taint::ssa_transfer) fn no_dropped_redefinition(
    name: &str,
    value: SsaValue,
    use_start: usize,
    ssa: &SsaBody,
    cfg: &Cfg,
) -> bool {
    let Some(def_node) = ssa.value_defs.get(value.0 as usize).map(|d| d.cfg_node) else {
        return false;
    };
    let Some(def_start) = cfg.node_weight(def_node).map(|n| n.ast.span.0) else {
        return false;
    };
    let live: HashSet<NodeIndex> = ssa
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter().chain(b.body.iter()))
        .filter(|inst| inst.var_name.as_deref() == Some(name) && !matches!(inst.op, SsaOp::Nop))
        .map(|inst| inst.cfg_node)
        .collect();
    !cfg.node_indices().any(|n| {
        let info = &cfg[n];
        n != def_node
            && info.taint.defines.as_deref() == Some(name)
            && info.ast.span.0 > def_start
            && info.ast.span.0 < use_start
            && !live.contains(&n)
    })
}

/// Whether some statement in the lookup's function stores a tainted key into
/// the looked-up map.  Key identifiers with no definition in the function
/// (constants, package-level names) are not request data.  Stores made by
/// other functions are covered by [`crate::cfg::MembershipLookup::filled_elsewhere`].
fn map_has_tainted_key_store(
    lookup: &crate::cfg::MembershipLookup,
    lookup_node: NodeIndex,
    exit_state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
) -> bool {
    let func = cfg
        .node_weight(lookup_node)
        .and_then(|n| n.ast.enclosing_func.as_deref());
    cfg.node_indices().any(|idx| {
        let n = &cfg[idx];
        if n.map_stores.is_empty()
            || n.ast.enclosing_func.as_deref() != func
            || ssa.cfg_node_map.get(&idx).is_none()
        {
            return false;
        }
        // Any definition of the key name counts: the store statement can
        // itself be lowered as a redefinition of its key (`m[k] = v` binds
        // both names in Go), so the reaching definition is not the right
        // probe.
        n.map_stores
            .iter()
            .filter(|ms| ms.base == lookup.base)
            .flat_map(|ms| ms.key_idents.iter())
            .any(|key| {
                ssa.value_defs.iter().enumerate().any(|(i, d)| {
                    d.var_name.as_deref() == Some(key.as_str())
                        && exit_state.get(SsaValue(i as u32)).is_some()
                })
            })
    })
}

/// Mark `target` validated on the edge where `target == <literal>` holds.
///
/// `target` must be one of the condition's own variables; there is no
/// all-vars fallback, so a comparison on something else (`x.length === 5`)
/// validates nothing.  `condition_negated` covers `!(x === 'a')` forms the
/// CFG has already unwrapped.
pub(in crate::taint::ssa_transfer) fn apply_equality_literal_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    target: &str,
    op_is_eq: bool,
    cond_info: &NodeInfo,
    interner: &SymbolInterner,
) {
    if !cond_info.condition_vars.iter().any(|v| v == target) {
        return;
    }
    let Some(sym) = interner.get(target) else {
        return;
    };
    let equal_on_true = op_is_eq != cond_info.condition_negated;
    let st = if equal_on_true {
        true_state
    } else {
        false_state
    };
    st.validated_must.insert(sym);
    st.validated_may.insert(sym);
}

/// Clear `cap` from the taint of `var` and every SSA value that aliases it
/// on a validated branch.
///
/// "Aliases" covers three sources, matching the (formerly inline)
/// `ShellMetaValidated` handler:
///
/// 1. SSA values whose `var_name` equals `var`.
/// 2. Base aliases of `var` from copy propagation
///    (`base_aliases.aliases_of(var)`), so a value renamed away by
///    `copy_propagate` (`const t = url;`) is still reached when the
///    condition or sink references the other name.
/// 3. Transitive copy-chain operands (`collect_copy_alias_operands`) for
///    Assign/Phi copies the optimizer did not propagate away.
/// 4. Rust `if` and `match` arm copies of the values from 1 and 2
///    (`p` in `let p = if c { s } else { return }`), which hold the same
///    value as the guarded name but are kept apart by copy propagation.
///
/// The two URL arms (`RelativeUrlValidated` / `HostAllowlistValidated`)
/// previously matched only source 1 against `state.values`, missing the
/// `const t = url; if (t.startsWith("/")) { res.redirect(url) }` alias shape
/// the shell arm handled, so they fired false positives on the validated
/// branch.  Sharing this helper unifies all three.
pub(in crate::taint::ssa_transfer) fn clear_cap_alias_aware(
    state: &mut SsaTaintState,
    var: &str,
    cap: Cap,
    ssa: &SsaBody,
    base_aliases: Option<&crate::ssa::alias::BaseAliasResult>,
) {
    let mut to_clear: SmallVec<[SsaValue; 4]> = SmallVec::new();
    let mut names: SmallVec<[&str; 4]> = smallvec::smallvec![var];
    if let Some(aliases) = base_aliases.and_then(|aliases| aliases.aliases_of(var)) {
        for alias in aliases {
            if alias.as_str() != var {
                names.push(alias.as_str());
            }
        }
    }
    let mut named: SmallVec<[SsaValue; 4]> = SmallVec::new();
    for &name_to_clear in names.iter() {
        for (idx, def) in ssa.value_defs.iter().enumerate() {
            if def.var_name.as_deref() == Some(name_to_clear) {
                let val = SsaValue(idx as u32);
                to_clear.push(val);
                named.push(val);
                collect_copy_alias_operands(val, ssa, &mut to_clear);
            }
        }
    }
    if let Some(aliases) = base_aliases {
        let mut seen: SmallVec<[SsaValue; 4]> = named.clone();
        while let Some(val) = named.pop() {
            for copy in aliases.arm_copies_of(val) {
                if !seen.contains(&copy) {
                    seen.push(copy);
                    to_clear.push(copy);
                    named.push(copy);
                }
            }
        }
    }
    to_clear.sort_by_key(|v| v.0);
    to_clear.dedup_by_key(|v| v.0);
    for val in to_clear {
        clear_value_cap(state, val, cap);
    }
}

pub(in crate::taint::ssa_transfer) fn clear_value_cap(
    state: &mut SsaTaintState,
    value: SsaValue,
    cap: Cap,
) {
    if let Some(mut taint) = state.get(value).cloned() {
        taint.caps.remove(cap);
        if taint.caps.is_empty() {
            state.remove(value);
        } else {
            state.set(value, taint);
        }
    }
}

fn collect_copy_alias_operands(root: SsaValue, ssa: &SsaBody, out: &mut SmallVec<[SsaValue; 4]>) {
    let mut seen = HashSet::new();
    let mut stack = vec![root];
    while let Some(cur) = stack.pop() {
        if !seen.insert(cur) {
            continue;
        }
        let Some(def_inst) = find_inst_for_value(cur, ssa) else {
            continue;
        };
        match &def_inst.op {
            SsaOp::Assign(uses) if uses.len() == 1 => {
                let alias = uses[0];
                out.push(alias);
                stack.push(alias);
            }
            SsaOp::Phi(operands) => {
                for &(_, alias) in operands {
                    out.push(alias);
                    stack.push(alias);
                }
            }
            _ => {}
        }
    }
}

/// Decide whether the "null / none / no-error" outcome is the condition's
/// TRUE branch from the lowered condition text.
///
/// This must distinguish equality (`err == null` → null branch is TRUE)
/// from strict/loose inequality (`err !== null` / `err != null` → null
/// branch is the FALSE branch).  A naive `contains("== null")` is wrong
/// because `"err !== null"` contains `"== null"` as a substring (the `==`
/// of `!==` followed by ` null`), which would mark validation on the wrong
/// branch.  We therefore reject any inequality form first.
pub(in crate::taint::ssa_transfer) fn null_check_true_branch_is_success(lower: &str) -> bool {
    // Inequality forms put the null/none outcome on the FALSE branch.
    // Strip them before testing equality so the `==` inside `!==`/`!=`
    // cannot be mistaken for an equality comparison.
    if lower.contains("!= nil")
        || lower.contains("!= none")
        || lower.contains("is not none")
        || lower.contains("is_err")
        || lower.contains("!== null")
        || lower.contains("!= null")
    {
        return false;
    }
    lower.contains("== nil")
        || lower.contains("== none")
        || lower.contains("is none")
        || lower.contains("is_ok")
        || lower.contains("=== null")
        || lower.contains("== null")
}

/// Mark the input arguments of a value-producing validator as validated
/// on the success branch of a downstream `err`-check.
///
/// Recognised idiom (most idiomatic in Go):
///
/// ```text
/// _, err := strconv.Atoi(input)
/// if err != nil { return }
/// // → input is provably a valid integer string on the surviving branch
/// ```
///
/// Walks `cond_info.condition_vars` to locate the SSA value bound to the
/// condition's `err`/result variable, finds the SsaInst that defined that
/// value, and, if the defining op is a [`SsaOp::Call`] to a
/// [`crate::ssa::type_facts::is_int_producing_callee`], copies the call's
/// argument variable names into `validated_must` / `validated_may` on the
/// `err == null` branch.
///
/// The "success" branch direction is determined from `cond_text`:
///
/// * `err == nil` / `err == None` / `error == nil` / `is_ok()` → TRUE branch
/// * `err != nil` / `error != nil` / `is_err()`               → FALSE branch
///
/// and swapped when `condition_negated` reports a leading `!` / `not`
/// (`!r.is_ok()`).
///
/// Strict-additive: when the condition does not match the err-check shape,
/// the defining op is not a Call, the callee is not recognised as a
/// validator, or the arg has no SSA-level var_name to mark, the function
/// is a no-op.
pub(in crate::taint::ssa_transfer) fn apply_validation_err_check_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    cond_text: &str,
    condition_vars: &[String],
    condition_negated: bool,
    ssa: &SsaBody,
    block: BlockId,
    interner: &SymbolInterner,
    lang: Lang,
) {
    if condition_vars.is_empty() {
        return;
    }
    // Determine which branch corresponds to "err is null / Ok / no error".
    // Defaults to FALSE for `err != nil`-style; flips to TRUE for
    // `err == nil`-style and `is_ok()`.  The text test reads the condition
    // under any leading `!` / `not`, which the CFG strips into
    // `condition_negated` without changing which edge is TRUE, so a
    // negated condition (`!(err == nil)`, `!r.is_ok()`) swaps the edge.
    let lower = cond_text.to_ascii_lowercase();
    let success_branch_is_true = null_check_true_branch_is_success(&lower) ^ condition_negated;

    // Resolve `err`'s reaching SSA value (last def in this or earlier block).
    // We restrict to single-var conditions to avoid mis-attributing
    // validation when the condition mixes err and another variable
    // (e.g. `err != nil || other`).
    if condition_vars.len() != 1 {
        return;
    }
    let err_name = condition_vars[0].as_str();
    let err_val = match resolve_var_to_ssa_value(err_name, ssa, block) {
        Some(v) => v,
        None => return,
    };

    // Find the defining SsaInst.  Search across blocks because the
    // assignment might have happened in a predecessor.
    let def_inst = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|i| i.value == err_val);
    let Some(def_inst) = def_inst else { return };

    let SsaOp::Call {
        ref callee,
        ref args,
        ..
    } = def_inst.op
    else {
        return;
    };
    if !crate::ssa::type_facts::is_int_producing_callee(Some(lang), callee) {
        return;
    }
    // Collect candidate input arg variable names: every SSA value across
    // every positional arg group, looked up by var_name.  Conservative ,
    // we mark *all* of them validated rather than guessing which arg the
    // validator narrows.  The validators we recognise here
    // (`strconv.Atoi`, `parseInt`, `ParseFloat`, …) all take exactly one
    // primary string argument, so in practice this collects one name.
    let mut arg_names: SmallVec<[String; 2]> = SmallVec::new();
    for arg_group in args {
        for &v in arg_group {
            if let Some(name) = ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|vd| vd.var_name.as_deref())
            {
                if !arg_names.iter().any(|s: &String| s == name) {
                    arg_names.push(name.to_string());
                }
            }
        }
    }
    if arg_names.is_empty() {
        return;
    }
    let success_state = if success_branch_is_true {
        true_state
    } else {
        false_state
    };
    for name in &arg_names {
        if let Some(sym) = interner.get(name) {
            success_state.validated_may.insert(sym);
            success_state.validated_must.insert(sym);
        }
    }
}

/// Mark the input arguments of a generic input-validator helper as
/// validated on the success branch of a downstream truthiness check.
///
/// Recognised idioms:
///
/// ```text
/// // ErrorReturning (Novu CVE GHSA-4x48-cgf9-q33f)
/// const err = validateUrlSsrf(child.webhookUrl);
/// if (err) throw …;
/// // → child.webhookUrl is validated on the falsy (false) branch
///
/// // BooleanTrueIsValid
/// const ok = isValidPath(p);
/// if (!ok) throw …;
/// // → p is validated on the FALSE edge of `!ok` (ok truthy)
/// ```
///
/// Resolves `condition_vars[0]` to its reaching SSA def, checks that
/// the def is a [`SsaOp::Call`] to a callee classified by
/// [`classify_input_validator_callee`], and copies the call's input
/// argument variable names into `validated_must`/`validated_may` on
/// the branch the validator's polarity says succeeded.
///
/// The branch direction starts from `cond_text` (uses the same
/// `success_branch_is_true` heuristics as
/// [`apply_validation_err_check_narrowing`]) and is then flipped for
/// `BooleanTrueIsValid` validators (a truthy result means "valid", so
/// the *true* branch carries the validation).  `condition_negated` (a
/// leading `!` / `not`, or an `ok === false` sentinel folded in by the
/// caller) swaps the result once more.
///
/// Strict-additive: when no condition var matches, the def isn't a
/// Call, the callee isn't a recognised validator, or no arg has an
/// SSA-level var_name, the function is a no-op.
pub(in crate::taint::ssa_transfer) fn apply_input_validator_branch_narrowing(
    true_state: &mut SsaTaintState,
    false_state: &mut SsaTaintState,
    cond_text: &str,
    condition_vars: &[String],
    condition_negated: bool,
    ssa: &SsaBody,
    block: BlockId,
    interner: &SymbolInterner,
) {
    if condition_vars.len() != 1 {
        return;
    }

    let result_name = condition_vars[0].as_str();
    let result_val = match resolve_var_to_ssa_value(result_name, ssa, block) {
        Some(v) => v,
        None => return,
    };

    let def_inst = ssa
        .blocks
        .iter()
        .flat_map(|b| b.body.iter())
        .find(|i| i.value == result_val);
    let Some(def_inst) = def_inst else { return };

    let SsaOp::Call {
        ref callee,
        ref args,
        ..
    } = def_inst.op
    else {
        return;
    };

    let polarity = match crate::ssa::type_facts::classify_input_validator_callee(callee.as_str()) {
        Some(p) => p,
        None => return,
    };

    // Determine the success branch.
    //
    // Default: bare `if (X)` truthy-test → success is the FALSE branch
    // for ErrorReturning (X truthy means "error"), and the TRUE branch
    // for BooleanTrueIsValid (X truthy means "valid").
    //
    // Equality checks (`X === null`, `X == null`, etc.) flip the
    // truthiness sense, match the same set of patterns
    // `apply_validation_err_check_narrowing` uses for the `err == nil`
    // family.
    let lower = cond_text.to_ascii_lowercase();
    let cond_text_says_null_branch_is_true = null_check_true_branch_is_success(&lower);

    let success_branch_is_true = match polarity {
        InputValidatorPolarity::ErrorReturning => cond_text_says_null_branch_is_true,
        InputValidatorPolarity::BooleanTrueIsValid => !cond_text_says_null_branch_is_true,
    };
    // The text heuristic describes the condition under any leading `!` /
    // `not`; `if (!ok) throw` holds `ok` truthy on the FALSE edge.
    let success_branch_is_true = success_branch_is_true ^ condition_negated;

    // Collect candidate input-arg variable names.  Conservative, every
    // SSA value across every positional arg group, looked up by
    // var_name, OR'd into validated_*.  Validators usually take one
    // primary arg so this collects ≤ 1 name in practice.
    let mut arg_names: SmallVec<[String; 2]> = SmallVec::new();
    for arg_group in args {
        for &v in arg_group {
            if let Some(name) = ssa
                .value_defs
                .get(v.0 as usize)
                .and_then(|vd| vd.var_name.as_deref())
            {
                if !arg_names.iter().any(|s: &String| s == name) {
                    arg_names.push(name.to_string());
                }
            }
        }
    }
    if arg_names.is_empty() {
        return;
    }

    let success_state = if success_branch_is_true {
        true_state
    } else {
        false_state
    };
    for name in &arg_names {
        if let Some(sym) = interner.get(name) {
            success_state.validated_may.insert(sym);
            success_state.validated_must.insert(sym);
        }
    }
}

/// Find the latest reaching SSA definition for `var_name` at the end of
/// `block`.  Mirrors `crate::constraint::lower::resolve_single_var` but
/// avoids the cross-module privacy leak: callers in this module need it
/// for branch narrowing on err-check shapes.
pub(in crate::taint::ssa_transfer) fn resolve_var_to_ssa_value(
    var_name: &str,
    ssa: &SsaBody,
    block: BlockId,
) -> Option<SsaValue> {
    let mut best_in_block: Option<SsaValue> = None;
    let mut best_outside: Option<SsaValue> = None;
    for (idx, vd) in ssa.value_defs.iter().enumerate() {
        if vd.var_name.as_deref() != Some(var_name) {
            continue;
        }
        let v = SsaValue(idx as u32);
        if vd.block == block {
            best_in_block = Some(match best_in_block {
                Some(existing) if existing.0 > v.0 => existing,
                _ => v,
            });
        } else {
            best_outside = Some(match best_outside {
                Some(existing) if existing.0 > v.0 => existing,
                _ => v,
            });
        }
    }
    best_in_block.or(best_outside)
}

/// The SSA value of `var_name` that is live at the end of `block`: the last
/// definition in the block (body, then phis), else the first one found
/// walking predecessors breadth-first.  SSA places a phi wherever two
/// definitions meet, so every backward path from `block` hits the same
/// reaching definition first and the walk order does not matter.
/// Returns `None` when no definition is reachable (an orphan catch block,
/// a free variable), in which case callers narrow nothing.
pub(in crate::taint::ssa_transfer) fn reaching_def_at_block_end(
    var_name: &str,
    ssa: &SsaBody,
    block: BlockId,
) -> Option<SsaValue> {
    let mut queue: VecDeque<BlockId> = VecDeque::new();
    let mut seen: HashSet<BlockId> = HashSet::new();
    queue.push_back(block);
    while let Some(b) = queue.pop_front() {
        if !seen.insert(b) {
            continue;
        }
        let Some(blk) = ssa.blocks.get(b.0 as usize) else {
            continue;
        };
        let defines = |inst: &&SsaInst| inst.var_name.as_deref() == Some(var_name);
        if let Some(inst) = blk.body.iter().rev().find(defines) {
            return Some(inst.value);
        }
        if let Some(inst) = blk.phis.iter().rev().find(defines) {
            return Some(inst.value);
        }
        queue.extend(blk.preds.iter().copied());
    }
    None
}
