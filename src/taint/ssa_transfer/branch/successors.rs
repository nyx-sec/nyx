use crate::taint::ssa_transfer::branch::path_safety::{
    apply_url_host_compare_narrowing, path_view_root_from_source, strip_prefix_root_tainted,
};
use crate::taint::ssa_transfer::branch::validation::{
    apply_charset_binding_narrowing, apply_equality_literal_narrowing,
    apply_input_validator_branch_narrowing, apply_membership_result_narrowing,
    apply_validation_err_check_narrowing, charset_tested_value, clear_cap_alias_aware,
    clear_value_and_arm_copies, clear_value_cap,
};
use crate::taint::ssa_transfer::calls::confinement::apply_summary_confinement_narrowing;
use crate::taint::ssa_transfer::*;

/// Compute per-successor states with branch-aware predicate handling.
///
/// For `Branch` terminators, inspects the condition node for validation/predicate
/// info and produces specialized true/false states. For other terminators,
/// propagates the exit state uniformly.
///
/// Branch-condition classification is cached in the persistent per-thread
/// [`COND_CLASS_CACHE`] (see [`classify_branch_cond_cached`]) so the
/// per-condition string scans run once per distinct condition text for the
/// whole scan, not once per worklist re-visit / pass / body.
pub(in crate::taint::ssa_transfer) fn compute_succ_states(
    block: &SsaBlock,
    cfg: &Cfg,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    exit_state: &SsaTaintState,
) -> SmallVec<[(BlockId, SsaTaintState); 2]> {
    match &block.terminator {
        Terminator::Branch {
            cond,
            true_blk,
            false_blk,
            condition,
        } => {
            // Defensive: `cond` should always be present in `cfg`, but cross-file
            // proxy CFGs synthesized in `rebuild_body_graph` previously missed
            // Branch.cond entries (now fixed above).  Falling through to uniform
            // propagation on a missing cond preserves liveness rather than
            // crashing the worker thread if a future regression re-introduces it.
            let Some(cond_info) = cfg.node_weight(*cond) else {
                return smallvec::smallvec![
                    (*true_blk, exit_state.clone()),
                    (*false_blk, exit_state.clone()),
                ];
            };
            if cond_info.condition_text.is_some() && !cond_info.condition_vars.is_empty() {
                let cond_text = cond_info.condition_text.as_deref().unwrap_or("");
                // Fetch-or-compute the text-only classification for this
                // condition.  Cached per distinct condition text in the
                // persistent per-thread `COND_CLASS_CACHE`, so the
                // `classify_condition_with_target` + `has_semantic_negation` +
                // PathFact-classifier string scans run once per condition idiom
                // for the whole scan rather than once per worklist re-visit /
                // pass / body.
                let class = classify_branch_cond_cached(cond_text);
                let kind = class.kind;

                // Determine which vars to apply validation to:
                // If we extracted a specific target, narrow to just that var
                // (if it's in condition_vars). Otherwise use all condition_vars.
                let effective_vars: Vec<String> = if let Some(ref target) = class.target_var {
                    if cond_info.condition_vars.iter().any(|v| v == target) {
                        vec![target.clone()]
                    } else {
                        cond_info.condition_vars.clone()
                    }
                } else {
                    cond_info.condition_vars.clone()
                };

                let mut true_state = exit_state.clone();
                let mut false_state = exit_state.clone();

                // Semantic negation not captured by AST-level
                // `condition_negated` (Python `not in`, TypeCheck `!==`/`!=`,
                // negative-polarity validator like `isInvalidUrl(x)`).  The
                // text scan that derives this is memoized in `class` (see
                // [`classify_branch_cond`]); only the per-node
                // `condition_negated` combination happens here.
                let effective_negated = if class.has_semantic_negation {
                    !cond_info.condition_negated
                } else {
                    cond_info.condition_negated
                };

                // True edge polarity: effective_negated XOR true
                let true_polarity = !effective_negated;
                let false_polarity = effective_negated;

                // Apply validation/predicate to true branch
                apply_branch_predicates(
                    &mut true_state,
                    &effective_vars,
                    kind,
                    true_polarity,
                    class.bit_negated,
                    transfer.interner,
                    ssa,
                    transfer.base_aliases,
                );
                // Apply validation/predicate to false branch
                apply_branch_predicates(
                    &mut false_state,
                    &effective_vars,
                    kind,
                    false_polarity,
                    class.bit_negated,
                    transfer.interner,
                    ssa,
                    transfer.base_aliases,
                );

                if let Some(guard) = &cond_info.rust_redirect_origin
                    && let Some(value) =
                        super::validation::reaching_def_at_block_end(&guard.subject, ssa, block.id)
                {
                    let passing = if guard.negated {
                        &mut false_state
                    } else {
                        &mut true_state
                    };
                    clear_value_and_arm_copies(
                        passing,
                        value,
                        Cap::OPEN_REDIRECT,
                        transfer.base_aliases,
                    );
                }

                // Rust per-character allow-list: on the edge where every
                // character passed, clear the caps the admitted set makes
                // safe from the value the condition tested.  The value, not
                // the name, so a later redefinition keeps its own taint.
                // A match guard tests the arm binding; the `let` name holds
                // that value when the arm yields the binding unchanged.  The
                // passing edge comes from the condition text itself, which
                // counts every `!` and `== false` (a match guard carries no
                // AST negation flag).
                if kind == PredicateKind::CharsetAllowlist
                    && let Some(check) = class.charset.as_ref()
                    && cond_info.condition_vars.contains(&check.subject)
                    && let Some(value) = charset_tested_value(check, cond_info, ssa, cfg, block.id)
                {
                    let passing = if check.negated {
                        &mut false_state
                    } else {
                        &mut true_state
                    };
                    clear_value_and_arm_copies(passing, value, check.caps, transfer.base_aliases);
                }

                if let Some(value) = cond_info
                    .html_token_guard
                    .as_deref()
                    .and_then(|target| reaching_def_at_block_end(target, ssa, block.id))
                {
                    let matched = if cond_info.condition_negated {
                        &mut false_state
                    } else {
                        &mut true_state
                    };
                    clear_value_cap(matched, value, Cap::HTML_ESCAPE);
                }

                // `dir === 'asc'`: on the equal edge `dir` holds the literal.
                // A `dir === 'asc' || dir === 'desc'` chain is split into one
                // branch per clause, so the validated_must intersection at
                // the join gives exactly the allowlist semantics.
                if let Some((target, op_is_eq)) = &class.eq_guard {
                    apply_equality_literal_narrowing(
                        &mut true_state,
                        &mut false_state,
                        target,
                        *op_is_eq,
                        cond_info,
                        transfer.interner,
                    );
                }

                #[cfg(not(feature = "dynamic"))]
                // `filter_var($ip, FILTER_VALIDATE_IP, <public only>)`: on the
                // edge where the call returned the address, the address and
                // the host and URL it was resolved from are cleared of SSRF.
                if kind == PredicateKind::PublicAddressValidated
                    && transfer.lang == Lang::Php
                    && let Some(target) = class
                        .target_var
                        .as_deref()
                        .filter(|t| cond_info.condition_vars.iter().any(|v| v == t))
                {
                    let validated = if true_polarity {
                        &mut true_state
                    } else {
                        &mut false_state
                    };
                    public_address::apply_public_address_narrowing(
                        validated, target, *cond, ssa, cfg, transfer, block.id,
                    );
                }

                if let Some(hc) = &class.host_compare {
                    apply_url_host_compare_narrowing(
                        &mut true_state,
                        &mut false_state,
                        exit_state,
                        hc,
                        cond_info,
                        ssa,
                        cfg,
                        block.id,
                        transfer,
                    );
                }

                // PathFact branch narrowing, language-agnostic.  The
                // text-level rejection patterns recognised by
                // `classify_path_rejection_atom` cover the common idioms
                // across all 10 supported languages:
                //   * `.contains("..")` (Rust, Java, JS String) /
                //     `.includes("..")` (JS/TS) / `.include?("..")` (Ruby) /
                //     `strings.Contains(s, "..")` (Go) /
                //     `".." in s` (Python).
                //   * `.starts_with('/')` (Rust) /
                //     `.startsWith("/")` (JS/TS/Java) /
                //     `.startswith("/")` (Python) /
                //     `.start_with?("/")` (Ruby) /
                //     `strings.HasPrefix(s, "/")` (Go).
                //   * `.is_absolute()` / `.isAbsolute()` /
                //     `os.path.isabs(s)` / `filepath.IsAbs(s)`.
                //
                // Rust positive-assertion `prefix_lock` recognition still
                // fires regardless of language; for non-Rust languages the
                // assertion classifier returns `None` for unfamiliar shapes.
                let root_checked = root_checked_path_class(
                    &class.path,
                    cond_info.root_unterminated,
                    transfer.lang,
                    || {
                        // A receiver the type analysis knows is a `String`
                        // is tested byte-wise, not component-wise.
                        // Only a lone condition variable is known to be the
                        // receiver.
                        effective_vars
                            .first()
                            .filter(|_| effective_vars.len() == 1)
                            .is_some_and(|var| {
                                reaching_def_at_block_end(var, ssa, block.id).is_some_and(|v| {
                                    transfer.type_facts.is_some_and(|tf| {
                                        tf.is_type(v, &crate::ssa::type_facts::TypeKind::String)
                                    })
                                })
                            })
                    },
                );
                let mut path_class = rust_gated_path_class(root_checked, transfer.lang);
                if path_class.strip_prefix_test
                    && strip_prefix_root_tainted(
                        cond_text,
                        &cond_info.condition_vars,
                        ssa,
                        block.id,
                        exit_state,
                    )
                {
                    let gated = path_class.to_mut();
                    gated.assertion = crate::abstract_interp::path_domain::PathAssertion::None;
                    gated.component_wise_test = false;
                    gated.strip_prefix_test = false;
                }
                if path_class.view.is_some()
                    && !path_class.view_root_untrusted
                    && path_view_root_from_source(
                        &class.path,
                        &effective_vars,
                        ssa,
                        block.id,
                        cfg,
                        exit_state,
                    )
                {
                    path_class.to_mut().view_root_untrusted = true;
                }
                apply_path_fact_branch_narrowing_with_aliases(
                    &mut true_state,
                    &mut false_state,
                    &path_class,
                    &effective_vars,
                    ssa,
                    block.id,
                    transfer.base_aliases,
                    effective_negated,
                );

                // Validation-call err-check narrowing.  When the condition
                // is an `err`-check (e.g. `if err != nil`) and `err` is the
                // result of a known value-producing validator
                // (`strconv.Atoi`, `parseInt`, etc.), mark the validator's
                // input argument(s) as validated on the success branch
                // (where `err` is null / `Ok` / no exception).  Mirrors the
                // ValidationCall pathway but for the two-statement
                // validation idiom common in Go:
                //   `_, err := strconv.Atoi(input); if err != nil { return }`
                // post-condition: input is provably a numeric string on the
                // surviving (`err == nil`) branch, so downstream sinks like
                // `db.Query("... " + input)` should suppress.
                if matches!(kind, PredicateKind::ErrorCheck) {
                    apply_validation_err_check_narrowing(
                        &mut true_state,
                        &mut false_state,
                        cond_text,
                        &cond_info.condition_vars,
                        cond_info.condition_negated,
                        ssa,
                        block.id,
                        transfer.interner,
                        transfer.lang,
                    );
                }

                // Generic input-validator branch narrowing.  Recognises the
                // two-statement idiom
                //   `const err = validate(x); if (err) throw …;`
                // (also `if (!isValid(x)) throw`), kinds the predicate
                // classifier returns Unknown / NullCheck / ErrorCheck for
                // because the if-condition is a bare result variable, not a
                // direct call expression.  The narrowing only fires when
                // the condition has exactly one variable and that
                // variable's reaching SSA def is a Call to a callee
                // recognised by `classify_input_validator_callee`.
                //
                // Motivated by Novu CVE GHSA-4x48-cgf9-q33f
                // (`const ssrfError = await validateUrlSsrf(child.webhookUrl);
                //   if (ssrfError) throw …;`).
                //
                // `ok === false` / `ok == True` classify as Comparison; the
                // boolean sentinel says which edge holds the truthy result.
                let bool_sentinel = kind == PredicateKind::Comparison
                    && matches!(
                        class.sentinel,
                        crate::taint::path_state::SentinelPolarity::Flip
                            | crate::taint::path_state::SentinelPolarity::Same
                    );
                if bool_sentinel {
                    apply_input_validator_branch_narrowing(
                        &mut true_state,
                        &mut false_state,
                        cond_text,
                        &cond_info.condition_vars,
                        cond_info.condition_negated
                            ^ (class.sentinel == crate::taint::path_state::SentinelPolarity::Flip),
                        ssa,
                        block.id,
                        transfer.interner,
                    );
                }
                // Rust `let ok = name.chars().all(..); if !ok`.
                if kind == PredicateKind::Unknown && transfer.lang == Lang::Rust {
                    apply_charset_binding_narrowing(
                        &mut true_state,
                        &mut false_state,
                        cond_info,
                        condition.as_deref(),
                        ssa,
                        cfg,
                        block.id,
                        transfer.base_aliases,
                    );
                }
                // Go comma-ok allowlist: `_, ok := allowed[cmd]; if !ok`.
                if matches!(kind, PredicateKind::Unknown | PredicateKind::NullCheck) {
                    apply_membership_result_narrowing(
                        &mut true_state,
                        &mut false_state,
                        exit_state,
                        cond_info,
                        condition.as_deref(),
                        ssa,
                        cfg,
                        block.id,
                        transfer.interner,
                    );
                }
                if matches!(
                    kind,
                    PredicateKind::Unknown | PredicateKind::NullCheck | PredicateKind::ErrorCheck
                ) {
                    apply_input_validator_branch_narrowing(
                        &mut true_state,
                        &mut false_state,
                        cond_text,
                        &cond_info.condition_vars,
                        cond_info.condition_negated,
                        ssa,
                        block.id,
                        transfer.interner,
                    );

                    // Behaviour-based path-confinement narrowing.  Recognises
                    // a gate on a helper whose SSA summary records a
                    // constant-prefix path-confinement predicate
                    // (`if (!isOptimizedDepFile(p)) return next()`), and
                    // strips `Cap::FILE_IO` from the confined argument on the
                    // surviving branch.  Lifts the inline
                    // `x.startsWith("/safe/")` narrowing through a wrapper
                    // helper recognised by behaviour (not name).
                    // Motivated by CVE-2026-39365 (Vite sourcemap traversal).
                    apply_summary_confinement_narrowing(
                        &mut true_state,
                        &mut false_state,
                        cond_text,
                        &cond_info.condition_vars,
                        cond_info.condition_negated,
                        ssa,
                        block.id,
                        transfer,
                    );
                }

                // Constraint refinement
                //
                // `lower_condition` returns a ConditionExpr that represents the
                // full semantic condition (it already applies `condition_negated`
                // internally). The true branch is where the condition holds
                // (polarity=true), the false branch is where it doesn't
                // (polarity=false). We do NOT reuse `effective_negated` here ,
                // that variable incorporates `has_semantic_negation` which is a
                // predicate-system concern, not a constraint-system concern.
                if true_state.path_env.is_some() || false_state.path_env.is_some() {
                    // Prefer pre-lowered structured condition from terminator;
                    // fall back to text-based lowering for backward compat.
                    let cond_expr = if let Some(pre_lowered) = condition {
                        (**pre_lowered).clone()
                    } else {
                        constraint::lower_condition(cond_info, ssa, block.id, transfer.const_values)
                    };
                    if !matches!(cond_expr, constraint::ConditionExpr::Unknown) {
                        if let Some(env) = true_state.path_env.as_mut() {
                            // Full replacement: read the (possibly shared) env,
                            // build the refined copy, swap the Arc pointer. This
                            // is cheaper than `make_mut` (which would clone the
                            // shared inner only to immediately overwrite it).
                            let refined = constraint::refine_env(env, &cond_expr, true);
                            let unsat = refined.is_unsat();
                            *env = Arc::new(refined);
                            if unsat {
                                tracing::debug!(
                                    block = ?block.id,
                                    cond = cond_text,
                                    "constraint: pruned true branch (unsat)"
                                );
                            }
                        }
                        if let Some(env) = false_state.path_env.as_mut() {
                            let refined = constraint::refine_env(env, &cond_expr, false);
                            let unsat = refined.is_unsat();
                            *env = Arc::new(refined);
                            if unsat {
                                tracing::debug!(
                                    block = ?block.id,
                                    cond = cond_text,
                                    "constraint: pruned false branch (unsat)"
                                );
                            }
                        }
                    }
                }

                // Contradiction pruning.
                //
                // Two sources of contradiction:
                //   (a) `predicates`, a known_true and known_false bit
                //       set for the same predicate kind on the same
                //       symbol.  This is genuine: prior branches asserted
                //       conflicting truth values about the same predicate,
                //       so the joined branch is unreachable.  Reset the
                //       branch state to bot.
                //   (b) `path_env.is_unsat()`, the constraint solver's
                //       interval / nullability domain proved the branch
                //       infeasible.  Empirically the constraint refinement
                //       can over-prune branches whose feasibility hinges
                //       on data introduced by writeback / container ops
                //       (`err` from `dec.Decode(body)` becoming
                //       constraint-bounded only after the writeback's
                //       caps land on the destination).  In those cases
                //       resetting the data state to bot drops legitimate
                //       taint flow that travels through the surviving
                //       branch, see CVE-2024-31450's
                //       `if err := …Decode(emoji); err != nil { return }`
                //       shape.
                //
                // To preserve soundness without losing real flow, only
                // reset to bot when the contradiction is in `predicates`.
                // For path_env-only unsat, drop path_env (treat as Top
                // for downstream path-sensitive reasoning) and keep the
                // rest of the state, values, field_taint, heap,
                // predicates, validated_*, abstract_state.
                let true_pred_contra = true_state
                    .predicates
                    .iter()
                    .any(|(_, s)| s.has_contradiction());
                let false_pred_contra = false_state
                    .predicates
                    .iter()
                    .any(|(_, s)| s.has_contradiction());
                if true_pred_contra {
                    true_state = SsaTaintState::bot();
                } else if true_state.path_env.as_ref().is_some_and(|e| e.is_unsat()) {
                    true_state.path_env = None;
                }
                if false_pred_contra {
                    false_state = SsaTaintState::bot();
                } else if false_state.path_env.as_ref().is_some_and(|e| e.is_unsat()) {
                    false_state.path_env = None;
                }

                smallvec::smallvec![(*true_blk, true_state), (*false_blk, false_state),]
            } else {
                // Non-If condition or no condition vars, uniform propagation
                smallvec::smallvec![
                    (*true_blk, exit_state.clone()),
                    (*false_blk, exit_state.clone()),
                ]
            }
        }
        Terminator::Goto(_) => {
            // `block.succs` is authoritative. The terminator target records
            // the single logical successor (or the first of a collapsed
            // ≥3-way fanout, see src/ssa/lower.rs `three_successor_collapse`).
            // Propagating only the terminator target would drop flow to the
            // other successors; iterate `succs` instead so every downstream
            // block receives the exit state.
            block
                .succs
                .iter()
                .map(|s| (*s, exit_state.clone()))
                .collect()
        }
        Terminator::Switch { .. } => {
            // Switch: all targets and default receive the same input state.
            // Per-target branch narrowing would require per-case literal
            // metadata on the terminator (a follow-up); for now, uniform
            // propagation across `block.succs` preserves soundness.
            block
                .succs
                .iter()
                .map(|s| (*s, exit_state.clone()))
                .collect()
        }
        Terminator::Return(_) | Terminator::Unreachable => {
            // `block.succs` is authoritative for analysis flow; the terminator
            // is advisory.  Lowering records finally/cleanup continuation
            // edges on the try-body's succs even when the structured
            // terminator is `Return`/`Unreachable`.  Propagate the exit state
            // across those edges (determinism: iterate in stored order) so
            // downstream analysis sees the flow.  Empty `succs` preserves the
            // true-terminal fast path.
            block
                .succs
                .iter()
                .map(|s| (*s, exit_state.clone()))
                .collect()
        }
    }
}

/// Apply validation and predicate bits for a branch edge.
///
/// `bit_negated` says whether a null / empty / error check is written in its
/// negated form, so the recorded bit states the same fact (value is null,
/// error present, collection empty) whichever operator the code used.
/// `None` records no bit.
pub(in crate::taint::ssa_transfer) fn apply_branch_predicates(
    state: &mut SsaTaintState,
    condition_vars: &[String],
    kind: PredicateKind,
    polarity: bool,
    bit_negated: Option<bool>,
    interner: &SymbolInterner,
    ssa: &SsaBody,
    base_aliases: Option<&crate::ssa::alias::BaseAliasResult>,
) {
    // Validation-like predicates: mark condition vars as validated when polarity is true
    if matches!(
        kind,
        PredicateKind::ValidationCall | PredicateKind::AllowlistCheck | PredicateKind::TypeCheck
    ) && polarity
    {
        for var in condition_vars {
            if let Some(sym) = interner.get(var) {
                state.validated_may.insert(sym);
                state.validated_must.insert(sym);
            }
        }
    }

    // RelativeUrlValidated: TRUE branch is the validated path
    // (`x.startsWith("/") && !x.startsWith("//")` held → `x` cannot
    // redirect off-host).  Cap-aware: clear `Cap::OPEN_REDIRECT` only;
    // non-redirect sinks (XSS / SQLi / FILE_IO) downstream still fire on
    // residual taint.  The split form is handled after the predicate bits
    // below.
    if kind == PredicateKind::RelativeUrlValidated && polarity {
        for var in condition_vars {
            clear_cap_alias_aware(state, var, Cap::OPEN_REDIRECT, ssa, base_aliases);
        }
    }

    // HostAllowlistValidated: TRUE branch is the validated path
    // (`new URL(x).host === ALLOWED` succeeded → `x` cannot redirect off-host).
    // Cap-aware: clear `Cap::OPEN_REDIRECT` only; non-redirect sinks downstream
    // still fire on the residual taint caps.  Mirrors the
    // `RelativeUrlValidated` handler exactly, the only difference is the
    // recogniser shape (multi-statement parse + host comparison instead of
    // inline leading-slash check).
    if kind == PredicateKind::HostAllowlistValidated && polarity {
        for var in condition_vars {
            clear_cap_alias_aware(state, var, Cap::OPEN_REDIRECT, ssa, base_aliases);
        }
    }

    // RedirectValidator: TRUE branch is the validated path.  Clears
    // `Cap::OPEN_REDIRECT` only, like the URL arms above.
    if kind == PredicateKind::RedirectValidator && polarity {
        for var in condition_vars {
            clear_cap_alias_aware(state, var, Cap::OPEN_REDIRECT, ssa, base_aliases);
        }
    }

    // HostDenylistRejected: inverted polarity.  The TRUE branch is the reject
    // path (the host is internal), so the FALSE branch is the one that
    // continues.  Clears `Cap::SSRF` only; a denylist says nothing about SQL,
    // shell or file sinks.
    if kind == PredicateKind::HostDenylistRejected && !polarity {
        for var in condition_vars {
            clear_cap_alias_aware(state, var, Cap::SSRF, ssa, base_aliases);
        }
    }

    // ShellMetaValidated: inverted polarity, the FALSE branch (no metachar
    // found) is the validated path; the TRUE branch is the rejection path.
    //
    // Cap-aware: shell-metachar rejection only proves the value is safe for
    // shell-family sinks (it strips `;|&` etc.), not for SQL, path, code-exec,
    // SSRF, or other sink classes.  Clear `Cap::SHELL_ESCAPE` from the var's
    // taint on the validated branch instead of marking it generically
    // validated, so non-shell sinks downstream still fire on the residual
    // taint caps.
    if kind == PredicateKind::ShellMetaValidated && !polarity {
        for var in condition_vars {
            clear_cap_alias_aware(state, var, Cap::SHELL_ESCAPE, ssa, base_aliases);
        }
    }

    // PathPrefixConfined: inverted polarity, the FALSE (starts-with-prefix)
    // branch is the confined path; the TRUE (non-zero strncmp) branch is the
    // rejection path.  Cap-aware: a `strncmp(x, prefix, strlen(prefix))` guard
    // only proves `x` is confined to the fixed directory prefix, so clear
    // `Cap::FILE_IO` from the confined variable's taint and let other sink
    // classes still fire on the residual caps.  `condition_vars` is already
    // scoped to the strncmp subject via `classify_condition_with_target`.
    if kind == PredicateKind::PathPrefixConfined && !polarity {
        for var in condition_vars {
            clear_cap_alias_aware(state, var, Cap::FILE_IO, ssa, base_aliases);
        }
    }

    // Whitelisted predicate kinds: update PredicateSummary bits
    if let (Some(bit_idx), Some(negated)) = (predicate_kind_bit(kind), bit_negated) {
        let fact_holds = polarity != negated;
        for var in condition_vars {
            if let Some(sym) = interner.get(var) {
                let mut summary = state
                    .predicates
                    .binary_search_by_key(&sym, |(id, _)| *id)
                    .ok()
                    .map(|idx| state.predicates[idx].1)
                    .unwrap_or_else(PredicateSummary::empty);
                if fact_holds {
                    summary.known_true |= 1 << bit_idx;
                } else {
                    summary.known_false |= 1 << bit_idx;
                }
                match state.predicates.binary_search_by_key(&sym, |(id, _)| *id) {
                    Ok(idx) => state.predicates[idx].1 = summary,
                    Err(idx) => state.predicates.insert(idx, (sym, summary)),
                }
            }
        }
    }

    // Split relative-URL check: `if (!x.startsWith('/') || x.startsWith('//'))
    // return;` (or the `&&` form) is two branches.  Clear OPEN_REDIRECT once
    // this path has seen both "starts with /" and "does not start with //";
    // either fact alone leaves `//evil.com` possible.
    if matches!(
        kind,
        PredicateKind::LeadingSlashCheck | PredicateKind::ProtocolRelativeCheck
    ) {
        use crate::taint::domain::{PRED_BIT_LEADING_SLASH, PRED_BIT_PROTOCOL_RELATIVE};
        for var in condition_vars {
            let Some(sym) = interner.get(var) else {
                continue;
            };
            let Ok(idx) = state.predicates.binary_search_by_key(&sym, |(id, _)| *id) else {
                continue;
            };
            let p = state.predicates[idx].1;
            if p.known_true & (1 << PRED_BIT_LEADING_SLASH) != 0
                && p.known_false & (1 << PRED_BIT_PROTOCOL_RELATIVE) != 0
            {
                clear_cap_alias_aware(state, var, Cap::OPEN_REDIRECT, ssa, base_aliases);
            }
        }
    }
}
