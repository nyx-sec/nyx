use crate::taint::ssa_transfer::*;

/// Locate the [`SsaInst`] that defines `v` within its declared block.
/// Returns `None` only when the SSA body is malformed (the instruction
/// table and `value_defs` table disagree on which block defines `v`).
pub(in crate::taint::ssa_transfer) fn find_inst_for_value(
    v: SsaValue,
    ssa: &SsaBody,
) -> Option<&SsaInst> {
    let def = ssa.def_of(v);
    let block = ssa.block(def.block);
    block
        .phis
        .iter()
        .chain(block.body.iter())
        .find(|inst| inst.value == v)
}

// ── Alias-Aware Sanitization ────────────────────────────────────────────

/// Whether defining a plain identifier can write through to a copy of it.
///
/// CFG lowering drops `&x` / `&mut x` and C++ reference binders, so
/// `p := &cmd` (Go), `let b = &mut a` (Rust) and `T& b = a` (C++) reach SSA
/// as the plain copy `p = cmd`, and the later `*p = v` / `b = v` defines the
/// pointer's own name.  In those languages the name-level alias groups are
/// what carries the write back to the pointee.  Everywhere else rebinding a
/// local never changes its copies: `b = a; b = req.query.c` leaves `a` alone
/// and `b = escape(b)` does not sanitize `a`.  Writes through a shared object
/// (`b.f = v`, `b.push(v)`) go through the dotted-path branch, the receiver
/// value and the points-to cells instead. A newly declared Go local is also
/// a new storage location, even if other blocks used the same name.
pub(super) fn plain_ident_rebind_may_write_through(
    lang: Lang,
    inst: &SsaInst,
    info: &NodeInfo,
) -> bool {
    matches!(lang, Lang::Go | Lang::Rust | Lang::C | Lang::Cpp)
        && !(info.distinct_go_binding && inst.var_name == info.taint.defines)
}

/// The values a plain-identifier definition at `inst` must update besides
/// itself, in a language where rebinding cannot write through: the copies
/// copy propagation eliminated in favour of `inst.value`.  A stale reference
/// to such a copy (a `Return` terminator or a FieldProj receiver, which copy
/// propagation does not rewrite) still reads the value defined here.
fn plain_ident_copy_targets(
    inst: &SsaInst,
    aliases: &crate::ssa::alias::BaseAliasResult,
) -> SmallVec<[SsaValue; 8]> {
    aliases.copies_of(inst.value).collect()
}

/// True when the definition of `def` can execute before the definition of
/// `at`: it sits earlier in the same block, or its block reaches `at`'s block.
/// A definition on a sibling branch never precedes the other arm.
fn def_precedes(ssa: &SsaBody, def: SsaValue, at: SsaValue) -> bool {
    let (Some(d), Some(a)) = (
        ssa.value_defs.get(def.0 as usize),
        ssa.value_defs.get(at.0 as usize),
    ) else {
        return false;
    };
    if d.block == a.block {
        return def.0 < at.0;
    }
    let mut seen = vec![false; ssa.blocks.len()];
    let mut stack = vec![d.block];
    while let Some(b) = stack.pop() {
        let Some(blk) = ssa.blocks.get(b.0 as usize) else {
            continue;
        };
        for &succ in &blk.succs {
            if succ == a.block {
                return true;
            }
            if let Some(slot) = seen.get_mut(succ.0 as usize)
                && !*slot
            {
                *slot = true;
                stack.push(succ);
            }
        }
    }
    false
}

/// After sanitizing `inst`, propagate the sanitization to must-aliased field paths.
///
/// When `alias.data` is sanitized and `alias` and `obj` are base aliases (from
/// copy propagation), this function also sanitizes `obj.data` in the taint state.
/// For plain idents (no dot), sanitizing `alias` also sanitizes `obj` in the
/// languages where rebinding can write through (see
/// [`plain_ident_rebind_may_write_through`]); elsewhere only the eliminated
/// copies of `inst.value` itself follow it.
pub(in crate::taint::ssa_transfer) fn propagate_sanitization_to_aliases(
    inst: &SsaInst,
    state: &mut SsaTaintState,
    sanitizer_bits: Cap,
    aliases: &crate::ssa::alias::BaseAliasResult,
    ssa: &SsaBody,
    binding_may_write_through_to_aliases: bool,
) {
    let var_name = match inst.var_name.as_deref() {
        Some(n) => n,
        None => return,
    };

    // Split into base and suffix: "alias.data" → ("alias", ".data"); "alias" → ("alias", "")
    let (base, suffix) = match var_name.find('.') {
        Some(pos) => (&var_name[..pos], &var_name[pos..]),
        None => (var_name, ""),
    };

    let to_sanitize: SmallVec<[SsaValue; 8]> =
        if suffix.is_empty() && !binding_may_write_through_to_aliases {
            plain_ident_copy_targets(inst, aliases)
        } else {
            let alias_bases = match aliases.aliases_of(base) {
                Some(bases) => bases,
                None => return,
            };
            // Collect SsaValues to sanitize (avoid borrowing state while iterating).
            state
                .values
                .iter()
                .filter_map(|&(v, ref t)| {
                    if t.caps.is_empty() {
                        return None;
                    }
                    let vdef_name = ssa.value_defs.get(v.0 as usize)?.var_name.as_deref()?;

                    // For each alias base, check if the value's var_name matches
                    // the aliased field path.
                    for alias_base in alias_bases {
                        if alias_base == base {
                            continue; // skip self, already sanitized
                        }
                        if suffix.is_empty() {
                            // Plain ident: look for exact match on alias base
                            if vdef_name == alias_base.as_str() {
                                return Some(v);
                            }
                        } else if vdef_name.len() == alias_base.len() + suffix.len()
                            && vdef_name.starts_with(alias_base.as_str())
                            && vdef_name.ends_with(suffix)
                        {
                            // Dotted path: vdef_name == "{alias_base}{suffix}"
                            return Some(v);
                        }
                    }
                    None
                })
                .collect()
        };

    for v in to_sanitize {
        if let Some(taint) = state.get(v) {
            let new_caps = taint.caps & !sanitizer_bits;
            if new_caps.is_empty() {
                state.remove(v);
            } else {
                state.set(
                    v,
                    VarTaint {
                        caps: new_caps,
                        origins: taint.origins.clone(),
                        uses_summary: taint.uses_summary,
                    },
                );
            }
        }
    }
}

// ── Alias-Aware Taint Propagation ───────────────────────────────────────

/// After taint assignment to `inst`, propagate taint to must-aliased field paths.
///
/// When `obj.data` receives taint and `obj` and `alias` are base aliases (from
/// copy propagation), this function also taints `alias.data` in the taint state.
/// For plain idents (no dot), tainting `obj` also taints `alias` in the
/// languages where rebinding can write through (see
/// [`plain_ident_rebind_may_write_through`]); elsewhere only the eliminated
/// copies of `inst.value` itself pick the taint up.
///
/// Uses only the existing `BaseAliasResult` alias groups, no new alias inference.
pub(in crate::taint::ssa_transfer) fn propagate_taint_to_aliases(
    inst: &SsaInst,
    state: &mut SsaTaintState,
    taint_caps: Cap,
    taint_origins: &SmallVec<[TaintOrigin; 2]>,
    aliases: &crate::ssa::alias::BaseAliasResult,
    ssa: &SsaBody,
    binding_may_write_through_to_aliases: bool,
) {
    let var_name = match inst.var_name.as_deref() {
        Some(n) => n,
        None => return,
    };

    // Split into base and suffix: "obj.data" → ("obj", ".data"); "obj" → ("obj", "")
    let (base, suffix) = match var_name.find('.') {
        Some(pos) => (&var_name[..pos], &var_name[pos..]),
        None => (var_name, ""),
    };

    let to_taint: SmallVec<[SsaValue; 8]> =
        if suffix.is_empty() && !binding_may_write_through_to_aliases {
            plain_ident_copy_targets(inst, aliases)
        } else {
            let alias_bases = match aliases.aliases_of(base) {
                Some(bases) => bases,
                None => return,
            };
            // Collect SsaValues to taint. Iterate value_defs (not state.values)
            // because target alias values may not yet be in the taint state.
            ssa.value_defs
                .iter()
                .enumerate()
                .filter_map(|(idx, vdef)| {
                    let vdef_name = vdef.var_name.as_deref()?;
                    for alias_base in alias_bases {
                        if alias_base == base {
                            continue; // skip self, already tainted
                        }
                        if suffix.is_empty() {
                            // Plain ident: look for exact match on alias base
                            if vdef_name == alias_base.as_str() {
                                return Some(SsaValue(idx as u32));
                            }
                        } else if vdef_name.len() == alias_base.len() + suffix.len()
                            && vdef_name.starts_with(alias_base.as_str())
                            && vdef_name.ends_with(suffix)
                        {
                            // Dotted path: vdef_name == "{alias_base}{suffix}"
                            return Some(SsaValue(idx as u32));
                        }
                    }
                    None
                })
                // A literal or declaration-only definition of an alias name (the
                // `'name'` arm of `order = ok ? s : 'name'`) holds no data from the
                // tainted value, so it is never a copy target.  The exception is
                // a pointee written through a pointer (`cmd := "ls"; p := &cmd;
                // *p = src`): its initial literal is the definition the write
                // replaces, so it is a target when it comes before the write.
                .filter(|v| {
                    !matches!(op_for_value(ssa, *v), Some(SsaOp::Const(_) | SsaOp::Nop))
                        || (suffix.is_empty()
                            && binding_may_write_through_to_aliases
                            && def_precedes(ssa, *v, inst.value))
                })
                .collect()
        };

    for v in to_taint {
        if let Some(existing) = state.get(v) {
            // Union caps and origins into existing taint
            let merged_caps = existing.caps | taint_caps;
            let mut merged_origins = existing.origins.clone();
            for orig in taint_origins {
                push_origin_bounded(&mut merged_origins, *orig);
            }
            state.set(
                v,
                VarTaint {
                    caps: merged_caps,
                    origins: merged_origins,
                    uses_summary: existing.uses_summary,
                },
            );
        } else {
            // No existing taint, set fresh
            state.set(
                v,
                VarTaint {
                    caps: taint_caps,
                    origins: taint_origins.clone(),
                    uses_summary: false,
                },
            );
        }
    }
}
