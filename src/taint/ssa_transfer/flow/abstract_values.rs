use crate::taint::ssa_transfer::*;

/// Resolve a URL builder's `(base)` arg to a concrete origin string when
/// either (a) the call site recorded a syntactic string literal at
/// `base_idx`, or (b) the SSA value at that arg position carries an
/// abstract-string singleton domain (typical for
/// `const BASE = "https://..."; new URL(path, BASE)`).
///
/// Returning `Some(s)` means the prefix-lock arm can seed the result's
/// [`StringFact`] via [`StringFact::from_url_with_base`].
fn url_builder_concrete_base(
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    abs: &AbstractState,
    base_idx: usize,
) -> Option<String> {
    if let Some(s) = info
        .call
        .arg_string_literals
        .get(base_idx)
        .and_then(|s| s.as_deref())
    {
        return Some(s.to_string());
    }
    // A base built by a call can be anything the callee returns, and a group
    // with several values is an expression over several names: neither is
    // the single constant the domain below describes.
    if info.arg_callees.get(base_idx).is_some_and(Option::is_some) {
        return None;
    }
    let bv = match args.get(base_idx) {
        Some(group) if group.len() == 1 => group[0],
        _ => return None,
    };
    let dom = abs.get(bv).string.domain?;
    if dom.len() == 1 {
        Some(dom.into_iter().next().expect("len==1 guards index"))
    } else {
        None
    }
}

/// String knowledge for a URL-bearing argument of a call:
/// the inline literal, the literal head of an inline `"/v1/" + p` /
/// template / f-string argument, or, for a plain variable argument, the
/// variable's abstract fact.  An argument that is itself a call result has no
/// usable fact, since the callee may rewrite the text.
pub(in crate::taint::ssa_transfer) fn url_argument_fact(
    info: &NodeInfo,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    abs: &AbstractState,
    path_idx: usize,
) -> crate::abstract_interp::StringFact {
    use crate::abstract_interp::StringFact;
    if let Some(Some(lit)) = info.call.arg_string_literals.get(path_idx) {
        return StringFact::exact(lit);
    }
    if let Some(Some(prefix)) = info.call.arg_string_prefixes.get(path_idx) {
        return StringFact::from_prefix(prefix);
    }
    // Only an argument that is exactly a name has the name's fact: a slice
    // or a call over it can drop the head that keeps the host.
    bare_name_arg(info, callee, args, path_idx)
        .map(|v| abs.get(v).string)
        .unwrap_or_else(StringFact::top)
}

/// Abstract value of an integer constant.
pub(in crate::taint::ssa_transfer) fn int_const_value(
    n: i64,
) -> crate::abstract_interp::AbstractValue {
    use crate::abstract_interp::{AbstractValue, BitFact, IntervalFact, PathFact, StringFact};
    AbstractValue {
        interval: IntervalFact::exact(n),
        string: StringFact::top(),
        bits: BitFact::from_const(n),
        path: PathFact::top(),
    }
}

/// Abstract value of a string constant.
///
/// The PathFact axes come from the *literal* content.  An empty string has no
/// `..` segment and no absolute root, both axes proven safe, so a Const `""`
/// (Python / JS / TS / Java rejection-arm sentinel) carries a path-safe fact
/// even without a per-language allocator recogniser like Rust's
/// `String::new()`.  Non-empty literals also surface their own
/// dotdot/absolute axes when the literal text proves them.
///
/// The `Const` transfer and the body's constant table both build their facts
/// here, so the table entry equals what the transfer would store and the
/// state does not keep a copy of it.
pub(in crate::taint::ssa_transfer) fn string_const_value(
    s: &str,
) -> crate::abstract_interp::AbstractValue {
    use crate::abstract_interp::{AbstractValue, BitFact, IntervalFact, PathFact, StringFact};
    let mut pf = PathFact::top();
    if !s.contains("..") {
        pf = pf.with_dotdot_cleared();
    }
    if !(s.starts_with('/') || s.starts_with('\\')) {
        pf = pf.with_absolute_cleared();
    }
    AbstractValue {
        interval: IntervalFact::top(),
        string: StringFact::exact(s),
        bits: BitFact::top(),
        path: pf,
    }
}

/// Compute abstract values for an SSA instruction.
///
/// Propagates interval and string domain facts forward through constants,
/// copies, binary arithmetic, and concatenation. Conservative (Top) for
/// unknown operations (calls, sources, params).
///
/// `lang` is consulted only for language-specific transfer rules (currently
/// Rust path primitives, `fs::canonicalize`, `.starts_with`, etc.); `None`
/// disables them and matches the pre-PathFact behaviour exactly.
pub(in crate::taint::ssa_transfer) fn transfer_abstract(
    inst: &SsaInst,
    cfg: &Cfg,
    abs: &mut AbstractState,
    lang: Option<Lang>,
) {
    transfer_abstract_inner(inst, cfg, abs, lang);
    // A variable that can change behind the SSA form's back (`&p`, a closure
    // write) keeps no excluded-character claim.
    if cfg[inst.cfg_node].aliased_def {
        let mut value = abs.get(inst.value);
        if value.string.has_exclusions() {
            value.string = value.string.without_exclusions();
            abs.set(inst.value, value);
        }
    }
}

fn transfer_abstract_inner(inst: &SsaInst, cfg: &Cfg, abs: &mut AbstractState, lang: Option<Lang>) {
    use crate::abstract_interp::{AbstractValue, BitFact, IntervalFact, PathFact, StringFact};
    use crate::cfg::BinOp;

    let info = &cfg[inst.cfg_node];
    // Text-only questions about the callee, answered once per distinct callee.
    let facts = match &inst.op {
        SsaOp::Call { callee, .. } => call_text_facts(
            lang,
            callee,
            info.call.outer_callee.as_deref(),
            info.call.is_constructor,
        ),
        _ => CallTextFacts::default(),
    };
    match &inst.op {
        SsaOp::Const(Some(text)) => {
            let trimmed = text.trim();
            if let Ok(n) = trimmed.parse::<i64>() {
                abs.set(inst.value, int_const_value(n));
            } else if is_string_const(trimmed) {
                abs.set(
                    inst.value,
                    string_const_value(&strip_string_quotes(trimmed)),
                );
            }
            // Bool/Null/other: leave as Top
        }

        // Phase 08 / Phase 14: `(base, path)` URL builder origin-lock.
        // When the base arg is a literal (read off
        // `info.call.arg_string_literals[base_idx]`) or a const-bound
        // identifier whose abstract `StringFact.domain` is a singleton
        // (e.g. `const BASE = "https://api.cal.com"; new URL(path, BASE)`),
        // seed the result's [`StringFact`] so `is_string_safe_for_ssrf` can
        // suppress the SSRF sink at the downstream HTTP call.  The arg
        // position table lives in [`crate::ssa::type_facts::url_builder_arg_indices`]:
        // JS/TS `new URL(path, base)`, Python `urljoin(base, path)`, Go
        // `url.JoinPath(base, ...)`, Java `new URL(URL, spec)`, Ruby
        // `URI.join(base, path)`.
        //
        // Reference resolution is not concatenation: an absolute or
        // protocol-relative path replaces the base's host, so the origin
        // stays pinned only when the path is provably a relative reference
        // (`StringFact::from_url_with_base`).  Go `JoinPath` appends path
        // segments and pins the origin whatever they hold.
        //
        // This arm owns every two-argument builder call.  The generic
        // string-prefix arms below read the *first* argument, which for
        // `urljoin(base, path)` is the base and for `new URL(path, base)`
        // the attacker's path, and would lock the origin of a builder whose
        // base is unknown.  A builder without a concrete base leaves its
        // result Top.
        SsaOp::Call { callee, args, .. } if args.len() >= 2 && facts.url_builder.is_some() => {
            let lang_u = lang.expect("a URL builder fact implies a language");
            let (path_idx, base_idx) = facts.url_builder.expect("guard ensures Some");
            if let Some(base) = url_builder_concrete_base(info, args, abs, base_idx) {
                let path_fact = url_argument_fact(info, callee, args, abs, path_idx);
                let string = if crate::ssa::type_facts::url_builder_appends_path(lang_u) {
                    StringFact::from_url_joined_path(&base, &path_fact)
                } else {
                    StringFact::from_url_with_base(&base, &path_fact)
                };
                abs.set(
                    inst.value,
                    AbstractValue {
                        interval: IntervalFact::top(),
                        string,
                        bits: BitFact::top(),
                        path: PathFact::top(),
                    },
                );
            }
        }

        // Template-literal / string-prefix override: when the RHS is
        // `\`scheme://host/…${x}\`` or `"scheme://host/" + x`, seed the
        // result's StringFact prefix regardless of interpolation arity. Taint
        // still flows through the normal taint lattice; the prefix is only
        // consumed by `is_string_safe_for_ssrf` to suppress SSRF sinks on
        // fixed-host URLs. Placed before the arithmetic/copy arms so it wins
        // over the default Top StringFact.
        SsaOp::Assign(_) if info.string_prefix.is_some() => {
            let prefix = info.string_prefix.as_deref().unwrap();
            // `"/" + name`: the literal followed by whatever the name holds.
            let string = match &inst.op {
                SsaOp::Assign(uses) if info.string_concat_tail && uses.len() == 1 => {
                    StringFact::exact(prefix).concat(&abs.get(uses[0]).string)
                }
                _ => StringFact::from_prefix(prefix),
            };
            abs.set(
                inst.value,
                AbstractValue {
                    interval: IntervalFact::top(),
                    string,
                    bits: BitFact::top(),
                    path: PathFact::top(),
                },
            );
        }

        SsaOp::Assign(uses) if uses.len() == 1 => {
            // Single-use Assign with bin_op + literal operand.
            // When a binary expression like `x & 0x07` has one identifier use
            // and one numeric literal, the SSA sees only the identifier (1 use).
            // Use bin_op_const from the CFG node to reconstruct the full binary
            // operation for abstract transfer.
            if let (Some(bin_op), Some(const_val)) = (info.bin_op, info.bin_op_const) {
                let var_abs = abs.get(uses[0]);
                let const_abs = AbstractValue {
                    interval: IntervalFact::exact(const_val),
                    string: StringFact::top(),
                    bits: BitFact::from_const(const_val),
                    path: PathFact::top(),
                };
                let result_interval = match bin_op {
                    BinOp::Add => var_abs.interval.add(&const_abs.interval),
                    BinOp::Sub => var_abs.interval.sub(&const_abs.interval),
                    BinOp::Mul => var_abs.interval.mul(&const_abs.interval),
                    BinOp::Div => var_abs.interval.div(&const_abs.interval),
                    BinOp::Mod => var_abs.interval.modulo(&const_abs.interval),
                    BinOp::BitAnd => var_abs.interval.bit_and(&const_abs.interval),
                    BinOp::BitOr => var_abs.interval.bit_or(&const_abs.interval),
                    BinOp::BitXor => var_abs.interval.bit_xor(&const_abs.interval),
                    BinOp::LeftShift => var_abs.interval.left_shift(&const_abs.interval),
                    BinOp::RightShift => var_abs.interval.right_shift(&const_abs.interval),
                    BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq => IntervalFact {
                        lo: Some(0),
                        hi: Some(1),
                    },
                };
                let result_bits = match bin_op {
                    BinOp::BitAnd => var_abs.bits.bit_and(&const_abs.bits),
                    BinOp::BitOr => var_abs.bits.bit_or(&const_abs.bits),
                    BinOp::BitXor => var_abs.bits.bit_xor(&const_abs.bits),
                    BinOp::LeftShift => var_abs.bits.left_shift(&const_abs.interval),
                    BinOp::RightShift => var_abs.bits.right_shift(&const_abs.interval),
                    _ => BitFact::top(),
                };
                let val = AbstractValue {
                    interval: result_interval,
                    string: StringFact::top(),
                    bits: result_bits,
                    path: PathFact::top(),
                };
                if !val.is_top() {
                    abs.set(inst.value, val);
                }
            } else {
                // Copy: propagate abstract value (including bits)
                let src = abs.get(uses[0]);
                if !src.is_top() {
                    abs.set(inst.value, src);
                }
            }
        }

        SsaOp::Assign(uses) if uses.len() == 2 => {
            let lhs_abs = abs.get(uses[0]);
            let rhs_abs = abs.get(uses[1]);

            if let Some(bin_op) = info.bin_op {
                // Known operator → apply interval transfer
                let result_interval = match bin_op {
                    BinOp::Add => lhs_abs.interval.add(&rhs_abs.interval),
                    BinOp::Sub => lhs_abs.interval.sub(&rhs_abs.interval),
                    BinOp::Mul => lhs_abs.interval.mul(&rhs_abs.interval),
                    BinOp::Div => lhs_abs.interval.div(&rhs_abs.interval),
                    BinOp::Mod => lhs_abs.interval.modulo(&rhs_abs.interval),
                    BinOp::BitAnd => lhs_abs.interval.bit_and(&rhs_abs.interval),
                    BinOp::BitOr => lhs_abs.interval.bit_or(&rhs_abs.interval),
                    BinOp::BitXor => lhs_abs.interval.bit_xor(&rhs_abs.interval),
                    BinOp::LeftShift => lhs_abs.interval.left_shift(&rhs_abs.interval),
                    BinOp::RightShift => lhs_abs.interval.right_shift(&rhs_abs.interval),
                    // Comparisons produce boolean 0/1
                    BinOp::Eq
                    | BinOp::NotEq
                    | BinOp::Lt
                    | BinOp::LtEq
                    | BinOp::Gt
                    | BinOp::GtEq => IntervalFact {
                        lo: Some(0),
                        hi: Some(1),
                    },
                };
                // For Add: also handle string concatenation (+ is overloaded)
                let result_string = if bin_op == BinOp::Add {
                    lhs_abs.string.concat(&rhs_abs.string)
                } else {
                    StringFact::top()
                };
                // Bitwise transfer via BitFact subdomain
                let result_bits = match bin_op {
                    BinOp::BitAnd => lhs_abs.bits.bit_and(&rhs_abs.bits),
                    BinOp::BitOr => lhs_abs.bits.bit_or(&rhs_abs.bits),
                    BinOp::BitXor => lhs_abs.bits.bit_xor(&rhs_abs.bits),
                    BinOp::LeftShift => lhs_abs.bits.left_shift(&rhs_abs.interval),
                    BinOp::RightShift => lhs_abs.bits.right_shift(&rhs_abs.interval),
                    _ => BitFact::top(),
                };
                let val = AbstractValue {
                    interval: result_interval,
                    string: result_string,
                    bits: result_bits,
                    path: PathFact::top(),
                };
                if !val.is_top() {
                    abs.set(inst.value, val);
                }
            } else {
                // Unknown operator: conservative for interval and bits,
                // but still propagate string concat (prefix from LHS, suffix from RHS)
                let string_result = lhs_abs.string.concat(&rhs_abs.string);
                if !string_result.is_top() {
                    abs.set(
                        inst.value,
                        AbstractValue {
                            interval: IntervalFact::top(),
                            string: string_result,
                            bits: BitFact::top(),
                            path: PathFact::top(),
                        },
                    );
                }
            }
        }

        // Phase 14 — single-arg URL/URI constructor StringFact passthrough.
        // `new URL(spec)` (Java/JS), plus the static factory list in
        // [`crate::ssa::type_facts::is_url_single_arg_factory`] — when the
        // single argument's StringFact carries a locked-host prefix
        // (typically from a literal+tainted concat), propagate it onto
        // the constructed URL value so a downstream receiver sink like
        // `u.openStream()` / `u.openConnection()` can consult the prefix
        // through `is_abstract_safe_for_sink`.  Strictly additive: the
        // 2-arg `(base, path)` shape is handled by the
        // `url_builder_arg_indices` arm above; this single-arg arm only
        // fires when that arm doesn't.  A two-argument `(path, base)` call is
        // the builder arm's; only the single-argument form passes its
        // argument through.
        SsaOp::Call { callee, args, .. } if facts.url_single_arg && args.len() < 2 => {
            // A literal argument has no SSA use, so it is read off the node:
            // `URL base = new URL("https://api.example.com/")` is what a later
            // `new URL(base, spec)` resolves against.
            let literal_arg = node_describes_call(info, callee)
                .then(|| info.call.arg_string_literals.first())
                .flatten()
                .and_then(|l| l.as_deref());
            let arg_string = match (args.first().and_then(|g| g.first().copied()), literal_arg) {
                (Some(pv), _) => abs.get(pv).string,
                (None, Some(lit)) => StringFact::exact(lit),
                (None, None) => StringFact::top(),
            };
            if !arg_string.is_top() {
                abs.set(
                    inst.value,
                    AbstractValue {
                        interval: IntervalFact::top(),
                        string: arg_string,
                        bits: BitFact::top(),
                        path: PathFact::top(),
                    },
                );
            }
        }

        // Known integer-producing calls get a bounded interval so downstream
        // arithmetic transfer produces useful facts (e.g. parseInt(x) * 10).
        // Unknown calls: implicit Top (don't store).
        SsaOp::Call { .. } if facts.int_producing => {
            abs.set(
                inst.value,
                AbstractValue {
                    interval: IntervalFact {
                        lo: Some(i32::MIN as i64),
                        hi: Some(i32::MAX as i64),
                    },
                    string: StringFact::top(),
                    bits: BitFact::top(),
                    path: PathFact::top(),
                },
            );
        }

        // Go string functions whose result keeps part of what the input
        // proves: `strings.Trim*` leaves a first character outside the
        // cutset, `strings.ReplaceAll` removes a character, `fmt.Sprintf`
        // concatenates its format with its arguments.
        SsaOp::Call { callee, args, .. }
            if lang == Some(Lang::Go) && go_string_fn(callee).is_some() =>
        {
            if let Some(string) = go_string_call_fact(callee, info, args, abs) {
                abs.set(
                    inst.value,
                    AbstractValue {
                        interval: IntervalFact::top(),
                        string,
                        bits: BitFact::top(),
                        path: PathFact::top(),
                    },
                );
            }
        }

        // Path-primitive calls, per-language classifiers map known stdlib
        // sanitisers (`fs::canonicalize`, `os.path.normpath`,
        // `path.normalize`, `filepath.Clean`, `Path.normalize()`,
        // `File.expand_path`, `realpath`, `std::filesystem::canonical`)
        // onto a PathFact effect on the result.  See
        // `crate::abstract_interp::path_domain::classify_path_primitive_for_lang`.
        //
        // Rust-only (gated by inner `matches!(lang, Some(Lang::Rust))` checks):
        //   * `s.replace("..", "")` clears the `..` axis.
        //   * Structural variant-wrapper transparency (`Some(s)` / `Ok(s)`).
        //   * Zero-arg fresh-allocator constructor (`String::new()`).
        //
        // Other supported languages get the path-primitive transfer only;
        // their grammar-specific extensions would slot in here behind a
        // similar inner gate.
        SsaOp::Call {
            callee,
            args,
            receiver,
            ..
        } if lang.is_some() => {
            // Determine the "input" SSA value: receiver for method calls,
            // first positional arg for free-function calls.
            let input_val = receiver
                .as_ref()
                .copied()
                .or_else(|| args.first().and_then(|g| g.first().copied()));
            let mut input_fact = input_val
                .map(|v| abs.get(v).path)
                .unwrap_or_else(PathFact::top);
            // A value that starts with `/` is rooted, whether the text is a
            // tracked variable (`"/" + name`) or the call's own first argument
            // (`filepath.Clean("/" + name)`).  The node describes the call
            // only when the SSA call is the node's own call, not one nested in
            // an argument of the statement's outer call.
            if input_fact.absolute == crate::abstract_interp::Tri::Maybe {
                let rooted = |p: &str| p.starts_with('/') || p.starts_with('\\');
                // The value read is the call's own first argument, and only
                // when that argument is exactly a name: `p[1:]` or a call on
                // `p` drops the leading `/` that `p`'s prefix shows.
                let by_value = receiver.is_none()
                    && bare_name_arg(info, callee, args, 0)
                        .is_some_and(|v| abs.get(v).string.prefix.as_deref().is_some_and(rooted));
                let by_arg = node_describes_call(info, callee)
                    && info
                        .call
                        .arg_string_prefixes
                        .first()
                        .and_then(|p| p.as_deref())
                        .is_some_and(rooted);
                if by_value || by_arg {
                    input_fact.absolute = crate::abstract_interp::Tri::Yes;
                }
            }

            // Primary path-producing primitives, per-language dispatch.
            let lang_unwrapped = lang.expect("guard ensures lang.is_some()");
            if lang_unwrapped == Lang::Rust
                && info.path_leaf_value
                && node_describes_call(info, callee)
            {
                // `Path::new(s).file_name()` and its string conversions: one
                // normal component, never `..`, `.`, a separator or a root.
                // The node flag is set only for a `std::path` receiver.
                let fact = PathFact::top()
                    .with_dotdot_cleared()
                    .with_absolute_cleared();
                abs.set(inst.value, AbstractValue::with_path_fact(fact));
            } else if let Some(pf) =
                segment_join_under_rooted_base(lang_unwrapped, callee, info, args, abs)
            {
                abs.set(inst.value, AbstractValue::with_path_fact(pf));
            } else if let Some(pf) =
                crate::abstract_interp::path_domain::classify_path_primitive_for_lang(
                    lang_unwrapped,
                    callee,
                    &input_fact,
                )
            {
                abs.set(inst.value, AbstractValue::with_path_fact(pf));
            } else if matches!(lang, Some(Lang::Rust)) {
                // Rust-specific: `.replace(...)` sanitiser, variant-wrapper
                // transparency, and zero-arg fresh-allocator transfer.
                // These rely on Rust grammar conventions (scoped `Type::method`,
                // upper-camel-case variant ctor) that don't generalise.
                //
                // `.replace(...)` sanitiser on a string receiver.  The Call
                // result re-binds the sanitised string; downstream
                // `Path::new` / `PathBuf::from` carries the cleared axis.
                // The literal needle is read from the first argument's
                // StringFact (exact value), which `SsaOp::Const` seeds for
                // string literals during the same pass.
                let leaf = crate::callgraph::callee_leaf_name(callee);
                let mut handled = false;
                if leaf == "replace" {
                    if let Some(first_arg) = args.first().and_then(|g| g.first()) {
                        let arg_string = abs.get(*first_arg).string;
                        let needle = arg_string
                            .domain
                            .as_ref()
                            .and_then(|d| (d.len() == 1).then(|| d[0].clone()));
                        if let Some(needle) = needle {
                            let mut new_fact = input_fact;
                            let mut narrowed = false;
                            if needle == ".." {
                                new_fact = new_fact.with_dotdot_cleared();
                                narrowed = true;
                            } else if needle == "/" || needle == "\\" {
                                new_fact = new_fact.with_absolute_cleared();
                                narrowed = true;
                            }
                            if narrowed {
                                abs.set(inst.value, AbstractValue::with_path_fact(new_fact));
                                handled = true;
                            }
                        }
                    }
                }

                // Structural variant-wrapper transparency.  When a call is
                // a one-positional-argument variant / type constructor
                // (receiver-less; callee leaf begins with ASCII upper-case
                //, the
                // [`crate::abstract_interp::path_domain::is_structural_variant_ctor`]
                // gate), its result inherits the joined PathFact of every
                // SSA value the lowering recorded for that single
                // positional argument.  Covers `Some(s)`, `Ok(s)`,
                // `Err(s)`, `Box::new(s)`, and user-defined single-field
                // variants / tuple structs alike, the classification is
                // deliberately name-agnostic, so a freshly introduced
                // wrapper variant participates without code change.
                //
                // Positional arity is read from the CFG's
                // `info.call.arg_uses` (the authoritative list), not
                // from `args.len()`: SSA lowering appends an implicit
                // group of chained-call uses after the positional
                // groups, so `args.len()` over-counts.  For the
                // positional group itself we join the PathFacts across
                // all contributing SsaValues, chained calls inside the
                // argument (`Some(s.to_string())`) surface every uses'
                // value; the join picks the most precise axis each
                // value proves.
                if !handled
                    && receiver.is_none()
                    && info.call.arg_uses.len() == 1
                    && crate::abstract_interp::path_domain::is_structural_variant_ctor(callee)
                {
                    if let Some(group) = args.first() {
                        let mut joined_inner: Option<PathFact> = None;
                        for &v in group {
                            let f = abs.get(v).path;
                            if f.is_top() {
                                continue;
                            }
                            joined_inner = Some(match joined_inner {
                                None => f,
                                Some(prev) => prev.join(&f),
                            });
                        }
                        if let Some(inner_fact) = joined_inner {
                            abs.set(inst.value, AbstractValue::with_path_fact(inner_fact));
                            handled = true;
                        }
                    }
                }

                // Structural zero-argument allocator / constructor.
                // Callee is a Rust scoped identifier (contains `::`) whose
                // parent segment (e.g. `String` in `String::new`) begins
                // with ASCII upper-case, the call has no receiver and no
                // arguments, and the node carries no Source label ,
                // i.e. the helper is a fresh-allocation entry point, not
                // an external-input read.  Zero inputs ⇒ the result
                // carries no attacker-controlled path content and is
                // provably free of `..` components and absolute roots.
                // This closes the early-return path of sanitisers whose
                // rejection returns `String::new()` / `PathBuf::new()` /
                // etc., without a hard-coded allocator name list.
                if !handled
                    && receiver.is_none()
                    && args.is_empty()
                    && has_typeprefix_upper_scoped(callee)
                    && !has_source_label_on_node(info)
                {
                    let fact = PathFact::top()
                        .with_dotdot_cleared()
                        .with_absolute_cleared();
                    abs.set(inst.value, AbstractValue::with_path_fact(fact));
                }
            }
        }

        SsaOp::Source | SsaOp::CatchParam | SsaOp::Param { .. } => {
            // Untrusted / unknown: Top (no abstract knowledge)
        }

        _ => {}
    }

    // Prefix-from-CFG for Call instructions whose result is the variable
    // binding (e.g. `url = wrapper('lit' + userPath)`).  The CFG node carries
    // `string_prefix` extracted from the call's URL argument; without it the
    // Call result's StringFact is Top and downstream SSRF suppression
    // (`is_call_abstract_safe` looking at `axios.get(url)`'s own first arg)
    // cannot read the lock.  It only fills in the string component, after the
    // arms above, so a path primitive (`Clean("/data/" + f)`) keeps its
    // PathFact.  A `(base, path)` URL builder never takes it: the prefix
    // belongs to an argument, not to the URL the builder resolves.
    if let (SsaOp::Call { args, .. }, Some(prefix)) = (&inst.op, info.string_prefix.as_deref()) {
        let is_url_builder = args.len() >= 2 && facts.url_builder.is_some();
        if !is_url_builder {
            let mut value = abs.get(inst.value);
            // `"/" + f(x)`: the literal followed by the call's own result,
            // when this is the call the node's right-hand side ends in.
            if info.string_concat_tail
                && info.call.callee.as_deref() == callee_of(&inst.op)
                && !value.string.is_bottom()
            {
                value.string = StringFact::exact(prefix).concat(&value.string);
                abs.set(inst.value, value);
            } else if value.string.is_top() {
                value.string = StringFact::from_prefix(prefix);
                abs.set(inst.value, value);
            }
        }
    }
}

/// Drop what the abstract domains know about `v`: a call has written into the
/// buffer it names (`file.read_to_end(&mut buf)`), so the facts of the
/// allocation that came before (an empty `Vec::new()`) no longer describe it.
pub(in crate::taint::ssa_transfer) fn forget_abstract_value(
    state: &mut SsaTaintState,
    v: SsaValue,
) {
    if let Some(abs) = state.abstract_state.as_mut() {
        Arc::make_mut(abs).set(v, crate::abstract_interp::AbstractValue::top());
    }
}

/// The SSA value of positional argument `i` of the call `callee` when the
/// argument is exactly a name (see `CallMeta::arg_bare_names`), so the
/// value's abstract facts are the argument's.  `None` for any other argument
/// shape, for a call the node does not describe, and when the use group does
/// not hold exactly one value.
pub(in crate::taint::ssa_transfer) fn bare_name_arg(
    info: &NodeInfo,
    callee: &str,
    args: &[SmallVec<[SsaValue; 2]>],
    i: usize,
) -> Option<SsaValue> {
    if i >= 64 || info.call.arg_bare_names & (1u64 << i) == 0 {
        return None;
    }
    if !node_describes_call(info, callee) {
        return None;
    }
    match args.get(i) {
        Some(group) if group.len() == 1 => Some(group[0]),
        _ => None,
    }
}

fn callee_of(op: &SsaOp) -> Option<&str> {
    match op {
        SsaOp::Call { callee, .. } => Some(callee.as_str()),
        _ => None,
    }
}

/// Go standard-library string functions with a string-fact transfer.
fn go_string_fn(callee: &str) -> Option<()> {
    matches!(
        callee,
        "strings.Trim"
            | "strings.TrimLeft"
            | "strings.TrimRight"
            | "strings.TrimSpace"
            | "strings.ReplaceAll"
            | "fmt.Sprintf"
    )
    .then_some(())
}

/// String fact of a call to one of [`go_string_fn`], from the literal
/// arguments the node records and the facts of arguments that are bare names.
/// `None` when the call has no usable shape (a cutset that is not a literal,
/// a format with `%[n]d` or `%*d`).
fn go_string_call_fact(
    callee: &str,
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    abs: &AbstractState,
) -> Option<crate::abstract_interp::StringFact> {
    use crate::abstract_interp::StringFact;
    use crate::abstract_interp::string_domain::{AsciiSet, go_literal_value};
    if !node_describes_call(info, callee) {
        return None;
    }
    // The value of string-literal argument `i`, escapes read.
    let literal = |i: usize| -> Option<String> {
        let text = info.call.arg_string_literals.get(i)?.as_deref()?;
        let is_raw = i < 64 && info.call.arg_raw_string_mask & (1u64 << i) != 0;
        go_literal_value(text, is_raw)
    };
    let arg_fact = |i: usize| {
        bare_name_arg(info, callee, args, i)
            .map(|v| abs.get(v).string)
            .unwrap_or_else(StringFact::top)
    };
    match callee {
        "strings.Trim" | "strings.TrimLeft" | "strings.TrimRight" => {
            let cutset = AsciiSet::of_str(&literal(1)?);
            Some(arg_fact(0).trimmed(
                cutset,
                callee != "strings.TrimRight",
                callee != "strings.TrimLeft",
            ))
        }
        "strings.TrimSpace" => {
            Some(arg_fact(0).trimmed(AsciiSet::of_str(" \t\n\x0b\x0c\r"), true, true))
        }
        "strings.ReplaceAll" => {
            // A single character `old` and a literal `new` that lacks it.
            let old_text = literal(1)?;
            let mut chars = old_text.chars();
            let old = chars.next().filter(|c| c.is_ascii())?;
            if chars.next().is_some() {
                return None;
            }
            let new_chars = AsciiSet::of_str(&literal(2)?);
            Some(arg_fact(0).with_char_replaced(old, new_chars))
        }
        "fmt.Sprintf" => go_sprintf_fact(&literal(0)?, arg_fact),
        _ => None,
    }
}

/// `fmt.Sprintf(format, args...)` as a concatenation of the format's literal
/// runs and, for each plain `%s` / `%v` directive, the fact of its argument.
/// Any other directive contributes an unknown string.  `None` for a format
/// with an escape, an explicit argument index or a `*` width, which this does
/// not follow.
fn go_sprintf_fact(
    format: &str,
    arg_fact: impl Fn(usize) -> crate::abstract_interp::StringFact,
) -> Option<crate::abstract_interp::StringFact> {
    use crate::abstract_interp::StringFact;
    if format.contains('\\') {
        return None;
    }
    let mut acc = StringFact::exact("");
    let mut literal_run = String::new();
    let mut next_arg = 1usize;
    let mut chars = format.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '%' {
            literal_run.push(c);
            continue;
        }
        if chars.peek() == Some(&'%') {
            chars.next();
            literal_run.push('%');
            continue;
        }
        if !literal_run.is_empty() {
            acc = acc.concat(&StringFact::exact(&literal_run));
            literal_run.clear();
        }
        let mut plain = true;
        let verb = loop {
            match chars.next()? {
                '[' | '*' => return None,
                v if v.is_ascii_alphabetic() => break v,
                _ => plain = false,
            }
        };
        let segment = if plain && matches!(verb, 's' | 'v') {
            arg_fact(next_arg)
        } else {
            StringFact::top()
        };
        next_arg += 1;
        acc = acc.concat(&segment);
    }
    if !literal_run.is_empty() {
        acc = acc.concat(&StringFact::exact(&literal_run));
    }
    Some(acc)
}

/// True when `info` is the CFG node of the call `callee`, not of an outer
/// call whose argument list the SSA call sits in (`os.ReadFile(filepath.Clean(x))`
/// shares one node between both calls).  Per-argument literals and prefixes on
/// the node belong to the node's own call only.
pub(in crate::taint::ssa_transfer) fn node_describes_call(info: &NodeInfo, callee: &str) -> bool {
    let leaf = |c: &str| c.rsplit(['.', ':']).next().unwrap_or(c).to_string();
    info.call
        .callee
        .as_deref()
        .is_some_and(|node_callee| leaf(node_callee) == leaf(callee))
}

/// PathFact of `filepath.Join(base, elems...)` / `path.join(base, elems...)`
/// when `base` is a rooted literal and no later element can carry a `..`.
///
/// These joins treat every later argument as a path segment and clean the
/// result, so the result stays under `base`: an absolute element does not
/// replace it (unlike Python's `os.path.join`), and `..` is the only way out.
/// `filepath.Join("/var/data", filepath.Clean("/" + name))` and
/// `filepath.Join("/var/data", filepath.Base(name))` qualify; a bare request
/// value does not, and keeps the classifier's `normalized`-only fact.
fn segment_join_under_rooted_base(
    lang: Lang,
    callee: &str,
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    abs: &AbstractState,
) -> Option<crate::abstract_interp::PathFact> {
    use crate::abstract_interp::{PathFact, Tri};
    let is_segment_join = match lang {
        Lang::Go => matches!(callee, "filepath.Join" | "path.Join"),
        Lang::JavaScript | Lang::TypeScript => {
            matches!(callee, "path.join" | "path.posix.join")
        }
        _ => false,
    };
    if !is_segment_join || !node_describes_call(info, callee) {
        return None;
    }
    let base = info.call.arg_string_literals.first()?.as_deref()?;
    if !base.starts_with('/') || base.split('/').any(|seg| seg == "." || seg == "..") {
        return None;
    }
    let positional = info.call.arg_uses.len();
    if positional < 2 {
        return None;
    }
    // Each element is its own path segment run, so a `..` can only come from
    // inside one element.  A non-literal element must be exactly a name whose
    // fact rules `..` out: `clean + "/.."` has the same single SSA use as
    // `clean` but not its fact.
    for i in 1..positional {
        let literal = info
            .call
            .arg_string_literals
            .get(i)
            .and_then(|l| l.as_deref());
        let ok = match literal {
            Some(l) => !l.contains(".."),
            None => bare_name_arg(info, callee, args, i)
                .is_some_and(|v| abs.get(v).path.dotdot == Tri::No),
        };
        if !ok {
            return None;
        }
    }
    let mut fact = PathFact::top().with_dotdot_cleared().with_prefix_lock(base);
    fact.normalized = Tri::Yes;
    fact.absolute = Tri::Yes;
    Some(fact)
}

/// Structural check: does `callee` look like a Rust scoped identifier
/// whose parent segment is a type (upper-camel-case)?
///
/// Used by the zero-argument-allocator arm of `transfer_abstract` to
/// recognise `Type::new` / `Type::default` / `Type::with_capacity` /
/// `Type::empty`, and any user-defined associated allocator, as a
/// fresh-allocation site without hard-coding the leaf name.  The check
/// is deliberately conservative:
///
///   * Must contain at least one `::` separator.
///   * The segment *before* the final leaf must start with an ASCII
///     upper-case letter and contain only ASCII alphanumeric / `_`
///     characters, Rust's grammar for type identifiers.  (Module-only
///     paths like `std::env` don't qualify; the gate fires only on
///     type paths like `String::new`.)
///
/// Returns `false` on empty input or bare function calls.
fn has_typeprefix_upper_scoped(callee: &str) -> bool {
    // `peel_identity_suffix` strips trailing `.unwrap()` etc. so
    // `String::new.unwrap` normalises to `String::new`.  Fallback to the
    // raw callee when peeling produces an empty string.
    let normalised = crate::ssa::type_facts::peel_identity_suffix(callee);
    let normalised = if normalised.is_empty() {
        callee
    } else {
        normalised.as_str()
    };
    let mut segments: smallvec::SmallVec<[&str; 4]> =
        normalised.split("::").filter(|s| !s.is_empty()).collect();
    if segments.len() < 2 {
        return false;
    }
    // Drop trailing method-style `.ident` noise from the leaf segment.
    if let Some(leaf) = segments.last_mut() {
        if let Some(dot_idx) = leaf.find('.') {
            *leaf = &leaf[..dot_idx];
        }
    }
    // Parent is the second-to-last segment.
    let parent = segments[segments.len() - 2];
    let Some(first) = parent.chars().next() else {
        return false;
    };
    if !first.is_ascii_uppercase() {
        return false;
    }
    parent
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// True when `info` carries any [`DataLabel::Source`] label.
///
/// Guards the zero-argument-allocator arm of `transfer_abstract` against
/// mis-classifying external-input readers (e.g. an environment-variable
/// getter that happens to have a scoped upper-camel-case parent
/// segment) as empty allocations.
pub(in crate::taint::ssa_transfer) fn has_source_label_on_node(info: &NodeInfo) -> bool {
    info.taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Source(_)))
}

/// Check if a constant text is a string literal (quoted).
fn is_string_const(text: &str) -> bool {
    (text.starts_with('"') && text.ends_with('"') && text.len() >= 2)
        || (text.starts_with('\'') && text.ends_with('\'') && text.len() >= 2)
}

/// Strip surrounding quotes from a string literal.
fn strip_string_quotes(text: &str) -> String {
    if text.len() >= 2
        && ((text.starts_with('"') && text.ends_with('"'))
            || (text.starts_with('\'') && text.ends_with('\'')))
    {
        text[1..text.len() - 1].to_string()
    } else {
        text.to_string()
    }
}
