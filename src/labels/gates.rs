//! Sink activation by arguments, destination roles, and import context.

#[cfg(not(feature = "dynamic"))]
use super::classifier::receiver_typed_text;
#[cfg(not(feature = "dynamic"))]
use super::matching::head_end;
use super::matching::{CalleeView, match_suffix_cs, starts_with_cs, starts_with_ignore_ascii_case};
#[cfg(feature = "dynamic")]
use super::receivers::aliased_receiver_text;
use super::receivers::import_qualified_texts;
use super::registry::{GATED_LABEL_REGISTRY, GATED_REGISTRY};
use super::{
    ALL_ARGS_PAYLOAD, ClassificationContext, DataLabel, GateActivation, GatedLabelMatch,
    GatedLabelRule, LabelGate, RuntimeLabelRule, classify_all, is_excluded, normalize_chained_call,
};
use smallvec::SmallVec;

/// Classify a call with an optional [`ClassificationContext`] enabling
/// gated rule evaluation.
///
/// This is a strict superset of [`classify_all`]: the same flat-rule
/// matching runs first, then any per-language [`GatedLabelRule`] is
/// evaluated against `ctx`. A `None` context (or a context with no
/// `local_imports`) leaves only the synthetic receiver-type prefix
/// (e.g. `FileSystemPromisesNs.`) able to satisfy the gate.
pub fn classify_all_ctx(
    lang: &str,
    text: &str,
    extra: Option<&[RuntimeLabelRule]>,
    ctx: Option<&ClassificationContext<'_>>,
) -> SmallVec<[DataLabel; 2]> {
    let mut out = classify_all(lang, text, extra);
    classify_gated_into(lang, text, ctx, &mut out);
    out
}

/// Run only the gated-rule pass — skip the flat [`classify_all`] scan.
///
/// Use when the caller has already classified `text` with the flat rules
/// during initial CFG construction and only needs the gate-conditioned
/// labels (which require a per-file [`ClassificationContext`] not
/// available at the original classification site).
pub fn classify_gated_only(
    lang: &str,
    text: &str,
    ctx: Option<&ClassificationContext<'_>>,
) -> SmallVec<[DataLabel; 2]> {
    let mut out = SmallVec::new();
    classify_gated_into(lang, text, ctx, &mut out);
    out
}

fn classify_gated_into(
    lang: &str,
    text: &str,
    ctx: Option<&ClassificationContext<'_>>,
    out: &mut SmallVec<[DataLabel; 2]>,
) {
    for m in classify_gated_matches(lang, text, ctx) {
        if !out.contains(&m.label) {
            out.push(m.label);
        }
    }
}

/// Gated-rule pass that also reports each hit's payload positions, so a
/// caller that attaches the label can restrict the sink to the same args
/// a flat-rule [`SinkGate`](super::SinkGate) would (see [`GatedLabelRule::payload_args`]).
/// Hits are deduped by label; the first rule to contribute a label wins.
pub fn classify_gated_matches(
    lang: &str,
    text: &str,
    ctx: Option<&ClassificationContext<'_>>,
) -> SmallVec<[GatedLabelMatch; 2]> {
    let mut out: SmallVec<[GatedLabelMatch; 2]> = SmallVec::new();
    let gated = match GATED_LABEL_REGISTRY.get(lang).or_else(|| {
        let key = lang.to_ascii_lowercase();
        GATED_LABEL_REGISTRY.get(key.as_str())
    }) {
        Some(g) => *g,
        None => return out,
    };
    if gated.is_empty() {
        return out;
    }

    let view = CalleeView::of(lang, text);
    let text = &*view.text;
    let head = view.head();
    let trimmed = head.trim().as_bytes();
    if is_excluded(lang, trimmed) {
        return out;
    }
    let full_normalized = normalize_chained_call(text);
    let full_norm_bytes = full_normalized.as_bytes();

    #[inline]
    fn push_dedup(
        out: &mut SmallVec<[GatedLabelMatch; 2]>,
        rule: &GatedLabelRule,
        chain_head: bool,
    ) {
        if !out.iter().any(|m| m.label == rule.label) {
            out.push(GatedLabelMatch {
                label: rule.label,
                payload_args: rule.payload_args,
                chain_head,
            });
        }
    }
    // `text` is a chain (`a(..).b`) whose head is what `trimmed` holds.
    let chained = text.contains('(');

    // Pass 1: exact / suffix.
    for rule in gated {
        for raw in rule.matchers {
            let m = raw.as_bytes();
            if m.last() == Some(&b'_') {
                continue;
            }
            let on_chain = match_suffix_cs(full_norm_bytes, m, rule.case_sensitive);
            let on_head = match_suffix_cs(trimmed, m, rule.case_sensitive);
            if (on_head || on_chain) && gate_satisfied(&rule.gate, head, ctx) {
                push_dedup(&mut out, rule, chained && !on_chain);
            }
        }
    }
    // Pass 2: prefix.
    for rule in gated {
        for raw in rule.matchers {
            let m = raw.as_bytes();
            if m.last() == Some(&b'_')
                && (starts_with_cs(trimmed, m, rule.case_sensitive)
                    || starts_with_cs(full_norm_bytes, m, rule.case_sensitive))
                && gate_satisfied(&rule.gate, head, ctx)
            {
                push_dedup(&mut out, rule, false);
            }
        }
    }
    out
}

/// Restricted payload-arg positions for known type-qualified sink callees.
///
/// Phase 07's ORM raw-SQL receiver methods (`TypeOrmRepo.query`,
/// `TypeOrmManager.query`, `MikroOrmEm.execute`, etc.) take the SQL
/// template at arg 0 and bind / parameter arrays at arg 1+. The flat
/// label rule alone cannot encode this and would FP on
/// `repo.query("SELECT $1", [tainted])`. When the type-qualified
/// resolver synthesises one of these callees, this lookup returns the
/// payload positions to which sink-taint checks must be restricted.
///
/// Sequelize.literal(sql) is single-arg, so `&[0]` is also correct
/// (no precision loss vs the unconditional flat rule).
pub fn type_qualified_sink_payload_args(qualified_callee: &str) -> Option<&'static [usize]> {
    match qualified_callee {
        "Sequelize.literal"
        | "TypeOrmRepo.query"
        | "TypeOrmRepo.createQueryBuilder"
        | "TypeOrmManager.query"
        | "TypeOrmManager.createQueryBuilder"
        | "MikroOrmEm.execute"
        // `ProcessBuilder.command(argList)` — arg 0 is the command list;
        // any later positional args are not part of the v1 shape.  Restrict
        // sink-taint scanning to arg 0 so receiver / unrelated args don't fire.
        | "ProcessBuilder.command" => Some(&[0]),
        _ => None,
    }
}

/// Receiver-type prefixes that count as a witness for a given module
/// specifier on a [`LabelGate::ImportedFromModule`] gate.
///
/// When SSA receiver-type qualification synthesises a callee like
/// `FileSystemPromisesNs.readFile(...)`, the leading identifier becomes
/// the type prefix rather than an imported binding. Each gate module
/// can declare which type prefixes legitimise the gate firing without
/// a textual import witness. Returning an empty slice means the gate
/// must fall back to the `local_imports` map alone.
fn receiver_type_prefixes_for_module(module: &str) -> &'static [&'static str] {
    if module.eq_ignore_ascii_case("node:fs/promises") || module.eq_ignore_ascii_case("fs/promises")
    {
        &["FileSystemPromisesNs"]
    } else {
        &[]
    }
}

/// Evaluate a [`LabelGate`] against the call's leading identifier and the
/// caller-supplied context. Receiver-type qualification can satisfy
/// [`LabelGate::ImportedFromModule`] via
/// [`receiver_type_prefixes_for_module`].
fn gate_satisfied(
    gate: &LabelGate,
    callee_head: &str,
    ctx: Option<&ClassificationContext<'_>>,
) -> bool {
    match gate {
        LabelGate::Always => true,
        LabelGate::ImportedFromModule(modules) => {
            let leading = leading_identifier(callee_head);
            for m in modules.iter() {
                for prefix in receiver_type_prefixes_for_module(m) {
                    if leading == *prefix {
                        return true;
                    }
                }
            }
            let Some(ctx) = ctx else {
                return false;
            };
            let Some(map) = ctx.local_imports else {
                return false;
            };
            let Some(source_module) = map.get(leading) else {
                return false;
            };
            modules
                .iter()
                .any(|m| source_module.eq_ignore_ascii_case(m))
        }
        LabelGate::FileImportsModule(modules) => {
            let Some(ctx) = ctx else {
                return false;
            };
            let Some(map) = ctx.local_imports else {
                return false;
            };
            map.values().any(|source_module| {
                modules
                    .iter()
                    .any(|m| source_module.eq_ignore_ascii_case(m))
            })
        }
        LabelGate::FileImportsModuleAsLocalName {
            modules,
            local_names,
        } => {
            let Some(ctx) = ctx else {
                return false;
            };
            let Some(map) = ctx.local_imports else {
                return false;
            };
            local_names.iter().any(|name| {
                map.get(*name).is_some_and(|source_module| {
                    modules
                        .iter()
                        .any(|m| source_module.eq_ignore_ascii_case(m))
                })
            })
        }
    }
}

/// Leading identifier of a call expression's text — the segment up to the
/// first `.`, `:`, `(`, or `<`. Used to drive ImportTable lookups.
fn leading_identifier(callee_head: &str) -> &str {
    let bytes = callee_head.as_bytes();
    let mut end = 0;
    for (i, b) in bytes.iter().enumerate() {
        match b {
            b'.' | b':' | b'(' | b'<' | b' ' | b'[' => {
                end = i;
                return &callee_head[..end];
            }
            _ => {}
        }
        end = i + 1;
    }
    &callee_head[..end]
}

/// Result of a gated-sink classification.
///
/// `label` is the sink capability the callee contributes at this site.
/// `payload_args` identifies positional args that carry the tainted payload
/// (or [`ALL_ARGS_PAYLOAD`] for dynamic-activation conservative fallback).
/// `object_destination_fields`, when non-empty, restricts sink-taint checks
/// to identifiers found under those field names within an object-literal
/// positional argument, used by destination-aware outbound-HTTP gates so
/// `fetch({url, body})` fires only when taint reaches `url`, not `body`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GateMatch {
    pub label: DataLabel,
    pub payload_args: &'static [usize],
    pub object_destination_fields: &'static [&'static str],
}

/// Classify a call against gated sink rules.
///
/// Returns every gate whose callee matches AND whose activation conditions
/// fire.  An empty result means the callee did not match any gated rule, or
/// every match was provably safe.  Multiple matches are possible when the
/// same callee carries gates for different sink classes, e.g. `fetch` is
/// both an SSRF gate (URL flow) and a `DATA_EXFIL` gate (body / headers /
/// json flow); each gate carries its own [`GateMatch`] so downstream code
/// can attribute findings per-cap.
///
/// `const_arg_at` extracts positional argument values.
/// `const_keyword_arg` extracts keyword argument values (for languages like Python).
pub fn classify_gated_sink(
    lang: &str,
    callee_text: &str,
    const_arg_at: impl Fn(usize) -> Option<String>,
    const_keyword_arg: impl Fn(&str) -> Option<String>,
    kwarg_present: impl Fn(&str) -> bool,
) -> SmallVec<[GateMatch; 2]> {
    // Backward-compatible entry point: assume every positional activation arg is
    // *present* (`|_| true`), which reproduces the historical
    // conservative-fire-on-unknown behaviour for callers that only know the
    // callee name (name-based cap lookups, chained-gate guards).  Callers that
    // hold the actual call node should use
    // [`classify_gated_sink_with_presence`] so a *missing* activation arg
    // suppresses rather than fires.
    classify_gated_sink_with_presence(
        lang,
        callee_text,
        const_arg_at,
        const_keyword_arg,
        kwarg_present,
        |_| true,
    )
}

/// Like [`classify_gated_sink`], but takes an `arg_present` predicate so a
/// positional `ValueMatch` gate whose activation argument is **absent** (never
/// passed at the call site) suppresses instead of firing conservatively.  A
/// *present-but-dynamic* activation arg (`arg_present` true, `const_arg_at`
/// `None`) still fires conservatively, because an attacker-controlled flag /
/// attribute is itself a vulnerability path.  Motivated by CVE-2025-48882
/// (PHPOffice/Math): the fix drops the `LIBXML_DTDLOAD` options arg entirely
/// (`$dom->loadXML($content)`), which is XXE-safe under the libxml >= 2.9
/// default; the missing options arg must not keep the gate firing.
pub fn classify_gated_sink_with_presence(
    lang: &str,
    callee_text: &str,
    const_arg_at: impl Fn(usize) -> Option<String>,
    const_keyword_arg: impl Fn(&str) -> Option<String>,
    kwarg_present: impl Fn(&str) -> bool,
    arg_present: impl Fn(usize) -> bool,
) -> SmallVec<[GateMatch; 2]> {
    let mut out = gated_sink_matches(
        lang,
        callee_text,
        &const_arg_at,
        &const_keyword_arg,
        &kwarg_present,
        &arg_present,
    );
    // `from subprocess import run` calls `run(cmd, shell=True)`: gate it as
    // `subprocess.run` too.  A Go import alias gates under the package's
    // default name.
    for qualified in import_qualified_texts(lang, callee_text) {
        for m in gated_sink_matches(
            lang,
            &qualified,
            &const_arg_at,
            &const_keyword_arg,
            &kwarg_present,
            &arg_present,
        ) {
            if !out.contains(&m) {
                out.push(m);
            }
        }
    }
    out
}

fn gated_sink_matches(
    lang: &str,
    callee_text: &str,
    const_arg_at: &impl Fn(usize) -> Option<String>,
    const_keyword_arg: &impl Fn(&str) -> Option<String>,
    kwarg_present: &impl Fn(&str) -> bool,
    arg_present: &impl Fn(usize) -> bool,
) -> SmallVec<[GateMatch; 2]> {
    let out = classify_gated_sink_text(
        lang,
        callee_text,
        &const_arg_at,
        &const_keyword_arg,
        &kwarg_present,
        &arg_present,
    );
    if !out.is_empty() {
        return out;
    }
    #[cfg(feature = "dynamic")]
    // A receiver formal with a declared type (`c *http.Client`) also matches
    // the gates keyed on its canonical prefix (`HttpClient.Get`).
    match aliased_receiver_text(callee_text) {
        Some(aliased) => classify_gated_sink_text(
            lang,
            &aliased,
            &const_arg_at,
            &const_keyword_arg,
            &kwarg_present,
            &arg_present,
        ),
        None => out,
    }

    #[cfg(not(feature = "dynamic"))]
    // A receiver formal with a declared type (`c *http.Client`) also matches
    // the gates keyed on its canonical prefix (`HttpClient.Get`).
    match receiver_typed_text(lang, callee_text, head_end(callee_text) < callee_text.len()) {
        Some(aliased) => classify_gated_sink_text(
            lang,
            &aliased,
            &const_arg_at,
            &const_keyword_arg,
            &kwarg_present,
            &arg_present,
        ),
        None => out,
    }
}

fn classify_gated_sink_text(
    lang: &str,
    callee_text: &str,
    const_arg_at: &impl Fn(usize) -> Option<String>,
    const_keyword_arg: &impl Fn(&str) -> Option<String>,
    kwarg_present: &impl Fn(&str) -> bool,
    arg_present: &impl Fn(usize) -> bool,
) -> SmallVec<[GateMatch; 2]> {
    let mut out: SmallVec<[GateMatch; 2]> = SmallVec::new();
    let gate_set = match GATED_REGISTRY.get(lang).or_else(|| {
        let key = lang.to_ascii_lowercase();
        GATED_REGISTRY.get(key.as_str())
    }) {
        Some(g) => *g,
        None => return out,
    };

    // Match against the original callee text AND a chain-normalised form
    // that strips `()` between dots so a chained construction like
    // `httpx.AsyncClient().post` matches a gate matcher of
    // `httpx.AsyncClient.post`.  Mirrors the normalisation applied by
    // `classify` for flat label rules.
    let callee_view = CalleeView::of(lang, callee_text);
    let callee_text = &*callee_view.text;
    let callee_bytes = callee_text.as_bytes();
    let normalized = normalize_chained_call(callee_text);
    let normalized_bytes = normalized.as_bytes();

    for gi in gate_set.candidates(
        callee_bytes.last().copied(),
        normalized_bytes.last().copied(),
    ) {
        let gate = &gate_set.gates[gi as usize];
        let matcher = gate.callee_matcher.as_bytes();
        if !match_suffix_cs(callee_bytes, matcher, gate.case_sensitive)
            && !match_suffix_cs(normalized_bytes, matcher, gate.case_sensitive)
        {
            continue;
        }

        // Destination-flow activation: always fires.  Downstream filters sink
        // taint checks to `payload_args` (and, for object-literal args, further
        // to `object_destination_fields`).
        if let GateActivation::Destination {
            object_destination_fields,
        } = gate.activation
        {
            out.push(GateMatch {
                label: gate.label,
                payload_args: gate.payload_args,
                object_destination_fields,
            });
            continue;
        }

        // ── ValueMatch activation (legacy) ───────────────────────────────

        // Multi-kwarg gate path.  Takes precedence over positional / single-kwarg
        // inspection when populated.  Semantics are presence-aware: an absent
        // kwarg is treated as the language default (safe) and does not alone
        // activate the gate.
        if !gate.dangerous_kwargs.is_empty() && gate.keyword_name.is_none() {
            let mut any_dangerous = false;
            let mut any_dynamic_present = false;
            for (name, values) in gate.dangerous_kwargs {
                if !kwarg_present(name) {
                    continue; // absent → takes language default (safe)
                }
                match const_keyword_arg(name) {
                    Some(v) => {
                        if values.iter().any(|dv| v.eq_ignore_ascii_case(dv)) {
                            any_dangerous = true;
                            break;
                        }
                        // Present with a safe literal, continue checking other kwargs.
                    }
                    None => {
                        any_dynamic_present = true;
                    }
                }
            }
            if any_dangerous {
                out.push(GateMatch {
                    label: gate.label,
                    payload_args: gate.payload_args,
                    object_destination_fields: &[],
                });
                continue;
            }
            if any_dynamic_present {
                // Dynamic kwarg value, we can't prove safe. Conservatively
                // flag every positional arg so the activation pathway isn't
                // silently narrowed to the gate's declared `payload_args`.
                out.push(GateMatch {
                    label: gate.label,
                    payload_args: ALL_ARGS_PAYLOAD,
                    object_destination_fields: &[],
                });
                continue;
            }
            continue; // all listed kwargs absent or safe-literal → suppress
        }

        // Single-kwarg / positional gate path (original semantics).
        let activation_value = if let Some(kw) = gate.keyword_name {
            const_keyword_arg(kw)
        } else {
            const_arg_at(gate.arg_index)
        };

        match activation_value {
            Some(value) => {
                let is_dangerous = gate
                    .dangerous_values
                    .iter()
                    .any(|v| value.eq_ignore_ascii_case(v))
                    || gate
                        .dangerous_prefixes
                        .iter()
                        .any(|p| starts_with_ignore_ascii_case(&value, p));
                if is_dangerous {
                    out.push(GateMatch {
                        label: gate.label,
                        payload_args: gate.payload_args,
                        object_destination_fields: &[],
                    });
                }
                // safe constant → suppress (no push)
            }
            // Unknown / dynamic activation arg: the gate fires conservatively,
            // but we can't prove that only the declared `payload_args` carry
            // risk, a tainted activation arg (e.g. `setAttribute(userAttr, …)`
            // where `userAttr` is user-controlled) is itself a vulnerability
            // path. Return ALL_ARGS_PAYLOAD so downstream sink scanning
            // considers every positional argument.
            //
            // `LiteralOnly` opts out of this conservative branch: the gate
            // requires positive literal evidence to fire, so unknown
            // activation suppresses entirely (avoids false positives on
            // ambiguously-named suffix matchers like bare `extend`).
            None => {
                if matches!(gate.activation, GateActivation::LiteralOnly) {
                    continue;
                }
                // Positional gate whose activation arg is ABSENT (never passed
                // at the call site): the guarded flag / attribute cannot hold a
                // dangerous value, so the call takes the language default and
                // the gate must not fire.  Only a PRESENT-but-dynamic activation
                // arg reaches the conservative push below.  Keyword-selected
                // gates keep their prior semantics (handled by the multi-kwarg
                // presence path above / single-kwarg lookup).  Motivated by
                // CVE-2025-48882: `loadXML($content)` (no `$options`) is XXE-safe.
                if gate.keyword_name.is_none() && !arg_present(gate.arg_index) {
                    continue;
                }
                out.push(GateMatch {
                    label: gate.label,
                    payload_args: ALL_ARGS_PAYLOAD,
                    object_destination_fields: &[],
                });
            }
        }
    }
    out
}
