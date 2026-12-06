//! Ordered classification against runtime and built-in flat rules.

use super::matching::{CalleeView, match_suffix_cs, starts_with_cs};
#[cfg(not(feature = "dynamic"))]
use super::matching::{head_end, same_bytes};
use super::receivers::{aliased_receiver_text, import_qualified_texts};
use super::registry::{label_index_bucketed, label_index_for};
#[cfg(not(feature = "dynamic"))]
use super::rust;
use super::{
    Cap, DataLabel, POLYMORPHIC_DECODE, RuntimeLabelRule, go, is_excluded, normalize_chained_call,
    receiver_alias_prefix,
};
use smallvec::SmallVec;

/// Try to classify a piece of syntax text.
/// `lang` is the canonicalised language key ("rust", "javascript", ...).
///
/// If `extra` runtime rules are provided, they are checked **first** (config
/// takes priority over built-in rules).
///
/// **Two-pass matching** -- exact / suffix matches are checked across *all*
/// rules before any prefix (`foo_`) match is attempted.  This prevents a
/// greedy prefix like `sanitize_` from shadowing a more specific exact
/// match like `sanitize_shell`.
///
/// When the text's root identifier is a formal with a declared request type
/// (see `push_receiver_aliases`), the aliased text is tried when the
/// literal text matches nothing.
pub fn classify(lang: &str, text: &str, extra: Option<&[RuntimeLabelRule]>) -> Option<DataLabel> {
    let direct = classify_aliased(lang, text, extra);
    if direct.is_some() {
        return direct;
    }
    import_qualified_texts(lang, text)
        .iter()
        .find_map(|qualified| classify_aliased(lang, qualified, extra))
}

/// [`classify_text`], retried on the receiver-aliased text when the literal
/// text matches nothing.
fn classify_aliased(
    lang: &str,
    text: &str,
    extra: Option<&[RuntimeLabelRule]>,
) -> Option<DataLabel> {
    #[cfg(feature = "dynamic")]
    {
        classify_text(lang, text, extra)
            .filter(|label| {
                !(lang == "go"
                    && matches!(label, DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE))
                    && go::name_rule_sink_contradicts_declared_type(text, receiver_alias_prefix))
            })
            .or_else(|| {
                aliased_receiver_text(text).and_then(|aliased| classify_text(lang, &aliased, extra))
            })
    }

    #[cfg(not(feature = "dynamic"))]
    let view = CalleeView::of(lang, text);

    #[cfg(not(feature = "dynamic"))]
    {
        classify_callee_view(lang, &view, extra)
            .filter(|label| {
                !(lang == "go"
                    && matches!(label, DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE))
                    && go::name_rule_sink_contradicts_declared_type(text, receiver_alias_prefix))
            })
            .or_else(|| {
                receiver_typed_text(lang, text, view.may_hold_paren())
                    .and_then(|aliased| classify_text(lang, &aliased, extra))
            })
    }
}

#[cfg(not(feature = "dynamic"))]
/// The text with its receiver rewritten to a type prefix: a typed formal
/// (`aliased_receiver_text`), or for Rust a builder chain rooted at a known
/// constructor (`rust::builder_chain_text`).  `may_hold_paren` is false only
/// when `text` has no `(`: a builder chain always holds the one of `::new(`,
/// and callers pass what their head scan already found, so a miss never
/// scans the text again.
#[inline]
pub(super) fn receiver_typed_text(lang: &str, text: &str, may_hold_paren: bool) -> Option<String> {
    aliased_receiver_text(text).or_else(|| {
        if may_hold_paren && lang == "rust" {
            rust::builder_chain_text(text)
        } else {
            None
        }
    })
}

fn classify_text(lang: &str, text: &str, extra: Option<&[RuntimeLabelRule]>) -> Option<DataLabel> {
    classify_callee_view(lang, &CalleeView::of(lang, text), extra)
}

fn classify_callee_view(
    lang: &str,
    view: &CalleeView<'_>,
    extra: Option<&[RuntimeLabelRule]>,
) -> Option<DataLabel> {
    classify_view(lang, view, extra).or(view.polymorphic_decode.then_some(POLYMORPHIC_DECODE))
}

/// Visit exact and suffix matches first, then prefix matches. The callback
/// returns true to stop at the first accepted label.
fn visit_runtime_matches(
    rules: &[RuntimeLabelRule],
    trimmed: &[u8],
    normalized: &[u8],
    mut visit: impl FnMut(DataLabel) -> bool,
) {
    for rule in rules {
        for raw in &rule.matchers {
            let matcher = raw.as_bytes();
            if matcher.last() == Some(&b'_') {
                continue;
            }
            if (match_suffix_cs(trimmed, matcher, rule.case_sensitive)
                || match_suffix_cs(normalized, matcher, rule.case_sensitive))
                && visit(rule.label)
            {
                return;
            }
        }
    }

    for rule in rules {
        for raw in &rule.matchers {
            let matcher = raw.as_bytes();
            if matcher.last() == Some(&b'_')
                && (starts_with_cs(trimmed, matcher, rule.case_sensitive)
                    || starts_with_cs(normalized, matcher, rule.case_sensitive))
                && visit(rule.label)
            {
                return;
            }
        }
    }
}

/// The first matching configured rule, in priority order.
pub(crate) fn runtime_label(
    trimmed: &[u8],
    normalized: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
) -> Option<DataLabel> {
    let mut result = None;
    visit_runtime_matches(extra?, trimmed, normalized, |label| {
        result = Some(label);
        true
    });
    result
}

fn classify_view(
    lang: &str,
    view: &CalleeView<'_>,
    extra: Option<&[RuntimeLabelRule]>,
) -> Option<DataLabel> {
    let text = &*view.text;
    let head = view.head();
    let trimmed = head.trim().as_bytes();

    // Early out: exclude known-benign framework patterns.
    if is_excluded(lang, trimmed) {
        return None;
    }

    // For chained calls like `r.URL.Query().Get`, also strip internal
    // `().` segments to produce a normalized form like `r.URL.Query.Get`.
    // `normalize_chained_call` returns `Cow::Borrowed` when no rewrite is
    // needed, so the alloc is paid only on inputs that actually require
    // it.
    let full_normalized = normalize_chained_call(text);
    let full_norm_bytes = full_normalized.as_bytes();

    // Runtime rules take priority over built-in rules.
    if let Some(label) = runtime_label(trimmed, full_norm_bytes, extra) {
        return Some(label);
    }

    // ── Built-in static rules ────────────────────────────────────────
    let index = label_index_for(lang)?;
    let tlb = trimmed.last().map(u8::to_ascii_lowercase);
    let nlb = full_norm_bytes.last().map(u8::to_ascii_lowercase);

    // Pass 1: exact / suffix. The last-byte index visits candidates in
    // registry order.
    #[cfg(feature = "dynamic")]
    let one_form = false;
    #[cfg(not(feature = "dynamic"))]
    let one_form = same_bytes(trimmed, full_norm_bytes);

    let mut hit = None;
    index.for_each_suffix_candidate(tlb, nlb, label_index_bucketed(), |e| {
        if match_suffix_cs(trimmed, e.matcher, e.case_sensitive)
            || (!one_form && match_suffix_cs(full_norm_bytes, e.matcher, e.case_sensitive))
        {
            hit = Some(e.label);
            true
        } else {
            false
        }
    });

    if hit.is_some() {
        return hit;
    }

    // Pass 2: prefix matches (catch-all, lower priority)
    for e in &index.prefix {
        if starts_with_cs(trimmed, e.matcher, e.case_sensitive)
            || starts_with_cs(full_norm_bytes, e.matcher, e.case_sensitive)
        {
            return Some(e.label);
        }
    }

    None
}

/// Classify a piece of syntax text, returning **all** matching labels.
///
/// Same two-pass (exact/suffix then prefix) structure as [`classify()`], but
/// collects every match instead of returning on first hit.  Deduplicates
/// exact `(variant, caps)` pairs.  Labels of the receiver-aliased text (see
/// `push_receiver_aliases`) are unioned in.
pub fn classify_all(
    lang: &str,
    text: &str,
    extra: Option<&[RuntimeLabelRule]>,
) -> SmallVec<[DataLabel; 2]> {
    let mut out = classify_all_aliased(lang, text, extra);
    for qualified in import_qualified_texts(lang, text) {
        for label in classify_all_aliased(lang, &qualified, extra) {
            if !out.contains(&label) {
                out.push(label);
            }
        }
    }
    out
}

/// [`classify_all_text`] plus the labels of the receiver-aliased text.
fn classify_all_aliased(
    lang: &str,
    text: &str,
    extra: Option<&[RuntimeLabelRule]>,
) -> SmallVec<[DataLabel; 2]> {
    let mut out = classify_all_text(lang, text, extra);
    if lang == "go"
        && out
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE)))
        && go::name_rule_sink_contradicts_declared_type(text, receiver_alias_prefix)
    {
        out.retain(|l| !matches!(l, DataLabel::Sink(c) if c.contains(Cap::HTML_ESCAPE)));
    }
    #[cfg(feature = "dynamic")]
    if let Some(aliased) = aliased_receiver_text(text) {
        for label in classify_all_text(lang, &aliased, extra) {
            if !out.contains(&label) {
                out.push(label);
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    if let Some(aliased) = receiver_typed_text(lang, text, head_end(text) < text.len()) {
        for label in classify_all_text(lang, &aliased, extra) {
            if !out.contains(&label) {
                out.push(label);
            }
        }
    }

    out
}

fn classify_all_text(
    lang: &str,
    text: &str,
    extra: Option<&[RuntimeLabelRule]>,
) -> SmallVec<[DataLabel; 2]> {
    let view = CalleeView::of(lang, text);
    let mut out = classify_all_view(lang, &view, extra);
    if view.polymorphic_decode && !out.contains(&POLYMORPHIC_DECODE) {
        out.push(POLYMORPHIC_DECODE);
    }
    out
}

fn classify_all_view(
    lang: &str,
    view: &CalleeView<'_>,
    extra: Option<&[RuntimeLabelRule]>,
) -> SmallVec<[DataLabel; 2]> {
    let text = &*view.text;
    let head = view.head();
    let trimmed = head.trim().as_bytes();

    // Early out: exclude known-benign framework patterns.
    if is_excluded(lang, trimmed) {
        return SmallVec::new();
    }

    // `normalize_chained_call` returns `Cow::Borrowed` when no rewrite
    // is needed, so the alloc is paid only on inputs that actually
    // require it. The hot classify path runs on every CFG node.
    let full_normalized = normalize_chained_call(text);
    let full_norm_bytes = full_normalized.as_bytes();

    let mut out: SmallVec<[DataLabel; 2]> = SmallVec::new();

    // Helper: push if not already present (dedup by variant+caps equality).
    #[inline]
    fn push_dedup(out: &mut SmallVec<[DataLabel; 2]>, label: DataLabel) {
        if !out.contains(&label) {
            out.push(label);
        }
    }

    // Runtime rules take priority over built-in rules.
    if let Some(extras) = extra {
        visit_runtime_matches(extras, trimmed, full_norm_bytes, |label| {
            push_dedup(&mut out, label);
            false
        });
    }

    // ── Built-in static rules ────────────────────────────────────────
    if let Some(index) = label_index_for(lang) {
        let tlb = trimmed.last().map(u8::to_ascii_lowercase);
        let nlb = full_norm_bytes.last().map(u8::to_ascii_lowercase);

        // Pass 1: exact / suffix.
        #[cfg(feature = "dynamic")]
        let one_form = false;
        #[cfg(not(feature = "dynamic"))]
        let one_form = same_bytes(trimmed, full_norm_bytes);

        index.for_each_suffix_candidate(tlb, nlb, label_index_bucketed(), |e| {
            if match_suffix_cs(trimmed, e.matcher, e.case_sensitive)
                || (!one_form && match_suffix_cs(full_norm_bytes, e.matcher, e.case_sensitive))
            {
                push_dedup(&mut out, e.label);
            }
            false
        });

        // Pass 2: prefix matches (catch-all, lower priority)
        for e in &index.prefix {
            if starts_with_cs(trimmed, e.matcher, e.case_sensitive)
                || starts_with_cs(full_norm_bytes, e.matcher, e.case_sensitive)
            {
                push_dedup(&mut out, e.label);
            }
        }
    }

    out
}
