//! Built-in language tables and their ordered matcher indexes.

use super::call_models::DEFAULT_PARAM_CONFIG;
use super::matching::{match_suffix_cs, unpack_matcher};
use super::{
    DataLabel, EnvSourceRules, GatedLabelRule, Kind, LabelRule, ParamConfig, SinkGate, c, cpp, go,
    java, javascript, php, python, ruby, rust, typescript,
};
use crate::utils::analysis_options::{EnvSourcePolicy, env_source_policy};
use once_cell::sync::Lazy;
use phf::Map;
use smallvec::SmallVec;
use std::collections::HashMap;

/// These tables share the same canonical languages and short-form keys.
fn language_registry<T: Copy>(entries: [(&'static str, T); 10]) -> HashMap<&'static str, T> {
    let mut registry = HashMap::new();
    for (lang, table) in entries {
        registry.insert(lang, table);
        let alias = match lang {
            "rust" => "rs",
            "javascript" => "js",
            "typescript" => "ts",
            "python" => "py",
            "cpp" => "c++",
            "ruby" => "rb",
            _ => continue,
        };
        registry.insert(alias, table);
    }
    registry
}

/// Each language's rules under one environment source policy: the
/// environment reads the policy picks ([`EnvSourceRules`]) first, then the
/// language's `RULES`.  The reads lead their tables in both build flavours,
/// and no other matcher of their language matches the same text, so the
/// order only matters within the set.
fn policy_registry(policy: EnvSourcePolicy) -> HashMap<&'static str, &'static [LabelRule]> {
    let table = |env: &EnvSourceRules, rules: &'static [LabelRule]| -> &'static [LabelRule] {
        let env = env.for_policy(policy);
        let mut all = Vec::with_capacity(env.len() + rules.len());
        all.extend_from_slice(env);
        all.extend_from_slice(rules);
        Box::leak(all.into_boxed_slice())
    };
    language_registry([
        ("rust", table(&rust::ENV_SOURCES, rust::RULES)),
        (
            "javascript",
            table(&javascript::ENV_SOURCES, javascript::RULES),
        ),
        (
            "typescript",
            table(&typescript::ENV_SOURCES, typescript::RULES),
        ),
        ("python", table(&python::ENV_SOURCES, python::RULES)),
        ("go", table(&go::ENV_SOURCES, go::RULES)),
        ("java", table(&java::ENV_SOURCES, java::RULES)),
        ("c", table(&c::ENV_SOURCES, c::RULES)),
        ("cpp", table(&cpp::ENV_SOURCES, cpp::RULES)),
        ("php", table(&php::ENV_SOURCES, php::RULES)),
        ("ruby", table(&ruby::ENV_SOURCES, ruby::RULES)),
    ])
}

static REGISTRY_ATTACKER: Lazy<HashMap<&'static str, &'static [LabelRule]>> =
    Lazy::new(|| policy_registry(EnvSourcePolicy::Attacker));
static REGISTRY_OPERATOR: Lazy<HashMap<&'static str, &'static [LabelRule]>> =
    Lazy::new(|| policy_registry(EnvSourcePolicy::Operator));

/// The built-in rule tables under `policy`.
pub(super) fn registry_for(
    policy: EnvSourcePolicy,
) -> &'static HashMap<&'static str, &'static [LabelRule]> {
    match policy {
        EnvSourcePolicy::Attacker => &REGISTRY_ATTACKER,
        EnvSourcePolicy::Operator => &REGISTRY_OPERATOR,
    }
}

/// The built-in rule tables under the active environment source policy.
pub(super) fn registry() -> &'static HashMap<&'static str, &'static [LabelRule]> {
    registry_for(env_source_policy())
}

/// One flat matcher of a [`LabelRule`], flattened out of the per-rule
/// `matchers` slice so the dispatch index can address it by a single index.
pub(super) struct MatcherEntry {
    /// Raw matcher bytes, including any leading `=` exact-match sigil
    /// (`match_suffix_cs`/`starts_with_cs` re-strip the sigil themselves).
    pub(super) matcher: &'static [u8],
    pub(super) label: DataLabel,
    pub(super) case_sensitive: bool,
}

/// Per-language last-byte dispatch index for the flat (non-gated)
/// `classify` / `classify_all` matching path.
///
/// The original inner loops walked **every** matcher of **every** rule for
/// **every** classified node — `O(matchers)` per node (Go ≈ 150 matchers,
/// JS ≈ 200+), and `classify_all` runs once per CFG call node. A suffix/exact
/// match (`match_suffix_cs`) can only succeed when the candidate text's final
/// byte equals the matcher's final byte (case-insensitively) — every other
/// matcher is rejected on the very first byte compared. This index buckets the
/// suffix/exact matchers by their lowercased last byte, so a lookup visits only
/// the handful sharing the text's last byte: `O(bucket)` per node, an
/// asymptotic reduction of the per-node classify cost.
///
/// The bucket is a **pre-filter that never drops a true match**: a matcher
/// absent from the looked-up bucket has a different last byte and would have
/// been rejected by `ends_with_cs` anyway, so the labels produced (and their
/// order — bucket lists preserve the original registry iteration order, and the
/// full `match_suffix_cs` boundary/case check still runs on every candidate)
/// are byte-identical to the linear scan. `prefix` matchers (`foo_`) are a
/// small minority (Go has zero) and stay a linear list.
pub(super) struct LabelIndex {
    /// Suffix/exact matchers (matcher does not end in `_`), in registry order.
    suffix: Vec<MatcherEntry>,
    /// `suffix_by_last[b]` = ascending indices into `suffix` of matchers whose
    /// lowercased last byte is `b`. Length 256.
    suffix_by_last: Vec<Vec<u32>>,
    /// Suffix matchers whose stripped form is empty (a bare `=` sigil) — cannot
    /// be keyed by a last byte, so they are consulted on every lookup to remain
    /// bit-identical. Empty for all real rule sets.
    suffix_always: Vec<u32>,
    /// Prefix matchers (matcher ends in `_`), in registry order.
    pub(super) prefix: Vec<MatcherEntry>,
}

impl LabelIndex {
    fn build(rules: &'static [LabelRule]) -> LabelIndex {
        let mut suffix: Vec<MatcherEntry> = Vec::new();
        let mut suffix_by_last: Vec<Vec<u32>> = (0..256).map(|_| Vec::new()).collect();
        let mut suffix_always: Vec<u32> = Vec::new();
        let mut prefix: Vec<MatcherEntry> = Vec::new();
        for rule in rules {
            for raw in rule.matchers {
                let m = raw.as_bytes();
                let entry = MatcherEntry {
                    matcher: m,
                    label: rule.label,
                    case_sensitive: rule.case_sensitive,
                };
                if m.last() == Some(&b'_') {
                    // Prefix matcher (`foo_`) — Pass 2, kept as a linear list.
                    prefix.push(entry);
                } else {
                    let idx = suffix.len() as u32;
                    let (stripped, _) = unpack_matcher(m);
                    match stripped.last() {
                        Some(&lb) => suffix_by_last[lb.to_ascii_lowercase() as usize].push(idx),
                        None => suffix_always.push(idx),
                    }
                    suffix.push(entry);
                }
            }
        }
        LabelIndex {
            suffix,
            suffix_by_last,
            suffix_always,
            prefix,
        }
    }

    /// Visit the suffix-match candidates for a text pair whose lowercased last
    /// bytes are `tlb` / `nlb`, in ascending registry order, calling `f` on
    /// each. `f` returns `true` to stop early (first-match callers). The ≤3
    /// index lists (`tlb` bucket, distinct `nlb` bucket, `suffix_always`) are
    /// individually ascending and mutually disjoint — each suffix matcher lives
    /// in exactly one — so a k-way merge yields every candidate exactly once in
    /// registry order.
    #[inline]
    pub(super) fn for_each_suffix_candidate<F: FnMut(&MatcherEntry) -> bool>(
        &self,
        tlb: Option<u8>,
        nlb: Option<u8>,
        bucketed: bool,
        mut f: F,
    ) {
        if !bucketed {
            // A/B escape hatch (`NYX_DISABLE_LABEL_INDEX=1`): the pre-index
            // linear scan — `suffix` is exactly the flat, registry-ordered list
            // of every suffix matcher, so iterating it whole reproduces the old
            // inner loop.
            for e in &self.suffix {
                if f(e) {
                    return;
                }
            }
            return;
        }
        let mut lists: SmallVec<[&[u32]; 3]> = SmallVec::new();
        if let Some(b) = tlb {
            let l = &self.suffix_by_last[b as usize];
            if !l.is_empty() {
                lists.push(l);
            }
        }
        if let Some(b) = nlb {
            if Some(b) != tlb {
                let l = &self.suffix_by_last[b as usize];
                if !l.is_empty() {
                    lists.push(l);
                }
            }
        }
        if !self.suffix_always.is_empty() {
            lists.push(&self.suffix_always);
        }
        let n = lists.len();
        // Fast path: a single candidate list is already ascending.
        if n == 1 {
            for &i in lists[0] {
                if f(&self.suffix[i as usize]) {
                    return;
                }
            }
            return;
        }
        let mut heads = [0usize; 3];
        loop {
            let mut best: Option<(usize, u32)> = None;
            for (i, list) in lists.iter().enumerate() {
                if heads[i] < list.len() {
                    let v = list[heads[i]];
                    match best {
                        Some((_, bv)) if bv <= v => {}
                        _ => best = Some((i, v)),
                    }
                }
            }
            let Some((li, v)) = best else { break };
            heads[li] += 1;
            if f(&self.suffix[v as usize]) {
                return;
            }
        }
    }
}

/// Last-byte dispatch index over one policy's [`registry`], built once at
/// first use. Keyed identically (every language alias) so
/// `LABEL_INDEX_*.get(lang)` matches `registry().get(lang)`.
fn policy_label_index(
    registry: &'static HashMap<&'static str, &'static [LabelRule]>,
) -> HashMap<&'static str, LabelIndex> {
    let mut m = HashMap::new();
    for (k, rules) in registry.iter() {
        m.insert(*k, LabelIndex::build(rules));
    }
    m
}

static LABEL_INDEX_ATTACKER: Lazy<HashMap<&'static str, LabelIndex>> =
    Lazy::new(|| policy_label_index(&REGISTRY_ATTACKER));
static LABEL_INDEX_OPERATOR: Lazy<HashMap<&'static str, LabelIndex>> =
    Lazy::new(|| policy_label_index(&REGISTRY_OPERATOR));

/// A/B escape hatch: `NYX_DISABLE_LABEL_INDEX=1` forces the pre-index linear
/// matcher scan (for single-binary before/after benchmarking and as a safety
/// valve). Enabled path (default) uses the last-byte dispatch buckets.
pub(super) fn label_index_bucketed() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    !*DISABLED.get_or_init(|| std::env::var("NYX_DISABLE_LABEL_INDEX").is_ok())
}

/// Resolve a language's [`LabelIndex`], retrying with the lowercased key (mirror
/// of the `REGISTRY.get(...).or_else(lowercase)` fallback the old path used).
#[inline]
pub(super) fn label_index_for(lang: &str) -> Option<&'static LabelIndex> {
    let index: &'static HashMap<&'static str, LabelIndex> = match env_source_policy() {
        EnvSourcePolicy::Attacker => &LABEL_INDEX_ATTACKER,
        EnvSourcePolicy::Operator => &LABEL_INDEX_OPERATOR,
    };
    index.get(lang).or_else(|| {
        let key = lang.to_ascii_lowercase();
        index.get(key.as_str())
    })
}

/// One language's gated sinks with a last-byte index over their callee
/// matchers, the dispatch [`LabelIndex`] uses for flat rules: a gate matches a
/// text only when the text ends with its matcher, so only gates whose matcher
/// ends in the text's (lowercased) last byte can match it.
pub(super) struct GateSet {
    pub(super) gates: &'static [SinkGate],
    /// `by_last[b]` = ascending indices into `gates` of the matchers whose
    /// lowercased last byte is `b`.
    by_last: Vec<Vec<u16>>,
    /// Matchers with no last byte (a bare `=` sigil); none in practice.
    always: Vec<u16>,
}

impl GateSet {
    fn new(gates: &'static [SinkGate]) -> &'static GateSet {
        let mut by_last: Vec<Vec<u16>> = vec![Vec::new(); 256];
        let mut always = Vec::new();
        for (i, gate) in gates.iter().enumerate() {
            let (m, _) = unpack_matcher(gate.callee_matcher.as_bytes());
            match m.last() {
                Some(&b) => by_last[b.to_ascii_lowercase() as usize].push(i as u16),
                None => always.push(i as u16),
            }
        }
        Box::leak(Box::new(GateSet {
            gates,
            by_last,
            always,
        }))
    }

    /// Indices, ascending, of the gates that can match a text whose last byte
    /// is `text_last` or whose normalised form's last byte is `norm_last`.
    pub(super) fn candidates(
        &self,
        text_last: Option<u8>,
        norm_last: Option<u8>,
    ) -> SmallVec<[u16; 8]> {
        let text_last = text_last.map(|b| b.to_ascii_lowercase());
        let norm_last = norm_last.map(|b| b.to_ascii_lowercase());
        let mut out: SmallVec<[u16; 8]> = SmallVec::new();
        if let Some(b) = text_last {
            out.extend_from_slice(&self.by_last[b as usize]);
        }
        if let Some(b) = norm_last.filter(|&b| Some(b) != text_last) {
            out.extend_from_slice(&self.by_last[b as usize]);
        }
        out.extend_from_slice(&self.always);
        out.sort_unstable();
        out.dedup();
        out
    }
}

pub(super) static GATED_REGISTRY: Lazy<HashMap<&'static str, &'static GateSet>> = Lazy::new(|| {
    let mut m = HashMap::new();
    let mut add = |names: &[&'static str], gates: &'static [SinkGate]| {
        let set = GateSet::new(gates);
        for name in names {
            m.insert(*name, set);
        }
    };
    add(&["javascript", "js"], javascript::GATED_SINKS);
    add(&["typescript", "ts"], typescript::GATED_SINKS);

    // Python prototype-pollution gates are opt-in: `dict.update(target,
    // src)` overlaps too broadly with non-pollution use of `update`
    // (Counter, namespaced state mutation) to ship as a default sink.
    // The `NYX_PYTHON_PROTO_POLLUTION` env var enables them; when set
    // the merged slice is leaked into a `'static` reference so the
    // registry's lifetime invariant holds.
    let python_gates: &'static [SinkGate] = if env_python_proto_pollution() {
        let mut combined: Vec<SinkGate> = python::GATED_SINKS.to_vec();
        combined.extend_from_slice(python::PROTO_POLLUTION_GATES);
        Box::leak(combined.into_boxed_slice())
    } else {
        python::GATED_SINKS
    };
    add(&["python", "py"], python_gates);
    add(&["go"], go::GATED_SINKS);
    add(&["php"], php::GATED_SINKS);
    // C and C++ share the printf-family format gates, ahead of their own.
    let c_family = |own: &'static [SinkGate]| -> &'static [SinkGate] {
        let mut gates = c::VA_FORMAT_GATES.to_vec();
        gates.extend_from_slice(c::PRINTF_FORMAT_GATES);
        gates.extend_from_slice(own);
        Box::leak(gates.into_boxed_slice())
    };
    add(&["c"], c_family(c::GATED_SINKS));
    add(&["cpp", "c++"], c_family(cpp::GATED_SINKS));
    add(&["ruby", "rb"], ruby::GATED_SINKS);
    add(&["java"], java::GATED_SINKS);
    add(&["rust", "rs"], rust::GATED_SINKS);
    m
});

/// Per-language registry of [`GatedLabelRule`] entries. Phase 05 wires
/// JS/TS only (the `fs/promises` FILE_IO matcher set); other languages
/// fall back to an empty slice.
pub(super) static GATED_LABEL_REGISTRY: Lazy<HashMap<&'static str, &'static [GatedLabelRule]>> =
    Lazy::new(|| {
        let mut m = HashMap::new();
        m.insert("javascript", javascript::GATED_LABEL_RULES);
        m.insert("js", javascript::GATED_LABEL_RULES);
        m.insert("typescript", typescript::GATED_LABEL_RULES);
        m.insert("ts", typescript::GATED_LABEL_RULES);
        m
    });

#[cfg(not(feature = "dynamic"))]
/// The method segment (text after the last `.`, lowercased, without an `=`
/// exact-match sigil) of every built-in sink matcher for `lang`: plain,
/// argument-gated and import-gated sink rules.
pub(crate) fn builtin_sink_method_names(lang: &str) -> std::collections::HashSet<String> {
    let leaf = |m: &str| {
        let m = m.trim_start_matches('=');
        m.rsplit('.').next().unwrap_or(m).to_ascii_lowercase()
    };
    let mut out = std::collections::HashSet::new();
    if let Some(rules) = registry().get(lang) {
        for r in rules.iter() {
            if matches!(r.label, DataLabel::Sink(_)) {
                out.extend(r.matchers.iter().map(|m| leaf(m)));
            }
        }
    }
    if let Some(set) = GATED_REGISTRY.get(lang) {
        for g in set.gates {
            if matches!(g.label, DataLabel::Sink(_)) {
                out.insert(leaf(g.callee_matcher));
            }
        }
    }
    if let Some(rules) = GATED_LABEL_REGISTRY.get(lang) {
        for r in rules.iter() {
            if matches!(r.label, DataLabel::Sink(_)) {
                out.extend(r.matchers.iter().map(|m| leaf(m)));
            }
        }
    }
    out
}

/// Feature flag for the Python prototype-pollution gates.  Disabled by
/// default; set `NYX_PYTHON_PROTO_POLLUTION=1` (or `true`) to enable
/// `dict.update` / `__dict__.update` proto-pollution detection.
fn env_python_proto_pollution() -> bool {
    matches!(
        std::env::var("NYX_PYTHON_PROTO_POLLUTION").ok().as_deref(),
        Some("1") | Some("true") | Some("TRUE") | Some("yes") | Some("on")
    )
}

/// Per-language exclusion patterns: callee text that must never be classified.
static EXCLUDES: Lazy<HashMap<&'static str, &'static [&'static str]>> = Lazy::new(|| {
    let mut m = HashMap::new();
    m.insert("javascript", javascript::EXCLUDES);
    m.insert("js", javascript::EXCLUDES);
    m.insert("typescript", typescript::EXCLUDES);
    m.insert("ts", typescript::EXCLUDES);
    m.insert("java", java::EXCLUDES);
    m
});

/// Check whether `text` matches a per-language exclusion pattern.
pub(crate) fn is_excluded(lang: &str, trimmed: &[u8]) -> bool {
    // Direct match for the canonical lowercase keys (no hashing); the map
    // lookup stays as the fallback for any other spelling.
    let excludes = match lang {
        "rust" | "rs" | "go" | "python" | "py" | "c" | "cpp" | "php" | "ruby" | "rb" => {
            return false;
        }
        "javascript" | "js" => javascript::EXCLUDES,
        "typescript" | "ts" => typescript::EXCLUDES,
        "java" => java::EXCLUDES,
        _ => match EXCLUDES.get(lang).or_else(|| {
            let key = lang.to_ascii_lowercase();
            EXCLUDES.get(key.as_str())
        }) {
            Some(e) => *e,
            None => return false,
        },
    };
    for &pat in excludes {
        if match_suffix_cs(trimmed, pat.as_bytes(), false) {
            return true;
        }
    }
    false
}

type FastMap = &'static Map<&'static str, Kind>;

pub(crate) static CLASSIFIERS: Lazy<HashMap<&'static str, FastMap>> = Lazy::new(|| {
    language_registry([
        ("rust", &rust::KINDS),
        ("javascript", &javascript::KINDS),
        ("typescript", &typescript::KINDS),
        ("python", &python::KINDS),
        ("go", &go::KINDS),
        ("java", &java::KINDS),
        ("c", &c::KINDS),
        ("cpp", &cpp::KINDS),
        ("php", &php::KINDS),
        ("ruby", &ruby::KINDS),
    ])
});

static PARAM_CONFIGS: Lazy<HashMap<&'static str, &'static ParamConfig>> = Lazy::new(|| {
    language_registry([
        ("rust", &rust::PARAM_CONFIG),
        ("javascript", &javascript::PARAM_CONFIG),
        ("typescript", &typescript::PARAM_CONFIG),
        ("python", &python::PARAM_CONFIG),
        ("go", &go::PARAM_CONFIG),
        ("java", &java::PARAM_CONFIG),
        ("c", &c::PARAM_CONFIG),
        ("cpp", &cpp::PARAM_CONFIG),
        ("php", &php::PARAM_CONFIG),
        ("ruby", &ruby::PARAM_CONFIG),
    ])
});

/// Return the parameter extraction config for the given language, with a sensible default.
pub fn param_config(lang: &str) -> &'static ParamConfig {
    PARAM_CONFIGS
        .get(lang)
        .copied()
        .unwrap_or(&DEFAULT_PARAM_CONFIG)
}

#[inline(always)]
pub fn lookup(lang: &str, raw: &str) -> Kind {
    super::CLASSIFIERS
        .get(lang)
        .and_then(|m| m.get(raw).copied())
        .unwrap_or(Kind::Other)
}
