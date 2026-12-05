use crate::taint::ssa_transfer::*;

/// Text-only PathFact classification of a branch condition.
///
/// Split out of [`apply_path_fact_branch_narrowing_with_aliases`] so the
/// state-independent text classification (`classify_path_rejection_axes` /
/// `classify_path_assertion` / `cond_has_pre_negated_islocal_clause`, all
/// pure `&str -> _`) can be computed once per branch node and reused across
/// worklist re-visits, while the state-dependent narrowing still runs per
/// visit.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::taint::ssa_transfer) struct PathBranchClass {
    pub(in crate::taint::ssa_transfer) rejection_axes:
        SmallVec<[crate::abstract_interp::path_domain::PathRejection; 3]>,
    pub(in crate::taint::ssa_transfer) assertion:
        crate::abstract_interp::path_domain::PathAssertion,
    pub(in crate::taint::ssa_transfer) rejection_pre_negated: bool,
    /// The prefix test is Python's `is_relative_to`, which compares path
    /// components, so any root is a containment proof.
    pub(in crate::taint::ssa_transfer) component_wise_test: bool,
    /// The receiver of the prefix test is visibly converted to a string
    /// (`p.to_str().unwrap().starts_with(..)`, `p.toString().startsWith(..)`),
    /// so the test is a byte-prefix test even in Java and Rust.
    pub(in crate::taint::ssa_transfer) receiver_stringified: bool,
    /// Path-view chain on the receiver of the `startsWith` guard, when the
    /// confinement binds to the chain's root variable.
    pub(in crate::taint::ssa_transfer) view:
        Option<crate::abstract_interp::path_domain::StartsWithView>,
    /// The argument the view is compared against is attacker controlled.
    /// Text-derived here (a source call in the argument); the caller adds
    /// the state-dependent case where the root variable derives from a source.
    pub(in crate::taint::ssa_transfer) view_root_untrusted: bool,
    /// Path separators the condition proves absent from its receiver on the
    /// edge where the rejection axes hold (`name.contains('/')`).  Rust only;
    /// see [`rust_gated_path_class`].
    pub(in crate::taint::ssa_transfer) rejected_separators:
        crate::abstract_interp::string_domain::AsciiSet,
    /// The root lock comes from a Rust `Path::strip_prefix` test.
    pub(in crate::taint::ssa_transfer) strip_prefix_test: bool,
}

/// Conversions that turn a path object into a plain string.
const PATH_TO_STRING_CONVERSIONS: [&str; 10] = [
    ".to_str(",
    ".to_string(",
    ".to_string_lossy(",
    ".as_str(",
    ".toString(",
    ".getPath(",
    ".getAbsolutePath(",
    ".getCanonicalPath(",
    ".getName(",
    ".display(",
];

/// Decide whether a literal or resolved root really proves containment, and
/// drop the lock when it does not.
///
/// A byte-prefix test against a root without a trailing separator also admits
/// a sibling directory (`/srv/data-x` starts with `/srv/data`), so such a
/// root is not a containment proof.  Unresolvable roots stay accepted: the
/// bytes are unknown.  A component-wise test (`Path.startsWith`,
/// `Path::starts_with`, `is_relative_to`) is exact for any root.
pub(in crate::taint::ssa_transfer) fn root_checked_path_class<'c>(
    class: &'c PathBranchClass,
    root_unterminated: bool,
    lang: Lang,
    receiver_is_string: impl FnOnce() -> bool,
) -> std::borrow::Cow<'c, PathBranchClass> {
    use crate::abstract_interp::path_domain::{
        OPAQUE_PREFIX_LOCK, PathAssertion, root_ends_with_separator,
    };
    let (PathAssertion::PrefixLock(root) | PathAssertion::PrefixLockUnless(root)) =
        &class.assertion
    else {
        return std::borrow::Cow::Borrowed(class);
    };
    let proves_containment_if_unterminated = class.component_wise_test
        || (matches!(lang, Lang::Java | Lang::Rust)
            && !class.receiver_stringified
            && !receiver_is_string());
    let keeps_lock = if root == OPAQUE_PREFIX_LOCK {
        !root_unterminated || proves_containment_if_unterminated
    } else {
        root_ends_with_separator(root) || proves_containment_if_unterminated
    };
    if keeps_lock {
        return std::borrow::Cow::Borrowed(class);
    }
    let mut dropped = class.clone();
    dropped.assertion = PathAssertion::None;
    std::borrow::Cow::Owned(dropped)
}

/// Drop the Rust-only parts of a path classification for other languages:
/// the separator rejection (`contains('/')`) and the `strip_prefix` lock are
/// read from Rust method names and proven for Rust's `str` and `Path`.
pub(in crate::taint::ssa_transfer) fn rust_gated_path_class<'c>(
    class: std::borrow::Cow<'c, PathBranchClass>,
    lang: Lang,
) -> std::borrow::Cow<'c, PathBranchClass> {
    if lang == Lang::Rust || (class.rejected_separators.is_empty() && !class.strip_prefix_test) {
        return class;
    }
    let mut class = class;
    let gated = class.to_mut();
    gated.rejected_separators = crate::abstract_interp::string_domain::AsciiSet::EMPTY;
    if gated.strip_prefix_test {
        gated.strip_prefix_test = false;
        gated.component_wise_test = false;
        gated.assertion = crate::abstract_interp::path_domain::PathAssertion::None;
    }
    class
}

/// Classify a branch condition's text against the PathFact rejection /
/// assertion idioms.  Pure function of `cond_text`.
pub(in crate::taint::ssa_transfer) fn classify_path_branch(cond_text: &str) -> PathBranchClass {
    use crate::abstract_interp::path_domain::{
        classify_path_assertion, classify_path_rejection_axes, classify_separator_rejection,
        classify_starts_with_receiver_view, cond_has_pre_negated_islocal_clause,
        is_strip_prefix_test,
    };
    let assertion = classify_path_assertion(cond_text);
    let has_root_lock = !matches!(
        assertion,
        crate::abstract_interp::path_domain::PathAssertion::None
    );
    let receiver_stringified = has_root_lock && {
        let call_at = [".starts_with(", ".startsWith("]
            .iter()
            .filter_map(|m| cond_text.find(m))
            .min();
        call_at.is_some_and(|at| {
            PATH_TO_STRING_CONVERSIONS
                .iter()
                .any(|c| cond_text[..at].contains(c))
        })
    };
    let view = classify_starts_with_receiver_view(cond_text);
    let view_root_untrusted = view.as_ref().is_some_and(|v| {
        v.root_arg_callees.iter().any(|c| {
            crate::labels::classify_all("java", c, None)
                .iter()
                .any(|l| matches!(l, DataLabel::Source(_)))
        })
    });
    // `Path::strip_prefix` compares whole components, like `is_relative_to`.
    let strip_prefix_test = has_root_lock && is_strip_prefix_test(cond_text);
    PathBranchClass {
        view,
        view_root_untrusted,
        rejection_axes: classify_path_rejection_axes(cond_text),
        rejection_pre_negated: cond_has_pre_negated_islocal_clause(cond_text),
        component_wise_test: has_root_lock
            && (cond_text.contains(".is_relative_to(") || strip_prefix_test),
        rejected_separators: classify_separator_rejection(cond_text),
        strip_prefix_test,
        receiver_stringified,
        assertion,
    }
}

/// Text-only classification of a branch condition, memoized per distinct
/// condition *text* in the persistent per-thread [`COND_CLASS_CACHE`].
///
/// Every field is a deterministic function of the immutable condition text
/// (the per-node `condition_negated` flag is applied by the caller), never
/// of the mutable `SsaTaintState`.  The block-level worklist re-visits a
/// branch block once per predecessor-state change (avg ~1.4×, more for
/// loop-body branches), and the same body's worklist is re-run ~5×/file
/// (summary extraction + main analysis + parent/child sink augmentation);
/// previously each first visit re-ran `classify_condition_with_target`, the
/// `has_semantic_negation` string scan, and the three PathFact text
/// classifiers on the *same* `cond_text`.  Those `str::find` / `str::contains`
/// scans (via `StrSearcher::new`) were ≈5% of static-engine self-time on
/// mm/channels/app.  Caching the result keyed on the condition text turns
/// every re-visit — within a worklist run, across the ~5 passes, and across
/// every other body/file with the same condition idiom — into an O(1)
/// `FxHashMap` hit; only the state-application steps (which read taint state /
/// SSA defs) still run per visit.
#[derive(Clone, Debug, PartialEq)]
pub(in crate::taint::ssa_transfer) struct BranchCondClass {
    pub(in crate::taint::ssa_transfer) kind: PredicateKind,
    pub(in crate::taint::ssa_transfer) target_var: Option<String>,
    /// Semantic negation not captured by AST-level `condition_negated`
    /// (Python `not in`, TypeCheck `!==`/`!=`, negative-polarity validator,
    /// a predicate compared against a falsy sentinel).
    pub(in crate::taint::ssa_transfer) has_semantic_negation: bool,
    /// For null / empty / error checks, whether the text states the negated
    /// form (`x != null`, `err == nil`); `None` when no single predicate bit
    /// describes the condition.  See
    /// [`crate::taint::path_state::predicate_bit_negative_form`].
    pub(in crate::taint::ssa_transfer) bit_negated: Option<bool>,
    /// Boolean / index sentinel comparison wrapping the condition's atom.
    /// Computed for the predicate kinds above and for `Comparison`, where
    /// `ok === false` on an indirect validator result needs it.
    pub(in crate::taint::ssa_transfer) sentinel: crate::taint::path_state::SentinelPolarity,
    /// `x == 'lit'` / `x != 5` on a bare variable: the variable and whether
    /// the operator is `==` (see
    /// [`crate::taint::path_state::equality_literal_guard`]).  Only set for
    /// [`PredicateKind::Comparison`].
    pub(in crate::taint::ssa_transfer) eq_guard: Option<(String, bool)>,
    /// `u.host === X` on a variable that may hold a parsed URL (see
    /// [`crate::taint::path_state::url_host_compare`]).
    pub(in crate::taint::ssa_transfer) host_compare:
        Option<crate::taint::path_state::UrlHostCompare>,
    pub(in crate::taint::ssa_transfer) path: PathBranchClass,
    /// For [`PredicateKind::CharsetAllowlist`]: the scanned value, the caps
    /// its admitted character set makes safe and the edge the scan passes
    /// on.  `None` for every other kind.
    pub(in crate::taint::ssa_transfer) charset:
        Option<crate::taint::charset_allowlist::CharsetCheck>,
}

/// Compute the (state-independent) classification of a branch condition.
/// Result is memoized per condition node — see [`BranchCondClass`].
pub(in crate::taint::ssa_transfer) fn classify_branch_cond(cond_text: &str) -> BranchCondClass {
    use crate::taint::path_state::{SentinelPolarity, sentinel_comparison_polarity};

    let (mut kind, mut target_var) = classify_condition_with_target(cond_text);
    #[cfg(feature = "dynamic")]
    // A predicate compared against a sentinel (`ALLOWED.includes(x) ===
    // false`, `isValid(x) == False`, `A.indexOf(x) === -1`,
    // `M[x] === undefined`) is classified by its inner atom; the comparison
    // decides which edge the atom holds on.
    let predicate_kind = matches!(
        kind,
        PredicateKind::ValidationCall
            | PredicateKind::AllowlistCheck
            | PredicateKind::TypeCheck
            | PredicateKind::RelativeUrlValidated
            | PredicateKind::LeadingSlashCheck
            | PredicateKind::ProtocolRelativeCheck
            | PredicateKind::ShellMetaValidated
            | PredicateKind::RedirectValidator
            | PredicateKind::HostDenylistRejected
            | PredicateKind::CharsetAllowlist
    );

    #[cfg(not(feature = "dynamic"))]
    // A predicate compared against a sentinel (`ALLOWED.includes(x) ===
    // false`, `isValid(x) == False`, `A.indexOf(x) === -1`,
    // `M[x] === undefined`) is classified by its inner atom; the comparison
    // decides which edge the atom holds on.
    let predicate_kind = matches!(
        kind,
        PredicateKind::ValidationCall
            | PredicateKind::AllowlistCheck
            | PredicateKind::TypeCheck
            | PredicateKind::RelativeUrlValidated
            | PredicateKind::LeadingSlashCheck
            | PredicateKind::ProtocolRelativeCheck
            | PredicateKind::ShellMetaValidated
            | PredicateKind::RedirectValidator
            | PredicateKind::HostDenylistRejected
            | PredicateKind::CharsetAllowlist
            | PredicateKind::PublicAddressValidated
    );

    let sentinel = if predicate_kind || kind == PredicateKind::Comparison {
        sentinel_comparison_polarity(cond_text)
    } else {
        SentinelPolarity::NoComparison
    };
    if predicate_kind && sentinel == SentinelPolarity::Opaque {
        kind = PredicateKind::Unknown;
        target_var = None;
    }
    // `has_semantic_negation` only consults the lowercased text for the
    // AllowlistCheck / TypeCheck kinds, so compute the (allocating) lowercase
    // lazily: most conditions are neither and skip it entirely.
    let base_negation = match kind {
        PredicateKind::AllowlistCheck => cond_text.to_ascii_lowercase().contains(" not in "),
        // The `!=` scan stands in for `typeof x !== 'number'`.  When the
        // `!=` belongs to a sentinel comparison (`isinstance(x, int) !=
        // True`) the sentinel already accounts for it.
        PredicateKind::TypeCheck if sentinel == SentinelPolarity::NoComparison => {
            let lower = cond_text.to_ascii_lowercase();
            lower.contains("!==") || lower.contains("!=")
        }
        PredicateKind::ValidationCall => {
            crate::taint::path_state::is_negative_polarity_validation_callee(cond_text)
        }
        _ => false,
    };
    let bit_negated = crate::taint::path_state::predicate_bit_negative_form(kind, cond_text);
    let has_semantic_negation =
        base_negation ^ (predicate_kind && sentinel == SentinelPolarity::Flip);
    let eq_guard = if kind == PredicateKind::Comparison {
        crate::taint::path_state::equality_literal_guard(cond_text)
    } else {
        None
    };
    BranchCondClass {
        kind,
        target_var,
        has_semantic_negation,
        bit_negated,
        sentinel,
        eq_guard,
        host_compare: crate::taint::path_state::url_host_compare(cond_text),
        path: classify_path_branch(cond_text),
        charset: if kind == PredicateKind::CharsetAllowlist {
            crate::taint::charset_allowlist::rust_chars_all_check(cond_text)
        } else {
            None
        },
    }
}

/// Escape hatch: `NYX_DISABLE_COND_MEMO=1` forces every branch-condition
/// classification to recompute instead of consulting [`COND_CLASS_CACHE`].
/// Used to A/B the cached vs re-classifying path from a single binary
/// (criterion baseline, differential-correctness check) and as a safety
/// toggle.  Cached so the env read is paid once per process.  The two paths
/// are bit-identical — the cache only stores a pure function's result — so
/// this changes only performance.
fn cond_class_memo_disabled() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DISABLED.get_or_init(|| {
        std::env::var("NYX_DISABLE_COND_MEMO")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false)
    })
}

thread_local! {
    /// Persistent per-thread cache of the text-only branch-condition
    /// classification ([`BranchCondClass`]), keyed by the condition *text* —
    /// the sole input to [`classify_branch_cond`].
    ///
    /// Keyed on text, **not** on the CFG condition node index: the `Cfg` is
    /// per-body (`taint/mod.rs` binds `let cfg = &body.graph`), so node
    /// indices collide across the file's functions and a node-index key would
    /// return one function's classification for another's condition.  The
    /// condition *text* is the collision-free invariant and is identical
    /// across every worklist re-visit, every pass, every function, and every
    /// file that contains the same condition idiom (`if err != nil`,
    /// `if (x == null)`, …), so the cache captures all of that reuse.
    ///
    /// session-0015 used a worklist-local `FxHashMap<u32, BranchCondClass>`
    /// (rebuilt empty per `run_ssa_taint_internal` call), which only caught
    /// re-visits within one worklist run; the first visit of every branch in
    /// every one of the ~5 passes/file still re-ran the string scans.  This
    /// per-thread cache classifies each distinct condition text once for the
    /// whole scan.  Lives across files via the rayon worker thread (each file
    /// is processed start-to-finish on one worker); correctness is independent
    /// of cache state because the stored value is a pure function of the key.
    static COND_CLASS_CACHE: RefCell<rustc_hash::FxHashMap<String, BranchCondClass>> =
        RefCell::new(rustc_hash::FxHashMap::default());
}

/// Soft cap on [`COND_CLASS_CACHE`].  Distinct branch-condition texts are
/// bounded in practice (a handful of idioms dominate), but an XL repo could
/// accumulate many across a worker's lifetime; clearing the map when it
/// exceeds the cap bounds per-thread memory to ~`CAP` entries.  Safe: the
/// value is a pure function of the text, so a post-clear miss only forfeits a
/// future hit, never correctness.
const COND_CLASS_CACHE_CAP: usize = 1 << 16;

/// Fetch-or-compute the text-only [`BranchCondClass`] for `cond_text` via the
/// persistent per-thread [`COND_CLASS_CACHE`].  Returns an owned value (a cheap
/// clone on a hit — a small enum + one optional short `String` + an inline
/// `SmallVec`, vs the multi-`StrSearcher` recompute it replaces) so the caller
/// holds no borrow into the cache.
pub(in crate::taint::ssa_transfer) fn classify_branch_cond_cached(
    cond_text: &str,
) -> BranchCondClass {
    if cond_class_memo_disabled() {
        return classify_branch_cond(cond_text);
    }
    COND_CLASS_CACHE.with(|cell| {
        {
            let map = cell.borrow();
            if let Some(hit) = map.get(cond_text) {
                return hit.clone();
            }
        }
        let computed = classify_branch_cond(cond_text);
        let mut map = cell.borrow_mut();
        if map.len() >= COND_CLASS_CACHE_CAP {
            map.clear();
        }
        map.insert(cond_text.to_string(), computed.clone());
        computed
    })
}
