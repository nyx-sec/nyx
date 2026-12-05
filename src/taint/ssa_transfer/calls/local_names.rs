use crate::taint::ssa_transfer::*;

/// Resolve a bare or qualified callee string to a local [`FuncKey`] by
/// scanning `local_summaries` (already FuncKey-keyed).
///
/// Resolution is deliberately identity-aware:
///
/// 1. Filter by `(lang, namespace, name)`, these always participate in the
///    identity hash, so the candidate set is guaranteed to be the
///    same-file same-leaf-name definitions.
/// 2. If `container_hint` is supplied (e.g. the `obj` in `obj.method`),
///    narrow to candidates whose [`FuncKey::container`] matches.
/// 3. If exactly one candidate remains, return its key.
///
/// Returns `None` when zero or multiple candidates remain, callers should
/// then fall through to their own ambiguity policy instead of accidentally
/// picking an arbitrary definition.
/// Split a raw callee string into a `(namespace_qualifier, receiver_var)`
/// pair.
///
/// * `"env::var"`    → `(Some("env"), None)`
/// * `"std::io::File::open"` → `(Some("File"), None)`, leaf's immediate
///   container is kept so qualified lookup can match
///   `File::open`.  Deeper module prefixes are discarded here; the call
///   graph's Rust-specific resolver handles full paths via the use map.
/// * `"obj.method"` → `(None, Some("obj"))`
/// * `"a.b.method"` → `(None, Some("b"))`, immediate object hop.
/// * `"foo"`         → `(None, None)`
///
/// `::` is treated as a namespace separator and produces a
/// `namespace_qualifier`; `.` is treated as a method receiver and
/// produces a `receiver_var`.  When both separators appear, the
/// last-used one wins, matching the leaf-extraction rule in
/// [`callee_leaf_name`].
pub(crate) fn split_qualifier(raw: &str) -> (Option<&str>, Option<&str>) {
    let raw = crate::callgraph::trim_trailing_turbofish(raw);
    if let Some(pos) = raw.rfind("::") {
        let prefix = &raw[..pos];
        let last = prefix.rsplit("::").next().unwrap_or(prefix);
        return (if last.is_empty() { None } else { Some(last) }, None);
    }
    if let Some(pos) = raw.rfind('.') {
        let prefix = &raw[..pos];
        let last = prefix.rsplit('.').next().unwrap_or(prefix);
        return (None, if last.is_empty() { None } else { Some(last) });
    }
    (None, None)
}

/// Per-file index of `local_summaries` keyed by function leaf name.
///
/// `resolve_callee_full` resolves the callee string of *every* `Call`
/// instruction against `local_summaries` (the file's
/// [`FuncSummaries`]).  The historical resolvers
/// ([`caller_container_for`], [`resolve_local_func_key_query`],
/// [`resolve_local_func_key`], and the ambiguity probe in
/// [`resolve_callee_full`]) each did a *full linear scan* over
/// `local_summaries.keys()` filtering by `(name, lang)`.  With `C`
/// call-sites and `F` functions per file that is `O(C·F)` ≈ `O(F²)`
/// per file, and it runs once for *every* taint pass (summary
/// extraction, the main analysis, child-sink augmentation - ~5×/body).
/// On large source files (hundreds of methods per class) the quadratic
/// dominates callee resolution.
///
/// This index is built once per file from the same `local_summaries`
/// and turns each lookup into an `O(1)` hash probe returning the
/// handful of same-leaf-name candidates.  The single biggest payoff is
/// the *no-match* case (the common one - most callees are external /
/// stdlib functions with no local definition): the linear scan visited
/// all `F` keys to discover "no candidate", whereas the index answers
/// in `O(1)`.
///
/// Keyed by owned name `String` (not a borrow) so the index is a plain
/// owned value with no lifetime, published for the duration of a file's
/// taint passes via the [`with_local_name_index`] scoped guard (mirrors
/// the [`crate::ssa::type_facts::with_file_imports`] /
/// [`crate::cfg::safe_fields::with_safe_lookup_fields`] idiom).  When no
/// index is published the resolvers fall back to the original linear
/// scan, so behaviour is identical for unit tests / probes that analyse
/// a synthetic body without a published index.
pub(crate) struct FuncNameIndex {
    by_name: rustc_hash::FxHashMap<String, SmallVec<[FuncKey; 2]>>,
}

impl FuncNameIndex {
    /// Build the index from a file's `local_summaries`.  `O(F)` clones of
    /// `FuncKey` (3 `String`s each), paid once per file in exchange for
    /// removing the per-call-site `O(F)` scan.
    pub(crate) fn build(local_summaries: &FuncSummaries) -> Self {
        let mut by_name: rustc_hash::FxHashMap<String, SmallVec<[FuncKey; 2]>> =
            rustc_hash::FxHashMap::default();
        for k in local_summaries.keys() {
            by_name.entry(k.name.clone()).or_default().push(k.clone());
        }
        FuncNameIndex { by_name }
    }
}

thread_local! {
    /// Per-file `local_summaries` name index published by
    /// [`with_local_name_index`] around the taint passes that drive
    /// callee resolution.  `None` outside a published scope, in which
    /// case the resolvers use their linear-scan fallback.
    static LOCAL_NAME_INDEX_TLS: RefCell<Option<FuncNameIndex>> = const { RefCell::new(None) };
}

/// RAII guard that publishes a [`FuncNameIndex`] as the per-thread
/// callee-resolution view for the lifetime of the guard, restoring the
/// prior value on drop so nested publications compose (e.g.
/// `lower_all_functions_from_bodies` then `analyse_file_with_lowered`
/// both publish their own index over the same file).
///
/// Use at the top of a file-scoped taint entry point:
/// `let _idx = LocalNameIndexGuard::publish(FuncNameIndex::build(local_summaries));`
pub(crate) struct LocalNameIndexGuard(Option<FuncNameIndex>);

impl LocalNameIndexGuard {
    pub(crate) fn publish(index: FuncNameIndex) -> Self {
        // Escape hatch: `NYX_DISABLE_NAME_INDEX=1` suppresses publication so
        // the resolvers fall back to the linear `local_summaries.keys()`
        // scan.  Used to A/B the indexed vs linear path from a single binary
        // (criterion baseline, differential-correctness check) and as a
        // safety toggle.  Cached so the env read is paid once per process.
        static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        let disabled = *DISABLED.get_or_init(|| {
            std::env::var("NYX_DISABLE_NAME_INDEX")
                .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
                .unwrap_or(false)
        });
        if disabled {
            return LocalNameIndexGuard(None);
        }
        let prev = LOCAL_NAME_INDEX_TLS.with(|cell| cell.borrow_mut().replace(index));
        LocalNameIndexGuard(prev)
    }
}

impl Drop for LocalNameIndexGuard {
    fn drop(&mut self) {
        LOCAL_NAME_INDEX_TLS.with(|cell| *cell.borrow_mut() = self.0.take());
    }
}

/// Runs `f` over the file-local candidates for `name` (lang-filtered) held by
/// the per-file `FuncNameIndex`, without deep-cloning them out of the
/// thread-local index. `f` receives borrowed `&FuncKey`s that live only for
/// the duration of its call, so it extracts what it needs (typically cloning
/// at most the single winning key) before returning.
///
/// Returns `None` when no index is published, so the caller falls back to a
/// linear `local_summaries` scan (unit-test / probe paths). Returns
/// `Some(f(&[]))` when an index is published but holds no same-lang candidate
/// for `name`.
///
/// Replaces the former `indexed_local_candidates`, which materialised an owned
/// `SmallVec<[FuncKey; 2]>` (a full `FuncKey` clone, three `String` allocations
/// each, per candidate) on every callee resolution, only for the caller to
/// borrow the copies, filter them, and clone at most one winner. Handing the
/// borrowed refs through a closure drops that per-resolution candidate-list
/// clone entirely; the sole remaining `FuncKey` clone is the one winning key
/// each resolver returns by value.
pub(in crate::taint::ssa_transfer) fn with_indexed_local_candidates<R>(
    name: &str,
    lang: Lang,
    f: impl FnOnce(&[&FuncKey]) -> R,
) -> Option<R> {
    LOCAL_NAME_INDEX_TLS.with(|cell| {
        let borrowed = cell.borrow();
        let index = borrowed.as_ref()?;
        let refs: SmallVec<[&FuncKey; 2]> = match index.by_name.get(name) {
            Some(keys) => keys.iter().filter(|k| k.lang == lang).collect(),
            None => SmallVec::new(),
        };
        Some(f(&refs))
    })
}

/// Look up the caller's own container by matching its name in
/// `local_summaries`.  Used so bare self-calls (`foo()` inside a class
/// method) prefer same-class candidates over free functions.
pub(in crate::taint::ssa_transfer) fn caller_container_for(
    transfer: &SsaTaintTransfer,
    caller_func: &str,
) -> Option<String> {
    if caller_func.is_empty() {
        return None;
    }
    // Pick the sole non-empty container shared by every same-name candidate,
    // or `None` if zero or ambiguous.  Operates on borrowed refs so the
    // indexed path never clones the candidate list.
    fn pick(keys: &[&FuncKey]) -> Option<String> {
        let mut containers: Vec<&str> = keys
            .iter()
            .map(|k| k.container.as_str())
            .filter(|c| !c.is_empty())
            .collect();
        containers.sort();
        containers.dedup();
        if containers.len() == 1 {
            Some(containers[0].to_string())
        } else {
            None
        }
    }
    if let Some(res) = with_indexed_local_candidates(caller_func, transfer.lang, pick) {
        return res;
    }
    let keys: Vec<&FuncKey> = transfer
        .local_summaries
        .keys()
        .filter(|k| k.lang == transfer.lang && k.name == caller_func)
        .collect();
    pick(&keys)
}

/// Query-based equivalent of [`resolve_local_func_key`].
///
/// Prefers `receiver_type` → `namespace_qualifier` → `caller_container`
/// in that order before falling back to a uniqueness check on the leaf
/// name.  Keeps behaviour parity with the top-level resolver so
/// intra-file lookups apply the same qualified-first policy.
pub(crate) fn resolve_local_func_key_query(
    local_summaries: &FuncSummaries,
    q: &CalleeQuery<'_>,
) -> Option<FuncKey> {
    // Prefer the per-file name index (O(1) probe, borrowed candidates → no
    // clone); fall back to the linear scan when no index is published
    // (unit-test / probe paths).
    if let Some(res) =
        with_indexed_local_candidates(q.name, q.caller_lang, |all| resolve_lfk_query_from(all, q))
    {
        return res;
    }
    let all: Vec<&FuncKey> = local_summaries
        .keys()
        .filter(|k| k.name == q.name && k.lang == q.caller_lang)
        .collect();
    resolve_lfk_query_from(&all, q)
}

/// Qualified-first resolution over an already-collected candidate slice.
/// Shared by the indexed (borrowed refs) and linear-scan fallback paths of
/// [`resolve_local_func_key_query`] so neither clones the candidate list.
fn resolve_lfk_query_from(all: &[&FuncKey], q: &CalleeQuery<'_>) -> Option<FuncKey> {
    #[cfg(feature = "dynamic")]
    if all.is_empty() {
        return None;
    }

    #[cfg(feature = "dynamic")]
    // Exact arity first.  When no candidate has the call's arity, tolerate
    // under-application (`param_count >= call_arity`): the surplus parameters
    // are default-valued or optional, a routine call shape in Python, JS/TS,
    // PHP and Ruby.  Mirrors the global resolver's widening so a same-file
    // callee with optional parameters resolves like a cross-file one.
    let widened = q.caller_lang.allows_under_application()
        && q.arity
            .is_some_and(|a| !all.iter().any(|k| k.arity == Some(a)));

    #[cfg(feature = "dynamic")]
    let arity_matches = |k: &FuncKey| match q.arity {
        Some(a) if widened => matches!(k.arity, Some(p) if p >= a),
        Some(a) => k.arity == Some(a),
        None => true,
    };

    #[cfg(feature = "dynamic")]
    let pick_with_container = |container: &str| -> Option<FuncKey> {
        if container.is_empty() {
            return None;
        }
        let narrowed: Vec<&FuncKey> = all
            .iter()
            .copied()
            .filter(|k| k.container == container)
            .filter(|k| arity_matches(k))
            .collect();
        if narrowed.len() == 1 {
            Some(narrowed[0].clone())
        } else {
            None
        }
    };

    #[cfg(feature = "dynamic")]
    if let Some(rt) = q.receiver_type {
        if let Some(k) = pick_with_container(rt) {
            return Some(k);
        }
        // Authoritative miss, do not silently pick a different container.
        return None;
    }

    #[cfg(feature = "dynamic")]
    if let Some(nq) = q.namespace_qualifier {
        if let Some(k) = pick_with_container(nq) {
            return Some(k);
        }
        // A `::`-qualified callee (`Type::method` / `module::func`) names a
        // concrete type or module.  When no local definition has
        // `container == <qualifier>`, the call is an external associated
        // function (stdlib / third-party crate) or a module-path free
        // function - never a same-leaf METHOD living in a different,
        // unrelated container.  Refuse to fall through to the
        // caller-container / arity-only / receiver-var heuristics below,
        // which would otherwise bind the stdlib `File::open` to
        // `impl V5Reader { fn open }` (caller-container self-collision) or
        // `BufReader::new` to a unique-arity `UpdateFile::new` (arity-only
        // leaf collision).  The one legitimate fall-through is a unique
        // same-leaf FREE function (empty container, e.g.
        // `crate::util::sanitize` → top-level `fn sanitize`).  `Self::` /
        // `self::` is a genuine self-call and defers to caller_container.
        if !matches!(nq, "Self" | "self") {
            let free: Vec<&FuncKey> = all
                .iter()
                .copied()
                .filter(|k| k.container.is_empty() && arity_matches(k))
                .collect();
            return if free.len() == 1 {
                Some(free[0].clone())
            } else {
                None
            };
        }
    }

    #[cfg(feature = "dynamic")]
    // Mirrors `GlobalSummaries::resolve_callee` step 3: only a call on the
    // caller's own instance resolves through the caller's container.  A
    // `super` / `parent` call targets a supertype, which this file-local
    // index cannot see, so it is left to the global resolver.
    match q.receiver() {
        CallReceiver::Own => {
            if let Some(cc) = q.caller_container
                && let Some(k) = pick_with_container(cc)
            {
                return Some(k);
            }
        }
        CallReceiver::Super => return None,
        CallReceiver::Other => {}
    }

    #[cfg(feature = "dynamic")]
    let arity_filtered: Vec<&FuncKey> = all.iter().copied().filter(|k| arity_matches(k)).collect();

    #[cfg(feature = "dynamic")]
    if arity_filtered.len() == 1 {
        return Some(arity_filtered[0].clone());
    }

    #[cfg(feature = "dynamic")]
    if let Some(rv) = q.receiver_var {
        if let Some(k) = pick_with_container(rv) {
            return Some(k);
        }
    }

    #[cfg(feature = "dynamic")]
    // Bare-call free-function preference, mirrors
    // `GlobalSummaries::resolve_callee` step 5.5.  When the call is
    // syntactically bare (no receiver, no namespace qualifier, no
    // authoritative receiver type) and exactly one arity-matched local
    // candidate is a free function (empty container), it is the
    // unambiguous target: class methods cannot be invoked with
    // bare-call syntax from outside their own class (self-calls are
    // handled by the `caller_container` branch above).
    if q.receiver_type.is_none() && q.namespace_qualifier.is_none() && q.receiver_var.is_none() {
        let empty: Vec<&FuncKey> = arity_filtered
            .iter()
            .copied()
            .filter(|k| k.container.is_empty())
            .collect();
        if empty.len() == 1 {
            return Some(empty[0].clone());
        }
    }

    #[cfg(feature = "dynamic")]
    {
        None
    }

    #[cfg(not(feature = "dynamic"))]
    let key = resolve_lfk_query_steps(all, q)?;

    #[cfg(not(feature = "dynamic"))]
    // A call on another object never resolves to the caller itself or to a
    // function enclosing it (see `CalleeQuery::binds_to_caller`), mirroring
    // `GlobalSummaries::resolve_callee`.
    if q.binds_to_caller(&key, true, all.iter().copied()) {
        return None;
    }

    #[cfg(not(feature = "dynamic"))]
    {
        Some(key)
    }
}

#[cfg(not(feature = "dynamic"))]
/// The lookup steps behind [`resolve_lfk_query_from`].
fn resolve_lfk_query_steps(all: &[&FuncKey], q: &CalleeQuery<'_>) -> Option<FuncKey> {
    if all.is_empty() {
        return None;
    }

    // Exact arity first.  When no candidate has the call's arity, tolerate
    // under-application (`param_count >= call_arity`): the surplus parameters
    // are default-valued or optional, a routine call shape in Python, JS/TS,
    // PHP and Ruby.  Mirrors the global resolver's widening so a same-file
    // callee with optional parameters resolves like a cross-file one.
    let widened = q.caller_lang.allows_under_application()
        && q.arity
            .is_some_and(|a| !all.iter().any(|k| k.arity == Some(a)));
    let arity_matches = |k: &FuncKey| match q.arity {
        Some(a) if widened => matches!(k.arity, Some(p) if p >= a),
        Some(a) => k.arity == Some(a),
        None => true,
    };

    let pick_with_container = |container: &str| -> Option<FuncKey> {
        if container.is_empty() {
            return None;
        }
        let narrowed: Vec<&FuncKey> = all
            .iter()
            .copied()
            .filter(|k| k.container == container)
            .filter(|k| arity_matches(k))
            .collect();
        if narrowed.len() == 1 {
            Some(narrowed[0].clone())
        } else {
            None
        }
    };

    if let Some(rt) = q.receiver_type {
        if let Some(k) = pick_with_container(rt) {
            return Some(k);
        }
        // Authoritative miss, do not silently pick a different container.
        return None;
    }

    if let Some(nq) = q.namespace_qualifier {
        if let Some(k) = pick_with_container(nq) {
            return Some(k);
        }
        // A `::`-qualified callee (`Type::method` / `module::func`) names a
        // concrete type or module.  When no local definition has
        // `container == <qualifier>`, the call is an external associated
        // function (stdlib / third-party crate) or a module-path free
        // function - never a same-leaf METHOD living in a different,
        // unrelated container.  Refuse to fall through to the
        // caller-container / arity-only / receiver-var heuristics below,
        // which would otherwise bind the stdlib `File::open` to
        // `impl V5Reader { fn open }` (caller-container self-collision) or
        // `BufReader::new` to a unique-arity `UpdateFile::new` (arity-only
        // leaf collision).  The one legitimate fall-through is a unique
        // same-leaf FREE function (empty container, e.g.
        // `crate::util::sanitize` → top-level `fn sanitize`).  `Self::` /
        // `self::` is a genuine self-call and defers to caller_container.
        if !matches!(nq, "Self" | "self") {
            let free: Vec<&FuncKey> = all
                .iter()
                .copied()
                .filter(|k| k.container.is_empty() && arity_matches(k))
                .collect();
            return if free.len() == 1 {
                Some(free[0].clone())
            } else {
                None
            };
        }
    }

    // Mirrors `GlobalSummaries::resolve_callee` step 3: only a call on the
    // caller's own instance resolves through the caller's container.  A
    // `super` / `parent` call targets a supertype, which this file-local
    // index cannot see, so it is left to the global resolver.
    match q.receiver() {
        CallReceiver::Own => {
            if let Some(cc) = q.caller_container
                && let Some(k) = pick_with_container(cc)
            {
                return Some(k);
            }
        }
        CallReceiver::Super => return None,
        CallReceiver::Other => {}
    }

    let arity_filtered: Vec<&FuncKey> = all.iter().copied().filter(|k| arity_matches(k)).collect();
    if arity_filtered.len() == 1 {
        return Some(arity_filtered[0].clone());
    }

    if let Some(rv) = q.receiver_var {
        if let Some(k) = pick_with_container(rv) {
            return Some(k);
        }
    }

    // Bare-call free-function preference, mirrors
    // `GlobalSummaries::resolve_callee` step 5.5.  When the call is
    // syntactically bare (no receiver, no namespace qualifier, no
    // authoritative receiver type) and exactly one arity-matched local
    // candidate is a free function (empty container), it is the
    // unambiguous target: class methods cannot be invoked with
    // bare-call syntax from outside their own class (self-calls are
    // handled by the `caller_container` branch above).
    if q.receiver_type.is_none() && q.namespace_qualifier.is_none() && q.receiver_var.is_none() {
        let empty: Vec<&FuncKey> = arity_filtered
            .iter()
            .copied()
            .filter(|k| k.container.is_empty())
            .collect();
        if empty.len() == 1 {
            return Some(empty[0].clone());
        }
    }

    None
}

/// Free functions of one name (and call arity, when known) defined in a C
/// file.  More than one means preprocessor alternatives, since C has no
/// overloading and a plain redefinition does not compile.
pub(in crate::taint::ssa_transfer) fn c_preproc_alternatives(
    local_summaries: &FuncSummaries,
    name: &str,
    arity: Option<usize>,
) -> Vec<FuncKey> {
    let pick = |k: &FuncKey| {
        k.container.is_empty()
            && k.lang == Lang::C
            && match arity {
                Some(a) => k.arity == Some(a),
                None => true,
            }
    };
    if let Some(res) = with_indexed_local_candidates(name, Lang::C, |keys| {
        keys.iter()
            .copied()
            .filter(|k| pick(k))
            .cloned()
            .collect::<Vec<_>>()
    }) {
        return res;
    }
    local_summaries
        .keys()
        .filter(|k| k.name == name && pick(k))
        .cloned()
        .collect()
}

pub(crate) fn resolve_local_func_key(
    local_summaries: &FuncSummaries,
    lang: Lang,
    _namespace: &str,
    leaf_name: &str,
    container_hint: Option<&str>,
) -> Option<FuncKey> {
    // `local_summaries` is file-local; every entry shares the same namespace
    // (raw file path from `build_cfg`). We do not filter by namespace here so
    // callers can pass whichever form they have (raw or normalized).
    //
    // Prefer the per-file name index (borrowed candidates → no clone); fall
    // back to the linear scan when no index is published.
    if let Some(res) = with_indexed_local_candidates(leaf_name, lang, |keys| {
        resolve_lfk_from(keys, container_hint)
    }) {
        return res;
    }
    let candidates: Vec<&FuncKey> = local_summaries
        .keys()
        .filter(|k| k.name == leaf_name && k.lang == lang)
        .collect();
    resolve_lfk_from(&candidates, container_hint)
}

/// Container-hint narrowing over an already-collected candidate slice.  Shared
/// by the indexed and fallback paths of [`resolve_local_func_key`]; clones
/// only the single winning key (`&FuncKey` refs are pointer copies).
fn resolve_lfk_from(all: &[&FuncKey], container_hint: Option<&str>) -> Option<FuncKey> {
    if all.is_empty() {
        return None;
    }
    let mut candidates: Vec<&FuncKey> = all.to_vec();
    if candidates.len() > 1 {
        if let Some(container) = container_hint {
            let narrowed: Vec<&FuncKey> = candidates
                .iter()
                .copied()
                .filter(|k| k.container == container)
                .collect();
            if narrowed.len() == 1 {
                return Some(narrowed[0].clone());
            }
            candidates = narrowed;
        }
    }
    if candidates.len() == 1 {
        Some(candidates[0].clone())
    } else {
        None
    }
}
