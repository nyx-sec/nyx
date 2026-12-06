use crate::taint::ssa_transfer::calls::local_names::{
    c_preproc_alternatives, caller_container_for, with_indexed_local_candidates,
};
#[cfg(not(feature = "dynamic"))]
use crate::taint::ssa_transfer::calls::resolved_summary::func_summary_to_resolved;
use crate::taint::ssa_transfer::calls::resolved_summary::{
    convert_ssa_to_resolved, convert_ssa_to_resolved_for_caller,
};
use crate::taint::ssa_transfer::*;

#[cfg(not(feature = "dynamic"))]
/// Rebase a coarse summary built from a Rust method's full formal list
/// (`self` first) onto the positional arguments of a method-call site, where
/// `self` arrives as the receiver.  Entries for `self` itself are dropped:
/// the receiver channel carries no per-formal detail in these summaries.
/// Sink-site records are dropped too, since their indexing is not tied to
/// the formal list; the finding is then attributed at the call site.
/// [`crate::summary::rust_method_call_target`] for a candidate of a Rust
/// method call, with the candidate's first formal taken from its file-local
/// or global summary.
pub(in crate::taint::ssa_transfer) fn rust_method_target(
    transfer: &SsaTaintTransfer,
    key: &FuncKey,
) -> bool {
    let first = transfer
        .local_summaries
        .get(key)
        .map(|ls| ls.param_names.first())
        .or_else(|| {
            transfer
                .global_summaries
                .and_then(|gs| gs.get(key))
                .map(|fs| fs.param_names.first())
        })
        .flatten()
        .map(String::as_str);
    crate::summary::rust_method_call_target(key, first)
}

#[cfg(not(feature = "dynamic"))]
fn shift_self_formal(resolved: &mut ResolvedSummary) {
    resolved.param_to_sink.retain(|(i, _)| *i > 0);
    for (i, _) in resolved.param_to_sink.iter_mut() {
        *i -= 1;
    }
    resolved.param_to_sink_sites.clear();
    resolved.propagating_params.retain(|&i| i > 0);
    for i in resolved.propagating_params.iter_mut() {
        *i -= 1;
    }
}

pub(in crate::taint::ssa_transfer) fn python_call_ldap_type(
    transfer: &SsaTaintTransfer,
    shape: Option<&crate::cfg::PythonValue>,
    arity: Option<usize>,
) -> Option<crate::ssa::type_facts::TypeKind> {
    use crate::cfg::PythonValue;

    let matches_signature = |key: &FuncKey| {
        key.lang == Lang::Python
            && key.container.is_empty()
            && arity.is_none_or(|arity| key.arity.is_some_and(|params| params >= arity))
    };
    let ldap_type = |summary: &crate::summary::ssa_summary::SsaFuncSummary| {
        summary
            .return_type
            .clone()
            .filter(|kind| kind.is_ldap_connection())
    };
    let global = transfer.global_summaries;
    match shape {
        Some(value @ (PythonValue::LdapConstructor | PythonValue::Ldap3Constructor)) => {
            value.ldap_constructor_type()
        }
        Some(PythonValue::LocalCall(name)) => {
            let scoped = |keys: &[&FuncKey]| {
                let mut candidates = keys.iter().copied().filter(|key| matches_signature(key));
                let key = candidates.next()?;
                candidates.next().is_none().then(|| {
                    let mut key = key.clone();
                    key.set_namespace(transfer.namespace);
                    key
                })
            };
            let key = with_indexed_local_candidates(name, Lang::Python, scoped).flatten();
            key.as_ref()
                .and_then(|key| {
                    transfer
                        .ssa_summaries
                        .and_then(|summaries| summaries.get(key))
                        .or_else(|| global.and_then(|summaries| summaries.get_ssa(key)))
                })
                .and_then(ldap_type)
        }
        Some(PythonValue::ImportedCall(path)) => {
            use std::path::Path;

            let global = global?;
            let target = path.trim_start_matches('.');
            let relative_depth = path.len() - target.len();
            let (module, name) = target.rsplit_once('.').unwrap_or(("", target));
            let base = if relative_depth > 0 {
                let mut package = Path::new(transfer.namespace);
                for _ in 0..relative_depth {
                    package = package.parent()?;
                }
                package
            } else if module.is_empty() {
                return None;
            } else {
                Path::new("")
            };
            let module_path = base.join(module.replace('.', "/"));
            let file = (!module.is_empty()).then(|| module_path.with_extension("py"));
            let package = module_path.join("__init__.py");
            let mut candidates = file
                .as_ref()
                .into_iter()
                .chain(std::iter::once(&package))
                .flat_map(|candidate| {
                    global.ssa_keys_by_qualified(Lang::Python, &candidate.to_string_lossy(), name)
                })
                .filter(|key| matches_signature(key));
            let key = candidates.next()?;
            if candidates.next().is_some() {
                return None;
            }
            global.get_ssa(key).and_then(ldap_type)
        }
        _ => None,
    }
}

pub(in crate::taint::ssa_transfer) fn python_imported_method_source(
    transfer: &SsaTaintTransfer,
    target: &crate::cfg::PythonImportedMethod,
) -> Cap {
    use crate::symbol::FuncKind;

    let Some(((module, class), summaries)) =
        target.class.rsplit_once('.').zip(transfer.global_summaries)
    else {
        return Cap::empty();
    };
    let module = module.replace('.', "/");
    let file = format!("{module}.py");
    let package = format!("{module}/__init__.py");
    let mut methods = summaries
        .ssa_keys_by_qualified(Lang::Python, &file, &target.method)
        .iter()
        .chain(summaries.ssa_keys_by_qualified(Lang::Python, &package, &target.method))
        .filter(|key| key.kind == FuncKind::Method && key.container == class);
    let Some(method) = methods.next() else {
        return Cap::empty();
    };
    if methods.next().is_some() {
        return Cap::empty();
    }
    summaries
        .get_ssa(method)
        .map_or(Cap::empty(), |summary| summary.source_caps)
}

pub(in crate::taint::ssa_transfer) fn resolve_callee(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
) -> Option<Rc<ResolvedSummary>> {
    resolve_callee_hinted(transfer, callee, caller_func, call_ordinal, None)
}

/// Like [`resolve_callee`] but accepts an `arity_hint` that narrows the
/// candidate set to functions with a matching parameter count.
///
/// Used by the call-graph / SSA-transfer paths when the caller knows the
/// number of positional arguments at this site, this eliminates false
/// resolution to same-name siblings with different arities (e.g.
/// `encode(x)` vs `encode(x, opts)` in the same namespace).
pub(in crate::taint::ssa_transfer) fn resolve_callee_hinted(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
) -> Option<Rc<ResolvedSummary>> {
    resolve_callee_full(
        transfer,
        callee,
        caller_func,
        call_ordinal,
        arity_hint,
        None,
        #[cfg(not(feature = "dynamic"))]
        ReceiverDecl::default(),
    )
}

/// Like [`resolve_callee_hinted`] but accepts an authoritative receiver type
/// derived from SSA type facts. Qualified lookup uses this type first and
/// refuses to fall through to a leaf-name collision on miss.
///
/// In the non-dynamic build, `receiver_class` carries the receiver's declared
/// class so lookup distinguishes calls on another object from calls on the
/// caller. Declared-type dispatch is reserved for sink detection so unresolved
/// calls retain their default taint propagation.
#[cfg(not(feature = "dynamic"))]
pub(in crate::taint::ssa_transfer) fn resolve_callee_typed(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver: Option<SsaValue>,
    #[cfg(not(feature = "dynamic"))] receiver_class: Option<&str>,
) -> Option<Rc<ResolvedSummary>> {
    let receiver_type = receiver_type_prefix(transfer, receiver);
    resolve_callee_full(
        transfer,
        callee,
        caller_func,
        call_ordinal,
        arity_hint,
        receiver_type,
        #[cfg(not(feature = "dynamic"))]
        ReceiverDecl {
            class: receiver_class,
            dispatch: false,
        },
    )
}

#[cfg(not(feature = "dynamic"))]
/// What the call site knows about its receiver's declared type.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(in crate::taint::ssa_transfer) struct ReceiverDecl<'a> {
    /// The receiver's declared class, when the caller's file declares it
    /// ([`crate::cfg::CallMeta::receiver_decl_class`]).
    pub(in crate::taint::ssa_transfer) class: Option<&'a str>,
    /// Whether a call that name lookup leaves unresolved may take the
    /// summaries of the declared type's implementations
    /// ([`resolve_declared_dispatch`]).
    pub(in crate::taint::ssa_transfer) dispatch: bool,
}

/// Extract a qualified receiver-type name (e.g. `"HttpClient"`) for the
/// SSA receiver value, when type facts can infer it.  Returns `None`
/// for built-in `Int`/`String`/unknown types that have no class prefix.
pub(in crate::taint::ssa_transfer) fn receiver_type_prefix(
    transfer: &SsaTaintTransfer,
    receiver: Option<SsaValue>,
) -> Option<&'static str> {
    let v = receiver?;
    let tf = transfer.type_facts?;
    let kind = tf.get_type(v)?;
    kind.label_prefix()
}

// ── Per-run callee resolution memo ──────────────────────────────────────

/// One answer of [`resolve_callee_full`] together with the inputs that
/// selected it.
struct ResolveMemoEntry {
    callee: String,
    caller_func: String,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver_type: Option<String>,
    #[cfg(not(feature = "dynamic"))]
    receiver_class: Option<String>,
    #[cfg(not(feature = "dynamic"))]
    dispatch: bool,
    result: Option<Rc<ResolvedSummary>>,
}

impl ResolveMemoEntry {
    fn matches(
        &self,
        callee: &str,
        caller_func: &str,
        call_ordinal: u32,
        arity_hint: Option<usize>,
        receiver_type: Option<&str>,
        #[cfg(not(feature = "dynamic"))] decl: ReceiverDecl<'_>,
    ) -> bool {
        self.call_ordinal == call_ordinal
            && self.arity_hint == arity_hint
            && self.receiver_type.as_deref() == receiver_type
            && {
                #[cfg(not(feature = "dynamic"))]
                {
                    self.receiver_class.as_deref() == decl.class && self.dispatch == decl.dispatch
                }
                #[cfg(feature = "dynamic")]
                {
                    true
                }
            }
            && self.callee == callee
            && self.caller_func == caller_func
    }
}

struct ResolveMemoFrame {
    /// Address of the [`SsaTaintTransfer`] the entries were computed for.
    owner: usize,
    entries: rustc_hash::FxHashMap<u64, SmallVec<[ResolveMemoEntry; 1]>>,
}

thread_local! {
    /// Stack of memo frames, one per taint run in progress on this thread. An
    /// inline analysis nests a run for the callee body inside the caller's run.
    static RESOLVE_MEMO: RefCell<Vec<ResolveMemoFrame>> = const { RefCell::new(Vec::new()) };
}

#[cfg(test)]
pub(in crate::taint::ssa_transfer) fn resolve_memo_depth() -> usize {
    RESOLVE_MEMO.with(|memo| memo.borrow().len())
}

/// Keeps what [`resolve_callee_full`] has answered during one taint run.
///
/// A run visits each block of the body again whenever a predecessor's state
/// changes, then replays every block once more to collect events, and every
/// visit resolves the same calls. During a run the inputs of a resolution do
/// not change: the transfer is borrowed immutably, and it holds shared
/// references to the summaries it consults. So the answer for a call site is
/// worked out once and shared.
///
/// A frame answers only for the transfer that opened it, matched by address.
/// An inline analysis builds its own transfer for the callee body and opens its
/// own frame; lookups made with any other transfer bypass the memo.
pub(in crate::taint) struct ResolveMemoScope {
    pushed: bool,
}

impl ResolveMemoScope {
    pub(in crate::taint::ssa_transfer) fn enter(transfer: &SsaTaintTransfer) -> Self {
        if resolve_memo_disabled() {
            return ResolveMemoScope { pushed: false };
        }
        RESOLVE_MEMO.with(|m| {
            m.borrow_mut().push(ResolveMemoFrame {
                owner: std::ptr::from_ref(transfer) as usize,
                entries: Default::default(),
            });
        });
        ResolveMemoScope { pushed: true }
    }
}

impl Drop for ResolveMemoScope {
    fn drop(&mut self) {
        if self.pushed {
            RESOLVE_MEMO.with(|m| {
                m.borrow_mut().pop();
            });
        }
    }
}

/// `NYX_DISABLE_RESOLVE_MEMO=1` resolves every call from scratch, to compare
/// the memoised and plain paths from one binary. Read once per process.
fn resolve_memo_disabled() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *DISABLED.get_or_init(|| {
        std::env::var("NYX_DISABLE_RESOLVE_MEMO")
            .map(|v| matches!(v.trim(), "1" | "true" | "yes" | "on"))
            .unwrap_or(false)
    })
}

fn resolve_memo_key(
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver_type: Option<&str>,
    #[cfg(not(feature = "dynamic"))] decl: ReceiverDecl<'_>,
) -> u64 {
    use std::hash::{Hash, Hasher};
    let mut h = rustc_hash::FxHasher::default();
    callee.hash(&mut h);
    caller_func.hash(&mut h);
    call_ordinal.hash(&mut h);
    arity_hint.hash(&mut h);
    receiver_type.hash(&mut h);
    #[cfg(not(feature = "dynamic"))]
    decl.hash(&mut h);
    h.finish()
}

pub(in crate::taint::ssa_transfer) fn resolve_callee_full(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver_type: Option<&str>,
    #[cfg(not(feature = "dynamic"))] decl: ReceiverDecl<'_>,
) -> Option<Rc<ResolvedSummary>> {
    // A callee the language lists in its label EXCLUDES is a library API
    // (Java `System.out.println`, Express `app.get`), never project code,
    // so its leaf name must not bind to a same-named project function such
    // as a `println(PrintWriter, String)` helper in another class.
    let head = callee.split(['(', '<']).next().unwrap_or(callee).trim();
    if crate::labels::is_excluded(transfer.lang.as_str(), head.as_bytes()) {
        return None;
    }
    let owner = std::ptr::from_ref(transfer) as usize;
    let key = resolve_memo_key(
        callee,
        caller_func,
        call_ordinal,
        arity_hint,
        receiver_type,
        #[cfg(not(feature = "dynamic"))]
        decl,
    );
    let hit = RESOLVE_MEMO.with(|m| {
        let frames = m.borrow();
        let frame = frames.last().filter(|f| f.owner == owner)?;
        let entry = frame.entries.get(&key)?.iter().find(|e| {
            e.matches(
                callee,
                caller_func,
                call_ordinal,
                arity_hint,
                receiver_type,
                #[cfg(not(feature = "dynamic"))]
                decl,
            )
        })?;
        Some(entry.result.clone())
    });
    if let Some(result) = hit {
        return result;
    }

    #[cfg(feature = "dynamic")]
    let result = resolve_callee_uncached(
        transfer,
        callee,
        caller_func,
        call_ordinal,
        arity_hint,
        receiver_type,
    );

    #[cfg(not(feature = "dynamic"))]
    let result = if transfer.lang == Lang::TypeScript
        && let Some(local) = decl.class
    {
        imported_provider_method(transfer, local, callee, arity_hint)
            .map(Rc::new)
            .or_else(|| {
                resolve_callee_uncached(
                    transfer,
                    callee,
                    caller_func,
                    call_ordinal,
                    arity_hint,
                    receiver_type,
                    None,
                )
            })
    } else {
        // The name-based result does not depend on `dispatch`.  A dispatching
        // lookup (sink detection) takes it through the memo entry of the plain
        // lookup of the same call, which the transfer of that call shares, so
        // the call is not resolved a second time.
        let named = if decl.dispatch {
            resolve_callee_full(
                transfer,
                callee,
                caller_func,
                call_ordinal,
                arity_hint,
                receiver_type,
                ReceiverDecl {
                    dispatch: false,
                    ..decl
                },
            )
        } else {
            resolve_callee_uncached(
                transfer,
                callee,
                caller_func,
                call_ordinal,
                arity_hint,
                receiver_type,
                decl.class,
            )
        };
        named.or_else(|| {
            // Name-based resolution found nothing; a declared receiver type can
            // still name the implementations the call dispatches to.  An
            // authoritative receiver type from type facts has already decided.
            if receiver_type.is_some() {
                return None;
            }
            if !decl.dispatch {
                return None;
            }
            resolve_declared_dispatch(transfer, callee, caller_func, arity_hint, decl.class)
                .map(Rc::new)
        })
    };

    RESOLVE_MEMO.with(|m| {
        let mut frames = m.borrow_mut();
        if let Some(frame) = frames.last_mut().filter(|f| f.owner == owner) {
            frame
                .entries
                .entry(key)
                .or_default()
                .push(ResolveMemoEntry {
                    callee: callee.to_string(),
                    caller_func: caller_func.to_string(),
                    call_ordinal,
                    arity_hint,
                    receiver_type: receiver_type.map(str::to_string),
                    #[cfg(not(feature = "dynamic"))]
                    receiver_class: decl.class.map(str::to_string),
                    #[cfg(not(feature = "dynamic"))]
                    dispatch: decl.dispatch,
                    result: result.clone(),
                });
        }
    });
    result
}

#[cfg(not(feature = "dynamic"))]
/// Nest's module registration fixes the provider token. Restrict method
/// lookup to the class in the file that supplies the controller's import.
fn imported_provider_method(
    transfer: &SsaTaintTransfer,
    local: &str,
    callee: &str,
    arity: Option<usize>,
) -> Option<ResolvedSummary> {
    let globals = transfer.global_summaries?;
    let imports = transfer.cross_package_imports.or_else(|| {
        globals
            .get_cross_package_imports(transfer.namespace)
            .map(|map| map.as_ref())
    })?;
    let provider = imports.get(local)?;
    let mut methods = globals
        .ssa_keys_by_qualified(provider.lang, &provider.namespace, callee_leaf_name(callee))
        .iter()
        .filter(|key| key.container == provider.name && key.accepts_arity(arity));
    let key = methods.next()?;
    if methods.next().is_some() {
        return None;
    }
    globals
        .get_ssa(key)
        .map(|s| convert_ssa_to_resolved_for_caller(s, Some(transfer.namespace)))
}

fn resolve_callee_uncached(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver_type: Option<&str>,
    #[cfg(not(feature = "dynamic"))] receiver_class: Option<&str>,
) -> Option<Rc<ResolvedSummary>> {
    // -2) Import alias resolution: if the callee matches an aliased import
    // (e.g. `fetchUserCmd` → `getInput` from `./source`), resolve using the
    // original exported name instead.  This fires before all other resolution
    // so that downstream steps see the canonical symbol name.
    if let Some(bindings) = transfer.import_bindings {
        if let Some(binding) = bindings.get(callee_leaf_name(callee)) {
            // Recursively resolve using the original name, preserving the
            // arity hint (the import alias does not change call arity).
            return resolve_callee_hinted(
                transfer,
                &binding.original,
                caller_func,
                call_ordinal,
                arity_hint,
            );
        }
    }
    resolve_callee_steps(
        transfer,
        callee,
        caller_func,
        call_ordinal,
        arity_hint,
        receiver_type,
        #[cfg(not(feature = "dynamic"))]
        receiver_class,
    )
    .map(Rc::new)
}

#[cfg(feature = "dynamic")]
fn resolve_callee_steps(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver_type: Option<&str>,
) -> Option<ResolvedSummary> {
    // Use leaf name for map/index lookups (FuncKey.name is always leaf).
    let normalized = callee_leaf_name(callee);
    // Split the raw callee into structured qualifier hints.  A `::`
    // prefix is a namespace qualifier (authoritative-ish); a `.`
    // prefix is the syntactic receiver variable, which we treat as a
    // soft hint.
    let (namespace_qualifier, receiver_var) = split_qualifier(callee);

    // -1) Callback resolution: if the callee name matches a parameter that was
    // bound to a specific function at the call site, resolve that function instead.
    if let Some(cb) = transfer.callback_bindings {
        if let Some(real_key) = cb.get(normalized) {
            // Try to resolve the actual function via FuncKey-keyed SSA summaries
            if let Some(ssa_sums) = transfer.ssa_summaries {
                if let Some(ssa_sum) = ssa_sums.get(real_key) {
                    return Some(convert_ssa_to_resolved_for_caller(
                        ssa_sum,
                        Some(transfer.namespace),
                    ));
                }
            }
            // Try local summaries (already FuncKey-keyed)
            if let Some(ls) = transfer.local_summaries.get(real_key) {
                return Some(ResolvedSummary {
                    source_caps: ls.source_caps,
                    sanitizer_caps: ls.sanitizer_caps,
                    sink_caps: ls.sink_caps,
                    param_to_sink: ls
                        .tainted_sink_params
                        .iter()
                        .map(|&i| (i, ls.sink_caps))
                        .collect(),
                    param_to_sink_sites: vec![],
                    propagates_taint: !ls.propagating_params.is_empty(),
                    propagating_params: ls.propagating_params.clone(),
                    param_to_return_strip: vec![],
                    param_container_to_return: vec![],
                    param_to_container_store: vec![],
                    return_type: None,
                    return_abstract: None,
                    source_to_callback: vec![],

                    receiver_to_return: None,

                    receiver_to_sink: Cap::empty(),

                    abstract_transfer: vec![],
                    param_return_paths: vec![],
                    points_to: Default::default(),
                    field_points_to: Default::default(),
                    param_to_gate_filters: vec![],
                    validated_params_to_return: vec![],
                });
            }
            // Try label classification for the bound function (by leaf name).
            // Consult both flat rules (`classify_all`) and gated sinks: a
            // callback bound to a gated sink (e.g. passing
            // `child_process.exec` directly as the callback) still needs to
            // surface its `Sink` capability so the source/callback pairing
            // logic can match `param_to_sink` against the caller's source.
            // The gate's `payload_args` translate directly into
            // `param_to_sink` index entries.
            let labels = crate::labels::classify_all(
                transfer.lang.as_str(),
                &real_key.name,
                transfer.extra_labels,
            );
            let gate_matches = crate::labels::classify_gated_sink(
                transfer.lang.as_str(),
                &real_key.name,
                |_| None,
                |_| None,
                |_| false,
            );
            if !labels.is_empty() || !gate_matches.is_empty() {
                let mut source_caps = Cap::empty();
                let mut sanitizer_caps = Cap::empty();
                let mut sink_caps = Cap::empty();
                let mut param_to_sink: Vec<(usize, Cap)> = vec![];
                for lbl in &labels {
                    match lbl {
                        // The variable name an environment read takes is not
                        // visible through a bound callback, so the read keeps
                        // the attacker caps (see `cfg::env_reads`).
                        DataLabel::Source(bits) => {
                            source_caps |= crate::labels::unproven_source_caps(*bits)
                        }
                        DataLabel::Sanitizer(bits) => sanitizer_caps |= *bits,
                        DataLabel::Sink(bits) => sink_caps |= *bits,
                    }
                }
                for gm in gate_matches.iter() {
                    if let DataLabel::Sink(bits) = gm.label {
                        sink_caps |= bits;
                        // Map the gate's payload_args to per-param sink entries
                        // so source-to-callback pairing can match by index.
                        // Skip the dynamic-activation sentinel - without a
                        // concrete arity we can't enumerate positions here.
                        if gm.payload_args != crate::labels::ALL_ARGS_PAYLOAD {
                            for &idx in gm.payload_args {
                                param_to_sink.push((idx, bits));
                            }
                        }
                    }
                }
                return Some(ResolvedSummary {
                    source_caps,
                    sanitizer_caps,
                    sink_caps,
                    param_to_sink,
                    param_to_sink_sites: vec![],
                    propagates_taint: false,
                    propagating_params: vec![],
                    param_to_return_strip: vec![],
                    param_container_to_return: vec![],
                    param_to_container_store: vec![],
                    return_type: None,
                    return_abstract: None,
                    source_to_callback: vec![],

                    receiver_to_return: None,

                    receiver_to_sink: Cap::empty(),

                    abstract_transfer: vec![],
                    param_return_paths: vec![],
                    points_to: Default::default(),
                    field_points_to: Default::default(),
                    param_to_gate_filters: vec![],
                    validated_params_to_return: vec![],
                });
            }
        }
    }

    // Caller-container hint: when the caller lives inside a class/impl,
    // its own container resolves bare self-calls correctly instead of
    // collapsing into an unrelated same-leaf definition.
    let caller_container_opt = caller_container_for(transfer, caller_func);
    let caller_container: Option<&str> = caller_container_opt.as_deref();

    // Build the structured query once and reuse across the same-language
    // resolution steps (0.5 and 2).
    let build_query = || CalleeQuery {
        name: normalized,
        caller_lang: transfer.lang,
        caller_namespace: transfer.namespace,
        caller_container,
        receiver_type,
        namespace_qualifier,
        receiver_var,
        arity: arity_hint,
    };

    // 0a) C `#if` / `#else` alternatives: two free functions of one name and
    // arity in a file are the arms of a preprocessor group, and either arm can
    // be the one compiled.  Union their summaries (any-impl) so a flow into
    // the vulnerable arm is kept whichever arm comes first.
    if let Some(ssa_sums) = transfer.ssa_summaries
        && transfer.lang == Lang::C
        && namespace_qualifier.is_none()
        && receiver_var.is_none()
        && receiver_type.is_none()
    {
        let alts = c_preproc_alternatives(transfer.local_summaries, normalized, arity_hint);
        if alts.len() > 1 {
            let mut accum: Option<ResolvedSummary> = None;
            let mut covered = 0usize;
            for key in &alts {
                let found = ssa_sums.get(key).or_else(|| {
                    ssa_sums
                        .iter()
                        .find(|(k, _)| {
                            k.lang == key.lang
                                && k.container == key.container
                                && k.name == key.name
                                && k.arity == key.arity
                                && k.variadic_min_arity == key.variadic_min_arity
                                && k.disambig == key.disambig
                                && k.kind == key.kind
                        })
                        .map(|(_, v)| v)
                });
                if let Some(ssa_sum) = found {
                    let r = convert_ssa_to_resolved(ssa_sum);
                    accum = Some(match accum {
                        None => r,
                        Some(a) => merge_resolved_summaries_fanout(a, r),
                    });
                    covered += 1;
                }
            }
            if covered == alts.len() {
                return accum;
            }
        }
    }

    // 0) Precise SSA summaries (intra-file, per-parameter transforms).
    //
    // Resolve the callee string to a local `FuncKey` via the already-
    // FuncKey-keyed `local_summaries` index, then consult `ssa_summaries` by
    // the same key.  This preserves container/arity/disambig identity so two
    // same-name definitions in the same file never share an SSA summary.
    //
    // Namespace fallback: `lower_all_functions_from_bodies` rewrites
    // every SSA summary key's `namespace` to the caller-relative
    // namespace (for cross-file consistency in `GlobalSummaries`),
    // while `local_summaries` keys keep the raw file path that
    // `build_cfg` wrote.  When the exact-key lookup misses, fall back
    // to a namespace-tolerant scan that matches every other FuncKey
    // field (lang/container/name/arity/disambig/kind), this recovers
    // intra-file SSA summary lookups in single-file or non-indexed
    // scans where the two namespaces disagree by construction.
    if let Some(ssa_sums) = transfer.ssa_summaries {
        if let Some(key) = resolve_local_func_key_query(transfer.local_summaries, &build_query()) {
            if let Some(ssa_sum) = ssa_sums.get(&key) {
                return Some(convert_ssa_to_resolved(ssa_sum));
            }
            if let Some((_, ssa_sum)) = ssa_sums.iter().find(|(k, _)| {
                k.lang == key.lang
                    && k.container == key.container
                    && k.name == key.name
                    && k.arity == key.arity
                    && k.variadic_min_arity == key.variadic_min_arity
                    && k.disambig == key.disambig
                    && k.kind == key.kind
            }) {
                return Some(convert_ssa_to_resolved(ssa_sum));
            }
        }
    }

    // 0.5) Cross-file SSA summaries (GlobalSummaries.ssa_by_key) with
    // optional class-hierarchy fan-out.
    //
    // When the call has an authoritative receiver type AND
    // `GlobalSummaries::install_hierarchy` has been called AND the
    // type has recorded sub-types whose `method` overrides exist, the
    // taint engine sees ALL implementers, not just the super-type's
    // own definition.  This is the runtime counterpart of the
    // call-graph builder's `resolve_with_hierarchy` step, without
    // it, virtual dispatch through a super-type silently lost
    // sub-type sources / sinks.
    if let Some(gs) = transfer.global_summaries {
        let widened = gs.resolve_callee_widened(&build_query());
        match widened.len() {
            0 => {}
            1 => {
                if let Some(ssa_sum) = gs.get_ssa(&widened[0]) {
                    return Some(convert_ssa_to_resolved_for_caller(
                        ssa_sum,
                        Some(transfer.namespace),
                    ));
                }
            }
            _ => {
                // Hierarchy fan-out: union per-implementer SSA
                // summaries with "any-impl" semantics so the caller
                // sees taint from every reachable concrete target.
                let mut accum: Option<ResolvedSummary> = None;
                let mut covered: usize = 0;
                for key in &widened {
                    if let Some(ssa_sum) = gs.get_ssa(key) {
                        let r =
                            convert_ssa_to_resolved_for_caller(ssa_sum, Some(transfer.namespace));
                        accum = Some(match accum {
                            None => r,
                            Some(a) => merge_resolved_summaries_fanout(a, r),
                        });
                        covered += 1;
                    }
                }
                if covered > 0 {
                    tracing::debug!(
                        callee = %callee,
                        impls = covered,
                        widened_total = widened.len(),
                        "hierarchy fan-out: SSA summaries unioned at call site"
                    );
                    return accum;
                }
                // None of the widened keys had SSA summaries, fall
                // through to step 2 (FuncSummary path) which may have
                // hierarchy-widened FuncSummary entries.
            }
        }
    }

    // 0.7) Cross-package import resolution (Phase 09).
    //
    // When the callee leaf name matches an import binding the resolver
    // resolved to a concrete `(file, exported_name)` pair, look up the
    // canonical [`FuncKey`] in [`GlobalSummaries::ssa_by_key`].  This
    // closes the recall gap on `import { foo } from '@scope/pkg'` shapes
    // where `foo` lives in another package's namespace and the same-name
    // narrowing in step 0.5 can't reach it (the caller's namespace ≠ the
    // callee's namespace).
    //
    // The pre-built map carries the target's `(lang, namespace, name)`
    // triple but leaves arity / container / disambig / kind unset because
    // the resolver doesn't inspect the export's signature.  We narrow
    // candidates by those three fields plus the call-site arity hint when
    // available; if exactly one survives, claim resolution.  On miss or
    // ambiguity we fall through to the existing flat paths.
    if let (Some(map), Some(gs)) = (transfer.cross_package_imports, transfer.global_summaries) {
        if let Some(target) = map.get(normalized) {
            // Indexed candidate lookup: the
            // `(lang, namespace, name)` triple narrows to the small
            // set of SSA keys that share the import target's leaf
            // name.  Replaces the prior `O(|ssa_by_key|)` scan over
            // every persisted SSA key with a single hash probe plus
            // an iteration over only the matching bucket.
            let candidates = gs.ssa_keys_by_qualified(target.lang, &target.namespace, &target.name);
            let mut hit: Option<&FuncKey> = None;
            let mut ambiguous = false;
            for k in candidates {
                if !k.container.is_empty() {
                    continue;
                }
                if let Some(want) = arity_hint
                    && k.arity != Some(want)
                {
                    continue;
                }
                if hit.replace(k).is_some() {
                    ambiguous = true;
                    break;
                }
            }
            if !ambiguous && let Some(k) = hit {
                if let Some(ssa_sum) = gs.get_ssa(k) {
                    tracing::debug!(
                        callee = %callee,
                        target_namespace = %target.namespace,
                        target_name = %target.name,
                        "cross-package SSA summary hit (step 0.7)"
                    );
                    return Some(convert_ssa_to_resolved_for_caller(
                        ssa_sum,
                        Some(transfer.namespace),
                    ));
                }
            }
        }
    }

    // 1) Local (same-file), lookup via canonical FuncKey using the
    // same qualified-first policy as the global resolver.
    if let Some(key) = resolve_local_func_key_query(transfer.local_summaries, &build_query()) {
        if let Some(ls) = transfer.local_summaries.get(&key) {
            return Some(ResolvedSummary {
                source_caps: ls.source_caps,
                sanitizer_caps: ls.sanitizer_caps,
                sink_caps: ls.sink_caps,
                param_to_sink: ls
                    .tainted_sink_params
                    .iter()
                    .map(|&i| (i, ls.sink_caps))
                    .collect(),
                param_to_sink_sites: vec![],
                propagates_taint: !ls.propagating_params.is_empty(),
                propagating_params: ls.propagating_params.clone(),
                param_to_return_strip: vec![],
                param_container_to_return: vec![],
                param_to_container_store: vec![],
                return_type: None,
                return_abstract: None,
                source_to_callback: vec![],

                receiver_to_return: None,

                receiver_to_sink: Cap::empty(),

                abstract_transfer: vec![],
                param_return_paths: vec![],
                points_to: Default::default(),
                field_points_to: Default::default(),
                param_to_gate_filters: vec![],
                validated_params_to_return: vec![],
            });
        }
    } else {
        // Multiple same-name local candidates with no disambiguating
        // container hint: refuse to pick one rather than fall through to a
        // less precise global summary that might be the wrong definition.
        let ambiguous_local =
            with_indexed_local_candidates(normalized, transfer.lang, |keys| keys.len() > 1)
                .unwrap_or_else(|| {
                    transfer
                        .local_summaries
                        .keys()
                        .filter(|k| k.name == normalized && k.lang == transfer.lang)
                        .count()
                        > 1
                });
        if ambiguous_local {
            return None;
        }
    }

    // 2) Global same-language (FuncSummary path) with class-hierarchy
    // fan-out.  Same semantics as step 0.5 but on coarse FuncSummary
    // entries, the SSA path missed because no implementer had an SSA
    // summary, so we widen the FuncSummary lookup symmetrically.
    if let Some(gs) = transfer.global_summaries {
        let widened = gs.resolve_callee_widened(&build_query());
        let convert = |fs: &crate::summary::FuncSummary| ResolvedSummary {
            source_caps: fs.source_caps(),
            sanitizer_caps: fs.sanitizer_caps(),
            sink_caps: fs.sink_caps(),
            param_to_sink: fs
                .tainted_sink_params
                .iter()
                .map(|&i| (i, fs.sink_caps()))
                .collect(),
            // Carry [`SinkSite`]s from the global FuncSummary
            // so cross-file findings can attribute to the
            // callee-internal dangerous instruction.
            param_to_sink_sites: fs.param_to_sink.clone(),
            propagates_taint: fs.propagates_any(),
            propagating_params: fs.propagating_params.clone(),
            param_to_return_strip: vec![],
            param_container_to_return: vec![],
            param_to_container_store: vec![],
            return_type: None,
            return_abstract: None,
            source_to_callback: vec![],
            receiver_to_return: None,
            receiver_to_sink: Cap::empty(),
            abstract_transfer: vec![],
            param_return_paths: vec![],
            points_to: Default::default(),
            field_points_to: Default::default(),
            param_to_gate_filters: vec![],
            validated_params_to_return: vec![],
        };
        match widened.len() {
            0 => {}
            1 => {
                if let Some(fs) = gs.get(&widened[0]) {
                    return Some(convert(fs));
                }
            }
            _ => {
                let mut accum: Option<ResolvedSummary> = None;
                let mut covered: usize = 0;
                for key in &widened {
                    if let Some(fs) = gs.get(key) {
                        let r = convert(fs);
                        accum = Some(match accum {
                            None => r,
                            Some(a) => merge_resolved_summaries_fanout(a, r),
                        });
                        covered += 1;
                    }
                }
                if covered > 0 {
                    tracing::debug!(
                        callee = %callee,
                        impls = covered,
                        widened_total = widened.len(),
                        "hierarchy fan-out: FuncSummaries unioned at call site"
                    );
                    return accum;
                }
            }
        }
    }

    // 3) Interop edges
    for edge in transfer.interop_edges {
        if edge.from.caller_lang == transfer.lang
            && edge.from.caller_namespace == transfer.namespace
            && edge.from.callee_symbol == callee
            && (edge.from.caller_func.is_empty() || edge.from.caller_func == caller_func)
            && (edge.from.ordinal == 0 || edge.from.ordinal == call_ordinal)
            && let Some(gs) = transfer.global_summaries
            && let Some(fs) = gs.get_for_interop(&edge.to)
        {
            return Some(ResolvedSummary {
                source_caps: fs.source_caps(),
                sanitizer_caps: fs.sanitizer_caps(),
                sink_caps: fs.sink_caps(),
                param_to_sink: fs
                    .tainted_sink_params
                    .iter()
                    .map(|&i| (i, fs.sink_caps()))
                    .collect(),
                param_to_sink_sites: fs.param_to_sink.clone(),
                propagates_taint: fs.propagates_any(),
                propagating_params: fs.propagating_params.clone(),
                param_to_return_strip: vec![],
                param_container_to_return: vec![],
                param_to_container_store: vec![],
                return_type: None,
                return_abstract: None,
                source_to_callback: vec![],

                receiver_to_return: None,

                receiver_to_sink: Cap::empty(),

                abstract_transfer: vec![],
                param_return_paths: vec![],
                points_to: Default::default(),
                field_points_to: Default::default(),
                param_to_gate_filters: vec![],
                validated_params_to_return: vec![],
            });
        }
    }

    None
}

#[cfg(not(feature = "dynamic"))]
fn resolve_callee_steps(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    call_ordinal: u32,
    arity_hint: Option<usize>,
    receiver_type: Option<&str>,
    receiver_class: Option<&str>,
) -> Option<ResolvedSummary> {
    // Use leaf name for map/index lookups (FuncKey.name is always leaf).
    let normalized = callee_leaf_name(callee);
    // Split the raw callee into structured qualifier hints.  A `::`
    // prefix is a namespace qualifier (authoritative-ish); a `.`
    // prefix is the syntactic receiver variable, which we treat as a
    // soft hint.
    let (namespace_qualifier, receiver_var) = split_qualifier(callee);

    // -1) Callback resolution: if the callee name matches a parameter that was
    // bound to a specific function at the call site, resolve that function instead.
    if let Some(cb) = transfer.callback_bindings {
        if let Some(real_key) = cb.get(normalized) {
            // Try to resolve the actual function via FuncKey-keyed SSA summaries
            if let Some(ssa_sums) = transfer.ssa_summaries {
                if let Some(ssa_sum) = ssa_sums.get(real_key) {
                    return Some(convert_ssa_to_resolved_for_caller(
                        ssa_sum,
                        Some(transfer.namespace),
                    ));
                }
            }
            // Try local summaries (already FuncKey-keyed)
            if let Some(ls) = transfer.local_summaries.get(real_key) {
                return Some(ResolvedSummary {
                    source_caps: ls.source_caps,
                    sanitizer_caps: ls.sanitizer_caps,
                    sink_caps: ls.sink_caps,
                    param_to_sink: ls
                        .tainted_sink_params
                        .iter()
                        .map(|&i| (i, ls.sink_caps))
                        .collect(),
                    param_to_sink_sites: vec![],
                    propagates_taint: !ls.propagating_params.is_empty(),
                    propagating_params: ls.propagating_params.clone(),
                    param_to_return_strip: vec![],
                    param_container_to_return: vec![],
                    param_to_container_store: vec![],
                    return_type: None,
                    return_abstract: None,
                    source_to_callback: vec![],

                    receiver_to_return: None,

                    receiver_to_sink: Cap::empty(),

                    abstract_transfer: vec![],
                    param_return_paths: vec![],
                    points_to: Default::default(),
                    field_points_to: Default::default(),
                    param_to_gate_filters: vec![],
                    validated_params_to_return: vec![],
                    field_flow: Default::default(),
                    forwarded_filter: None,
                });
            }
            // Try label classification for the bound function (by leaf name).
            // Consult both flat rules (`classify_all`) and gated sinks: a
            // callback bound to a gated sink (e.g. passing
            // `child_process.exec` directly as the callback) still needs to
            // surface its `Sink` capability so the source/callback pairing
            // logic can match `param_to_sink` against the caller's source.
            // The gate's `payload_args` translate directly into
            // `param_to_sink` index entries.
            let labels = crate::labels::classify_all(
                transfer.lang.as_str(),
                &real_key.name,
                transfer.extra_labels,
            );
            let gate_matches = crate::labels::classify_gated_sink(
                transfer.lang.as_str(),
                &real_key.name,
                |_| None,
                |_| None,
                |_| false,
            );
            if !labels.is_empty() || !gate_matches.is_empty() {
                let mut source_caps = Cap::empty();
                let mut sanitizer_caps = Cap::empty();
                let mut sink_caps = Cap::empty();
                let mut param_to_sink: Vec<(usize, Cap)> = vec![];
                for lbl in &labels {
                    match lbl {
                        // The variable name an environment read takes is not
                        // visible through a bound callback, so the read keeps
                        // the attacker caps (see `cfg::env_reads`).
                        DataLabel::Source(bits) => {
                            source_caps |= crate::labels::unproven_source_caps(*bits)
                        }
                        DataLabel::Sanitizer(bits) => sanitizer_caps |= *bits,
                        DataLabel::Sink(bits) => sink_caps |= *bits,
                    }
                }
                for gm in gate_matches.iter() {
                    if let DataLabel::Sink(bits) = gm.label {
                        sink_caps |= bits;
                        // Map the gate's payload_args to per-param sink entries
                        // so source-to-callback pairing can match by index.
                        // Skip the dynamic-activation sentinel — without a
                        // concrete arity we can't enumerate positions here.
                        if gm.payload_args != crate::labels::ALL_ARGS_PAYLOAD {
                            for &idx in gm.payload_args {
                                param_to_sink.push((idx, bits));
                            }
                        }
                    }
                }
                return Some(ResolvedSummary {
                    source_caps,
                    sanitizer_caps,
                    sink_caps,
                    param_to_sink,
                    param_to_sink_sites: vec![],
                    propagates_taint: false,
                    propagating_params: vec![],
                    param_to_return_strip: vec![],
                    param_container_to_return: vec![],
                    param_to_container_store: vec![],
                    return_type: None,
                    return_abstract: None,
                    source_to_callback: vec![],

                    receiver_to_return: None,

                    receiver_to_sink: Cap::empty(),

                    abstract_transfer: vec![],
                    param_return_paths: vec![],
                    points_to: Default::default(),
                    field_points_to: Default::default(),
                    param_to_gate_filters: vec![],
                    validated_params_to_return: vec![],
                    field_flow: Default::default(),
                    forwarded_filter: None,
                });
            }
        }
    }

    // Caller-container hint: when the caller lives inside a class/impl,
    // its own container resolves bare self-calls correctly instead of
    // collapsing into an unrelated same-leaf definition.
    let caller_container_opt = caller_container_for(transfer, caller_func);
    let caller_container: Option<&str> = caller_container_opt.as_deref();

    // A Rust method call names its `self` formal through the receiver, so
    // it matches a key one formal longer than its argument list, and the
    // coarse summaries below (which index formals including `self`) are
    // shifted back to positional argument indices.
    let rust_method_call =
        transfer.lang == Lang::Rust && crate::summary::rust_method_call_syntax(callee);
    let query_arity = crate::summary::call_site_arity(transfer.lang, callee, arity_hint);
    // The raised arity only fits a method that takes `self`: a same-name
    // free function with one more formal is not a target of `recv.m(..)`.
    let method_target_ok =
        |key: &FuncKey| -> bool { !rust_method_call || rust_method_target(transfer, key) };

    // Build the structured query once and reuse across the same-language
    // resolution steps (0.5 and 2).
    let query = CalleeQuery {
        name: normalized,
        caller_lang: transfer.lang,
        caller_namespace: transfer.namespace,
        caller_container,
        receiver_type,
        namespace_qualifier,
        receiver_var,
        arity: query_arity,
        caller_name: (!caller_func.is_empty()).then_some(caller_func),
        receiver_class,
    };

    // 0a) C `#if` / `#else` alternatives: two free functions of one name and
    // arity in a file are the arms of a preprocessor group, and either arm can
    // be the one compiled.  Union their summaries (any-impl) so a flow into
    // the vulnerable arm is kept whichever arm comes first.
    if let Some(ssa_sums) = transfer.ssa_summaries
        && transfer.lang == Lang::C
        && namespace_qualifier.is_none()
        && receiver_var.is_none()
        && receiver_type.is_none()
    {
        let alts = c_preproc_alternatives(transfer.local_summaries, normalized, arity_hint);
        if alts.len() > 1 {
            let mut accum: Option<ResolvedSummary> = None;
            let mut covered = 0usize;
            for key in &alts {
                let found = ssa_sums.get(key).or_else(|| {
                    ssa_sums
                        .iter()
                        .find(|(k, _)| {
                            k.lang == key.lang
                                && k.container == key.container
                                && k.name == key.name
                                && k.arity == key.arity
                                && k.variadic_min_arity == key.variadic_min_arity
                                && k.disambig == key.disambig
                                && k.kind == key.kind
                        })
                        .map(|(_, v)| v)
                });
                if let Some(ssa_sum) = found {
                    let r = convert_ssa_to_resolved(ssa_sum);
                    accum = Some(match accum {
                        None => r,
                        Some(a) => merge_resolved_summaries_fanout(a, r),
                    });
                    covered += 1;
                }
            }
            if covered == alts.len() {
                return accum;
            }
        }
    }

    // 0) Precise SSA summaries (intra-file, per-parameter transforms).
    //
    // Resolve the callee string to a local `FuncKey` via the already-
    // FuncKey-keyed `local_summaries` index, then consult `ssa_summaries` by
    // the same key.  This preserves container/arity/disambig identity so two
    // same-name definitions in the same file never share an SSA summary.
    //
    // Namespace fallback: `lower_all_functions_from_bodies` rewrites
    // every SSA summary key's `namespace` to the caller-relative
    // namespace (for cross-file consistency in `GlobalSummaries`),
    // while `local_summaries` keys keep the raw file path that
    // `build_cfg` wrote.  When the exact-key lookup misses, fall back
    // to a namespace-tolerant scan that matches every other FuncKey
    // field (lang/container/name/arity/disambig/kind), this recovers
    // intra-file SSA summary lookups in single-file or non-indexed
    // scans where the two namespaces disagree by construction.
    let local_key = std::cell::LazyCell::new(|| {
        resolve_local_func_key_query(transfer.local_summaries, &query)
            .filter(|k| method_target_ok(k))
    });
    if let Some(ssa_sums) = transfer.ssa_summaries {
        if let Some(key) = local_key.as_ref() {
            if let Some(ssa_sum) = ssa_sums.get(key) {
                return Some(convert_ssa_to_resolved(ssa_sum));
            }
            if let Some((_, ssa_sum)) = ssa_sums.iter().find(|(k, _)| {
                k.lang == key.lang
                    && k.container == key.container
                    && k.name == key.name
                    && k.arity == key.arity
                    && k.variadic_min_arity == key.variadic_min_arity
                    && k.disambig == key.disambig
                    && k.kind == key.kind
            }) {
                return Some(convert_ssa_to_resolved(ssa_sum));
            }
        }
    }

    // 0.5) Cross-file SSA summaries (GlobalSummaries.ssa_by_key) with
    // optional class-hierarchy fan-out.
    //
    // When the call has an authoritative receiver type AND
    // `GlobalSummaries::install_hierarchy` has been called AND the
    // type has recorded sub-types whose `method` overrides exist, the
    // taint engine sees ALL implementers, not just the super-type's
    // own definition.  This is the runtime counterpart of the
    // call-graph builder's `resolve_with_hierarchy` step, without
    // it, virtual dispatch through a super-type silently lost
    // sub-type sources / sinks.
    // Both summary stores use the same hierarchy and call-site constraints.
    let global_targets = transfer.global_summaries.map(|gs| {
        let mut widened = gs.resolve_callee_widened(&query);
        widened.retain(|k| method_target_ok(k));
        (gs, widened)
    });
    if let Some((gs, widened)) = &global_targets {
        match widened.len() {
            0 => {}
            1 => {
                if let Some(ssa_sum) = gs.get_ssa(&widened[0]) {
                    return Some(convert_ssa_to_resolved_for_caller(
                        ssa_sum,
                        Some(transfer.namespace),
                    ));
                }
            }
            _ => {
                // Hierarchy fan-out: union per-implementer SSA
                // summaries with "any-impl" semantics so the caller
                // sees taint from every reachable concrete target.
                let mut accum: Option<ResolvedSummary> = None;
                let mut covered: usize = 0;
                for key in widened {
                    if let Some(ssa_sum) = gs.get_ssa(key) {
                        let r =
                            convert_ssa_to_resolved_for_caller(ssa_sum, Some(transfer.namespace));
                        accum = Some(match accum {
                            None => r,
                            Some(a) => merge_resolved_summaries_fanout(a, r),
                        });
                        covered += 1;
                    }
                }
                if covered > 0 {
                    tracing::debug!(
                        callee = %callee,
                        impls = covered,
                        widened_total = widened.len(),
                        "hierarchy fan-out: SSA summaries unioned at call site"
                    );
                    return accum;
                }
                // None of the widened keys had SSA summaries, fall
                // through to step 2 (FuncSummary path) which may have
                // hierarchy-widened FuncSummary entries.
            }
        }
    }

    // 0.7) Cross-package import resolution (Phase 09).
    //
    // When the callee leaf name matches an import binding the resolver
    // resolved to a concrete `(file, exported_name)` pair, look up the
    // canonical [`FuncKey`] in [`GlobalSummaries::ssa_by_key`].  This
    // closes the recall gap on `import { foo } from '@scope/pkg'` shapes
    // where `foo` lives in another package's namespace and the same-name
    // narrowing in step 0.5 can't reach it (the caller's namespace ≠ the
    // callee's namespace).
    //
    // The pre-built map carries the target's `(lang, namespace, name)`
    // triple but leaves arity / container / disambig / kind unset because
    // the resolver doesn't inspect the export's signature.  We narrow
    // candidates by those three fields plus the call-site arity hint when
    // available; if exactly one survives, claim resolution.  On miss or
    // ambiguity we fall through to the existing flat paths.
    if let (Some(map), Some(gs)) = (transfer.cross_package_imports, transfer.global_summaries) {
        if let Some(target) = map.get(normalized) {
            // Indexed candidate lookup: the
            // `(lang, namespace, name)` triple narrows to the small
            // set of SSA keys that share the import target's leaf
            // name.  Replaces the prior `O(|ssa_by_key|)` scan over
            // every persisted SSA key with a single hash probe plus
            // an iteration over only the matching bucket.
            let candidates = gs.ssa_keys_by_qualified(target.lang, &target.namespace, &target.name);
            let mut hit: Option<&FuncKey> = None;
            let mut ambiguous = false;
            for k in candidates {
                if !k.container.is_empty() {
                    continue;
                }
                if let Some(want) = arity_hint
                    && k.arity != Some(want)
                {
                    continue;
                }
                if hit.replace(k).is_some() {
                    ambiguous = true;
                    break;
                }
            }
            if !ambiguous && let Some(k) = hit {
                if let Some(ssa_sum) = gs.get_ssa(k) {
                    tracing::debug!(
                        callee = %callee,
                        target_namespace = %target.namespace,
                        target_name = %target.name,
                        "cross-package SSA summary hit (step 0.7)"
                    );
                    return Some(convert_ssa_to_resolved_for_caller(
                        ssa_sum,
                        Some(transfer.namespace),
                    ));
                }
            }
        }
    }

    // 1) Local (same-file), lookup via canonical FuncKey using the
    // same qualified-first policy as the global resolver.
    if let Some(key) = local_key.as_ref() {
        if let Some(ls) = transfer.local_summaries.get(key) {
            // A recursive call cannot establish its own property-key flow.
            // The direct write supplies parameter evidence during SSA extraction.
            let sink_caps = if transfer.recording_summary
                && matches!(transfer.lang, Lang::JavaScript | Lang::TypeScript)
                && callee == caller_func
                && key.name == caller_func
                && ls.tainted_sink_params.is_empty()
            {
                ls.sink_caps - Cap::PROTOTYPE_POLLUTION
            } else {
                ls.sink_caps
            };
            let mut resolved = ResolvedSummary {
                source_caps: ls.source_caps,
                sanitizer_caps: ls.sanitizer_caps,
                sink_caps,
                param_to_sink: ls
                    .tainted_sink_params
                    .iter()
                    .map(|&i| (i, ls.sink_caps))
                    .collect(),
                param_to_sink_sites: vec![],
                propagates_taint: !ls.propagating_params.is_empty(),
                propagating_params: ls.propagating_params.clone(),
                param_to_return_strip: vec![],
                param_container_to_return: vec![],
                param_to_container_store: vec![],
                return_type: None,
                return_abstract: None,
                source_to_callback: vec![],

                receiver_to_return: None,

                receiver_to_sink: Cap::empty(),

                abstract_transfer: vec![],
                param_return_paths: vec![],
                points_to: Default::default(),
                field_points_to: Default::default(),
                param_to_gate_filters: vec![],
                validated_params_to_return: vec![],
                field_flow: Default::default(),
                forwarded_filter: None,
            };
            if rust_method_call && ls.param_names.first().is_some_and(|n| n == "self") {
                shift_self_formal(&mut resolved);
            }
            return Some(resolved);
        }
    } else {
        // Multiple same-name local candidates with no disambiguating
        // container hint: refuse to pick one rather than fall through to a
        // less precise global summary that might be the wrong definition.
        let ambiguous_local =
            with_indexed_local_candidates(normalized, transfer.lang, |keys| keys.len() > 1)
                .unwrap_or_else(|| {
                    transfer
                        .local_summaries
                        .keys()
                        .filter(|k| k.name == normalized && k.lang == transfer.lang)
                        .count()
                        > 1
                });
        if ambiguous_local {
            return None;
        }
    }

    // 2) Global same-language (FuncSummary path) with class-hierarchy
    // fan-out.  Same semantics as step 0.5 but on coarse FuncSummary
    // entries, the SSA path missed because no implementer had an SSA
    // summary, so we widen the FuncSummary lookup symmetrically.
    if let Some((gs, widened)) = &global_targets {
        let convert = |fs: &crate::summary::FuncSummary| {
            let mut resolved = func_summary_to_resolved(fs);
            if rust_method_call && fs.param_names.first().is_some_and(|n| n == "self") {
                shift_self_formal(&mut resolved);
            }
            resolved
        };
        match widened.len() {
            0 => {}
            1 => {
                if let Some(fs) = gs.get(&widened[0]) {
                    return Some(convert(fs));
                }
            }
            _ => {
                let mut accum: Option<ResolvedSummary> = None;
                let mut covered: usize = 0;
                for key in widened {
                    if let Some(fs) = gs.get(key) {
                        let r = convert(fs);
                        accum = Some(match accum {
                            None => r,
                            Some(a) => merge_resolved_summaries_fanout(a, r),
                        });
                        covered += 1;
                    }
                }
                if covered > 0 {
                    tracing::debug!(
                        callee = %callee,
                        impls = covered,
                        widened_total = widened.len(),
                        "hierarchy fan-out: FuncSummaries unioned at call site"
                    );
                    return accum;
                }
            }
        }
    }

    // 3) Interop edges
    for edge in transfer.interop_edges {
        if edge.from.caller_lang == transfer.lang
            && edge.from.caller_namespace == transfer.namespace
            && edge.from.callee_symbol == callee
            && (edge.from.caller_func.is_empty() || edge.from.caller_func == caller_func)
            && (edge.from.ordinal == 0 || edge.from.ordinal == call_ordinal)
            && let Some(gs) = transfer.global_summaries
            && let Some(fs) = gs.get_for_interop(&edge.to)
        {
            return Some(ResolvedSummary {
                source_caps: fs.source_caps(),
                sanitizer_caps: fs.sanitizer_caps(),
                sink_caps: fs.sink_caps(),
                param_to_sink: fs
                    .tainted_sink_params
                    .iter()
                    .map(|&i| (i, fs.sink_caps()))
                    .collect(),
                param_to_sink_sites: fs.param_to_sink.clone(),
                propagates_taint: fs.propagates_any(),
                propagating_params: fs.propagating_params.clone(),
                param_to_return_strip: vec![],
                param_container_to_return: vec![],
                param_to_container_store: vec![],
                return_type: None,
                return_abstract: None,
                source_to_callback: vec![],

                receiver_to_return: None,

                receiver_to_sink: Cap::empty(),

                abstract_transfer: vec![],
                param_return_paths: vec![],
                points_to: Default::default(),
                field_points_to: Default::default(),
                param_to_gate_filters: vec![],
                validated_params_to_return: vec![],
                field_flow: Default::default(),
                forwarded_filter: None,
            });
        }
    }

    None
}

#[cfg(not(feature = "dynamic"))]
/// Summary of a call that name-based resolution leaves unresolved, taken
/// from the project implementations of its receiver's declared type
/// ([`crate::summary::GlobalSummaries::resolve_declared_dispatch`]).  Several
/// implementations are unioned with any-impl semantics, as hierarchy fan-out
/// does.  `None` when no implementation has a summary.  Used for sink
/// detection only.  `declared_class` is the receiver's declared class,
/// `None` when unknown; a call on the caller's own instance dispatches on
/// the caller's class instead.
fn resolve_declared_dispatch(
    transfer: &SsaTaintTransfer,
    callee: &str,
    caller_func: &str,
    arity_hint: Option<usize>,
    declared_class: Option<&str>,
) -> Option<ResolvedSummary> {
    let gs = transfer.global_summaries?;
    let (namespace_qualifier, receiver_var) = split_qualifier(callee);
    // A `Type::m` path names its target syntactically.
    if namespace_qualifier.is_some() {
        return None;
    }
    let caller_container_opt = caller_container_for(transfer, caller_func);
    // A call on the caller's own instance dispatches on the caller's class:
    // a template method's call to an abstract method reaches the overrides
    // in its subclasses.  Any other receiver dispatches on its declared type.
    let (own, declared) = match receiver_var {
        None | Some("this") if transfer.lang == Lang::Java => {
            let cc = caller_container_opt.as_deref()?;
            (true, cc.rsplit("::").next().unwrap_or(cc))
        }
        None | Some("this") => return None,
        Some(_) => (false, declared_class.filter(|c| !c.is_empty())?),
    };
    let query = CalleeQuery {
        name: callee_leaf_name(callee),
        caller_lang: transfer.lang,
        caller_namespace: transfer.namespace,
        caller_container: caller_container_opt.as_deref(),
        receiver_type: None,
        namespace_qualifier: None,
        receiver_var,
        arity: arity_hint,
        caller_name: (!caller_func.is_empty()).then_some(caller_func),
        receiver_class: (!own).then_some(declared),
    };
    let mut accum: Option<ResolvedSummary> = None;
    for key in gs.dispatch_targets(&query, own, declared) {
        let r = if let Some(ssa_sum) = gs.get_ssa(&key) {
            convert_ssa_to_resolved_for_caller(ssa_sum, Some(transfer.namespace))
        } else if let Some(fs) = gs.get(&key) {
            func_summary_to_resolved(fs)
        } else {
            continue;
        };
        accum = Some(match accum {
            None => r,
            Some(a) => merge_resolved_summaries_fanout(a, r),
        });
    }
    accum
}
