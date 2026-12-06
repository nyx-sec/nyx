use crate::taint::ssa_transfer::*;

/// Resolve sink caps from labels or callee summary.
/// Resolved sink information: aggregate caps plus optional per-parameter detail.
#[derive(Default)]
pub(in crate::taint::ssa_transfer) struct SinkInfo {
    pub(in crate::taint::ssa_transfer) caps: Cap,
    /// When non-empty, only these caller argument positions flow to sinks.
    /// Each entry is (param_index, per_param_sink_caps).
    /// Empty = check all arguments (label-based sinks, or no per-param info).
    pub(in crate::taint::ssa_transfer) param_to_sink: Vec<(usize, Cap)>,
    /// Per-parameter [`SinkSite`] records carried from the callee summary,
    /// mirroring `param_to_sink` by parameter index.  Empty for label-based
    /// sinks and for cap-only summaries that do not retain source
    /// coordinates.  Used to attribute findings to the dangerous
    /// callee-internal instruction.
    pub(in crate::taint::ssa_transfer) param_to_sink_sites: Vec<(usize, SmallVec<[SinkSite; 1]>)>,
    /// Per-parameter gate-filter cap masks lifted from the callee's
    /// inner multi-gate sink call sites. Mirrors
    /// [`crate::summary::ssa_summary::SsaFuncSummary::param_to_gate_filters`].
    /// When non-empty, the dispatcher in [`collect_block_events`]
    /// expands one filter pass per `(param_idx, label_caps)` entry so
    /// a wrapper carrying multiple gate classes (e.g. SSRF on the URL
    /// arg + DATA_EXFIL on the body arg) attributes findings per cap
    /// instead of joining them.
    pub(in crate::taint::ssa_transfer) param_to_gate_filters: Vec<(usize, Cap)>,
}

pub(in crate::taint::ssa_transfer) fn resolve_sink_info(
    info: &NodeInfo,
    transfer: &SsaTaintTransfer,
) -> SinkInfo {
    #[cfg(not(feature = "dynamic"))]
    if let Some(crate::cfg::PythonValue::Predicate(call)) = &info.python_value {
        return predicate_sink(call, info.call.arg_uses.len(), transfer).unwrap_or_default();
    }
    let label_sink_caps = info.taint.labels.iter().fold(Cap::empty(), |acc, lbl| {
        if let DataLabel::Sink(caps) = lbl {
            acc | *caps
        } else {
            acc
        }
    });
    if !label_sink_caps.is_empty() {
        return SinkInfo {
            caps: label_sink_caps,
            param_to_sink: vec![],
            param_to_sink_sites: vec![],
            param_to_gate_filters: vec![],
        };
    }

    let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");
    // The sink-label path needs an arity hint so we do not match a
    // same-name/different-arity overload in another namespace.
    // `arg_uses.len()` is the positional-argument count, the receiver is a
    // separate channel on `info.call.receiver`, not prepended to `arg_uses`.
    let arity_hint = if info.call.arg_uses.is_empty() {
        None
    } else {
        Some(info.call.arg_uses.len())
    };
    let primary = info
        .call
        .callee
        .as_ref()
        .filter(|_| info.call.callee_nesting != CalleeNesting::Hoisted)
        .and_then(|c| {
            resolve_callee_full(
                transfer,
                c,
                caller_func,
                info.call.call_ordinal,
                arity_hint,
                info.call.go_receiver_type.as_deref(),
                #[cfg(not(feature = "dynamic"))]
                ReceiverDecl {
                    class: info.call.receiver_decl_class.as_deref(),
                    // Only Java can dispatch without an explicit receiver class.
                    // Other calls share the ordinary resolution memo entry.
                    dispatch: transfer.global_summaries.is_some()
                        && (transfer.lang == Lang::Java || info.call.receiver_decl_class.is_some()),
                },
            )
        });

    if let Some(r) = primary.filter(|r| !r.sink_caps.is_empty()) {
        return SinkInfo {
            caps: r.sink_caps,
            param_to_sink: r.param_to_sink.clone(),
            param_to_sink_sites: r.param_to_sink_sites.clone(),
            param_to_gate_filters: r.param_to_gate_filters.clone(),
        };
    }

    // Fallback: when first_member_label rebound `info.call.callee` to an
    // inner source path (e.g. `helper(req.body.uri)` → callee="req.body.uri",
    // outer_callee="helper"), the inner-name lookup misses the actual
    // wrapper's summary. Retry with `outer_callee` so the wrapper's
    // `param_to_sink` summary fires for cross-function sink propagation.
    // Strict-additive: only fires when the primary inner-callee resolution
    // produced no sink caps; any positive primary result wins.  Motivated
    // by CVE-2025-64430.
    if let Some(oc) = info.call.outer_callee.as_ref() {
        if let Some(r) = resolve_callee_hinted(
            transfer,
            oc,
            caller_func,
            info.call.call_ordinal,
            arity_hint,
        )
        .filter(|r| !r.sink_caps.is_empty())
        {
            return SinkInfo {
                caps: r.sink_caps,
                param_to_sink: r.param_to_sink.clone(),
                param_to_sink_sites: r.param_to_sink_sites.clone(),
                param_to_gate_filters: r.param_to_gate_filters.clone(),
            };
        }
    }

    SinkInfo {
        caps: Cap::empty(),
        param_to_sink: vec![],
        param_to_sink_sites: vec![],
        param_to_gate_filters: vec![],
    }
}

#[cfg(not(feature = "dynamic"))]
fn predicate_sink(
    call: &crate::cfg::python_predicate::Call,
    count: usize,
    transfer: &SsaTaintTransfer,
) -> Option<SinkInfo> {
    use crate::cfg::python_predicate::Target;
    use crate::symbol::FuncKind;
    use std::path::Path;

    let global = transfer.global_summaries;
    let (summary, signature) = match &call.target {
        Target::Local(name, definition) => {
            let local =
                crate::taint::ssa_transfer::calls::local_names::with_indexed_local_candidates(
                    name,
                    Lang::Python,
                    |keys| {
                        keys.iter()
                            .copied()
                            .find(|key| {
                                key.kind == FuncKind::Function
                                    && key.container.is_empty()
                                    && key.disambig == Some(*definition)
                            })
                            .cloned()
                    },
                )
                .flatten()?;
            let signature = transfer
                .local_summaries
                .get(&local)?
                .python_predicate_signature
                .as_ref()?;
            let mut key = local;
            key.set_namespace(transfer.namespace);
            let summary = global
                .and_then(|g| g.get_ssa(&key))
                .or_else(|| transfer.ssa_summaries?.get(&key))?;
            (summary, signature)
        }
        Target::Import(path) => {
            let global = global?;
            let qualified = path.trim_start_matches('.');
            let depth = path.len() - qualified.len();
            let (module, name) = qualified.rsplit_once('.').unwrap_or(("", qualified));
            if module.is_empty() && depth == 0 {
                return None;
            }
            let mut parent = Path::new("");
            if depth > 0 {
                parent = Path::new(transfer.namespace);
                for _ in 0..depth {
                    parent = parent.parent()?;
                }
            }
            let module_path = parent.join(module.replace('.', "/"));
            let file = (!module.is_empty()).then(|| module_path.with_extension("py"));
            let package = module_path.join("__init__.py");
            let mut candidates = file
                .iter()
                .chain(std::iter::once(&package))
                .flat_map(|p| {
                    global.ssa_keys_by_qualified(Lang::Python, &p.to_string_lossy(), name)
                })
                .filter(|key| key.kind == FuncKind::Function && key.container.is_empty());
            let key = candidates.next()?;
            if candidates.next().is_some() {
                return None;
            }
            (
                global.get_ssa(key)?,
                global.get(key)?.python_predicate_signature.as_ref()?,
            )
        }
    };
    let actuals = signature.arguments(call, count)?;
    let mut result = SinkInfo::default();
    for (formal, sites) in &summary.param_to_sink {
        let Some(&Some(actual)) = actuals.get(*formal) else {
            continue;
        };
        let sites: SmallVec<[SinkSite; 1]> = sites
            .iter()
            .filter(|site| site.from_chain || signature.can_reach(call, &actuals, site.line))
            .cloned()
            .collect();
        let caps = sites
            .iter()
            .fold(Cap::empty(), |caps, site| caps | site.cap);
        if caps.is_empty() {
            continue;
        }
        result.caps |= caps;
        result.param_to_sink.push((actual, caps));
        // Each used formal keeps its own cap class even for multi-sink helpers.
        result.param_to_gate_filters.push((actual, caps));
        result.param_to_sink_sites.push((actual, sites));
    }
    Some(result)
}

/// Check if a dotted var_name looks like a method call expression rather than
/// a field access. E.g., "items.join" where "join" is a method name, vs
/// "obj.data" which is a field access.
///
/// Used by field-aware suppression to avoid treating method call expressions
/// as untainted field accesses (which would incorrectly suppress base-ident taint).
pub(in crate::taint::ssa_transfer) fn is_likely_method_expression(name: &str) -> bool {
    // Check if the dotted name matches any Call callee in the SSA body,
    // or if its suffix is a known function/method name.
    let suffix = name.rsplit('.').next().unwrap_or(name);
    // Common method names that are unlikely to be data field names.
    // This is a heuristic; it doesn't need to be exhaustive because
    // false negatives just mean slightly more conservative (no suppression).
    matches!(
        suffix,
        "push"
            | "pop"
            | "shift"
            | "unshift"
            | "join"
            | "split"
            | "concat"
            | "slice"
            | "splice"
            | "map"
            | "filter"
            | "reduce"
            | "forEach"
            | "find"
            | "some"
            | "every"
            | "get"
            | "set"
            | "has"
            | "delete"
            | "add"
            | "remove"
            | "clear"
            | "keys"
            | "values"
            | "entries"
            | "toString"
            | "valueOf"
            | "send"
            | "write"
            | "end"
            | "render"
            | "redirect"
            | "append"
            | "extend"
            | "insert"
            | "update"
            | "items"
            | "call"
            | "apply"
            | "bind"
            | "then"
            | "catch"
            | "trim"
            | "replace"
            | "match"
            | "search"
            | "test"
            | "log"
            | "warn"
            | "error"
            | "info"
            | "debug"
            | "execute"
            | "query"
            | "fetch"
            | "request"
    )
}

/// Try to resolve a callee using the receiver's inferred type.
///
/// When the callee string is `"client.send"` and the receiver SSA value is typed
/// as `HttpClient`, constructs `"HttpClient.send"` and checks label rules.
/// Returns the matched labels (source/sanitizer/sink) if any.
///
/// Resolution order:
/// 1. Static type from [`TypeFactResult`] (constructor/const inference)
/// 2. Flow-sensitive type from [`PathEnv`] (branch narrowing, casts)
/// 3. The receiver's declared type recorded at CFG construction
///    ([`crate::cfg::CallMeta::receiver_decl_type`])
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn resolve_type_qualified_labels(
    callee: &str,
    receiver: Option<SsaValue>,
    type_facts: Option<&crate::ssa::type_facts::TypeFactResult>,
    path_env: Option<&constraint::PathEnv>,
    declared: Option<&crate::ssa::type_facts::TypeKind>,
    lang: Lang,
    extra_labels: Option<&[crate::labels::RuntimeLabelRule]>,
    ssa: Option<&SsaBody>,
) -> SmallVec<[DataLabel; 2]> {
    // Candidate method names: the last segment after `.`, plus segments peeled
    // back through trailing identity-preserving methods (`unwrap`, `expect`,
    // `await`, etc.).  For chain text like `conn.execute(&sql, []).unwrap` the
    // direct last segment is `unwrap`; the real sink verb is `execute`.
    // `normalize_chained_call_for_classify` strips paren groups; the walk
    // peels back through identity methods.
    let method_candidates = method_candidates_from_chain(callee, lang);

    // Receiver candidates: the immediate SSA receiver, plus any ancestor
    // reached by walking back through intermediate `SsaOp::Call.receiver`
    // chains (Rust parses `conn.execute(&sql, []).unwrap()` as one outer
    // call whose receiver is another call, and so on).  We stop once we find
    // a typed value or run out of receivers.
    let receiver_candidates = receiver
        .map(|rv| receiver_candidates_for_type_lookup(rv, ssa, lang))
        .unwrap_or_default();

    // 1. Try static type first (existing behavior)
    if let Some(tf) = type_facts {
        for rv in &receiver_candidates {
            if let Some(receiver_type) = tf.get_type(*rv) {
                if let Some(prefix) = receiver_type.label_prefix() {
                    for method in &method_candidates {
                        let qualified = format!("{}.{}", prefix, method);
                        let labels =
                            crate::labels::classify_all(lang.as_str(), &qualified, extra_labels);
                        if !labels.is_empty() {
                            return labels;
                        }
                    }
                }
            }
        }
    }

    // 2. Try flow-sensitive type from PathEnv
    if let Some(env) = path_env {
        for rv in &receiver_candidates {
            let types = env.get(*rv).types;
            if let Some(kind) = types.as_singleton() {
                if let Some(prefix) = kind.label_prefix() {
                    for method in &method_candidates {
                        let qualified = format!("{}.{}", prefix, method);
                        let labels =
                            crate::labels::classify_all(lang.as_str(), &qualified, extra_labels);
                        if !labels.is_empty() {
                            return labels;
                        }
                    }
                }
            }
        }
    }

    // 3. Declared receiver type
    if let Some(prefix) = declared.and_then(|t| t.label_prefix()) {
        for method in &method_candidates {
            let qualified = format!("{}.{}", prefix, method);
            let labels = crate::labels::classify_all(lang.as_str(), &qualified, extra_labels);
            if !labels.is_empty() {
                return labels;
            }
        }
    }

    SmallVec::new()
}

/// Per-cap payload restriction for a sink found by type-qualified
/// resolution: `(caps, payload arg positions)`, `None` scanning every
/// argument.
pub(in crate::taint::ssa_transfer) type TqSinkFilter = (Cap, Option<&'static [usize]>);

/// Labels for a type-qualified callee plus its per-cap payload filters.
type TqResolution = (SmallVec<[DataLabel; 2]>, SmallVec<[TqSinkFilter; 2]>);

/// Sibling of [`resolve_type_qualified_labels`] used at sink-firing time.
///
/// Returns the resolved labels plus the payload restriction for the sink
/// caps.  Restrictions come from the language's gated sinks keyed on the
/// qualified name (`HttpClient.Post` is SSRF on arg 0 and DATA_EXFIL on
/// arg 2), or, for flat type-qualified rules with no gate, from
/// [`crate::labels::type_qualified_sink_payload_args`] (Phase 07 ORM raw-SQL
/// receiver methods such as `TypeOrmRepo.query`).  The caller scans each
/// filter separately so taint in the body of a typed client call does not
/// fire SSRF, and bind-array taint at arg 1+ of `TypeOrmRepo.query` does not
/// fire SQL.  An empty list means the whole call is scanned.
///
/// `outer_callee` is the call's own text when CFG construction relabelled
/// the node with a source nested in its arguments
/// (`c.Get(r.FormValue("u"))` becomes callee `r.FormValue`); the SSA
/// receiver still belongs to the outer call, so its method is tried too.
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn resolve_type_qualified_labels_with_args(
    callee: &str,
    outer_callee: Option<&str>,
    receiver: Option<SsaValue>,
    type_facts: Option<&crate::ssa::type_facts::TypeFactResult>,
    path_env: Option<&constraint::PathEnv>,
    declared: Option<&crate::ssa::type_facts::TypeKind>,
    lang: Lang,
    extra_labels: Option<&[crate::labels::RuntimeLabelRule]>,
    ssa: Option<&SsaBody>,
) -> TqResolution {
    let mut method_candidates = method_candidates_from_chain(callee, lang);
    if let Some(outer) = outer_callee {
        for m in method_candidates_from_chain(outer, lang) {
            if !method_candidates.contains(&m) {
                method_candidates.push(m);
            }
        }
    }
    let receiver_candidates = receiver
        .map(|rv| receiver_candidates_for_type_lookup(rv, ssa, lang))
        .unwrap_or_default();

    let mut prefixes: SmallVec<[&'static str; 4]> = SmallVec::new();
    if let Some(tf) = type_facts {
        for rv in &receiver_candidates {
            if let Some(prefix) = tf.get_type(*rv).and_then(|t| t.label_prefix()) {
                prefixes.push(prefix);
            }
        }
    }
    if let Some(env) = path_env {
        for rv in &receiver_candidates {
            if let Some(prefix) = env
                .get(*rv)
                .types
                .as_singleton()
                .and_then(|t| t.label_prefix())
            {
                prefixes.push(prefix);
            }
        }
    }
    if let Some(prefix) = declared.and_then(|t| t.label_prefix()) {
        prefixes.push(prefix);
    }

    for prefix in prefixes {
        for method in &method_candidates {
            let qualified = format!("{}.{}", prefix, method);
            if let Some(found) = classify_type_qualified_sink(lang, &qualified, extra_labels) {
                return found;
            }
        }
    }

    (SmallVec::new(), SmallVec::new())
}

/// Labels and payload filters for one qualified callee
/// (`HttpClient.Post`), or `None` when nothing matches.  Flat rules and
/// destination gates are merged: the gates give per-cap payload positions,
/// and any flat sink cap no gate covers is scanned over every argument.
/// Gates that narrow by object-literal field are left out, since the field
/// bindings are only lifted for the call's own callee at CFG construction.
fn classify_type_qualified_sink(
    lang: Lang,
    qualified: &str,
    extra_labels: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<TqResolution> {
    let mut labels = crate::labels::classify_all(lang.as_str(), qualified, extra_labels);
    let mut filters: SmallVec<[TqSinkFilter; 2]> = SmallVec::new();
    for gate in
        crate::labels::classify_gated_sink(lang.as_str(), qualified, |_| None, |_| None, |_| false)
    {
        let DataLabel::Sink(caps) = gate.label else {
            continue;
        };
        if !gate.object_destination_fields.is_empty() {
            continue;
        }
        let payload = (!gate.payload_args.is_empty()
            && gate.payload_args != crate::labels::ALL_ARGS_PAYLOAD)
            .then_some(gate.payload_args);
        filters.push((caps, payload));
        if !labels.contains(&gate.label) {
            labels.push(gate.label);
        }
    }
    if labels.is_empty() {
        return None;
    }
    if filters.is_empty() {
        if let Some(payload) = crate::labels::type_qualified_sink_payload_args(qualified) {
            let caps = labels.iter().fold(Cap::empty(), |acc, l| match l {
                DataLabel::Sink(c) => acc | *c,
                _ => acc,
            });
            filters.push((caps, Some(payload)));
        }
    } else {
        let gated = filters.iter().fold(Cap::empty(), |acc, (c, _)| acc | *c);
        let flat = labels.iter().fold(Cap::empty(), |acc, l| match l {
            DataLabel::Sink(c) => acc | *c,
            _ => acc,
        });
        let ungated = flat & !gated;
        if !ungated.is_empty() {
            filters.push((ungated, None));
        }
    }
    Some((labels, filters))
}

/// The instruction that defines `v`. The value table names the defining block,
/// so only that block is searched; a hand-built body whose table disagrees with
/// its block layout falls back to scanning every block.
pub(in crate::taint::ssa_transfer) fn defining_inst(
    body: &SsaBody,
    v: SsaValue,
) -> Option<&SsaInst> {
    fn in_block(b: &SsaBlock, v: SsaValue) -> Option<&SsaInst> {
        b.phis
            .iter()
            .chain(b.body.iter())
            .find(|inst| inst.value == v)
    }
    if let Some(vd) = body.value_defs.get(v.0 as usize)
        && let Some(block) = body.blocks.get(vd.block.0 as usize)
        && let Some(inst) = in_block(block, v)
    {
        return Some(inst);
    }
    body.blocks.iter().find_map(|b| in_block(b, v))
}

/// A call whose positional arguments are all literals normally carries no
/// payload, so sink detection skips it.  That is wrong for the handle types
/// whose receiver IS the sink subject: `p = Path(user); p.write_text("x")`
/// writes to the attacker's path and `Net::HTTP.new(host).get("/")` requests
/// the attacker's host, with nothing tainted in the argument list.
///
/// True when the receiver is tainted, typed as one of those handles, and the
/// method is a sink through the type-qualified route (`FileHandle.write_text`).
/// A literal-argument call that only matches a flat sink rule stays skipped, so
/// receiver-only matches such as `re.exec("abc")` on a `RegExp` built from
/// user input do not start firing.
pub(in crate::taint::ssa_transfer) fn literal_arg_call_has_tainted_subject_receiver(
    inst: &SsaInst,
    state: &SsaTaintState,
    transfer: &SsaTaintTransfer,
    ssa: &SsaBody,
) -> bool {
    use crate::ssa::type_facts::TypeKind;
    let SsaOp::Call {
        callee,
        receiver: Some(rv),
        ..
    } = &inst.op
    else {
        return false;
    };
    if state.get(*rv).is_none() {
        return false;
    }
    if transfer.type_facts.is_none() && state.path_env.is_none() {
        return false;
    }
    let is_subject = |k: &TypeKind| {
        matches!(
            k,
            TypeKind::FileHandle | TypeKind::PathlibPath | TypeKind::HttpClient
        )
    };
    let typed = receiver_candidates_for_type_lookup(*rv, Some(ssa), transfer.lang)
        .iter()
        .find_map(|cand| {
            transfer
                .type_facts
                .and_then(|tf| tf.get_type(*cand))
                .cloned()
                .filter(is_subject)
                .or_else(|| {
                    state
                        .path_env
                        .as_deref()
                        .and_then(|env| env.get(*cand).types.as_singleton())
                        .filter(is_subject)
                })
        });
    let Some(kind) = typed else {
        return false;
    };
    let (labels, _) = resolve_type_qualified_labels_with_args(
        callee,
        None,
        Some(*rv),
        transfer.type_facts,
        state.path_env.as_deref(),
        None,
        transfer.lang,
        transfer.extra_labels,
        Some(ssa),
    );
    // The qualified lookup (`FileHandle.write`) also matches bare suffix
    // rules (`write`).  Caps the receiver type rules out (the servlet
    // response `write` rule on a `FileWriter`) do not make it the subject.
    labels.iter().any(|l| {
        matches!(l, DataLabel::Sink(bits)
            if !(*bits & !receiver_incompatible_sink_caps(&kind, *bits)).is_empty())
    })
}

/// Walk back through `SsaOp::Call.receiver` and `SsaOp::FieldProj.receiver`
/// chains to collect candidate SSA values for type-fact lookup.
///
/// Two motivating shapes:
/// - Rust chained methods: `conn.execute(x).unwrap()` is one outer call
///   whose receiver is itself a call. The stable base identifier
///   (`conn`) is several `Call.receiver` hops up.
/// - `FieldProj` decomposition: `c.client.send(req)` lowers through
///   `v_client = FieldProj(v_c, "client")`, so the typed root (`c`)
///   sits one `FieldProj.receiver` hop above `v_client`.
///
/// FieldProj walking runs for every language. Call-receiver walking is
/// Rust-only, other languages handle method nesting at AST level.
pub(in crate::taint::ssa_transfer) fn receiver_candidates_for_type_lookup(
    start: SsaValue,
    ssa: Option<&SsaBody>,
    lang: Lang,
) -> SmallVec<[SsaValue; 4]> {
    let mut out: SmallVec<[SsaValue; 4]> = SmallVec::new();
    out.push(start);
    let Some(body) = ssa else {
        return out;
    };
    let mut current = start;
    for _ in 0..8 {
        // Find the instruction defining `current`.
        let mut next_receiver: Option<SsaValue> = None;
        if let Some(inst) = defining_inst(body, current) {
            match &inst.op {
                // FieldProj receiver chain, universal.
                SsaOp::FieldProj { receiver, .. } => {
                    next_receiver = Some(*receiver);
                }
                // Chain through nested Call receivers.  Rust:
                // `conn.execute(x).unwrap()` parsed as one outer
                // call.  JS/TS: `getUrl().searchParams.set(k, v)`,
                // where the FieldProj walks `searchParams →
                // <call result>` and we want to keep walking
                // through the `getUrl()` call to surface the
                // original URL receiver value (Phase 09 deferred
                // fix).
                SsaOp::Call {
                    receiver: Some(rv), ..
                } if matches!(lang, Lang::Rust | Lang::JavaScript | Lang::TypeScript) => {
                    next_receiver = Some(*rv);
                }
                _ => {}
            }
        }
        match next_receiver {
            Some(rv) if !out.contains(&rv) => {
                out.push(rv);
                current = rv;
            }
            _ => break,
        }
    }
    out
}

/// Extract candidate method names from a chained-call callee text.
///
/// Tree-sitter constructs `a.foo(x).bar()` as nested method-call nodes.  The
/// CFG records the outermost callee text (here `a.foo(x).bar`), which means
/// the last `.`-segment is the terminal method (`bar`).  When the terminal
/// is an identity-preserving method (`.unwrap()`, `.expect()`, `.await`,
/// `.clone()`, etc.), the *real* sink verb is the preceding segment.  This
/// helper walks back through identity methods to return all plausible
/// terminals in priority order (most-specific first).
pub(in crate::taint::ssa_transfer) fn method_candidates_from_chain(
    callee: &str,
    lang: Lang,
) -> SmallVec<[String; 4]> {
    let mut out: SmallVec<[String; 4]> = SmallVec::new();
    // Normalize: strip `(...)` groups so we index into `.`-segments directly.
    // Use the same normalization used for label classification so this mirrors
    // matcher behavior.
    let normalized = crate::labels::normalize_chained_call_for_classify(callee);
    let segments: Vec<&str> = normalized.split('.').collect();
    if segments.is_empty() {
        return out;
    }
    // Walk from the end, peeling identity methods.
    let mut i = segments.len();
    while i > 0 {
        // A chain split over lines (`)\n    .unwrap()`) leaves whitespace around
        // the segment.
        let seg = segments[i - 1].trim();
        if !seg.is_empty() {
            out.push(seg.to_string());
        }
        if matches!(lang, Lang::Rust) && crate::ssa::type_facts::is_identity_method(seg) {
            i -= 1;
            continue;
        }
        break;
    }
    out
}

/// Suppress sinks from known non-sink callees (e.g., Go `fmt.Fprintf(os.Stderr, ..)`).
///
/// These are callees whose suffix matches a broad sink rule but whose
/// receiver is known to be safe (console output, not HTTP response).
pub(in crate::taint::ssa_transfer) fn suppress_known_safe_callees(
    sink_caps: Cap,
    callee: &str,
    lang: Lang,
    info: &NodeInfo,
) -> Cap {
    match lang {
        // Java `System.out` / `System.err` prints never carry the sink: they
        // are in `labels::java::EXCLUDES`, so the CFG node has no label.
        // Go `fmt.Fprint*` / `io.WriteString` carry an HTML_ESCAPE
        // sink label because they CAN write to an `http.ResponseWriter`.  When
        // the writer (positional arg 0) is a known non-response stream
        // (stderr/stdout/discard/gin's package-level debug writers), the call
        // is a logging side effect, not a response-rendering sink, and the
        // HTML_ESCAPE bit should be stripped.  Without this strip, gin's own
        // `defer func() { debugPrintError(err) }()` shape lights up as
        // `taint-unsanitised-flow` because `debugPrintError` summarises as
        // param 0 → `fmt.Fprintf` HTML_ESCAPE through the IPA path.
        Lang::Go => {
            if !sink_caps.intersects(Cap::HTML_ESCAPE) {
                return sink_caps;
            }
            if !crate::ssa::type_facts::is_go_writer_sink_callee(callee) {
                return sink_caps;
            }
            let Some(first_arg) = info.call.arg_uses.first() else {
                return sink_caps;
            };
            if first_arg
                .iter()
                .any(|s| crate::ssa::type_facts::is_go_non_response_writer(s.as_str()))
            {
                sink_caps & !Cap::HTML_ESCAPE
            } else {
                sink_caps
            }
        }
        _ => sink_caps,
    }
}

/// Check if a sink is type-safe (e.g., SQL injection or path traversal with int-typed argument).
///
/// Suppresses findings when all argument values are known to be integer-typed,
/// since integer values cannot carry SQL injection or path traversal payloads.
/// Delegates to the shared [`crate::ssa::type_facts::is_type_safe_for_sink`]
/// helper so the structural `cfg-unguarded-sink` analysis agrees on the
/// suppression rule.
pub(in crate::taint::ssa_transfer) fn is_type_safe_for_sink(
    inst: &SsaInst,
    sink_caps: Cap,
    type_facts: &crate::ssa::type_facts::TypeFactResult,
) -> bool {
    let used = inst_use_values(inst);
    crate::ssa::type_facts::is_type_safe_for_sink(&used, sink_caps, type_facts)
}

// ── Centralized Type-Sink Compatibility Helpers ──────────────────────────

/// Check if a [`TypeKind`] is safe for a given sink capability.
///
/// Returns `true` if the type cannot carry the payload required by the sink.
/// Policy: Int/Bool values cannot carry injection payloads (SQL, code, path).
/// String-typed values CAN carry injection payloads, casts to String do NOT
/// make a value safe.
pub(in crate::taint::ssa_transfer) fn type_safe_for_taint_sink(
    kind: &crate::ssa::type_facts::TypeKind,
    cap: Cap,
) -> bool {
    use crate::ssa::type_facts::TypeKind;
    match kind {
        TypeKind::Int | TypeKind::Bool => {
            cap.intersects(Cap::SQL_QUERY | Cap::FILE_IO | Cap::CODE_EXEC | Cap::SHELL_ESCAPE)
        }
        _ => false,
    }
}

/// Drop sink caps the receiver's type rules out, from every type source: the
/// flow-sensitive `path_env` type, the static `type_facts` type, and (Java) the
/// type the receiver's declaration names.
pub(in crate::taint::ssa_transfer) fn strip_receiver_incompatible_sink_caps(
    sink_caps: &mut Cap,
    inst: &SsaInst,
    info: &NodeInfo,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) {
    if let SsaOp::Call {
        receiver: Some(rv), ..
    } = &inst.op
    {
        if let Some(ref env) = state.path_env {
            if let Some(kind) = env.get(*rv).types.as_singleton() {
                *sink_caps &= !receiver_incompatible_sink_caps(&kind, *sink_caps);
            }
        }
        if let Some(tf) = transfer.type_facts {
            if let Some(kind) = tf.get_type(*rv) {
                *sink_caps &= !receiver_incompatible_sink_caps(kind, *sink_caps);
            }
        }
    }
    // A Java receiver typed only by its declaration (an injected field, a
    // formal) has no SSA type fact; its declared type still proves a
    // response-write sink does not apply (`PrintStream err; err.println`).
    if let Some(kind) = info.call.receiver_decl_type.as_ref() {
        *sink_caps &= !receiver_incompatible_sink_caps(kind, *sink_caps);
    }
}

/// Check if a receiver type is incompatible with a sink label's requirements.
///
/// Returns the Cap bits that should be REMOVED because the receiver type
/// proves the sink doesn't apply. For example, `HTML_ESCAPE` sinks require
/// an HTTP-response-like receiver, if the receiver is known to be
/// Int/Bool/String, `HTML_ESCAPE` doesn't apply.
pub(crate) fn receiver_incompatible_sink_caps(
    kind: &crate::ssa::type_facts::TypeKind,
    sink_caps: Cap,
) -> Cap {
    use crate::ssa::type_facts::TypeKind;
    let mut remove = Cap::empty();
    // HTML_ESCAPE / OPEN_REDIRECT / HEADER_INJECTION all require an HTTP
    // response-like receiver: each is a write-side rule that fires when
    // attacker data is rendered into / written onto the response stream
    // (`*.send` / `*.redirect` / `*.setHeader` / etc.).  Receivers proven
    // to be a different class - directory-service connections (LDAP),
    // database connections, file handles, in-memory collections, query-
    // builder objects, URL values, HTTP clients (request-side), and so on
    // - cannot host these sinks even when a same-named matcher
    // (`*.send`, `*.set`, `*.append`) attaches the label by suffix.
    let response_like_caps = Cap::HTML_ESCAPE | Cap::OPEN_REDIRECT | Cap::HEADER_INJECTION;
    if sink_caps.intersects(response_like_caps) {
        match kind {
            TypeKind::HttpResponse => {}               // compatible
            TypeKind::Unknown | TypeKind::Object => {} // could be response
            _ => {
                remove |= sink_caps & response_like_caps;
            }
        }
    }
    // LDAP_INJECTION strictly requires a directory-service receiver.
    // Non-LdapClient receivers carrying the cap by accident (e.g. a
    // generic `*.search` suffix matcher firing on a Vec/HashMap) get the
    // bit stripped.  Unknown/Object stay untouched so type-fact gaps
    // don't silently drop real sinks.
    if sink_caps.intersects(Cap::LDAP_INJECTION) {
        match kind {
            TypeKind::LdapClient | TypeKind::Ldap3Connection => {} // compatible
            TypeKind::Unknown | TypeKind::Object => {}             // could be ldap
            _ => {
                remove |= Cap::LDAP_INJECTION;
            }
        }
    }
    // Injection sinks require string-like payload
    if type_safe_for_taint_sink(kind, sink_caps) {
        remove |= sink_caps & (Cap::SQL_QUERY | Cap::FILE_IO | Cap::CODE_EXEC);
    }
    remove
}
