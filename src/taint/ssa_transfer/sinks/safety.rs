use crate::taint::ssa_transfer::flow::abstract_values::transfer_abstract;
use crate::taint::ssa_transfer::sinks::labels::type_safe_for_taint_sink;
use crate::taint::ssa_transfer::sinks::operands::{
    trace_path_leaf_values, trace_tainted_leaf_values,
};
use crate::taint::ssa_transfer::*;

/// Whether every cap of `sink_caps` is one a numeric or safe-string value
/// cannot carry.  An arg whose enclosing call is a "safe string" producer
/// (numeric/boolean to-string conversion or a class-name accessor) emits a
/// string provably free of the metacharacters that drive these injection
/// classes.  The same mask the shared
/// [`crate::ssa::type_facts::is_type_safe_for_sink`] gate uses for `Int` /
/// `Bool` values, applied at Call sinks against the arg-level callee text
/// instead of the value-level type kind.
pub(in crate::taint::ssa_transfer) fn sink_fully_type_suppressible(sink_caps: Cap) -> bool {
    let type_suppressible = Cap::SQL_QUERY
        | Cap::FILE_IO
        | Cap::SHELL_ESCAPE
        | Cap::HTML_ESCAPE
        | Cap::SSRF
        | Cap::DATA_EXFIL
        | Cap::HEADER_INJECTION
        | Cap::OPEN_REDIRECT;
    !sink_caps.is_empty() && (sink_caps & !type_suppressible).is_empty()
}

/// Drop tainted argument SSA values from the per-call sink-emission set
/// when their inferred [`crate::ssa::type_facts::TypeKind`] proves the
/// value is payload-incompatible with `sink_caps` (e.g. an `Int`-tagged
/// value reaching a `HEADER_INJECTION` sink: numeric scalars, the
/// safe-string conversions in
/// [`crate::ssa::type_facts::is_safe_string_producing_callee`], and
/// `length()` / `size()` numeric-property reads cannot encode CRLF or
/// any sink-class metacharacter).
///
/// Mirrors the non-call sink path's
/// [`crate::ssa::type_facts::is_type_safe_for_sink`] gate at line 7317
/// of the main analyser, applied here on Call instructions so the
/// shared suppression rule covers idiomatic Java mitigation patterns
/// (`res.setHeader("X-Count", Integer.toString(payload.size()))`,
/// `res.setHeader("X-Class", loaded.getClass().getName())`) without
/// special-casing the sink callee.
pub(in crate::taint::ssa_transfer) fn apply_arg_type_safe_suppression(
    result: &mut Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
    sink_caps: Cap,
    type_facts: Option<&crate::ssa::type_facts::TypeFactResult>,
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    lang: Lang,
) {
    use crate::ssa::type_facts::{
        TypeKind, is_int_producing_callee, is_safe_string_producing_callee,
    };
    if result.is_empty() {
        return;
    }
    // Value-level drop for header and redirect sinks: a tainted operand
    // whose SSA type fact is `Int` / `Bool` (`n := len(q)`,
    // `s := strconv.Itoa(n)`) cannot carry CRLF, a header-meaningful token
    // or a redirect target.  Limited to these two classes; SQL / FILE_IO /
    // shell sinks keep their stricter rules (a bounded integer alone does
    // not clear them).
    if let Some(tf) = type_facts
        && !sink_caps.is_empty()
        && (sink_caps & !(Cap::HEADER_INJECTION | Cap::OPEN_REDIRECT)).is_empty()
    {
        result.retain(|(v, _, _)| !matches!(tf.get_type(*v), Some(TypeKind::Int | TypeKind::Bool)));
        if result.is_empty() {
            return;
        }
    }
    if !sink_fully_type_suppressible(sink_caps) {
        return;
    }
    // Numeric-confinement drop: an inline numeric call-chain argument
    // (`sink(s.parse::<u16>().unwrap().to_string())`) never lowers to its own
    // SSA value, so the tainted source leaf `s` is flattened directly into the
    // sink's use set with its original (string) taint.  `NodeInfo.numeric_
    // confined_uses` records, from an AST walk at CFG construction, the
    // value-use identifiers whose *every* occurrence in this node is consumed
    // by a numeric / safe-string producer - i.e. the leaf reaches the sink
    // only as a number.  Drop those tainted leaves here, the arg-level
    // analogue of the value-level `TypeKind::Int` suppression.  Confinement is
    // soundness-gated at extraction time (a single raw occurrence blocks it),
    // so this never masks an injection through the same variable.
    if !info.numeric_confined_uses.is_empty() {
        result.retain(|(v, _, _)| match ssa.def_of(*v).var_name.as_deref() {
            Some(name) => !info.numeric_confined_uses.iter().any(|n| n == name),
            None => true,
        });
        if result.is_empty() {
            return;
        }
    }
    // Identify SSA values whose enclosing arg position has an inner
    // call to a safe-string producer
    // ([`is_safe_string_producing_callee`]).  The CFG/SSA pipeline does
    // not lower nested method invocations into separate Call SSA ops
    // (the outer call's arg list captures the inner receiver's SSA
    // value directly), so the only place to recover "this arg came
    // from `Integer.toString` / `Class.getName` / ..." is the
    // `info.arg_callees` text recorded by `extract_arg_callees`.
    //
    // Strict-additive: we only suppress when the entire arg expression
    // IS a safe-string-producing call, not when a tainted value flows
    // through a string concat ,  the latter is a real SQLi shape
    // (`"SELECT ... LIMIT " + intExpr`) and must keep firing.
    let SsaOp::Call { args, .. } = &inst.op else {
        return;
    };
    let mut safe_string_values: std::collections::HashSet<SsaValue> =
        std::collections::HashSet::new();
    for (pos, arg_vals) in args.iter().enumerate() {
        let arg_callee = info.arg_callees.get(pos).and_then(|c| c.as_deref());
        // Two arg shapes are provably non-payload-bearing:
        //   1. A "safe-string" producer - numeric/boolean to-string conversion
        //      or a class-name accessor (`Integer.toString`, `Class.getName`).
        //   2. A numeric-producing call chain - `Atoi(s)` / `parseInt(s)` /
        //      `int(s)` / `s.parse::<u16>().unwrap().to_string()`.  When the
        //      ENTIRE arg expression is such a chain its value is numeric (or a
        //      numeric stringified by an identity/to-string tail), which cannot
        //      encode CRLF, `..`, quote, or shell metacharacters.  This is the
        //      arg-level analogue of the value-level `TypeKind::Int` suppression
        //      in `is_type_safe_for_sink`: the inline shape
        //      `sink(s.parse::<u16>().unwrap().to_string())` never lowers the
        //      inner chain to its own SSA value (the outer call's arg list
        //      captures the tainted source leaf `s` directly), so there is no
        //      intermediate value to carry the `Int` fact - the only place to
        //      recover "this arg is a numeric producer" is the `arg_callees`
        //      text.  The let-bound form `let n = s.parse()…; sink(n)` is
        //      already suppressed because `n` materialises as an `Int`-typed
        //      SSA value.
        let safe = arg_callee
            .map(|c| is_safe_string_producing_callee(c) || is_int_producing_callee(Some(lang), c))
            .unwrap_or(false);
        if safe {
            for &v in arg_vals {
                safe_string_values.insert(v);
            }
        }
    }
    // `arg_callees` names the first call of a composite argument, so for
    // `"... " + Integer.toString(n) + name` it would vouch for `name` too.
    // When the node records its call nesting, decide per value instead: a
    // value is dropped only when every occurrence of it sits in an argument
    // that IS a producer call.
    let producer =
        |c: &str| is_safe_string_producing_callee(c) || is_int_producing_callee(Some(lang), c);
    result.retain(
        |(v, _, _)| match operands::value_confined_by(info, *v, ssa, producer) {
            Some(confined) => !confined,
            None => !safe_string_values.contains(v),
        },
    );
}

// ── Go same-request self-redirect detection ────────────────────────────

/// Detect Go `http.Redirect(w, r, urlExpr, code)` whose URL string arg is
/// derived from the same `*http.Request`'s `URL` (e.g. `r.URL.String()`,
/// `r.URL.RequestURI()`, `r.URL.EscapedPath()`).  Such a redirect echoes
/// the inbound request's URL with at most path-only edits, so scheme/host
/// are same-origin by construction and `Cap::OPEN_REDIRECT` cannot fire.
///
/// Recognition is purely syntactic over the SSA call's args:
///   * arg 1 (the `*Request`) and arg 2 (the URL string) are correlated
///     through the FieldProj `URL` accessor on a shared receiver chain.
///   * arg 2's defining op is a Call to a `*url.URL` accessor whose
///     return is a string derived from the URL.
///
/// gin's `redirectTrailingSlash` / `redirectFixedPath` / `redirectRequest`
/// helpers are the canonical shape; the same gate applies to any
/// hand-written `http.Redirect(w, r, r.URL.String(), code)` form.
pub(in crate::taint::ssa_transfer) fn is_go_request_self_redirect(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
) -> bool {
    let callee = match info.call.callee.as_deref() {
        Some(c) => c,
        None => return false,
    };
    if !callee.eq_ignore_ascii_case("http.Redirect") {
        return false;
    }
    let SsaOp::Call { ref args, .. } = inst.op else {
        return false;
    };
    // `http.Redirect(w, r, url, code)` is the canonical 4-arg shape, but
    // SSA construction sometimes folds the package-qualifier into an extra
    // arg-0 phantom group (5-arg shape); both keep `r`/`url` at indices
    // 1/2.  Accept either.
    let req_arg_idx = 1usize;
    let url_arg_idx = 2usize;
    if args.len() <= url_arg_idx {
        return false;
    }
    let url_v = match args[url_arg_idx].first() {
        Some(&v) => v,
        None => return false,
    };
    // Resolve the request's canonical name.  Prefer the SSA-level value
    // when args[1] is populated; fall back to the CFG's `arg_uses` row,
    // which records the syntactic identifier list for arg position 1
    // even when SSA didn't lift the reference into a tracked value.
    let (req_v_opt, req_name) = match args[req_arg_idx].first() {
        Some(&v) => (Some(v), ssa_canonical_var_name(v, ssa)),
        None => (
            None,
            info.call
                .arg_uses
                .get(req_arg_idx)
                .and_then(|row| row.first())
                .cloned(),
        ),
    };
    is_request_url_method_value(url_v, req_v_opt, req_name.as_deref(), ssa)
}

/// Walk through `Assign` hops to find the canonical "name" of an SSA
/// value: prefer the leading use's `var_name` when the def is an Assign
/// chain; otherwise fall back to the value's own `var_name`.
fn ssa_canonical_var_name(v: SsaValue, ssa: &SsaBody) -> Option<String> {
    let mut cur = v;
    for _ in 0..8 {
        let def = ssa.def_of(cur);
        if let Some(name) = def.var_name.as_deref() {
            if !name.is_empty() {
                return Some(name.to_string());
            }
        }
        let def_inst = find_inst_for_value(cur, ssa)?;
        if let SsaOp::Assign(uses) = &def_inst.op {
            if let Some(&first) = uses.first() {
                if first == cur {
                    return None;
                }
                cur = first;
                continue;
            }
        }
        return None;
    }
    None
}

/// Return true when `url_v` traces (through up to a few Assign hops) to
/// either of two equivalent SSA shapes that read a `*url.URL` accessor on
/// the same request:
///   1. Decomposed chain - `Call("String"|"RequestURI"|...)` whose
///      receiver is `FieldProj(req, "URL")` (chained-method shape, kicks
///      in for `r.URL.String()`-style method calls).
///   2. Flat chain - `Call("<req>.URL.<accessor>", rcv=None)` (no
///      decomposition), used by SSA lowering for plain field reads
///      (`r.URL.Path`) and short method chains alike.
///
/// Match success means: arg 1 (the `*Request`) and arg 2 (the URL string)
/// are correlated through the same request's `URL` field, so the redirect
/// destination is same-origin by construction.
fn is_request_url_method_value(
    url_v: SsaValue,
    req_v: Option<SsaValue>,
    req_name: Option<&str>,
    ssa: &SsaBody,
) -> bool {
    let mut cur = url_v;
    for _ in 0..8 {
        let Some(def_inst) = find_inst_for_value(cur, ssa) else {
            return false;
        };
        match &def_inst.op {
            SsaOp::Assign(uses) if uses.len() == 1 => {
                cur = uses[0];
            }
            SsaOp::Call {
                callee,
                receiver: Some(rcv),
                ..
            } => {
                if !is_url_accessor_method(callee) {
                    return false;
                }
                let Some(rcv_def) = find_inst_for_value(*rcv, ssa) else {
                    return false;
                };
                let SsaOp::FieldProj {
                    receiver: inner_recv,
                    field,
                    ..
                } = rcv_def.op
                else {
                    return false;
                };
                if ssa.field_interner.resolve(field) != "URL" {
                    return false;
                }
                if Some(inner_recv) == req_v {
                    return true;
                }
                let inner_name = ssa_canonical_var_name(inner_recv, ssa);
                return match (inner_name.as_deref(), req_name) {
                    (Some(a), Some(b)) => a == b,
                    _ => false,
                };
            }
            SsaOp::Call {
                callee,
                receiver: None,
                ..
            } => {
                // Flat chain shape: callee text is `<root>.URL.<accessor>`.
                let req_name = match req_name {
                    Some(n) => n,
                    None => return false,
                };
                let prefix = format!("{req_name}.URL.");
                if !callee.starts_with(&prefix) {
                    return false;
                }
                let suffix = &callee[prefix.len()..];
                // Reject deeper chains (e.g. `<root>.URL.X.Y`) so the
                // gate stays scoped to direct URL accessors.
                if suffix.contains('.') {
                    return false;
                }
                return is_url_accessor_method(suffix);
            }
            _ => return false,
        }
    }
    false
}

/// Bare-method names on `*url.URL` whose return is a string derived from
/// the URL value.  Recognised for the same-request self-redirect gate.
fn is_url_accessor_method(callee: &str) -> bool {
    matches!(
        callee,
        "String" | "RequestURI" | "EscapedPath" | "Path" | "RawPath" | "RawQuery"
    )
}

/// Whether exactly one SSA value in `ssa` is named `name`, so a name-keyed
/// fact about `name` can only describe that value.
pub(in crate::taint::ssa_transfer) fn name_has_single_definition(
    ssa: &SsaBody,
    name: &str,
) -> bool {
    ssa.value_defs
        .iter()
        .filter(|vd| vd.var_name.as_deref() == Some(name))
        .take(2)
        .count()
        == 1
}

// ── SSA-Level Precision Helpers ──────────────────────────────────────────

/// Check if all argument SSA values of a call instruction are known constants.
pub(in crate::taint::ssa_transfer) fn all_args_const(
    inst: &SsaInst,
    const_values: &crate::ssa::const_prop::ConstValues,
) -> bool {
    let used = inst_use_values(inst);
    if used.is_empty() {
        return false; // no args → not a call or nothing to suppress
    }
    used.iter().all(|v| {
        matches!(
            const_values.get(v),
            Some(
                crate::ssa::const_prop::ConstLattice::Str(_)
                    | crate::ssa::const_prop::ConstLattice::Int(_)
                    | crate::ssa::const_prop::ConstLattice::Bool(_)
                    | crate::ssa::const_prop::ConstLattice::Null
            )
        )
    })
}

/// Check if all argument values of an instruction have types that are safe
/// for the given sink (path-sensitive, via [`PathEnv`]).
pub(in crate::taint::ssa_transfer) fn is_path_type_safe_for_sink(
    inst: &SsaInst,
    sink_caps: Cap,
    env: &constraint::PathEnv,
) -> bool {
    let type_suppressible = Cap::SQL_QUERY | Cap::FILE_IO | Cap::CODE_EXEC;
    if !sink_caps.intersects(type_suppressible) {
        return false;
    }
    let used = inst_use_values(inst);
    if used.is_empty() {
        return false;
    }
    used.iter().all(|v| match env.get(*v).types.as_singleton() {
        Some(ref kind) => type_safe_for_taint_sink(kind, sink_caps),
        None => false, // Multiple possible types → not safe
    })
}

// ── Abstract-Domain Sink Suppression ────────────────────────────────────

/// Check if abstract domain facts prove a sink is safe.
///
/// SSRF: string prefix with locked host.
/// SQL_QUERY / FILE_IO: dual gate, type-proven Int AND bounded interval on all
/// tainted leaf values. Traces back through Assign chains to find original
/// tainted data (e.g., `parseInt(x)` inside `"SELECT ..." + parseInt(x) * 10`).
///
/// NOTE: FILE_IO string prefix suppression intentionally omitted.
/// A prefix like "/app/static/" does not prevent path traversal
/// (e.g., "/app/static/../../etc/passwd"). The string domain cannot
/// prove absence of "../" in the attacker-controlled suffix.
pub(in crate::taint::ssa_transfer) fn is_abstract_safe_for_sink(
    inst: &SsaInst,
    sink_caps: Cap,
    abs: &AbstractState,
    type_facts: Option<&crate::ssa::type_facts::TypeFactResult>,
    static_map: Option<&crate::ssa::static_map::StaticMapResult>,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    lang: Lang,
) -> bool {
    let used = inst_use_values(inst);
    if used.is_empty() {
        return false;
    }

    // SSRF / open redirect, string prefix with locked origin
    if sink_caps.intersects(Cap::SSRF | Cap::OPEN_REDIRECT) {
        // Inline template-literal prefix attached to the CFG node directly
        // (covers sinks whose URL is a template literal argument without an
        // intermediate Assign to seed the abstract domain).
        let node_info = &cfg[inst.cfg_node];
        let callee = node_info.call.callee.as_deref();
        if let Some(prefix) = node_info.string_prefix.as_deref() {
            let synthetic = crate::abstract_interp::StringFact::from_prefix(prefix);
            if is_string_safe_for_ssrf(&synthetic, callee) {
                return true;
            }
        }
        if used
            .iter()
            .all(|v| is_string_safe_for_ssrf(&abs.get(*v).string, callee))
        {
            return true;
        }
    }

    // DATA_EXFIL, destination allowlist via configured trusted prefixes.
    // Mirrors the SSRF prefix-lock above but consults the user-configured
    // [detectors.data_exfil] table's trusted_destinations key.  Strict-
    // additive: when no destinations are configured this is a no-op.
    if sink_caps.intersects(Cap::DATA_EXFIL)
        && is_inst_data_exfil_destination_trusted(inst, abs, cfg)
    {
        return true;
    }

    // SHELL_ESCAPE, static-map finite-domain safety.  When every tainted
    // payload value is proved by the static-HashMap-lookup analysis to come
    // from a bounded set of metacharacter-free literals, the call cannot
    // carry shell injection regardless of how the attacker influenced the
    // lookup key.  Only fires when the value appears in `static_map.finite_
    // string_values`, not for arbitrary single-literal exact facts, those
    // already have their own constant-argument suppression path and we
    // must not over-apply shell-safety to unrelated const-prop bare-string
    // artefacts (e.g. Python `commands = []`).
    if sink_caps.intersects(Cap::SHELL_ESCAPE) && is_static_map_shell_safe(&used, static_map) {
        return true;
    }

    // HTML_ESCAPE / FILE_IO type-only gate: an integer's decimal
    // representation is always digits (with optional leading `-`), which
    // never contain HTML metacharacters (`<`, `>`, `"`, `'`, `&`, `/`,
    // `:`) nor path metacharacters (`/`, `\`, `.`).  Magnitude is
    // irrelevant - a large value doesn't introduce metachars, so both
    // sink classes use a type-only leaf check rather than the SQL/SHELL
    // dual gate below.  Closes the sudo-rs RUSTSEC-2023-0069 patched FP
    // where `let uid: u32 = user.parse()?; path.push(uid.to_string())`
    // was flagged as a path-traversal FILE_IO sink despite the SSA
    // value being unambiguously typed as a numeric uid.
    if sink_caps.intersects(Cap::HTML_ESCAPE | Cap::FILE_IO) {
        if let Some(tf) = type_facts {
            let leaves = trace_tainted_leaf_values(inst, state, ssa, cfg, lang);
            if !leaves.is_empty() && leaves.iter().all(|v| tf.is_int(*v)) {
                return true;
            }
        }
    }

    // Dual gate: SQL_QUERY / SHELL_ESCAPE with proven Int type AND bounded
    // interval.  Both conditions required: type proves the value IS an
    // integer (not a string that happened to parse), interval proves it's
    // bounded (not arbitrary).  Traces through Assign chains so
    // "const_string + tainted_int" is caught.  SQL_QUERY keeps the bound
    // requirement because RUSTSEC-2024-0363-style binary-protocol overflow
    // requires a 4 GiB+ payload; SHELL_ESCAPE keeps it because a
    // multi-line decimal can still trip newline-sensitive shell parsing.
    if sink_caps.intersects(Cap::SQL_QUERY | Cap::SHELL_ESCAPE) {
        if let Some(tf) = type_facts {
            let leaves = trace_tainted_leaf_values(inst, state, ssa, cfg, lang);
            if !leaves.is_empty()
                && leaves
                    .iter()
                    .all(|v| tf.is_int(*v) && abs.get(*v).interval.is_proven_bounded())
            {
                return true;
            }
        }
    }

    // PathFact gate: FILE_IO with every tainted leaf's PathFact
    // proving `dotdot = No && absolute = No`.  Sanitisers documented in
    // rs-safe-0** (Rust `.contains("..")` rejection, `fs::canonicalize`
    // + `starts_with` guard, `Component::Normal` iterator filter) flow
    // through to the leaf values via PathFact; this check is the single
    // point at which the axis conjunction suppresses the sink.
    sink_caps.intersects(Cap::FILE_IO) && is_path_safe_for_sink(inst, state, ssa, cfg, abs, lang)
}

/// Check every tainted leaf flowing into `inst`'s used values carries a
/// PathFact proving it cannot perform path traversal.
///
/// Core gate for the rs-safe-0** FP closure plus the canonicalised+rooted
/// shape (see [`PathFact::is_path_traversal_safe`]).  Traces through
/// Assign chains so `Path::new(sanitised)` still resolves to the
/// sanitised string's fact.
fn is_path_safe_for_sink(
    inst: &SsaInst,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    abs: &AbstractState,
    lang: Lang,
) -> bool {
    let leaves = trace_path_leaf_values(inst, state, ssa, cfg, lang);
    if leaves.is_empty() {
        return false;
    }
    let safe = leaves
        .iter()
        .all(|v| abs.get(*v).path.is_path_traversal_safe());
    if safe {
        // Publish the suppression to the file-level set so the
        // state-analysis pass can suppress `state-unauthed-access` on
        // the same sink, once the taint engine has proved the
        // user-controlled input cannot escape into a privileged
        // location, the auth concern is structurally reduced.
        let span = cfg[inst.cfg_node].ast.span;
        crate::taint::ssa_transfer::state::record_path_safe_suppressed_span(span);
    }
    safe
}

/// Check if call arguments prove a sink is safe via abstract domain.
pub(in crate::taint::ssa_transfer) fn is_call_abstract_safe(
    inst: &SsaInst,
    args: &[SmallVec<[SsaValue; 2]>],
    sink_caps: Cap,
    abs: &AbstractState,
    type_facts: Option<&crate::ssa::type_facts::TypeFactResult>,
    static_map: Option<&crate::ssa::static_map::StaticMapResult>,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    lang: Lang,
) -> bool {
    // SSRF / open redirect, check if the URL argument (first arg) has a
    // prefix that locks the origin.
    if sink_caps.intersects(Cap::SSRF | Cap::OPEN_REDIRECT) {
        // Inline template-literal prefix from the call AST itself
        // (e.g. `axios.get(\`https://host/…${x}\`)` has no intermediate Assign
        // to seed a StringFact, check the node-attached prefix directly).
        let node_info = &cfg[inst.cfg_node];
        let callee = node_info.call.callee.as_deref();
        if let Some(prefix) = node_info.string_prefix.as_deref() {
            let synthetic = crate::abstract_interp::StringFact::from_prefix(prefix);
            if is_string_safe_for_ssrf(&synthetic, callee) {
                return true;
            }
        }
        if let Some(first_arg) = args.first() {
            if !first_arg.is_empty()
                && first_arg
                    .iter()
                    .all(|v| is_string_safe_for_ssrf(&abs.get(*v).string, callee))
            {
                return true;
            }
        }
    }

    // DATA_EXFIL, destination-allowlist match.  Mirrors the SSRF arm above
    // for the Call path.  Strict-additive: a no-op when
    // detectors.data_exfil.trusted_destinations is empty.
    if sink_caps.intersects(Cap::DATA_EXFIL)
        && is_call_data_exfil_destination_trusted(inst, args, abs, cfg)
    {
        return true;
    }

    // SHELL_ESCAPE, static-map finite-domain safety on every non-empty arg
    // group.  Mirrors the non-Call path so suppression fires regardless of
    // which branch the sink detector took.
    if sink_caps.intersects(Cap::SHELL_ESCAPE) && !args.is_empty() {
        let all_values: Vec<SsaValue> = args.iter().flat_map(|g| g.iter().copied()).collect();
        if !all_values.is_empty() && is_static_map_shell_safe(&all_values, static_map) {
            return true;
        }
    }

    // HTML_ESCAPE / FILE_IO type-only gate (same as non-Call path): digits
    // never contain HTML metacharacters or path-traversal metacharacters
    // regardless of magnitude, so an integer payload is safe for these
    // sink classes without requiring a bounded interval.  Closes the
    // RUSTSEC-2023-0069 patched FP for cross-function summary-resolved
    // path sinks like `open_for_user(uid)`.
    if sink_caps.intersects(Cap::HTML_ESCAPE | Cap::FILE_IO) {
        if let Some(tf) = type_facts {
            let leaves = trace_tainted_leaf_values(inst, state, ssa, cfg, lang);
            if !leaves.is_empty() && leaves.iter().all(|v| tf.is_int(*v)) {
                return true;
            }
        }
    }

    // Dual gate for Call sinks: SQL_QUERY / SHELL_ESCAPE keep the bounded-
    // interval requirement (see is_abstract_safe_for_sink for the
    // rationale).
    if sink_caps.intersects(Cap::SQL_QUERY | Cap::SHELL_ESCAPE) {
        if let Some(tf) = type_facts {
            let leaves = trace_tainted_leaf_values(inst, state, ssa, cfg, lang);
            if !leaves.is_empty()
                && leaves
                    .iter()
                    .all(|v| tf.is_int(*v) && abs.get(*v).interval.is_proven_bounded())
            {
                return true;
            }
        }
    }

    // PathFact gate (Call path): mirrors non-Call suppression so the gate
    // fires regardless of which sink-detection branch produces the event.
    sink_caps.intersects(Cap::FILE_IO) && is_path_safe_for_sink(inst, state, ssa, cfg, abs, lang)
}

fn is_static_map_shell_safe(
    values: &[SsaValue],
    static_map: Option<&crate::ssa::static_map::StaticMapResult>,
) -> bool {
    let Some(sm) = static_map else {
        return false;
    };
    if values.is_empty() {
        return false;
    }
    values.iter().all(|v| match sm.finite_string_values.get(v) {
        Some(set) if !set.is_empty() => set
            .iter()
            .all(|s| crate::abstract_interp::string_domain::is_shell_safe_literal(s)),
        _ => false,
    })
}

/// `DATA_EXFIL` destination-allowlist match.
///
/// Returns `true` when `prefix` (the proven static prefix of an outbound
/// destination URL, sourced from either the abstract string domain or an
/// inline literal seen by CFG) starts with one of the user-configured
/// trusted destinations.  Used by the abstract sink-suppression code to
/// drop the [`Cap::DATA_EXFIL`] bit on legitimate forwarding pipelines
/// (telemetry, internal APIs, analytics) without affecting other caps on
/// the same call.
///
/// Match semantics: a trusted destination entry is treated as a string
/// prefix.  An empty entry never matches (empty prefix would match
/// every URL, which is never a useful allowlist).  Entries should be
/// origin-pinned (e.g. `https://api.internal/`) so partial-host
/// collisions cannot occur.
fn is_string_prefix_trusted_destination(prefix: &str, trusted: &[String]) -> bool {
    if prefix.is_empty() {
        return false;
    }
    trusted
        .iter()
        .any(|t| !t.is_empty() && prefix.starts_with(t.as_str()))
}

/// Check whether the call site's destination argument (positional arg 0) is
/// a known trusted destination per
/// [`crate::utils::detector_options::DataExfilDetectorOptions::trusted_destinations`].
///
/// Returns `true` when the URL argument has a static prefix matching one
/// of the configured trusted entries.  Three sources are consulted in
/// order:
///
/// 1. The CFG node's syntactic literal (`info.call.arg_string_literals[0]`),
///    populated for any positional argument that is a syntactic string
///    literal at the call site.  Catches the common case
///    `fetch('https://api.internal/...', {...})` whose URL never enters
///    the abstract domain because it is not bound to an identifier.
/// 2. The inline template-literal prefix attached to the call node
///    directly (matches the SSRF prefix-lock fallback).
/// 3. The abstract string-domain prefix of arg 0's SSA value group.
///    Catches identifier-bound URLs like
///    `let url = \`https://api.internal/${id}\`; fetch(url, {...})`.
///
/// Returns `false` when no trusted destinations are configured.
pub(in crate::taint::ssa_transfer) fn is_call_data_exfil_destination_trusted(
    inst: &SsaInst,
    args: &[SmallVec<[SsaValue; 2]>],
    abs: &AbstractState,
    cfg: &Cfg,
) -> bool {
    let opts = crate::utils::detector_options::current();
    let trusted = &opts.data_exfil.trusted_destinations;
    if trusted.is_empty() {
        return false;
    }
    let node_info = &cfg[inst.cfg_node];
    if let Some(Some(lit)) = node_info.call.arg_string_literals.first() {
        if is_string_prefix_trusted_destination(lit, trusted) {
            return true;
        }
    }
    if let Some(prefix) = node_info.string_prefix.as_deref() {
        if is_string_prefix_trusted_destination(prefix, trusted) {
            return true;
        }
    }
    if let Some(first_arg) = args.first() {
        if !first_arg.is_empty()
            && first_arg.iter().all(|v| {
                abs.get(*v)
                    .string
                    .prefix
                    .as_deref()
                    .is_some_and(|p| is_string_prefix_trusted_destination(p, trusted))
            })
        {
            return true;
        }
    }
    false
}

/// Non-Call variant of [`is_call_data_exfil_destination_trusted`]: used by
/// [`is_abstract_safe_for_sink`] where the destination is read off the
/// instruction's own used SSA values rather than a positional Call arg
/// list.  Falls back to the node-attached `string_prefix` when no abstract
/// fact is available.
fn is_inst_data_exfil_destination_trusted(inst: &SsaInst, abs: &AbstractState, cfg: &Cfg) -> bool {
    let opts = crate::utils::detector_options::current();
    let trusted = &opts.data_exfil.trusted_destinations;
    if trusted.is_empty() {
        return false;
    }
    let node_info = &cfg[inst.cfg_node];
    if let Some(prefix) = node_info.string_prefix.as_deref() {
        if is_string_prefix_trusted_destination(prefix, trusted) {
            return true;
        }
    }
    let used = inst_use_values(inst);
    if used.is_empty() {
        return false;
    }
    used.iter().all(|v| {
        abs.get(*v)
            .string
            .prefix
            .as_deref()
            .is_some_and(|p| is_string_prefix_trusted_destination(p, trusted))
    })
}

/// True when this call node is a network-fetch primitive: it carries BOTH a
/// `Source` label and a `Sink(SSRF)` label (PHP `file_get_contents` /
/// `curl_exec`, Python `requests.get`, JS `axios.get`, …).  Such a call is a
/// source only because it reaches out over the network, so what it returns is
/// exactly as trustworthy as the URL it was handed.
///
/// A response-body label (`Cap::REMOTE_CONTENT`) does not count: a fixed
/// URL on another host still serves content written outside the program.
/// The CFG builder already dropped that label from requests that stay on the
/// page's own origin (`cfg::js_remote_content`).
pub(in crate::taint::ssa_transfer) fn is_network_fetch_source(info: &crate::cfg::NodeInfo) -> bool {
    info.taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Source(c) if *c != Cap::REMOTE_CONTENT))
        && info
            .taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SSRF)))
}

/// A fetched response body (`Cap::REMOTE_CONTENT`) is reported only where
/// the page renders it as markup: `innerHTML` / `outerHTML` writes,
/// `insertAdjacentHTML`, `document.write`, React `dangerouslySetInnerHTML`,
/// an iframe `srcdoc` and `createContextualFragment`.  A server handler that
/// forwards a body it fetched (`res.send(upstream.data)`) relays the
/// upstream's own output, and `DOMParser.parseFromString` builds an inert
/// document.  `text` is a sink node's callee, assignment target or source
/// line.
pub(in crate::taint::ssa_transfer) fn is_page_markup_sink_text(text: &str) -> bool {
    const MARKUP_SINKS: &[&str] = &[
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "dangerouslySetInnerHTML",
        "srcdoc",
        "createContextualFragment",
    ];
    if MARKUP_SINKS.iter().any(|s| text.contains(s)) {
        return true;
    }
    // `document.write(html)`, `iframe.contentDocument?.write(html)`.
    text.match_indices(".write").any(|(at, _)| {
        text[..at]
            .trim_end_matches('?')
            .to_ascii_lowercase()
            .ends_with("document")
    })
}

/// [`is_page_markup_sink_text`] over the texts a sink node carries.
pub(in crate::taint::ssa_transfer) fn is_page_markup_sink(info: &crate::cfg::NodeInfo) -> bool {
    [
        info.call.callee.as_deref(),
        info.call.outer_callee.as_deref(),
        info.taint.defines.as_deref(),
    ]
    .into_iter()
    .flatten()
    .any(is_page_markup_sink_text)
}

/// Drop the fetched-response-body origins of sink values outside page
/// markup.  A value that keeps another origin (`fetch(location.origin +
/// path)` carries the page URL too) is still reported from that origin; a
/// value whose only origins were response bodies is dropped.
pub(in crate::taint::ssa_transfer) fn strip_remote_content_origins(
    tainted: &mut Vec<(crate::ssa::ir::SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
) {
    let is_remote = |o: &TaintOrigin| o.source_kind == crate::labels::SourceKind::RemoteContent;
    tainted.retain_mut(|(_, _, origins)| {
        if !origins.iter().any(is_remote) {
            return true;
        }
        origins.retain(|o| !is_remote(o));
        !origins.is_empty()
    });
}

/// The call's URL argument is a literal reference that keeps the page's
/// origin (`api.get('/pages/' + id)`), so the response is the program's own
/// data.  The type-qualified response sources (`HttpClient.get` on an
/// `axios.create()` instance) are resolved here rather than in the CFG, so
/// this mirrors the CFG decision in `cfg::js_remote_content` for them.
pub(in crate::taint::ssa_transfer) fn node_requests_own_origin(
    info: &crate::cfg::NodeInfo,
) -> bool {
    use crate::abstract_interp::string_domain::{
        exact_is_host_preserving_reference, prefix_is_host_preserving_reference,
    };
    match info
        .call
        .arg_string_literals
        .first()
        .and_then(|v| v.as_deref())
    {
        Some(url) => exact_is_host_preserving_reference(url),
        None => info
            .string_prefix
            .as_deref()
            .is_some_and(prefix_is_host_preserving_reference),
    }
}

/// Node-only half of the network-fetch source suppression applied in the
/// `SsaOp::Call` transfer: a network-fetch primitive invoked with a hardcoded
/// URL whose prefix passes [`is_string_safe_for_ssrf`] (a fully-formed
/// `scheme://host/path`) has its endpoint bound at compile time, so the
/// response body is developer-chosen, not attacker-chosen, and the `Source`
/// label does not apply.
///
/// Lives here, on the node rather than on the dataflow state, so the
/// structural `cfg-unguarded-sink` pass in `cfg_analysis::guards` can consult
/// the same predicate.  Both engines must agree on which nodes introduce
/// untrusted data: when only the taint engine honours the suppression, the
/// structural rule keeps treating the fetch result as a source and fires on
/// whatever consumes it, re-creating the finding the suppression removed.
pub(crate) fn node_is_hardcoded_network_fetch_source(info: &crate::cfg::NodeInfo) -> bool {
    if !is_network_fetch_source(info) {
        return false;
    }
    let safe_prefix = |p: &str| {
        is_string_safe_for_ssrf(
            &crate::abstract_interp::StringFact::from_prefix(p),
            info.call.callee.as_deref(),
        )
    };
    info.string_prefix.as_deref().is_some_and(safe_prefix)
        || info
            .call
            .arg_string_literals
            .first()
            .and_then(|v| v.as_deref())
            .is_some_and(safe_prefix)
}

/// URL-sink safety (SSRF and open redirect): the known prefix pins the
/// origin, either `scheme://host/` or a same-origin `/path` that cannot be
/// widened into `//host` (see
/// [`crate::abstract_interp::string_domain::prefix_locks_origin_for`], which
/// also takes the sink `callee`: a callee that reads local paths, such as PHP
/// `file_get_contents`, is not pinned by a `/path` prefix).
pub(in crate::taint::ssa_transfer) fn is_string_safe_for_ssrf(
    sf: &crate::abstract_interp::StringFact,
    callee: Option<&str>,
) -> bool {
    crate::abstract_interp::string_domain::fact_locks_origin_for(callee, sf)
}

/// Whether the abstract string facts of `ssa` prove that every value that
/// reaches the URL sink at `sink` from an untrusted source cannot leave the
/// current origin or a fixed host ([`is_string_safe_for_ssrf`]).  The
/// structural unguarded-sink pass asks it so that it keeps in step with the
/// taint engine, which suppresses such a sink from the same facts.
/// `introduces_untrusted_data` says which CFG nodes are sources.  `false`
/// when no value reaching the sink comes from one.
///
/// The facts are rebuilt here on demand for just the values the sink depends
/// on: each value's operands first, then its own transfer, a phi as the join
/// of its operands.  A value reached again while it is being evaluated (a
/// loop-carried phi) is left unknown.
pub(crate) fn url_sink_origin_locked_by_facts(
    ssa: &SsaBody,
    cfg: &Cfg,
    lang: Lang,
    sink: NodeIndex,
    introduces_untrusted_data: impl Fn(&NodeInfo) -> bool,
) -> bool {
    use crate::abstract_interp::AbstractValue;
    type Defs<'a> = rustc_hash::FxHashMap<SsaValue, &'a SsaInst>;
    let mut defs: Defs = rustc_hash::FxHashMap::default();
    let mut sink_call: Option<&SsaInst> = None;
    for block in &ssa.blocks {
        for inst in block.phis.iter().chain(&block.body) {
            defs.insert(inst.value, inst);
            if inst.cfg_node == sink && matches!(inst.op, SsaOp::Call { .. }) {
                sink_call = Some(inst);
            }
        }
    }
    let Some(sink_call) = sink_call else {
        return false;
    };

    fn eval(
        v: SsaValue,
        defs: &Defs,
        cfg: &Cfg,
        lang: Lang,
        abs: &mut AbstractState,
        seen: &mut rustc_hash::FxHashSet<SsaValue>,
        depth: usize,
    ) {
        if depth > 64 || !seen.insert(v) {
            return;
        }
        let Some(inst) = defs.get(&v) else {
            return;
        };
        for u in inst_use_values(inst) {
            eval(u, defs, cfg, lang, abs, seen, depth + 1);
        }
        match &inst.op {
            SsaOp::Phi(operands) => {
                let mut joined = AbstractValue::bottom();
                for (_, operand) in operands {
                    joined = joined.join(&abs.get(*operand));
                }
                abs.set(inst.value, joined);
            }
            _ => transfer_abstract(inst, cfg, abs, Some(lang)),
        }
    }

    // Whether `v` is computed from a value an untrusted source defines.  A
    // formal parameter is not one: the taint engine seeds none of them.
    fn from_source(
        v: SsaValue,
        defs: &Defs,
        cfg: &Cfg,
        is_source: &dyn Fn(&NodeInfo) -> bool,
        seen: &mut rustc_hash::FxHashSet<SsaValue>,
        depth: usize,
    ) -> bool {
        if depth > 64 || !seen.insert(v) {
            return false;
        }
        let Some(inst) = defs.get(&v) else {
            return false;
        };
        let formal = matches!(inst.op, SsaOp::Param { .. } | SsaOp::SelfParam);
        (!formal && is_source(&cfg[inst.cfg_node]))
            || inst_use_values(inst)
                .into_iter()
                .any(|u| from_source(u, defs, cfg, is_source, seen, depth + 1))
    }

    let callee = cfg[sink].call.callee.as_deref();
    let mut abs = AbstractState::empty();
    let mut eval_seen = rustc_hash::FxHashSet::default();
    let mut any_source = false;
    for v in inst_use_values(sink_call) {
        let mut seen = rustc_hash::FxHashSet::default();
        if !from_source(v, &defs, cfg, &introduces_untrusted_data, &mut seen, 0) {
            continue;
        }
        any_source = true;
        eval(v, &defs, cfg, lang, &mut abs, &mut eval_seen, 0);
        if !is_string_safe_for_ssrf(&abs.get(v).string, callee) {
            return false;
        }
    }
    any_source
}
