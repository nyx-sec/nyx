use crate::cfg::*;

/// Keep format strings and JavaScript property keys on their own argument in
/// the early body summary. Other arguments can carry an unrelated value.
pub(super) fn reads_sink_operand(info: &NodeInfo, lang: &str, caps: Cap, name: &str) -> bool {
    let format = matches!(lang, "c" | "cpp") && caps == Cap::FMT_STRING;
    let property_key = !cfg!(feature = "dynamic")
        && matches!(lang, "javascript" | "typescript" | "tsx")
        && caps == Cap::PROTOTYPE_POLLUTION
        && matches!(
            info.call.callee.as_deref(),
            Some("__index_set__" | "__selected_property_write__")
        );
    if (format || property_key)
        && let Some(positions) = info.call.sink_payload_args.as_deref()
        && !positions.is_empty()
        && info
            .call
            .gate_filters
            .iter()
            .all(|gate| gate.label_caps == caps && gate.payload_args == positions)
    {
        return positions
            .iter()
            .filter_map(|&p| info.call.arg_uses.get(p))
            .flatten()
            .any(|n| n == name);
    }
    true
}

/// Build a `CalleeSite` carrying the richer per-call-site metadata for a
/// CFG node.
///
/// * `arity`, positional argument count.  `None` when `extract_arg_uses`
///   bailed out on splats/keyword-args (length 0 does not distinguish
///   zero-arg calls from unknown; we treat 0 as a concrete zero).  The
///   receiver is a separate channel via `CallMeta.receiver` and is not
///   represented in `arg_uses`, so `arity == arg_uses.len()` for calls.
/// * `receiver`, forwarded verbatim from `CallMeta.receiver` (already
///   normalized to the root identifier).
/// * `qualifier`, the segment(s) before the leaf identifier of the callee.
///   For **Rust** specifically, this is the *full* `::`-joined prefix (e.g.
///   `"crate::auth::token"` for `crate::auth::token::validate`) so that
///   cross-file `use`-map resolution in `callgraph.rs` has everything it
///   needs to walk an import chain.  For every other language the qualifier
///   remains the single segment immediately before the leaf (back-compat
///   with the legacy heuristic).  For method calls the qualifier is
///   redundant with `receiver` and is left `None`.
pub(in crate::cfg) fn build_callee_site(
    callee: &str,
    info: &NodeInfo,
    lang: &str,
    code: &[u8],
) -> crate::summary::CalleeSite {
    use crate::summary::CalleeSite;

    let receiver = info.call.receiver.clone();

    let arity = if info.kind == StmtKind::Call || receiver.is_some() {
        Some(info.call.arg_uses.len())
    } else {
        None
    };

    let qualifier = if receiver.is_some() {
        None
    } else if let Some(pos) = callee.rfind("::") {
        let prefix = &callee[..pos];
        if lang == "rust" {
            // Rust: preserve the full module path prefix so use-map
            // resolution can follow `use ...` chains without re-parsing.
            Some(prefix.to_string()).filter(|s| !s.is_empty())
        } else {
            Some(prefix.rsplit("::").next().unwrap_or(prefix).to_string()).filter(|s| !s.is_empty())
        }
    } else if let Some(pos) = callee.rfind('.') {
        let prefix = &callee[..pos];
        Some(prefix.rsplit('.').next().unwrap_or(prefix).to_string()).filter(|s| !s.is_empty())
    } else {
        None
    };

    let span = callee_span_line_col(code, info.ast.span.0);

    CalleeSite {
        name: callee.to_string(),
        arity,
        receiver,
        qualifier,
        ordinal: info.call.call_ordinal,
        span,
    }
}

/// Convert a byte offset into a 1-based `(line, col)` pair against `code`.
///
/// Returns `None` only when `code` is empty (no source to resolve against);
/// out-of-range offsets are clamped to `code.len()` so a synthetic node
/// whose span overshoots the file still produces the last-line coordinate
/// rather than `None`.
fn callee_span_line_col(code: &[u8], offset: usize) -> Option<(u32, u32)> {
    if code.is_empty() {
        return None;
    }
    let clamped = offset.min(code.len());
    let prefix = &code[..clamped];
    let line = prefix.iter().filter(|&&b| b == b'\n').count() as u32 + 1;
    let col_bytes = match prefix.iter().rposition(|&b| b == b'\n') {
        Some(idx) => clamped - idx - 1,
        None => clamped,
    } as u32
        + 1;
    Some((line, col_bytes))
}

/// Convert the graph‑local `FuncSummaries` into serialisable [`FuncSummary`]
/// values suitable for cross‑file persistence.
pub(crate) fn export_summaries(
    summaries: &FuncSummaries,
    file_path: &str,
    lang: &str,
) -> Vec<FuncSummary> {
    #[cfg(feature = "dynamic")]
    {
        summaries
            .iter()
            .map(|(key, local)| FuncSummary {
                name: key.name.clone(),
                file_path: file_path.to_owned(),
                lang: lang.to_owned(),
                param_count: local.param_count,
                variadic_min_arity: key.variadic_min_arity,
                param_names: local.param_names.clone(),
                source_caps: local.source_caps.bits(),
                sanitizer_caps: local.sanitizer_caps.bits(),
                sink_caps: local.sink_caps.bits(),
                propagating_params: local.propagating_params.clone(),
                propagates_taint: false,
                tainted_sink_params: local.tainted_sink_params.clone(),
                // Primary sink-location attribution: the legacy
                // `export_summaries` runs without tree/bytes access, so
                // cannot resolve sink node spans to line/col/snippet.
                // `ParsedFile::export_summaries_with_root` is responsible
                // for populating this field when it has tree access.
                param_to_sink: Vec::new(),
                callees: local.callees.clone(),
                container: local.container.clone(),
                disambig: local.disambig,
                kind: local.kind,
                // Rust use-map metadata is attached later in
                // `ParsedFile::export_summaries_with_root`, which has access to
                // the file's tree and scan root. Leaving these `None` here keeps
                // `export_summaries` a pure graph→summary transform.
                module_path: None,
                rust_use_map: None,
                rust_wildcards: None,
                // Hierarchy edges live on `FileCfg`, not on the
                // graph-local `FuncSummaries`.  `ParsedFile::export_summaries_with_root`
                // attaches them after this transform returns.
                hierarchy_edges: Vec::new(),
                // Phase-10 entry-point classification is attached after
                // this transform returns by
                // `ParsedFile::export_summaries_with_root` (which has
                // access to `FileCfg::entry_kinds`).
                entry_kind: None,
                // Attached by `ParsedFile::export_summaries_with_root`, which
                // has the bodies.
                param_lifetimes: None,
            })
            .collect()
    }

    #[cfg(not(feature = "dynamic"))]
    {
        summaries
            .iter()
            .map(|(key, local)| FuncSummary {
                name: key.name.clone(),
                file_path: file_path.to_owned(),
                lang: lang.to_owned(),
                param_count: local.param_count,
                variadic_min_arity: key.variadic_min_arity,
                python_predicate_signature: local.python_predicate_signature.clone(),
                param_names: local.param_names.clone(),
                source_caps: local.source_caps.bits(),
                sanitizer_caps: local.sanitizer_caps.bits(),
                sink_caps: local.sink_caps.bits(),
                propagating_params: local.propagating_params.clone(),
                propagates_taint: false,
                tainted_sink_params: local.tainted_sink_params.clone(),
                // Primary sink-location attribution: the legacy
                // `export_summaries` runs without tree/bytes access, so
                // cannot resolve sink node spans to line/col/snippet.
                // `ParsedFile::export_summaries_with_root` is responsible
                // for populating this field when it has tree access.
                param_to_sink: Vec::new(),
                callees: local.callees.clone(),
                container: local.container.clone(),
                disambig: local.disambig,
                kind: local.kind,
                // Rust use-map metadata is attached later in
                // `ParsedFile::export_summaries_with_root`, which has access to
                // the file's tree and scan root. Leaving these `None` here keeps
                // `export_summaries` a pure graph→summary transform.
                module_path: None,
                rust_use_map: None,
                rust_wildcards: None,
                // Hierarchy edges live on `FileCfg`, not on the
                // graph-local `FuncSummaries`.  `ParsedFile::export_summaries_with_root`
                // attaches them after this transform returns.
                hierarchy_edges: Vec::new(),
                // Phase-10 entry-point classification is attached after
                // this transform returns by
                // `ParsedFile::export_summaries_with_root` (which has
                // access to `FileCfg::entry_kinds`).
                entry_kind: None,
                // Attached by `ParsedFile::export_summaries_with_root`, which
                // has the tree.
                input_call_leaves: Vec::new(),
                reads_input: false,
                // Attached by `ParsedFile::export_summaries_with_root`, which
                // has the bodies.
                param_lifetimes: None,
            })
            .collect()
    }
}
