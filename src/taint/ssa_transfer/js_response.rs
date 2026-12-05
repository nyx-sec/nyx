//! Confirm a fetch wrapper's URL parameter before narrowing the inputs that
//! can choose its network destination or taint its returned response.
use super::*;

/// Resolve the actual named export before applying a return proof. An
/// unrelated same-name function cannot discharge a remote response.
pub(super) fn matches_parameter(
    transfer: &SsaTaintTransfer,
    call: &crate::cfg::JsResponseCall,
) -> bool {
    let crate::cfg::JsResponseCall::Imported {
        module: spec,
        export,
        arg_mask,
    } = call
    else {
        return true;
    };
    use std::path::Path;
    let Some(global) = transfer.global_summaries else {
        return false;
    };
    let Some(parent) = Path::new(transfer.namespace).parent() else {
        return false;
    };
    let mut module = parent.to_path_buf();
    for part in Path::new(spec).components() {
        match part {
            std::path::Component::CurDir => {}
            std::path::Component::Normal(name) => module.push(name),
            std::path::Component::ParentDir if module.pop() => {}
            _ => return false,
        }
    }
    let Some(path) = module.to_str() else {
        return false;
    };
    let lang = match module.extension().and_then(|e| e.to_str()) {
        Some("js" | "mjs" | "cjs" | "jsx") => Lang::JavaScript,
        Some("ts" | "tsx" | "mts" | "cts") => Lang::TypeScript,
        _ => return false,
    };
    let [key] = global.ssa_keys_by_qualified(lang, path, export) else {
        return false;
    };
    key.container.is_empty()
        && global
            .get_ssa(key)
            .and_then(|s| s.returned_fetch_parameter)
            .is_some_and(|p| p < 32 && *arg_mask & (1u32 << p) != 0)
}

pub(super) fn only_query_tainted(
    info: &NodeInfo,
    inst: &SsaInst,
    ssa: &SsaBody,
    state: &SsaTaintState,
    transfer: &SsaTaintTransfer,
) -> bool {
    let Some(query) = &info.call.js_response_query else {
        return false;
    };
    if transfer.extra_labels.is_some_and(|rules| !rules.is_empty()) {
        return false;
    }
    let SsaOp::Call { args, .. } = &inst.op else {
        return false;
    };
    let Some(url) = args.first() else {
        return false;
    };
    if args
        .iter()
        .skip(1)
        .flatten()
        .any(|v| state.get(*v).is_some_and(|t| !t.caps.is_empty()))
    {
        return false;
    }
    // A lowered argument must still name every dynamic prefix operand. An
    // incomplete SSA argument list cannot establish an untainted authority.
    if !query.prefix.iter().all(|name| {
        url.iter()
            .any(|v| ssa.def_of(*v).var_name.as_ref() == Some(name))
    }) {
        return false;
    }
    let mut suffix = false;
    for &value in url {
        if flow::containers::lookup_pts(transfer, value).is_some_and(|pts| {
            state
                .heap
                .load_set(&pts, HeapSlot::Elements)
                .is_some_and(|taint| !taint.caps.is_empty())
        }) {
            return false;
        }
        let Some(taint) = state.get(value) else {
            continue;
        };
        if taint.caps.is_empty() {
            continue;
        }
        if !ssa
            .def_of(value)
            .var_name
            .as_ref()
            .is_some_and(|n| query.suffix.contains(n))
        {
            return false;
        }
        suffix = true;
    }
    suffix && matches_parameter(transfer, &query.fetch)
}
