//! Confirm the getter and the module that supplies the format macro before
//! attaching a source label to the formatted binding.
use super::parsed_file::ParsedFile;
use crate::cfg::FileCfg;
use crate::labels::{DataLabel, classify};
use crate::summary::GlobalSummaries;
use crate::utils::Config;
use std::borrow::Cow;
use std::path::Path;

pub(super) fn with_sources<'a>(
    parsed: &'a ParsedFile<'_>,
    cfg: &Config,
    globals: Option<&GlobalSummaries>,
    namespace: &str,
    root: Option<&Path>,
) -> Cow<'a, FileCfg> {
    let mut result = Cow::Borrowed(parsed.file_cfg.as_ref());
    let file = parsed.source.path;
    if parsed.source.lang_slug != "rust" || !parsed.source.bytes.windows(6).any(|s| s == b"format")
    {
        return result;
    }
    let (Some(globals), Some(root), Some(scopes), Some(includes)) = (
        globals,
        root,
        cfg.rust_crate_scopes.as_ref(),
        cfg.rust_include_paths.as_ref(),
    ) else {
        return result;
    };
    let complete = std::cell::LazyCell::new(|| {
        !includes.contains(file)
            && scopes.standard_format_scope(file)
            && !super::rust_format_scope::inherits_format(file, Some(root))
    });
    let mut confirmed_modules = std::collections::HashMap::new();
    for (body_id, body) in parsed.file_cfg.bodies.iter().enumerate() {
        for idx in body.graph.node_indices() {
            let Some(input) = body.graph[idx].format_input.as_deref() else {
                continue;
            };
            let Some(module) = input
                .accessor
                .receiver_type
                .strip_prefix("super::")
                .and_then(|s| s.split_once("::"))
                .filter(|(_, ty)| !ty.contains("::"))
                .map(|(m, _)| m)
            else {
                continue;
            };
            if !*complete
                || !crate::cfg::rust_format_dirs::accessor_forwards_string(
                    &input.accessor,
                    globals,
                    namespace,
                )
            {
                continue;
            }
            let Some(dir) = file.parent() else { continue };
            if !*confirmed_modules.entry(module).or_insert_with(|| {
                let sibling = dir.join(module).with_extension("rs");
                !includes.contains(&sibling)
                    && super::rust_format_scope::direct_library_siblings(file, &sibling, root)
            }) {
                continue;
            }
            let Some(source @ DataLabel::Source(_)) =
                classify("rust", &format!("Request.{}", input.accessor.method), None)
            else {
                continue;
            };
            let node = &mut result.to_mut().bodies[body_id].graph[idx];
            node.taint.labels.push(source);
            node.call.outer_callee = node.call.callee.replace(input.callee.clone());
            node.call.callee_span = Some(input.span);
        }
    }
    result
}
