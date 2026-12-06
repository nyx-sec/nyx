//! Tree-sitter parsing and two-pass analysis for all supported languages.
//!
//! The core type is `ParsedSource`, a thin wrapper around a parsed tree-sitter
//! tree that carries the source bytes and language. Parsing reuses a thread-local
//! [`tree_sitter::Parser`] so each worker thread keeps one live parser instance.
//!
//! ## Two-pass pipeline
//!
//! **Pass 1** (`extract_summaries_from_file`): builds the CFG, lowers to SSA,
//! and extracts a [`crate::summary::FuncSummary`] per function. Summaries
//! describe boundary behaviour: which arguments flow to sinks, which sources
//! the function reads, what taint it strips, and what it returns.
//!
//! **Pass 2** (`run_rules_on_file`): reanalyses each file with the merged
//! [`crate::summary::GlobalSummaries`] from pass 1. The taint engine runs a
//! forward dataflow worklist over SSA, resolving cross-file calls via summaries.
//!
//! Parse timeouts are tracked per-thread via [`take_last_parse_timeout_ms`]
//! so callers can surface the event as an informational diagnostic instead
//! of silently skipping the file.

#![allow(clippy::only_used_in_recursion, clippy::type_complexity)]

#[doc(hidden)]
pub mod benchmark;
mod cfg_findings;
mod diagnostics;
mod parsed_file;
mod paths;
pub(crate) mod preparation;
mod queries;
mod rust_crate_scope;
#[cfg(not(feature = "dynamic"))]
mod rust_format_input;
mod rust_format_scope;
pub use rust_crate_scope::RustCrateScopes;
#[cfg(not(feature = "dynamic"))]
pub(crate) use rust_format_scope::{file_module_overridden, unambiguous_response_module};
mod scan;
mod source;
mod summaries;
mod suppression;

pub use benchmark::{
    bench_node_text_walk, bench_run_ast_queries, perf_stage_breakdown, perf_stage_breakdown_fused,
};
pub(crate) use paths::is_test_file;
#[cfg(not(feature = "dynamic"))]
pub(crate) use scan::analyse_file_fused_for_recursive_batch;
pub use scan::{
    FusedResult, analyse_file_fused, extract_auth_model_for_debug, run_rules_on_bytes,
    run_rules_on_file,
};
pub(crate) use scan::{
    analyse_file_fused_unindexed_pass1, analyse_file_fused_with_preparation,
    run_pass2_rules_on_file,
};
#[cfg(feature = "serve")]
pub(crate) use source::SUPPORTED_LANGUAGE_EXTENSIONS;
pub use source::{extensions_for_lang, lang_slug_for_path, take_last_parse_timeout_ms};

#[cfg(not(feature = "dynamic"))]
pub(crate) fn python_registration_tree(
    bytes: &[u8],
    path: &std::path::Path,
    root: &std::path::Path,
) -> Option<tree_sitter::Tree> {
    let source = source::ParsedSource::try_new(bytes, path, Some(root)).ok()??;
    (source.lang_slug == "python").then_some(source.tree)
}

pub(crate) fn go_declaration_tree(
    bytes: &[u8],
    path: &std::path::Path,
    root: &std::path::Path,
) -> Option<tree_sitter::Tree> {
    let source = source::ParsedSource::try_new(bytes, path, Some(root)).ok()??;
    (source.lang_slug == "go").then_some(source.tree)
}
pub(crate) fn rust_include_tree(
    bytes: &[u8],
    path: &std::path::Path,
    root: &std::path::Path,
) -> Option<tree_sitter::Tree> {
    let source = source::ParsedSource::try_new(bytes, path, Some(root)).ok()??;
    (source.lang_slug == "rust").then_some(source.tree)
}
pub(crate) fn js_http_route_tree(
    bytes: &[u8],
    path: &std::path::Path,
    root: &std::path::Path,
) -> Option<tree_sitter::Tree> {
    let source = source::ParsedSource::try_new(bytes, path, Some(root)).ok()??;
    matches!(source.lang_slug, "javascript" | "typescript" | "tsx").then_some(source.tree)
}
pub(crate) use summaries::extract_summaries_with_cfg_node_count;
pub use summaries::{
    ExtractedFileSummaries, build_cfg_for_file, extract_all_summaries_from_bytes,
    extract_summaries_from_bytes, extract_summaries_from_bytes_with_root,
    extract_summaries_from_file,
};
