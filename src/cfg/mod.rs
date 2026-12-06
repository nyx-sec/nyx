//! Intra-procedural control-flow graph construction.
//!
//! Walks tree-sitter ASTs for all ten supported languages and builds a
//! [`Cfg`] (a petgraph `DiGraph<NodeInfo, EdgeKind>`) per function.
//! [`NodeInfo`] carries the statement kind, label classification, callee
//! name, taint and gate metadata. [`EdgeKind`] distinguishes normal flow,
//! true/false branches, and exception edges.
//!
//! `build_cfg` is the main entry point: given a parsed tree and language,
//! it produces a [`FileCfg`] (one [`Cfg`] per function in the file) along
//! with a [`FuncSummaries`] map for pass-1 summary extraction.
//! `export_summaries` converts in-graph [`LocalFuncSummary`] values to
//! the serializable [`crate::summary::FuncSummary`] form.

#![allow(clippy::let_and_return, clippy::unnecessary_map_or)]

use fast_kind::{FastKind, lookup_node};
use petgraph::algo::dominators::{Dominators, simple_fast};
use petgraph::prelude::*;
use tracing::{debug, warn};
use tree_sitter::{Node, Tree};

use crate::labels::{
    Cap, DataLabel, Kind, LangAnalysisRules, classify, classify_all, classify_gated_sink, lookup,
};
use crate::summary::FuncSummary;
use crate::symbol::{FuncKey, Lang};
use crate::utils::snippet::truncate_at_char_boundary;
use smallvec::SmallVec;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};

#[cfg(not(feature = "dynamic"))]
pub mod accessors;

mod blocks;
#[cfg(not(feature = "dynamic"))]
mod c_labels;

mod c_identifier_macros;
mod cpp_variadic_defaults;
pub use cpp_variadic_defaults::CppVariadicDefaults;

mod conditions;
mod decorators;
mod dto;
mod env_reads;

mod fast_kind;
mod go_append_log;
mod go_cookie;
pub(crate) mod go_decode_target;
pub(crate) mod go_http;
mod go_mongo;
mod go_redirect_origin;
mod go_text_template;
pub use go_mongo::MongoPackages;
#[cfg(not(feature = "dynamic"))]
mod go_peer_values;

mod helpers;
mod hierarchy;
mod imports;
pub(crate) mod java_cookie;
#[cfg(not(feature = "dynamic"))]
mod java_escaper;
mod java_literal_lists;
mod java_response;
mod java_switch;
pub(crate) use java_switch::java_source_matches_raw_lexing;
mod java_xpath;

#[cfg(not(feature = "dynamic"))]
mod js_command_output;
mod js_destination_sinks;
mod js_export_uses;
mod js_host_guard;
mod js_html_sanitizers;
mod js_http_context;
mod js_http_route_proof;
pub(crate) use js_http_route_proof::h3::SOURCE as H3_QUERY_SOURCE;
mod js_object_projection;
mod js_package_calls;
#[cfg(not(feature = "dynamic"))]
mod js_react_state;
mod js_returned_records;
mod js_template_compilers;
#[doc(hidden)]
pub use js_http_context::JsHttpContracts;
pub(crate) use js_http_context::{
    JsHttpRequestScope, collect_contracts as collect_js_http_contracts,
};

mod keyword_args;
#[cfg(not(feature = "dynamic"))]
mod libarchive;

mod literals;
mod module_consts;
mod nested_calls;
mod params;
pub(crate) mod python_bindings;
mod python_configparser;
#[cfg(not(feature = "dynamic"))]
mod python_flask_fields;
#[cfg(not(feature = "dynamic"))]
pub(crate) use python_flask_fields::FlaskRegistrationScope;
#[cfg(not(feature = "dynamic"))]
pub use python_flask_fields::FlaskRegistrations;
pub(crate) mod python_flask_html;
mod python_html_tokens;
mod python_literal_collections;
#[cfg(not(feature = "dynamic"))]
pub mod python_predicate;
mod python_request;
mod python_returned_closure;
pub(crate) use python_literal_collections::is_constant_read as python_constant_collection_read;
mod python_match;
mod python_pathlib;
mod python_redirect;
pub(crate) mod python_shapes;
mod rust_collections;
#[cfg(not(feature = "dynamic"))]
pub(crate) mod rust_credential;
mod rust_fixed_map_slots;
pub(crate) mod rust_format_dirs;
mod rust_fs;
mod rust_meta_refresh;
mod rust_receivers;
mod rust_redirect_origin;
mod rust_request;
pub(crate) mod rust_returned_text;
mod rust_shell_words;
pub(crate) mod rust_spawn;
mod rust_std_names;
mod rust_string_mutation;
pub mod safe_fields;
#[cfg(not(feature = "dynamic"))]
pub(crate) mod ts_repository;
use blocks::{build_begin_rescue, build_switch, build_try, in_duplicate_finally_copy};
use conditions::{
    build_condition_chain, build_ternary_diamond, classify_ternary_lhs,
    detect_rust_let_match_guard, emit_rust_match_guard_if, extract_null_check,
    find_ternary_rhs_wrapper, is_boolean_operator, ternary_parts, unwrap_parens,
};
#[cfg(not(feature = "dynamic"))]
use conditions::{extract_ptr_equality, unwrap_condition};
use helpers::{
    call_fn_callee_text, call_ident_at_or_under, call_node_ident_with_span,
    collect_nested_function_nodes, collect_rhs_object_literal, derive_anon_fn_name_from_context,
    find_classifiable_inner_call, find_inner_sink_call, find_inner_source_or_sink_call,
    first_call_ident_with_span, first_callback_sink_call, first_member_label, first_member_text,
    is_raii_factory, is_subscript_kind, nested_member_sink_calls, php_direct_operand_sources,
    php_output_construct, php_output_value_uses, root_member_receiver,
    scope_sets_html_content_type, subscript_components, subscript_lhs_node,
};
pub use nested_calls::{CallSlot, GoCookieValue, NestedCall, NestedCallTree, NestedUse};

use decorators::{extract_auth_decorators, extract_route_path_captures};
#[cfg(not(feature = "dynamic"))]
pub(crate) use helpers::collect_tested_idents;
pub(crate) use helpers::{
    HeaderExpr, RmwAssign, ValidSourceGuard, collect_idents, collect_idents_with_paths,
    control_header_expr, find_condition_subtree, has_call_descendant, has_function_descendant,
    member_expr_text, member_expr_text_full, node_str, rmw_assignment, rmw_statement,
    rmw_target_reads, root_receiver_text, slice_str, subtree_has_call, text_of,
};

use imports::{
    collect_python_noreturn_imports, extract_import_bindings, extract_local_import_view,
    extract_promisify_aliases, extract_python_import_paths, rust_bare_join_crate_prefix,
};
pub(crate) use imports::{
    enter_go_function, go_import_at, go_import_binding, go_imports, go_package_names,
    with_go_imports,
};
#[cfg(not(feature = "dynamic"))]
use literals::extract_php_arg_const_names;
use literals::go_leading_arg_is_context;
#[cfg(test)]
use literals::has_sql_placeholders;
use literals::literal_scalar_collection_rhs;
pub(crate) use literals::{
    CStringLiteral, c_char_literal, c_define_string_literal, c_string_literal,
    is_c_unevaluated_operand,
};
use literals::{
    ParamQueryShape, call_ident_of, def_use, destination_field_reading_source,
    detect_go_replace_call_sanitizer, detect_rust_charset_filter_sanitizer,
    detect_rust_replace_chain_sanitizer, extract_arg_bare_name_mask, extract_arg_callees,
    extract_arg_raw_string_mask, extract_arg_string_literals, extract_arg_string_prefixes,
    extract_arg_uses, extract_const_keyword_arg, extract_destination_field_pairs,
    extract_destination_kwarg_pairs, extract_kwargs, extract_literal_rhs,
    extract_shell_array_payload_idents, find_call_node, find_call_node_deep,
    find_chained_gated_sink_call, find_chained_inner_call, find_orm_query_chain_call,
    has_keyword_arg, has_only_literal_args, is_object_create_null_call, is_rust_format_style_macro,
    java_chain_arg0_kind_for_method, js_arg_is_prototype_object, js_arg_is_string_valued,
    js_arg_is_structured_condition, js_chain_arg0_kind_for_method, js_chain_outer_method_for_inner,
    js_orm_query_arg0_is_uid_ref, js_positional_arity, js_shell_option_argv_positions,
    js_sql_template_raw_splices, parameterized_query_shape, python_positional_arity,
    returns_literal_choice, ruby_statement_ar_queries_safe, walk_chain_inner_call_args,
};

use params::{compute_container_and_kind, inject_framework_param_sources, is_terminator_call};

mod context;
mod expressions;
mod file;
mod language;
pub(crate) use language::c_printf::{c_library_callee, c_library_identifier};
pub(crate) use language::nest::DecoratorMetadataScope;
mod lower;
mod model;
mod summaries;
#[cfg(test)]
use context::lookup_local_receiver_type;
use context::populate_local_receiver_types;
pub(crate) use context::{
    DTO_CLASSES, LOCAL_RECEIVER_TYPES, PYTHON_NORETURN_IMPORTS, TYPE_ALIAS_LC,
};
pub(crate) use context::{anon_fn_name, is_anon_fn_name, local_receiver_type_prefix};
pub(crate) use expressions::assignments::is_numeric_length_property;
use expressions::conditions::parse_int_literal;
#[cfg(not(feature = "dynamic"))]
use expressions::conditions::tested_condition_vars;
use expressions::conditions::{build_cond_arith, detect_eq_with_const, detect_negation};
pub(crate) use expressions::go_collections::go_base_def_count;
use expressions::go_collections::go_const_index_reads;
use expressions::strings::arg_prefix_of_expression;
#[cfg(test)]
pub(crate) use file::build_cfg;
pub(crate) use file::{RustProjectScope, build_cfg_with_project_scope};
#[cfg(test)]
use language::java_types::is_java_borrowed_connection_owner;
use language::java_types::{
    java_call_receiver_decl_type, java_getconnection_receiver_is_borrowed, java_is_exists_call,
    java_local_initialization, java_stream_source_is_local, java_subtree_assigns,
    java_type_refers_to, resolve_java_field_declared_type, resolve_java_var_declared_type,
};
pub(crate) use language::java_types::{
    java_call_uses_lang_math, java_call_uses_static_type, java_declared_type_refers_to,
    java_receiver_declared_type, java_same_file_member_type_may_shadow, java_type_leaf,
};
#[cfg(not(feature = "dynamic"))]
use language::java_types::{java_decl_defines_var, java_local_initializer};
use language::jsx::try_lower_jsx_dangerous_html;
#[cfg(not(feature = "dynamic"))]
use language::php_filters::php_filter_call_labels;
use lower::calls::pre_emit_arg_source_nodes;
#[cfg(not(feature = "dynamic"))]
use lower::dispatch::build_sub;
use lower::emit::{connect_all, emit_call_node, make_empty_node_info};
use lower::node::push_node;
use lower::sink_labels::apply_gated_label_rules;
#[cfg(test)]
use lower::sink_labels::{call_arg_nesting_for_test, call_arg_nesting_reference};
use lower::stores::collect_js_declared_names;
#[cfg(test)]
use lower::stores::go_body_takes_address_of_name;
#[cfg(feature = "dynamic")]
use lower::with_dynamic::build_sub;
pub(crate) use model::call::PythonReturnedClosure;
pub use model::call::{
    CallMeta, CalleeNesting, GoDecodeTarget, HoistedSink, PythonConfigAccess,
    PythonConfigInterpolation, PythonConfigKey, PythonImportedMethod, RustCollectionCall,
};
#[cfg(not(feature = "dynamic"))]
pub use model::condition::PtrEquality;
pub use model::condition::{BinOp, CondArith, CondCall, CondVal, NullCheck};
use model::condition::{MAX_COND_VARS, MAX_CONDITION_TEXT_LEN};
pub use model::file::{
    BodyCfg, BodyId, BodyKind, BodyMeta, Cfg, FileCfg, FuncSummaries, ImportBinding,
    ImportBindings, LocalFuncSummary, PromisifyAlias, PromisifyAliases,
};
pub use model::node::{
    AggregateSlot, AstMeta, CharsetBinding, EdgeKind, LiteralArmValue, MapStore,
    MatchGuardBindings, MembershipLookup, NodeInfo, PassedPointer, PointerReads, PythonLdapSearch,
    PythonValue, RhsShape, StmtKind,
};
pub(crate) use model::node::{CrossBodyOperand, JsRecordInput, JsRecordRead};
pub use model::taint::{GateFilter, RhsArraySlot, RhsObjectLiteral, RhsObjectSlot, TaintMeta};
pub(crate) use summaries::export_summaries;

/// Test-only re-export of `extract_param_meta` so the external
/// `tests/typed_extractors_audit.rs` harness can drive the per-param
/// classifier directly without spinning up the full scan pipeline.
/// Projects away the destructured-siblings third tuple slot so the
/// existing tuple-shape assertions in the audit harness keep working;
/// the sibling info is plumbed separately through `BodyMeta`.
pub fn extract_param_meta_for_test<'a>(
    func_node: tree_sitter::Node<'a>,
    lang: &str,
    code: &'a [u8],
) -> Vec<(String, Option<crate::ssa::type_facts::TypeKind>)> {
    params::function_signature(func_node, lang, code)
        .0
        .into_iter()
        .map(|(name, ty, _siblings)| (name, ty))
        .collect()
}

/// Test-only re-export that returns the full per-slot tuple including
/// destructured sibling names.  Used by the destructured-arg-probe
/// regression tests in `src/taint/tests.rs` and the params unit tests
/// under `src/cfg/cfg_tests/`.
pub fn extract_param_meta_with_destructured_for_test<'a>(
    func_node: tree_sitter::Node<'a>,
    lang: &str,
    code: &'a [u8],
) -> Vec<(
    String,
    Option<crate::ssa::type_facts::TypeKind>,
    Vec<String>,
)> {
    params::function_signature(func_node, lang, code).0
}

/// Test-only helper to populate the per-file DTO class map without
/// running `build_cfg`.  Used by the DTO audit harness in
/// `tests/typed_extractors_audit.rs` to verify that
/// `classify_param_type_*` resolves a same-file DTO via the
/// thread-local map.
pub fn populate_dto_classes_for_test(root: tree_sitter::Node<'_>, lang: &str, code: &[u8]) {
    DTO_CLASSES.with(|cell| {
        *cell.borrow_mut() = dto::collect_dto_classes(root, lang, code);
    });
}

/// Test-only counterpart to [`populate_dto_classes_for_test`].  Always
/// call this at the end of a test that populated the map so per-thread
/// state never leaks into another test.
pub fn clear_dto_classes_for_test() {
    DTO_CLASSES.with(|cell| cell.borrow_mut().clear());
}

#[cfg(test)]
mod cfg_tests;
