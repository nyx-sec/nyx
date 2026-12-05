//! Per-language source, sanitizer, and sink rule registries.
//!
//! The central type is [`DataLabel`], which pairs a [`Cap`] bitflag set with
//! a role (Source, Sanitizer, Sink). [`LabelRule`] maps AST text patterns to
//! labels. [`classify`] and [`classify_all`] look up a callee name against
//! the active language's rule table; [`classify_gated_sink`] handles
//! argument-role-aware sinks where one argument controls whether the call is
//! dangerous at all.
//!
//! Rules for each language live in per-language submodules (`rust`, `java`,
//! `go`, `python`, `php`, `ruby`, `javascript`, `typescript`, `c`, `cpp`).
//! The [`Cap`] bitflag type is shared with the taint engine.

mod c;
mod call_models;
mod catalog;
mod classifier;
mod cpp;
mod gates;
mod go;
mod java;
pub(crate) mod javascript;
mod matching;
mod php;
mod python;
mod receivers;
mod registry;
pub(crate) mod ruby;
mod runtime_rules;
mod rust;
mod sources;
mod types;
mod typescript;

#[cfg(test)]
mod tests;

pub(crate) use c::{format_builder_at, printf_format_arg, va_format_gate, va_format_position};
pub use call_models::{
    ArgPropagation, ParamConfig, PromiseCombinatorKind, arg_propagation, arg_propagation_size_args,
    is_any_promise_combinator, is_code_flag, is_command_runner_program,
    is_express_request_field_name, is_handler_response_param_name, is_js_ts_handler_param_name,
    is_option_runner_program, is_promise_callback_method, is_promise_combinator,
    is_wrapper_command, output_param_size_args, output_param_source_positions,
};
#[cfg(not(feature = "dynamic"))]
pub use call_models::{is_status_return_output_source, output_param_source_returns_status};
pub use catalog::{
    CAP_RULE_REGISTRY, CapRuleMeta, RuleInfo, canonical_lang, cap_rule_meta, cap_to_name,
    custom_rule_id, enumerate_builtin_rules, parse_cap, rule_id, rule_id_for_caps,
};
pub use classifier::{classify, classify_all};
pub use gates::{
    GateMatch, classify_all_ctx, classify_gated_matches, classify_gated_only, classify_gated_sink,
    classify_gated_sink_with_presence, type_qualified_sink_payload_args,
};
pub(crate) use go::with_local_declarations as with_go_local_declarations;
pub(crate) use go::{
    GO_TEMPLATE_APIS, GoTemplateApi, binding_is_literal_string as go_binding_is_literal_string,
    binding_is_own_executable as go_binding_is_own_executable,
    bound_expression as go_bound_expression, composite_of_literals as go_composite_of_literals,
    database_method as go_database_method, declaration_binding as go_declaration_binding,
    expr_is_literal_string as go_expr_is_literal_string, file_function as go_file_function,
    local_binding as go_local_binding, local_binding_with as go_local_binding_with,
    local_writes_visible as go_local_writes_visible, name_bound_locally as go_name_bound_locally,
    package_call as go_package_call, redeclared_parameter as go_redeclared_parameter,
    reused_local as go_reused_local, spawn_call_is_benign as go_spawn_call_is_benign,
    spawn_calls_all as go_spawn_calls_all, spawn_reexecs_self as go_spawn_reexecs_self,
    sql_text_argument as go_sql_text_argument,
};
pub(crate) use matching::{
    POLYMORPHIC_DECODE, is_polymorphic_decode_head, rust_decode_target_is_dyn, rust_target_is_dyn,
};
pub use matching::{bare_method_name, normalize_chained_call_for_classify};
pub(crate) use python::imported_elementpath_selector;
pub use receivers::go_request_receiver_prefix;
pub(crate) use receivers::{
    ReceiverAliasFrame, ReceiverAliasScope, clear_receiver_aliases, go_import_qualified,
    push_receiver_aliases, python_import_qualified, receiver_alias_prefix,
};
#[cfg(not(feature = "dynamic"))]
pub(crate) use registry::builtin_sink_method_names;
pub(crate) use registry::{CLASSIFIERS, is_excluded};
pub use registry::{lookup, param_config};
pub use runtime_rules::{
    LangAnalysisRules, build_lang_rules, framework_rules_for_lang_pub, lookup_receiver_validator,
};
pub(crate) use rust::request_text_source as rust_request_text_source;
pub use sources::{Sensitivity, SourceKind, infer_source_kind, severity_for_source_kind};
pub use sources::{env_var_holds_remote_input, unproven_source_caps};
pub use types::{
    ALL_ARGS_PAYLOAD, Cap, ClassificationContext, DataLabel, EnvSourceRules, GateActivation,
    GatedLabelMatch, GatedLabelRule, Kind, LabelGate, LabelRule, RuntimeLabelRule, SinkGate,
};

use matching::normalize_chained_call;
