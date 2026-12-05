//! Shared AST-extraction helpers for the auth-analysis framework adapters.
//!
//! Cross-framework primitives — analysis-unit collection, call-site and
//! `ValueRef` extraction, and tree-sitter node/string/span helpers — used by the
//! per-framework extractors in this directory (`express`, `axum`, `django`, …).

mod bindings;
mod calls;
mod client_role;
mod handlers;
mod identity;
mod nextauth;
mod ownership;
mod params;
mod rows;
mod ruby;
mod rust_flow;
mod sql;
mod syntax;
#[cfg(test)]
mod tests;
mod values;

use crate::auth_analysis::config::{AuthAnalysisRules, strip_quotes};
use crate::auth_analysis::extract::js_scope::JsFileFacts;
use crate::auth_analysis::extract::{go_scope, js_scope};
use crate::auth_analysis::model::{
    AnalysisUnit, AnalysisUnitKind, AuthCheck, AuthCheckKind, AuthorizationModel, CallSite,
    SensitiveOperation, UnitRuntime, ValueRef, ValueSourceKind,
};
use crate::auth_analysis::naming::{is_request_payload_segment, is_request_scope_path};
use bindings::{collect_const_string_binding, collect_non_sink_binding};
use calls::{append_shallow_value_ref, call_receiver_subjects, collect_call, collect_condition};
pub use calls::{
    auth_check_from_call_site, call_site_from_node, call_sites_from_value, guarantee_level,
};
pub use handlers::{
    ResolvedHandler, attach_route_handler, http_method_from_name, join_route_paths,
    middleware_names, note_router_use, push_route_registration, resolve_handler_node,
    router_binding_names,
};
use identity::{
    collect_authorization_scoped_alias, collect_self_actor_binding, collect_self_actor_id_binding,
    collect_session_identity_alias, collect_typed_extractor_self_actor,
};
#[cfg(test)]
use identity::{is_self_actor_type_text, is_self_scoped_session_base_text};
use nextauth::body_returns_nextauth_options;
use ownership::{
    collect_sql_authorized_binding, detect_go_actor_equality_guard, detect_ownership_equality_check,
};
#[cfg(test)]
pub(super) use ownership::{is_owner_field_subject, is_self_actor_subject};
#[cfg(test)]
use params::{body_text_references_trpc_marker, type_text_is_trpc_options};
use params::{
    collect_trpc_ctx_param, framework_injected_params, function_params,
    go_request_typed_param_refs, python_decorated_definition_is_background_task,
    python_int_bounded_typed_params, scan_trpc_aliases_visit,
};
pub use params::{function_name, function_params_route_handler, method_receiver_name};
use rows::{
    collect_for_row_binding, collect_member_alias_binding, collect_row_derived_binding,
    collect_row_derived_callback_param, collect_row_derived_loop_binding,
    collect_row_field_binding, collect_row_population, propagate_sql_authorized_through_field_read,
};
pub use ruby::{
    RubyVisibility, ruby_callback_target_names, ruby_method_is_callback_or_private,
    ruby_method_visibility,
};
use std::collections::{HashMap, HashSet};
use syntax::{WIDE_NODE, is_inline_function};
pub use syntax::{
    call_name, callee_name, decorated_definition_child, function_definition_node, is_function_like,
    is_handler_reference, member_target, method_call_receiver, named_children,
    object_property_value, span, string_literal_value, text, visit_named_nodes,
};
use tree_sitter::Node;
use values::dedup_value_refs;
#[cfg(test)]
use values::matches_session_context;
pub use values::{extract_value_refs, member_chain};

/// A/B escape hatch: `NYX_DISABLE_AUTH_WALK_GATE=1` forces the applicability
/// pre-checks in the auth-extraction pass OFF, so the language- / framework-
/// specific sub-analysis walks run unconditionally (their pre-gate behaviour).
/// The gates are provably output-neutral — each only skips a walk that could
/// not have produced any output on the file/language — so this toggle exists
/// purely to A/B the walk-elision cost on a single binary.  Cached once (the
/// gate is consulted on the per-unit hot path).
pub(crate) fn auth_walk_gate_enabled() -> bool {
    static DISABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    !*DISABLED.get_or_init(|| std::env::var("NYX_DISABLE_AUTH_WALK_GATE").is_ok())
}

pub fn collect_top_level_units(
    root: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    model: &mut AuthorizationModel,
) {
    let mut file_meta = FileMeta::scan(root, bytes);
    if rules.is_rust_lang() {
        file_meta.rust = rust_flow::FileFacts::scan(root, bytes);
    }
    let mut cursor = root.walk();
    for child in root.named_children(&mut cursor) {
        collect_top_level_from_node(child, bytes, rules, model, &file_meta);
    }
}

fn collect_top_level_from_node(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    model: &mut AuthorizationModel,
    file_meta: &FileMeta,
) {
    match node.kind() {
        "function_declaration"
        | "function_definition"
        | "method_declaration"
        | "function_item"
        | "method"
        | "singleton_method" => {
            model.units.push(build_function_unit_with_meta(
                node,
                AnalysisUnitKind::Function,
                function_name(node, bytes),
                bytes,
                rules,
                Some(file_meta),
            ));
        }
        "decorated_definition"
            if decorated_definition_child(node)
                .is_some_and(|definition| definition.kind() == "function_definition") =>
        {
            // Celery / Airflow / DRF background-task decorators
            // (`@instrumented_task`, `@shared_task`, `@app.task`,
            // `@celery.task`, `@beat.shared_task`, `@periodic_task`,
            // `@receiver`) mark a function as an internal scheduled
            // job, not a user-reachable handler.  Any id-shaped
            // parameter name (`uuid: str`, `release_id: int`,
            // `voucher_code_ids: list[int]`) refers to an
            // internally-generated identifier, by construction the
            // task is invoked from `task.delay(...)` in already-auth-
            // checked code, never from an HTTP request directly.
            //
            // Skipping the unit at extract time stops the ownership /
            // token-override / partial-batch-authorization rules from
            // examining its operations.  Real route handlers go
            // through the framework extractors (Flask /
            // FastAPI / Django / DRF) and re-add a `RouteHandler`
            // unit with auth_checks injected from the route
            // decorator, so this skip never hides a real handler.
            if python_decorated_definition_is_background_task(node, bytes) {
                return;
            }
            model.units.push(build_function_unit_with_meta(
                node,
                AnalysisUnitKind::Function,
                function_name(node, bytes),
                bytes,
                rules,
                Some(file_meta),
            ));
        }
        "lexical_declaration" | "variable_declaration" => {
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if child.kind() == "variable_declarator"
                    && let Some(unit) =
                        function_unit_from_var_declarator(child, bytes, rules, Some(file_meta))
                {
                    model.units.push(unit);
                }
            }
        }
        // CommonJS controller exports: `exports.remove = async (req, res) =>
        // ..`, `module.exports.show = function ..`, `module.exports = {
        // async update(req, res) {} }`.  The dominant Express MVC shape.
        "expression_statement" => {
            if let Some(assign) = node.named_child(0)
                && assign.kind() == "assignment_expression"
            {
                collect_commonjs_export_units(assign, bytes, rules, model, file_meta);
            }
        }
        // Handler methods of an undecorated class (`class DocController {
        // async archive(req, res) {} }`).  Decorated classes and methods
        // (NestJS, TypeORM) carry their authorization in the decorators,
        // which this pass does not read, so they stay out.
        "class_declaration" if class_is_decorated(node) => {}
        "method_definition" if !node_has_decorator(node) => {
            let unit = build_function_unit_with_meta(
                node,
                AnalysisUnitKind::Function,
                function_name(node, bytes),
                bytes,
                rules,
                Some(file_meta),
            );
            if takes_http_request(&unit) {
                model.units.push(unit);
            }
        }
        "export_statement" => {
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if child.is_named() {
                    collect_top_level_from_node(child, bytes, rules, model, file_meta);
                }
            }
        }
        "program" | "source_file" | "module" | "class_declaration" | "class_body"
        | "body_statement" => {
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                collect_top_level_from_node(child, bytes, rules, model, file_meta);
            }
        }
        // Ruby `class Foo; ... end`.  Gate method descent through the
        // visibility / callback-target filter so private helpers and
        // `before_action :foo`-style callback targets are not emitted
        // as `Function` units (the upstream cause of
        // `rb.auth.missing_ownership_check` FPs on `set_X` row-fetch
        // helpers in mastodon / diaspora controllers).  Non-method
        // class-body children (nested `class` / `module` /
        // `singleton_method`) still recurse normally.
        "class" => {
            let body = node.child_by_field_name("body");
            let visibility = body
                .map(|b| ruby_method_visibility(b, bytes))
                .unwrap_or_default();
            let callbacks = body
                .map(|b| ruby_callback_target_names(b, bytes))
                .unwrap_or_default();
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if Some(child) == body {
                    for body_idx in 0..child.named_child_count() {
                        let Some(grand) = child.named_child(body_idx as u32) else {
                            continue;
                        };
                        if grand.kind() == "method" {
                            let name = function_name(grand, bytes).unwrap_or_default();
                            if !name.is_empty()
                                && ruby_method_is_callback_or_private(
                                    &name,
                                    &visibility,
                                    &callbacks,
                                )
                            {
                                continue;
                            }
                        }
                        collect_top_level_from_node(grand, bytes, rules, model, file_meta);
                    }
                } else {
                    collect_top_level_from_node(child, bytes, rules, model, file_meta);
                }
            }
        }
        _ => {}
    }
}

/// `exports.X = fn`, `module.exports.X = fn`, `module.exports = fn`, and
/// `module.exports = { method() {}, key: fn }`.
fn collect_commonjs_export_units(
    assign: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    model: &mut AuthorizationModel,
    file_meta: &FileMeta,
) {
    let (Some(left), Some(right)) = (
        assign.child_by_field_name("left"),
        assign.child_by_field_name("right"),
    ) else {
        return;
    };
    let target = text(left, bytes);
    let is_export = target == "module.exports"
        || target == "exports"
        || target.starts_with("exports.")
        || target.starts_with("module.exports.");
    if !is_export {
        return;
    }
    let push = |model: &mut AuthorizationModel, node: Node<'_>, name: Option<String>| {
        let unit = build_function_unit_with_meta(
            node,
            AnalysisUnitKind::Function,
            name.filter(|n| !n.is_empty()),
            bytes,
            rules,
            Some(file_meta),
        );
        if takes_http_request(&unit) {
            model.units.push(unit);
        }
    };
    if is_inline_function(right) {
        let name =
            function_name(right, bytes).or_else(|| target.rsplit('.').next().map(str::to_string));
        push(model, right, name);
        return;
    }
    if right.kind() != "object" {
        return;
    }
    for entry in named_children(right) {
        match entry.kind() {
            "method_definition" => push(model, entry, function_name(entry, bytes)),
            "pair" => {
                let (Some(key), Some(value)) = (
                    entry.child_by_field_name("key"),
                    entry.child_by_field_name("value"),
                ) else {
                    continue;
                };
                if is_inline_function(value) {
                    push(model, value, Some(strip_quotes(&text(key, bytes))));
                }
            }
            _ => {}
        }
    }
}

/// Controller-shaped: the function takes the request (`req`, `request`,
/// `ctx`).  Class methods and `exports.x = ..` functions are mostly service
/// and model code with id parameters, so unlike a top-level function they only
/// become units when they look like a handler.
fn takes_http_request(unit: &AnalysisUnit) -> bool {
    unit.params
        .iter()
        .any(|p| matches!(p.to_ascii_lowercase().as_str(), "req" | "request" | "ctx"))
}

fn node_has_decorator(node: Node<'_>) -> bool {
    named_children(node)
        .iter()
        .any(|child| child.kind() == "decorator")
}

/// A class with decorators of its own, or under an `export` that carries
/// them (`@Controller('docs') export class DocsController`).
fn class_is_decorated(node: Node<'_>) -> bool {
    node_has_decorator(node) || node.parent().is_some_and(node_has_decorator)
}

fn function_unit_from_var_declarator(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    file_meta: Option<&FileMeta>,
) -> Option<AnalysisUnit> {
    let value = node.child_by_field_name("value")?;
    if !is_function_like(value) {
        return None;
    }
    let name = node
        .child_by_field_name("name")
        .map(|n| text(n, bytes))
        .filter(|s| !s.is_empty());
    Some(build_function_unit_with_meta(
        value,
        AnalysisUnitKind::Function,
        name,
        bytes,
        rules,
        file_meta,
    ))
}

/// Per-file metadata gathered once at the top of
/// [`collect_top_level_units`] / [`attach_route_handler`] and passed
/// down through unit construction.  Currently carries the set of TS
/// type-alias names whose body references a TRPC-marker type; future
/// fields can be added without changing the per-unit signature.
#[derive(Default, Debug, Clone)]
pub struct FileMeta {
    rust: rust_flow::FileFacts,
    pub trpc_alias_names: HashSet<String>,
    /// Go: imported package names and file-level consts.  Empty for other
    /// languages, whose top-level nodes never match.
    pub package_names: HashSet<String>,
    /// Go: package-level variables holding an in-memory container.
    pub in_memory_vars: HashSet<String>,
    /// JS/TS: imports and directives that say where the file runs.
    pub js: JsFileFacts,
    /// Python: classes defined in the file that derive, through the file's
    /// own imports, from the peewee or tortoise `Model`.
    pub orm_models: HashSet<String>,
}

impl FileMeta {
    pub fn scan(root: Node<'_>, bytes: &[u8]) -> Self {
        let mut trpc_alias_names = HashSet::new();
        scan_trpc_aliases_visit(root, bytes, &mut trpc_alias_names);
        Self {
            rust: rust_flow::FileFacts::default(),
            trpc_alias_names,
            package_names: go_scope::package_level_names(root, bytes),
            in_memory_vars: go_scope::package_in_memory_vars(root, bytes),
            js: js_scope::scan_file(root, bytes),
            orm_models: super::py_models::orm_model_classes(root, bytes),
        }
    }
}

/// Callee names (last path segment) of a Rust admin gate that returns a
/// `Result` and is used as `is_admin(&user)?;`.
fn is_rust_admin_gate_name(callee: &str, rules: &AuthAnalysisRules) -> bool {
    let last = callee.rsplit(['.', ':']).next().unwrap_or(callee);
    matches!(
        last,
        "is_admin" | "require_admin" | "ensure_admin" | "check_admin" | "assert_admin"
    ) || rules.is_admin_guard(last, &[])
}

/// Record `<admin gate>(..)?;` statements that sit directly in a Rust
/// function body as `AdminGuard` checks flagged `dominates_body`.
///
/// Only an unconditional top-level statement qualifies: the `?` returns from
/// the function on failure, so every later operation runs behind the gate.
/// A gate inside an `if`, a closure or a match arm, one whose result is
/// bound or tested (`.is_ok()`, `let ok = ..`), or one without `?` is left
/// alone because none of those stops the operations that follow.
fn collect_dominating_admin_gates(
    function: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    let Some(body) = function.child_by_field_name("body") else {
        return;
    };
    if body.kind() != "block" {
        return;
    }
    for stmt in named_children(body) {
        if stmt.kind() != "expression_statement" {
            continue;
        }
        let Some(mut expr) = stmt.named_child(0) else {
            continue;
        };
        if expr.kind() != "try_expression" {
            continue;
        }
        // `gate(..).await?` parses as try(await(call)).
        let Some(mut inner) = expr.named_child(0) else {
            continue;
        };
        if inner.kind() == "await_expression"
            && let Some(awaited) = inner.named_child(0)
        {
            inner = awaited;
        }
        expr = inner;
        if expr.kind() != "call_expression" {
            continue;
        }
        let Some(function_node) = expr.child_by_field_name("function") else {
            continue;
        };
        let callee = text(function_node, bytes);
        if !is_rust_admin_gate_name(&callee, rules) {
            continue;
        }
        let call_span = span(expr);
        let mut subjects = call_receiver_subjects(expr, bytes, None);
        if let Some(site) = state.call_sites.iter().find(|c| c.span == call_span) {
            for refs in &site.args_value_refs {
                subjects.extend(refs.iter().cloned());
            }
        }
        // The gate must test the acting user.  `is_admin(&other)?` checks
        // someone else, so it covers nothing.
        let tests_actor = subjects.iter().any(|s| {
            let full = s.base.as_deref().unwrap_or(s.name.as_str());
            let root = full.split('.').next().unwrap_or(full);
            state.self_actor_vars.contains(root)
        });
        if !tests_actor {
            continue;
        }
        state.auth_checks.push(AuthCheck {
            kind: AuthCheckKind::AdminGuard,
            callee,
            subjects,
            span: call_span,
            line: expr.start_position().row + 1,
            args: Vec::new(),
            condition_text: None,
            is_route_level: false,
            dominates_body: true,
        });
    }
}

pub fn build_function_unit(
    node: Node<'_>,
    kind: AnalysisUnitKind,
    name: Option<String>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
) -> AnalysisUnit {
    build_function_unit_with_meta(node, kind, name, bytes, rules, None)
}

/// Internal variant of [`build_function_unit`] that accepts a
/// pre-computed file-level [`FileMeta`].  When `file_meta` is
/// `Some`, its `trpc_alias_names` set is copied into `UnitState`
/// once per unit so the per-parameter pre-pass doesn't re-scan the
/// source-file root.  Pre-built `FileMeta` is required to keep
/// `tests/hostile_input_tests::many_small_functions_do_not_explode`
/// inside its 15s budget on N×N files.
pub fn build_function_unit_with_meta(
    node: Node<'_>,
    kind: AnalysisUnitKind,
    name: Option<String>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    file_meta: Option<&FileMeta>,
) -> AnalysisUnit {
    let definition = function_definition_node(node);
    let params = function_params(definition, bytes);
    // Structurally-typed bounded params: walk the parameter list and
    // mark any param whose type annotation resolves to an integer or
    // boolean scalar (`int`, `bool`, `Optional[int]`, `list[int]`,
    // `Iterable[int]`, …) as typed-bounded.  Mirrors the SSA-derived
    // `apply_typed_bounded_params` lift but runs even when the SSA
    // var_types map isn't supplied (internal helpers analysed without
    // a CFG, ad-hoc unit lookups, …).  Without this, a Python helper
    // signature like `get_release_project_new_group_count(environment_ids:
    // list[int], project_ids: list[int])` would drop into the
    // ownership rule because the param names match `is_id_like` even
    // though the static type proves the values are bounded numerics
    // that can't carry a SQL/file/shell payload.
    let preseeded_bounded = python_int_bounded_typed_params(definition, bytes);
    let line = node.start_position().row + 1;
    let mut state = UnitState::default();
    // Seed Go's method-receiver name (`func (c *Cache) ...` → `c`) into
    // `non_sink_vars` so calls of the form `c.foo(..)` /
    // `c.field.foo(..)` route through the in-memory-local sink class
    // and skip the verb-name fallback.  These are intra-struct
    // dispatches; without type tracking, the auth analyser cannot tell
    // a `*Cache` field-call from a `*sql.DB` call by name alone, so we
    // err on the safe side per the deferred memo
    // (`project_realrepo_hugo.md`).  Only Go's `method_declaration`
    // exposes a `receiver` field, Rust/Java instance methods route
    // through `self`/`this` keywords and are unaffected.
    if let Some(receiver_name) = method_receiver_name(definition, bytes) {
        state.non_sink_vars.insert(receiver_name);
    }
    if let Some(meta) = file_meta {
        state.trpc_alias_names = meta.trpc_alias_names.clone();
        state.orm_models = meta.orm_models.clone();
    }
    let is_go = rules.is_go_lang();
    if is_go {
        if let Some(meta) = file_meta
            && !meta.in_memory_vars.is_empty()
        {
            // A local of the same name shadows the package-level variable.
            let own = go_scope::declared_names(definition, bytes);
            state.non_sink_vars.extend(
                meta.in_memory_vars
                    .iter()
                    .filter(|name| !own.contains(*name))
                    .cloned(),
            );
        }
        state.request_roots = Some(go_scope::request_root_params(definition, bytes));
        if let Some(meta) = file_meta
            && !meta.package_names.is_empty()
        {
            state.shadow_probe = Some(go_scope::ShadowProbe::new(&meta.package_names));
        }
    }
    if rules.is_rust_lang() {
        rust_flow::scan_rust_unit(node, bytes, file_meta.map(|m| &m.rust), &mut state);
    }
    collect_unit_state(node, bytes, rules, &mut state);
    if rules.is_rust_lang() {
        collect_dominating_admin_gates(definition, bytes, rules, &mut state);
    }
    let runtime = match file_meta {
        Some(meta) if rules.is_object_literal_lang() => js_scope::classify_unit(
            &meta.js,
            name.as_deref(),
            &state.call_sites,
            state.saw_jsx,
            bytes[node.start_byte()..].starts_with(b"async"),
        ),
        _ => UnitRuntime::Unknown,
    };
    let runtime = if runtime == UnitRuntime::Unknown && state.saw_mirage_handler {
        UnitRuntime::Browser
    } else {
        runtime
    };
    let (package_names, request_roots) = if is_go {
        let roots = state.request_roots.take().unwrap_or_default();
        let names = state
            .shadow_probe
            .take()
            .map(go_scope::ShadowProbe::finish)
            .unwrap_or_default();
        (names, roots)
    } else {
        (HashSet::new(), HashSet::new())
    };
    dedup_value_refs(&mut state.value_refs);
    let mut context_inputs: Vec<ValueRef> = state
        .value_refs
        .iter()
        .filter(|value| {
            matches!(
                value.source_kind,
                ValueSourceKind::RequestParam
                    | ValueSourceKind::RequestBody
                    | ValueSourceKind::RequestQuery
                    | ValueSourceKind::Session
            )
        })
        .cloned()
        .collect();
    // A request-typed formal is itself a request-shaped input, whatever the
    // binding is called (`func(w http.ResponseWriter, r *http.Request)`).
    context_inputs.extend(go_request_typed_param_refs(definition, bytes));

    // `body_returns_nextauth_options` recognises a NextAuth options factory by
    // scanning the whole body for `object` / `object_expression` literal nodes,
    // a shape only the JS/TS grammar produces.  On every other auth language it
    // walks the entire body and returns `false`, so gate it on the language to
    // skip that fruitless per-unit whole-body walk (bit-identical: the scan's
    // result is `false` on non-JS/TS regardless).
    let run_nextauth_scan = !auth_walk_gate_enabled() || rules.is_object_literal_lang();
    let is_nextauth_options_factory =
        run_nextauth_scan && body_returns_nextauth_options(node, bytes);

    AnalysisUnit {
        kind,
        name,
        span: span(node),
        params,
        context_inputs,
        call_sites: state.call_sites,
        auth_checks: state.auth_checks,
        operations: state.operations,
        value_refs: state.value_refs,
        condition_texts: state.condition_texts,
        line,
        row_field_vars: state.row_field_vars,
        var_alias_chain: state.var_alias_chain,
        row_population_data: state.row_population_data,
        row_fetch_callees: state.row_fetch_callees,
        row_derived_from: state
            .row_derived_from
            .into_iter()
            .filter_map(|(name, roots)| roots.map(|roots| (name, roots)))
            .collect(),
        self_actor_vars: state.self_actor_vars,
        self_actor_id_vars: state.self_actor_id_vars,
        authorized_sql_vars: state.authorized_sql_vars,
        const_bound_vars: state.const_bound_vars,
        typed_bounded_vars: preseeded_bounded,
        typed_bounded_dto_fields: std::collections::HashMap::new(),
        self_scoped_session_bases: state.self_scoped_session_bases,
        injected_params: framework_injected_params(definition, bytes),
        is_nextauth_options_factory,
        package_names,
        request_roots,
        request_scope_roots: state.request_scope_roots,
        authorization_scoped_vars: state
            .scope_bound_vars
            .difference(&state.unscoped_bound_vars)
            .cloned()
            .collect(),
        admin_gated_spans: state.admin_gated_spans,
        closure_args: state.closure_args,
        client_role_decisions: state.client_role_decisions,
        runtime,
        internal_helper: false,
    }
}

#[derive(Default)]
struct UnitState<'a> {
    /// Go: tracks which package-level names the unit redeclares.
    shadow_probe: Option<go_scope::ShadowProbe<'a>>,
    call_sites: Vec<CallSite>,
    auth_checks: Vec<AuthCheck>,
    operations: Vec<SensitiveOperation>,
    value_refs: Vec<ValueRef>,
    condition_texts: Vec<String>,
    /// Local variable names bound to a known non-sink collection
    /// (e.g. `HashMap::new()`, `Vec::with_capacity(_)`, `vec![]`,
    /// or via an explicit type annotation).  Consulted by
    /// `collect_call` so method calls on these bindings
    /// (`map.insert(…)`, `set.remove(…)`) aren't classified as
    /// auth-relevant Read/Mutation operations.
    non_sink_vars: HashSet<String>,
    /// Map from local variable name to the row binding it was read
    /// from (`let owner_id = existing.get("user_id")` → `owner_id →
    /// existing`). Powers A2's row-level ownership-equality check so
    /// downstream uses of fields from the same row are implicitly
    /// covered by a check on the row's owner column.
    row_field_vars: HashMap<String, String>,
    /// Full chain text for `let X = BASE.FIELD` shapes (or
    /// transitively through method calls / try / await wrappers when
    /// the value resolves to a member access). Stored alongside
    /// `row_field_vars` so the row-population reverse-walk can match
    /// plain-identifier sink subjects against population args by
    /// their original chain text. See
    /// [`crate::auth_analysis::model::AnalysisUnit::var_alias_chain`].
    var_alias_chain: HashMap<String, String>,
    /// Per row-binding metadata from the `let ROW = CALL(...)` site:
    /// the declaration line and the set of `ValueRef`s appearing in
    /// the call's arguments. When an A2 AuthCheck fires against
    /// `ROW`, we back-date the check to this line and merge these
    /// argument value-refs into its subjects so the original fetch
    /// (e.g. `db.query_one(..., &[doc_id])`) is also covered.
    row_population_data: HashMap<String, Vec<(usize, Vec<ValueRef>)>>,
    /// Row provenance of plain locals, see
    /// [`crate::auth_analysis::model::AnalysisUnit::row_derived_from`].
    /// `None` marks a name that was also bound to something that is not read
    /// off a row, which disqualifies it.
    row_derived_from: HashMap<String, Option<Vec<String>>>,
    /// See [`crate::auth_analysis::model::AnalysisUnit::row_fetch_callees`].
    row_fetch_callees: HashMap<usize, Vec<String>>,
    /// A3: local variables bound to the authenticated actor.
    /// Populated from `let V = require_auth(..).await?` (or any call
    /// matching `rules.is_login_guard` / `rules.is_authorization_check`)
    /// and from typed route-handler parameters whose type names the
    /// authenticated user (`CurrentUser`, `AuthUser`, …). Copied onto
    /// `AnalysisUnit.self_actor_vars` so `checks.rs` can recognize
    /// `V.id` as actor context rather than a foreign scoped id.
    self_actor_vars: HashSet<String>,
    /// Transitive copies of the authenticated actor's id field
    /// (`let X = V.id` / `let X = (V.id as ..).into()` /
    /// `let X = V.user_id` / `V.uid`).  Populated by
    /// `collect_self_actor_id_binding`.  Copied onto
    /// `AnalysisUnit.self_actor_id_vars` so subjects whose name appears
    /// here count as actor context, closes the FP where a route
    /// handler does `let uid = user.id; query_all(.., &[uid])` and the
    /// engine sees `uid` only as a plain scoped id.
    self_actor_id_vars: HashSet<String>,
    /// B3: local variables bound (directly or transitively) to a
    /// SQL query whose literal text is auth-gated.  Populated by
    /// `collect_sql_authorized_binding` and the `for ROW in X` /
    /// `let Y = ROW.method(..)` propagation paths inside
    /// `collect_row_field_binding` and `collect_for_row_binding`.
    authorized_sql_vars: HashSet<String>,
    /// Local variables whose declaration binds them to a string,
    /// numeric, or boolean literal, `id := "id"` / `let id = "1"` /
    /// `String id = "id";`.  These cannot be user-controlled and so
    /// must not be treated as scoped-identifier subjects by
    /// `is_relevant_target_subject`.  Closes the gin/context_test.go
    /// FP where `id := "id"; c.AddParam(id, value)` triggered
    /// `go.auth.missing_ownership_check` because the local `id`
    /// matched `is_id_like` but had no actor-context exemption.
    const_bound_vars: HashSet<String>,
    /// Dynamic per-unit session-base set lifted into the
    /// `AnalysisUnit` of the same name.  Populated by
    /// [`collect_trpc_ctx_param`] when a TS parameter's type
    /// references a TRPC-shaped Options alias.  See the field doc on
    /// [`crate::auth_analysis::model::AnalysisUnit::self_scoped_session_bases`].
    self_scoped_session_bases: HashSet<String>,
    /// File-level set of TS type-alias names whose body references a
    /// TRPC-marker type (`TrpcSessionUser` etc.).  Populated once per
    /// unit at the top of [`build_function_unit`] by walking up to
    /// the source-file root and scanning every
    /// `type_alias_declaration` / `interface_declaration`.  Read by
    /// [`collect_trpc_ctx_param`] to decide whether a parameter's
    /// type annotation (often just an alias name like `GetOptions`)
    /// resolves to a TRPC handler signature.  Empty for non-TS
    /// languages, the scanner only matches TS-grammar node kinds.
    trpc_alias_names: HashSet<String>,
    /// JS/TS: the unit contains an ember-cli-mirage route handler.
    saw_mirage_handler: bool,
    /// Python ORM model classes of the file (see `py_models`).
    orm_models: HashSet<String>,
    /// Go only: names bound to the request or a framework request context,
    /// grown as `:=` copies are met in source order.  `None` for other
    /// languages, where accessor calls are classified by name alone.
    request_roots: Option<HashSet<String>>,
    /// Go: locals bound to a scope entity read off the request context.
    request_scope_roots: HashSet<String>,
    /// Locals bound to a relation confined by an authorization scope, and
    /// locals bound to anything else.  A name is scoped only when every
    /// binding of it is.
    scope_bound_vars: HashSet<String>,
    unscoped_bound_vars: HashSet<String>,
    /// Names bound to anything but the caller's session id somewhere in the
    /// unit.  Sticky: a later session read does not make the name trusted,
    /// since the earlier value may reach the use through the other branch.
    non_identity_bound_vars: HashSet<String>,
    /// Bare locals named like a session store (`session`, `sess`) that are
    /// bound to request input or an HTTP client session, so `.get("user_id")`
    /// on them reads the request, not the server-side store.
    foreign_session_names: HashSet<String>,
    /// Go: names bound at least once to something other than a scope entity.
    request_scope_rebound: HashSet<String>,
    /// The unit builds JSX somewhere in its body.
    saw_jsx: bool,
    /// Go: locals holding the caller's role as read from the database (the
    /// session lookup, or the users row of the caller's own id).
    actor_role_vars: HashSet<String>,
    /// Go: the SQL statement behind `row := db.QueryRow(LIT, ..)`.  `None`
    /// marks a name also bound to something else.
    sql_result_vars: HashMap<String, Option<crate::auth_analysis::model::SqlCall>>,
    /// Go: the lookup behind `err := row.Scan(&x)` when that is a direct
    /// statement of the function body and the last binding of `err` so far.
    sql_scan_errors: HashMap<String, Option<crate::auth_analysis::model::SqlCall>>,
    /// Go: the lookup a count or flag was scanned from by a direct statement
    /// of the function body, while nothing else has written the local.
    sql_scan_values: HashMap<String, Option<crate::auth_analysis::model::SqlCall>>,
    /// Go: for a local a lookup's `Scan` wrote, the bind values that pick the
    /// lookup's row.  `None` once something else may have written the local,
    /// or when the row filters are unknown.
    sql_scan_keys: HashMap<String, Option<Vec<ValueRef>>>,
    /// See [`AnalysisUnit::admin_gated_spans`].
    admin_gated_spans: Vec<(usize, usize)>,
    /// See [`AnalysisUnit::closure_args`].
    closure_args: Vec<crate::auth_analysis::model::ClosureArg>,
    /// Rust: how many times each name is bound anywhere in the function
    /// (patterns, parameters, assignments).  Facts keyed by a local name are
    /// only trusted for a name bound once.
    rust_binding_counts: HashMap<String, u32>,
    /// The argument selecting the row at an awaited call to a resolved local SQL helper.
    rust_row_selectors: HashMap<usize, usize>,
    rust_predecessors: HashMap<usize, Node<'a>>,
    /// Rust: node ids of `if` branches whose condition is a constant that
    /// never selects them.  The walk does not enter them.
    rust_dead_branches: HashSet<usize>,
    /// See [`AnalysisUnit::client_role_decisions`].
    client_role_decisions: Vec<crate::auth_analysis::model::ClientRoleDecision>,
}

/// Go facts read from SQL lookups and the guards built on them.  Kept out of
/// `collect_unit_state`, whose stack frame is paid once per level of a deeply
/// nested expression.
#[inline(never)]
fn collect_go_node_facts(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    match node.kind() {
        "if_statement" => {
            sql::detect_actor_role_guard(node, bytes, state);
            detect_go_actor_equality_guard(node, bytes, state);
            sql::detect_sql_lookup_gate(node, bytes, state);
            client_role::detect_client_role_decision(node, bytes, state);
        }
        "short_var_declaration" | "assignment_statement" | "var_spec" => {
            sql::collect_sql_result_binding(node, bytes, state);
        }
        _ => {}
    }
}

fn collect_unit_state(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    if !state.rust_dead_branches.is_empty() && state.rust_dead_branches.contains(&node.id()) {
        return;
    }
    if state.request_roots.is_some() {
        track_go_request_roots(node, bytes, state);
    }
    if let Some(probe) = state.shadow_probe.as_mut() {
        probe.note(node, bytes);
    }
    if matches!(
        node.kind(),
        "jsx_element" | "jsx_self_closing_element" | "jsx_fragment"
    ) {
        state.saw_jsx = true;
    }
    if matches!(
        node.kind(),
        "function_expression" | "arrow_function" | "function"
    ) && !state.saw_mirage_handler
        && rules.is_object_literal_lang()
        && js_scope::is_mirage_handler_signature(node, bytes)
    {
        state.saw_mirage_handler = true;
    }
    match node.kind() {
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            collect_row_derived_callback_param(node, bytes, state);
            collect_call(node, bytes, rules, state)
        }
        "while_statement" | "do_statement" | "while_modifier" | "until_modifier"
        | "while_expression" | "unless" | "unless_modifier" => {
            if let Some(condition) = node.child_by_field_name("condition") {
                collect_condition(condition, bytes, rules, state);
            }
        }
        "if_statement" | "elif_clause" | "if_expression" | "if" | "if_modifier" => {
            if let Some(condition) = node.child_by_field_name("condition") {
                collect_condition(condition, bytes, rules, state);
            }
            if rules.is_rust_lang() {
                rust_flow::detect_rust_owner_guard(node, bytes, state);
            } else {
                detect_ownership_equality_check(node, bytes, state);
            }
        }
        "conditional_expression" => collect_condition(node, bytes, rules, state),
        "let_declaration" => {
            collect_non_sink_binding(node, bytes, rules, state);
            collect_row_field_binding(node, bytes, state);
            collect_member_alias_binding(node, bytes, state);
            collect_row_population(node, bytes, state);
            collect_row_derived_binding(node, bytes, state);
            collect_self_actor_binding(node, bytes, rules, state);
            collect_self_actor_id_binding(node, bytes, state);
            collect_sql_authorized_binding(node, bytes, rules, state);
            propagate_sql_authorized_through_field_read(node, bytes, state);
            collect_const_string_binding(node, bytes, state);
        }
        // JS/TS `variable_declarator` inside `lexical_declaration`
        // (`const X = ...`, `let X = ...`), exposes `name` + `value`
        // fields. Run the same self-actor / self-actor-id binding
        // recognition as the Rust `let_declaration` arm above so the
        // session-self-actor copy chain (`const session = await
        // getServerSession(...)`; `const userId = session.user.id`)
        // populates `self_actor_vars` / `self_actor_id_vars`.
        "variable_declarator" => {
            collect_self_actor_binding(node, bytes, rules, state);
            collect_self_actor_id_binding(node, bytes, state);
            collect_const_string_binding(node, bytes, state);
            // JS/TS row-fetch declarators (`const webhook = await
            // repo.findById(id)`) need row-population recognition so
            // the post-fetch ownership-equality detector can attribute
            // back to the row's let line. `collect_row_population`
            // accepts the `name` field used by `variable_declarator`.
            collect_row_population(node, bytes, state);
            collect_row_derived_binding(node, bytes, state);
        }
        // Go `id := "id"` / Python `id = "id"` / Java `String id = "id";` /
        // Ruby `id = "id"`, language-specific binding nodes that the
        // let_declaration arm above doesn't catch.  Const-only, never
        // marks self_actor / row_field / sql vars (those need richer
        // right-hand-side analysis already provided by the
        // let_declaration arm).
        "short_var_declaration"
        | "const_declaration"
        | "var_declaration"
        | "var_spec"
        | "lexical_declaration"
        | "local_variable_declaration"
        | "assignment"
        | "assignment_expression"
        | "augmented_assignment"
        | "assignment_statement"
        | "expression_statement" => {
            collect_const_string_binding(node, bytes, state);
            collect_session_identity_alias(node, bytes, state);
            collect_authorization_scoped_alias(node, bytes, rules, state);
            // Go `x := ...`, `x = ...` and `var x = ...`.  The helpers read
            // `left`/`right` expression lists and `name`/`value` on a
            // `var_spec`.
            if matches!(
                node.kind(),
                "short_var_declaration" | "assignment_statement" | "var_spec"
            ) {
                collect_non_sink_binding(node, bytes, rules, state);
                collect_row_population(node, bytes, state);
                collect_row_derived_binding(node, bytes, state);
            }
            // Ruby `@issue = Issue.find(params[:id])` is the canonical
            // controller idiom: instance-variable assignment whose RHS
            // is a row-fetch call.  The let_declaration arm above
            // doesn't fire for this kind, so register the row
            // population separately.  `collect_row_population` reads
            // either `pattern`/`value` or `left`/`right`, so it works
            // unchanged for Ruby `assignment` once the LHS recognises
            // `instance_variable`.
            if matches!(node.kind(), "assignment" | "assignment_expression") {
                collect_row_population(node, bytes, state);
                collect_row_derived_binding(node, bytes, state);
                // Python `verified_ids = set()` /
                // `cache: dict[str,int] = {}` and JS analogues bind a
                // local non-sink container.  `collect_non_sink_binding`
                // accepts both `pattern`/`value` and `left`/`right`
                // field names so the same recognition path covers
                // these assignment-node shapes.
                collect_non_sink_binding(node, bytes, rules, state);
            }
        }
        "for_expression" => {
            collect_for_row_binding(node, bytes, state);
            collect_row_derived_loop_binding(node, bytes, state);
        }
        // JS `for (const row of rows)`, Go `for _, t := range tasks`, Python
        // `for row in rows`, Java `for (Row row : rows)`.
        "for_in_statement" | "range_clause" | "for_statement" | "enhanced_for_statement" => {
            collect_row_derived_loop_binding(node, bytes, state);
        }
        "parameter" => {
            collect_typed_extractor_self_actor(node, bytes, state);
        }
        // TS `required_parameter` / `optional_parameter`, the analogous
        // arm to Rust's `parameter`.  Recognise TRPC-shaped Options
        // params (`{ ctx, input }: GetOptions`) and add the destructured
        // ctx-base to `self_scoped_session_bases` so downstream
        // `ctx.user.id` accesses count as actor context.
        "required_parameter" | "optional_parameter" => {
            collect_trpc_ctx_param(node, bytes, state);
        }
        _ => {}
    }
    if rules.is_go_lang() {
        collect_go_node_facts(node, bytes, state);
    }

    // O(1) per-node shallow value-ref emission, then descend.
    //
    // Pre-fix this site called `extract_value_refs(node, bytes)` which walks
    // node's entire subtree.  Combined with the recursion below — which
    // visits every descendant and re-runs the same call at each level — the
    // total work was O(N * subtree_size) ≈ O(N²) per function body.  On
    // mm/channels/app the inner-walk dominated `build_function_unit_with_meta`
    // and its descendants (~17%+15%+11% of total wall-clock split across
    // `build_function_unit_with_meta`, `collect_unit_state`, and
    // `extract_value_refs` in the post-shared-model profile, 2026-05-04).
    //
    // The recursion below already visits every descendant once.  Emitting a
    // shallow value-ref per node — only the ref the node itself represents —
    // produces the same SET of value-refs after `dedup_value_refs` runs in
    // `build_function_unit_with_meta`, because every ref-emitting kind
    // (member chain, subscript, accessor call, identifier) is reachable as a
    // single node visit.  Public callers of `extract_value_refs` (e.g.
    // `collect_call`, `collect_condition`, assignment-side extraction) keep
    // the deep walk: they intentionally want refs from the full subtree
    // rooted at the argument they pass.
    append_shallow_value_ref(
        node,
        bytes,
        state.request_roots.as_ref(),
        &mut state.value_refs,
    );

    let count = node.named_child_count();
    if count > WIDE_NODE {
        let mut cursor = node.walk();
        for child in node.named_children(&mut cursor) {
            collect_unit_state(child, bytes, rules, state);
        }
        return;
    }
    for idx in 0..count {
        let Some(child) = node.named_child(idx as u32) else {
            continue;
        };
        collect_unit_state(child, bytes, rules, state);
    }
}

/// Grow the Go request-root set as the walk meets request-typed closure
/// parameters and `:=` copies of a request or request-context expression
/// (`q := r.URL.Query()`, `repo := ctx.Repo.Repository`).
fn track_go_request_roots(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let Some(roots) = state.request_roots.as_mut() else {
        return;
    };
    match node.kind() {
        "func_literal" => {
            if let Some(params) = node.child_by_field_name("parameters") {
                go_scope::collect_request_params(params, bytes, roots);
            }
        }
        "short_var_declaration" | "assignment_statement" => {
            let Some(right) = node.child_by_field_name("right") else {
                return;
            };
            let items = go_scope::expression_items(right);
            let names = go_scope::bound_names(node, bytes);
            let rooted = items.iter().any(|expr| {
                go_scope::expr_root(*expr, bytes).is_some_and(|root| roots.contains(&root))
            });
            // `gitRepo := ctx.Repo.GitRepo` keeps the scope tag, so a lookup
            // through the alias is read the same way as one through the
            // chain.  A rebinding to anything else drops it.
            let scoped = rooted
                && match items.as_slice() {
                    [only] => go_scope::selector_chain(*only, bytes).is_some_and(|(root, rest)| {
                        let rest: Vec<&str> = rest.iter().map(String::as_str).collect();
                        if state.request_scope_roots.contains(&root) {
                            !rest.iter().any(|seg| is_request_payload_segment(seg))
                        } else {
                            roots.contains(&root) && is_request_scope_path(&rest)
                        }
                    }),
                    _ => false,
                };
            // Every binding of a name must be a scope entity: an earlier
            // rebinding keeps the tag off just as a later one removes it.
            for name in &names {
                if !scoped {
                    state.request_scope_rebound.insert(name.clone());
                }
                if scoped && !state.request_scope_rebound.contains(name) {
                    state.request_scope_roots.insert(name.clone());
                } else {
                    state.request_scope_roots.remove(name);
                }
            }
            if rooted {
                roots.extend(names);
            }
        }
        _ => {}
    }
}
