//! Extract function names, receiver bindings, and framework parameters.

use super::bindings::first_identifier_name;
use super::{UnitState, function_definition_node, span, text};
use crate::auth_analysis::model::{ValueRef, ValueSourceKind};
use crate::auth_analysis::naming::is_id_like_name;
use std::collections::HashSet;
use tree_sitter::Node;

pub fn function_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    function_definition_node(node)
        .child_by_field_name("name")
        .map(|name| text(name, bytes))
        .filter(|name| !name.is_empty())
}

/// True when a Python `decorated_definition` node carries a
/// background-task / event-handler decorator.  Recognised markers
/// (matched against the bare callee name, last segment of any
/// dotted/qualified form):
///
///   * Celery: `task`, `shared_task`, `periodic_task`,
///     `app.task`, `celery.task`, `beat.shared_task`.
///   * Airflow: `instrumented_task`.
///   * Django: `receiver` (signal receiver, invoked by the framework,
///     not by an HTTP request).
///
/// Used by `collect_top_level_from_node` to skip pushing a
/// `Function` unit for functions that cannot, by construction, be
/// the entry point of a user-input flow.  Real route handlers are
/// added by the framework-specific route extractors (Flask /
/// Django / Spring / FastAPI / …) which re-build the unit with
/// `RouteHandler` kind and route-decorator-derived auth checks.
pub(super) fn python_decorated_definition_is_background_task(node: Node<'_>, bytes: &[u8]) -> bool {
    for idx in 0..node.named_child_count() {
        let Some(child) = node.named_child(idx as u32) else {
            continue;
        };
        if child.kind() != "decorator" {
            continue;
        }
        let Some(inner) = child.named_child(0) else {
            continue;
        };
        let callee_text = match inner.kind() {
            "call" => {
                let Some(function) = inner.child_by_field_name("function") else {
                    continue;
                };
                text(function, bytes)
            }
            "identifier" | "attribute" | "scoped_identifier" => text(inner, bytes),
            _ => continue,
        };
        let last = callee_text.rsplit('.').next().unwrap_or(&callee_text);
        if matches!(
            last,
            "task" | "shared_task" | "periodic_task" | "instrumented_task" | "receiver"
        ) {
            return true;
        }
    }
    false
}

pub(super) fn function_params(node: Node<'_>, bytes: &[u8]) -> Vec<String> {
    let Some(params_node) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut params = Vec::new();
    collect_param_names(params_node, bytes, false, &mut params);
    params
}

/// Variant of `function_params` that always includes id-like typed
/// Python params (`dag_id: str`, `dag_run_id: str`).  Used by
/// `attach_route_handler` to populate `unit.params` for RouteHandler
/// units so middleware-injected auth checks (FastAPI
/// `dependencies=[Depends(...)]`, Flask `@requires_role(...)`, etc.)
/// can synthesise subjects that cover every handler input, including
/// the id-shaped ones that are *the* primary user-controlled data on
/// REST routes.
///
/// The id-like filter in `collect_param_names` exists to keep
/// internal helper signatures (`def f(release_id: int, project:
/// Project)`) from passing `unit_has_user_input_evidence`'s param
/// heuristic, which would over-fire `missing_ownership_check`.  Route
/// handlers don't need that filter, they pass the precondition gate
/// via `kind == RouteHandler`, and missing the id-like params from
/// `unit.params` actively breaks the middleware-injection coverage
/// path.
pub fn function_params_route_handler(node: Node<'_>, bytes: &[u8]) -> Vec<String> {
    let Some(params_node) = node.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut params = Vec::new();
    collect_param_names(params_node, bytes, true, &mut params);
    params
}

/// Walk a Python function-definition node's parameter list and
/// collect every parameter whose static type annotation resolves to
/// an integer or boolean scalar (or a generic-wrapped int such as
/// `Optional[int]`, `list[int]`, `Iterable[int]`).  These names are
/// used to seed `AnalysisUnit::typed_bounded_vars` so the ownership
/// rule's `is_typed_bounded_subject` filter recognises the bounded
/// type without requiring an SSA-derived `VarTypes` map.
///
/// No-op for non-Python `function_definition` nodes, only
/// tree-sitter-python exposes the `typed_parameter` /
/// `typed_default_parameter` shapes inspected here.  Conservative:
/// only int/bool/float scalars and known integer-list wrappers
/// qualify; bare `str`, `bytes`, `Path`, custom DTO types, and
/// `Annotated[int, Body()]` wrappers are NOT lifted because the
/// presence of an HTTP-binding marker indicates the value is
/// caller-controlled (the SSA pipeline handles those).
pub(super) fn python_int_bounded_typed_params(node: Node<'_>, bytes: &[u8]) -> HashSet<String> {
    let mut out: HashSet<String> = HashSet::new();
    let Some(params_node) = node.child_by_field_name("parameters") else {
        return out;
    };
    for idx in 0..params_node.named_child_count() {
        let Some(child) = params_node.named_child(idx as u32) else {
            continue;
        };
        if !matches!(child.kind(), "typed_parameter" | "typed_default_parameter") {
            continue;
        }
        let mut name: Option<String> = None;
        let mut type_text: Option<String> = None;
        for inner_idx in 0..child.named_child_count() {
            let Some(inner) = child.named_child(inner_idx as u32) else {
                continue;
            };
            if inner.kind() == "identifier" && name.is_none() {
                let n = text(inner, bytes);
                if !n.is_empty() {
                    name = Some(n);
                }
            } else if inner.kind() == "type" {
                type_text = Some(text(inner, bytes));
            }
        }
        if let (Some(n), Some(t)) = (name, type_text)
            && python_type_text_is_integer_bounded(&t)
        {
            out.insert(n);
        }
    }
    out
}

/// Parameters of a handler that the framework supplies itself:
///
/// * Python `x = Depends(..)` / `Security(..)` (FastAPI dependency injection),
///   with or without an annotation.
/// * A TypeScript parameter carrying a custom decorator that names the
///   caller (`@CurrentUserId()`, `@AuthUser()`, `@GetAccount()`): it reads from
///   the validated principal.  Decorators that bind request data (`@Param`,
///   `@Query`, `@Body`, GraphQL `@Args`, microservice `@Payload`, ..) and
///   custom ones that name nothing about the caller do not count.
/// * A Java parameter annotated `@AuthenticationPrincipal`.
pub(super) fn framework_injected_params(node: Node<'_>, bytes: &[u8]) -> HashSet<String> {
    const REQUEST_BINDING_DECORATORS: &[&str] = &[
        "Param",
        "Params",
        "Query",
        "Body",
        "Headers",
        "Header",
        "Req",
        "Request",
        "Res",
        "Response",
        "Ip",
        "HostParam",
        "UploadedFile",
        "UploadedFiles",
        "Session",
        "Cookies",
        "Cookie",
        "RequestBody",
        "PathVariable",
        "RequestParam",
        "RequestHeader",
        "ModelAttribute",
        // GraphQL resolvers and microservice handlers.
        "Args",
        "Arg",
        "Payload",
        "MessageBody",
        "Ctx",
        "Context",
        "Parent",
        "Root",
        "Info",
        "RawBody",
        "ConnectedSocket",
    ];
    /// Words in a custom decorator that say it injects the caller.
    const CALLER_WORDS: &[&str] = &[
        "user",
        "account",
        "principal",
        "actor",
        "member",
        "identity",
        "auth",
        "viewer",
        "tenant",
    ];
    let mut out = HashSet::new();
    let Some(params_node) = node.child_by_field_name("parameters") else {
        return out;
    };
    for idx in 0..params_node.named_child_count() {
        let Some(param) = params_node.named_child(idx as u32) else {
            continue;
        };
        let name = match param.kind() {
            "default_parameter" | "typed_default_parameter" => {
                let injected = param.child_by_field_name("value").is_some_and(|value| {
                    value.kind() == "call"
                        && value.child_by_field_name("function").is_some_and(|f| {
                            matches!(
                                text(f, bytes).rsplit('.').next().unwrap_or(""),
                                "Depends" | "Security"
                            )
                        })
                });
                if !injected {
                    continue;
                }
                param
                    .child_by_field_name("name")
                    .or_else(|| param.named_child(0))
                    .filter(|n| n.kind() == "identifier")
                    .map(|n| text(n, bytes))
            }
            "required_parameter" | "optional_parameter" => {
                let mut cursor = param.walk();
                let custom = param
                    .children(&mut cursor)
                    .filter(|child| child.kind() == "decorator")
                    .any(|decorator| {
                        let raw = text(decorator, bytes);
                        let name = raw
                            .trim_start_matches('@')
                            .split('(')
                            .next()
                            .unwrap_or("")
                            .trim();
                        let lower = name.to_ascii_lowercase();
                        !name.is_empty()
                            && !REQUEST_BINDING_DECORATORS.contains(&name)
                            && CALLER_WORDS.iter().any(|w| lower.contains(w))
                    });
                if !custom {
                    continue;
                }
                param
                    .child_by_field_name("pattern")
                    .filter(|n| n.kind() == "identifier")
                    .map(|n| text(n, bytes))
            }
            "formal_parameter" => {
                let annotated = param.children(&mut param.walk()).any(|child| {
                    child.kind() == "modifiers"
                        && text(child, bytes).contains("@AuthenticationPrincipal")
                });
                if !annotated {
                    continue;
                }
                param.child_by_field_name("name").map(|n| text(n, bytes))
            }
            _ => None,
        };
        if let Some(name) = name.filter(|n| !n.is_empty()) {
            out.insert(name);
        }
    }
    out
}

/// Conservative recogniser for Python type annotations that bound a
/// value to an integer or boolean scalar.  Accepts:
///   * Bare `int`, `bool`, `float`.
///   * Common generic wrappers whose element type is one of those:
///     `Optional[int]`, `Union[int, None]`, `list[int]`, `List[int]`,
///     `tuple[int, ...]`, `Sequence[int]`, `Iterable[int]`,
///     `set[int]`, `frozenset[int]`, `dict[int, ...]` (key only).
///
/// `Annotated[int, ...]` is intentionally rejected, the FastAPI /
/// Pydantic binding marker indicates the value is caller-controlled.
fn python_type_text_is_integer_bounded(text: &str) -> bool {
    let trimmed = text.trim();
    // Accept `T | None` (PEP 604) by recursing on each branch.
    if trimmed.contains('|') {
        return trimmed
            .split('|')
            .map(str::trim)
            .all(|alt| alt == "None" || python_type_text_is_integer_bounded(alt));
    }
    if matches!(trimmed, "int" | "bool" | "float") {
        return true;
    }
    let Some((head, rest)) = trimmed.split_once('[') else {
        return false;
    };
    if !rest.ends_with(']') {
        return false;
    }
    let inner = &rest[..rest.len() - 1];
    let head_trim = head.trim();
    // `Annotated[int, Body()]` etc. is a binding marker, refuse.
    if matches!(head_trim, "Annotated" | "typing.Annotated") {
        return false;
    }
    let inner_first = inner.split(',').next().unwrap_or(inner).trim();
    matches!(
        head_trim,
        "Optional"
            | "typing.Optional"
            | "Union"
            | "typing.Union"
            | "list"
            | "List"
            | "typing.List"
            | "tuple"
            | "Tuple"
            | "typing.Tuple"
            | "set"
            | "Set"
            | "typing.Set"
            | "frozenset"
            | "Frozenset"
            | "Sequence"
            | "typing.Sequence"
            | "Iterable"
            | "typing.Iterable"
            | "Iterator"
            | "typing.Iterator"
            | "Collection"
            | "typing.Collection"
            | "dict"
            | "Dict"
            | "typing.Dict"
            | "Mapping"
            | "typing.Mapping"
    ) && python_type_text_is_integer_bounded(inner_first)
}

/// Walk the tree starting at `node` and gather TS type-alias /
/// interface names whose body references a TRPC-marker type
/// (`TrpcSessionUser`, `TRPCContext`, …).  Recurses only through
/// container kinds that legitimately host top-level type aliases
/// (`program` / `module` / `export_statement` / namespace bodies);
/// stops at function or class bodies to avoid an O(units × tree)
/// blowup on files with many small functions.
///
/// No-op for non-TS files, the matched node kinds only exist in
/// the TS grammar.  Used by [`FileMeta::scan`] (called once per file
/// in `collect_top_level_units` / `attach_route_handler`) to amortise
/// the alias scan across all units in the same source file.
pub(super) fn scan_trpc_aliases_visit(node: Node<'_>, bytes: &[u8], out: &mut HashSet<String>) {
    match node.kind() {
        "type_alias_declaration" | "interface_declaration" => {
            let body = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("body"));
            if let Some(body) = body {
                let body_text = text(body, bytes);
                if body_text_references_trpc_marker(&body_text)
                    && let Some(name_node) = node.child_by_field_name("name")
                {
                    let name = text(name_node, bytes);
                    if !name.is_empty() {
                        out.insert(name);
                    }
                }
            }
            return;
        }
        // Recurse only through container kinds that legitimately host
        // top-level type aliases.  Skipping into function bodies /
        // class bodies / call arguments avoids an O(unit × tree)
        // blowup when `build_function_unit` triggers this scan once
        // per unit on files with thousands of small functions
        // (`tests/hostile_input_tests::many_small_functions_do_not_explode`).
        "program"
        | "source_file"
        | "module"
        | "export_statement"
        | "namespace_declaration"
        | "module_declaration"
        | "internal_module"
        | "ambient_declaration"
        | "lexical_declaration"
        | "variable_declaration"
        | "statement_block" => {}
        _ => return,
    }
    for idx in 0..node.named_child_count() {
        let Some(child) = node.named_child(idx as u32) else {
            continue;
        };
        scan_trpc_aliases_visit(child, bytes, out);
    }
}

pub(super) fn body_text_references_trpc_marker(body_text: &str) -> bool {
    body_text.contains("TrpcSessionUser")
        || body_text.contains("TRPCContext")
        || body_text.contains("ProtectedTRPCContext")
        || body_text.contains("TrpcContext")
}

/// Recognise a TS `required_parameter` / `optional_parameter` whose
/// type annotation refers to a TRPC-shaped Options alias (or
/// inlines `TrpcSessionUser` directly), and add the destructured /
/// declared `ctx`-base to `self_scoped_session_bases` so subjects
/// rooted at `ctx.user.<id-like>` count as actor context downstream.
///
/// Three pattern shapes are handled:
///   1. Destructured shorthand: `({ ctx, input }: GetOptions)` →
///      add `"ctx.user"`.
///   2. Destructured rename: `({ ctx: c, input }: GetOptions)` →
///      add `"c.user"`.
///   3. Plain identifier: `(opts: GetOptions)` → add `"opts.ctx.user"`.
///
/// The rule is principled: we only fire when the param's type either
/// IS one of the file-level TRPC aliases (`state.trpc_alias_names`,
/// populated by [`scan_trpc_aliases_from_node_root`]) or its annotation
/// text inlines `TrpcSessionUser` directly.  Bare `ctx.user` is never
/// added to the static session-base list, that would over-suppress
/// in non-TRPC code.  Instead, the dynamic per-unit set
/// `self_scoped_session_bases` carries the lift.
pub(super) fn collect_trpc_ctx_param(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let Some(pattern) = node.child_by_field_name("pattern") else {
        return;
    };
    let Some(ty_node) = node.child_by_field_name("type") else {
        return;
    };
    let ty_text = text(ty_node, bytes);
    if !type_text_is_trpc_options(&ty_text, &state.trpc_alias_names) {
        return;
    }

    if pattern.kind() == "object_pattern" {
        for idx in 0..pattern.named_child_count() {
            let Some(child) = pattern.named_child(idx as u32) else {
                continue;
            };
            match child.kind() {
                "shorthand_property_identifier_pattern" => {
                    let name = text(child, bytes);
                    if name.eq_ignore_ascii_case("ctx") {
                        state
                            .self_scoped_session_bases
                            .insert(format!("{name}.user"));
                    }
                }
                "object_assignment_pattern" => {
                    if let Some(left) = child.child_by_field_name("left") {
                        let name = if matches!(
                            left.kind(),
                            "identifier" | "shorthand_property_identifier_pattern"
                        ) {
                            text(left, bytes)
                        } else {
                            first_identifier_name(left, bytes).unwrap_or_default()
                        };
                        if name.eq_ignore_ascii_case("ctx") {
                            state
                                .self_scoped_session_bases
                                .insert(format!("{name}.user"));
                        }
                    }
                }
                "pair_pattern" => {
                    let key_node = child.child_by_field_name("key");
                    let local_node = child.child_by_field_name("value");
                    if let (Some(k), Some(v)) = (key_node, local_node) {
                        let key = text(k, bytes);
                        let local = first_identifier_name(v, bytes).unwrap_or_default();
                        if !local.is_empty() && key.eq_ignore_ascii_case("ctx") {
                            state
                                .self_scoped_session_bases
                                .insert(format!("{local}.user"));
                        }
                    }
                }
                _ => {}
            }
        }
        return;
    }

    if let Some(name) = first_identifier_name(pattern, bytes)
        && !name.is_empty()
    {
        state
            .self_scoped_session_bases
            .insert(format!("{name}.ctx.user"));
    }
}

/// True when the type-annotation text identifies a TRPC-shaped Options
/// type: it contains `TrpcSessionUser` directly (inline object type
/// literal), or it references one of the file-level TRPC alias names
/// from the pre-scan.
pub(super) fn type_text_is_trpc_options(ty_text: &str, trpc_alias_names: &HashSet<String>) -> bool {
    if body_text_references_trpc_marker(ty_text) {
        return true;
    }
    let trimmed = ty_text.trim_start_matches(':').trim();
    if trimmed.is_empty() {
        return false;
    }
    // Match the leading identifier of the type (dropping any generic
    // suffix `<...>`).  This covers `GetOptions` and
    // `NonNullable<GetOptions>` shapes alike.
    let head = trimmed.split('<').next().unwrap_or(trimmed).trim();
    if trpc_alias_names.contains(head) {
        return true;
    }
    // Also accept the bare alias name appearing anywhere in the
    // annotation text, handles `Promise<GetOptions>` and other
    // wrappers without enumerating every shape.  Word-boundary check
    // avoids matching aliases that are substrings of longer
    // identifiers.
    for alias in trpc_alias_names {
        if alias.is_empty() {
            continue;
        }
        if let Some(idx) = ty_text.find(alias.as_str()) {
            let before_ok = idx == 0
                || !ty_text.as_bytes()[idx - 1].is_ascii_alphanumeric()
                    && ty_text.as_bytes()[idx - 1] != b'_';
            let end = idx + alias.len();
            let after_ok = end >= ty_text.len()
                || !ty_text.as_bytes()[end].is_ascii_alphanumeric()
                    && ty_text.as_bytes()[end] != b'_';
            if before_ok && after_ok {
                return true;
            }
        }
    }
    false
}

/// Extract the receiver-variable name from a Go `method_declaration`
/// (`func (c *Cache) ...` → `Some("c")`).  Returns `None` for any node
/// that doesn't expose a `receiver` field (Rust `function_item`,
/// Java `method_declaration`, JS arrow-functions, …).
///
/// Tree-sitter-go shape: `method_declaration` has a `receiver` field
/// whose value is a `parameter_list` containing a single
/// `parameter_declaration` with a `name` field (identifier) and a
/// `type` field (often `pointer_type`).  We only need the name.
pub fn method_receiver_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let receiver = node.child_by_field_name("receiver")?;
    extract_receiver_param_name(receiver, bytes)
}

fn extract_receiver_param_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if let Some(name_node) = node.child_by_field_name("name") {
        let name = text(name_node, bytes);
        if !name.is_empty() {
            return Some(name);
        }
    }
    for idx in 0..node.named_child_count() {
        let Some(child) = node.named_child(idx as u32) else {
            continue;
        };
        if let Some(found) = extract_receiver_param_name(child, bytes) {
            return Some(found);
        }
    }
    None
}

fn collect_param_names(
    node: Node<'_>,
    bytes: &[u8],
    include_id_like_typed: bool,
    out: &mut Vec<String>,
) {
    match node.kind() {
        "identifier" | "property_identifier" | "shorthand_property_identifier_pattern" => {
            let name = text(node, bytes);
            if !name.is_empty() && !out.contains(&name) {
                out.push(name);
            }
        }
        // Go `parameter_declaration` / `variadic_parameter_declaration`:
        // tree-sitter-go shape exposes `name` (one or more identifiers)
        // and `type` (the param's static type) as named fields.  C/C++
        // also use `parameter_declaration` but with a `declarator`
        // field instead of `name`, so the `name`-field gate
        // distinguishes Go from C/C++ shapes without language plumbing.
        //
        // Two engine improvements at this site, both Go-specific:
        //
        // 1. Drop the entire param when its type is a known
        //    non-user-input stdlib type.  The dominant case is
        //    `ctx context.Context`, the canonical first param of
        //    nearly every Go function (cancellation / deadline /
        //    value-bag, NOT an HTTP request).  Without this gate the
        //    bare param name `ctx` matches the framework-request-name
        //    allow-list in `is_external_input_param_name`, opening
        //    `unit_has_user_input_evidence` on every internal helper.
        // 2. Descend only into the `name` field so type-segment
        //    identifiers don't pollute the param-name set.  Without
        //    this scope, `info *PackageInfo` contributes both `info`
        //    and `PackageInfo` to `unit.params`; `path *Path` would
        //    contribute `path` and `Path`, etc.  Mirrors the Rust
        //    `parameter` arm below.
        //
        // Real-repo trigger: `/Users/elipeter/oss/gitea` ─ ~1900
        // `go.auth.missing_ownership_check` findings on backend
        // helpers whose only "user-input evidence" was the ubiquitous
        // `ctx context.Context` first param.
        "parameter_declaration" | "variadic_parameter_declaration"
            if node.child_by_field_name("name").is_some() =>
        {
            let type_node = node.child_by_field_name("type");
            if let Some(t) = type_node
                && is_go_non_user_input_type(t, bytes)
            {
                return;
            }
            // Mirror of the Python `typed_parameter` filter (see
            // `is_python_id_like_typed_param` arm above): for non-route
            // units, an id-like Go param whose declared type is a
            // bounded primitive scalar (`int64`, `uint32`, `string`,
            // `bool`, `byte`, `rune`, `float64`, …) is a caller-passed
            // scope identifier, not user-controlled HTTP input.  Real
            // Go HTTP handlers always carry a framework-request-typed
            // param (`*http.Request`, `*gin.Context`, `echo.Context`,
            // `*fiber.Ctx`, `*context.APIContext`, …) and are
            // recognised by the per-framework route extractors which
            // call `function_params_route_handler`
            // (`include_id_like_typed = true`) — those bypass this
            // filter so id-shaped path params survive on real routes.
            //
            // Real-repo trigger: `/Users/elipeter/oss/gitea` ─ ~957
            // `go.auth.missing_ownership_check` findings on backend
            // helpers like
            // `func GetRunByRepoAndID(ctx context.Context,
            //                          repoID, runID int64)`,
            // `func DeleteRunner(ctx context.Context, id int64)`,
            // and the entire `models/...` DAO layer where the
            // ownership check sits in the calling route handler.
            // Same shape over-fires on minio's `cmd/iam-*-store`
            // helpers and would on every Go ORM/DAO codebase.
            let type_is_bounded_scalar = type_node
                .map(|t| is_go_id_carrier_type(t, bytes))
                .unwrap_or(false);
            let mut cursor = node.walk();
            for child in node.children_by_field_name("name", &mut cursor) {
                if child.kind() == "identifier" {
                    let name = text(child, bytes);
                    if name.is_empty() || out.contains(&name) {
                        continue;
                    }
                    if !include_id_like_typed && type_is_bounded_scalar && is_id_like_name(&name) {
                        continue;
                    }
                    out.push(name);
                }
            }
        }
        // Rust `parameter` node: descend ONLY into the `pattern` field so
        // type-segment identifiers don't pollute the param-name set.
        // Without this scope, `dst: &std::path::Path` contributes `std`,
        // `path`, and `Path` to `unit.params`, and `path` then matches
        // the framework-request-name allow-list in
        // `is_external_input_param_name`, gating
        // `unit_has_user_input_evidence` open on internal helpers whose
        // real params (`dst`, `tasks`, `index_base_map_size`) carry no
        // user-facing shape.  Cluster surfaced from
        // meilisearch/index-scheduler/src/scheduler/process_snapshot_creation.rs::remove_tasks
        // where `dst: &std::path::Path` made every `db.delete(task.uid)`
        // call inside the snapshot cleanup loop fire
        // `missing_ownership_check`.  Same shape would over-fire for
        // `req: &Request<...>` / `ctx: &Context<T>` / similar typed
        // helpers.
        "parameter" => {
            if let Some(pattern) = node.child_by_field_name("pattern") {
                collect_param_names(pattern, bytes, include_id_like_typed, out);
                return;
            }
            // Fallback (no `pattern` field): descend into named children
            // generically, mirroring the default arm.
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                collect_param_names(child, bytes, include_id_like_typed, out);
            }
        }
        "default_parameter" | "typed_parameter" | "typed_default_parameter" => {
            // tree-sitter-python's `typed_parameter` rule does not
            // expose a `name` field (the identifier is the wrapper's
            // first child, with the type expression as a sibling).  We
            // fall back to the first `identifier` child when
            // `child_by_field_name("name")` returns None so typed
            // Python params (`connection_id: str`,
            // `organization_id: int`, …) actually flow into
            // `unit.params` instead of being silently dropped.  Without
            // this, route-aware extractors (Flask + FastAPI) couldn't
            // see a typed handler's path params and the FastAPI
            // dependency-injection recogniser had no subject to
            // synthesise its auth check against.  Languages whose
            // grammar carries a `name` field (TypeScript
            // `required_parameter`, …) still take the explicit field
            // path.
            //
            // Note: Restricting this fallback to non-id-like names
            // (so internal helpers with `release_id: int`,
            // `organization_id: int`, etc. don't pass
            // `unit_has_user_input_evidence`) would avoid the helper
            // FP regression observed on sentry.  The principled
            // long-term fix is cross-file type-flow so subjects like
            // `project.id` (where `project: Project`) are recognised
            // as typed-bounded everywhere they're used.  Until that
            // lands, we accept the cluster, handlers go through the
            // route extractors, and route-decorator-derived auth
            // checks suppress them.
            if let Some(name) = node.child_by_field_name("name") {
                collect_param_names(name, bytes, include_id_like_typed, out);
                return;
            }
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if child.kind() == "identifier" {
                    let name_text = text(child, bytes);
                    // Conservative for non-route-handler units: only
                    // push the name when it is NOT id-like.  This is a
                    // stopgap until cross-file type-flow lets us
                    // suppress `obj.id` subjects on typed-object args;
                    // without it, exposing typed helpers like
                    // `def f(release_id: int, project: Project) -> ...`
                    // over-fires `missing_ownership_check` because the
                    // engine sees `project.id` as a foreign scoped id.
                    // Route handlers (`include_id_like_typed = true`)
                    // bypass this filter, id-like params on a REST
                    // route are *the* primary user input, and the
                    // RouteHandler kind already passes
                    // `unit_has_user_input_evidence` unconditionally,
                    // so including them in `unit.params` doesn't
                    // affect that gate but does let
                    // `inject_middleware_auth` synthesise auth-check
                    // subjects that match the operation subjects (the
                    // FastAPI `dependencies=[Depends(...)]` coverage
                    // path that was previously empty for handlers like
                    // `def get_dag_run(dag_id: str, dag_run_id: str,
                    // session)`).
                    let is_id_like = is_id_like_name(&name_text);
                    if !name_text.is_empty()
                        && !out.contains(&name_text)
                        && (include_id_like_typed || !is_id_like)
                    {
                        out.push(name_text);
                    }
                    return;
                }
            }
        }
        // TypeScript `required_parameter` / `optional_parameter`. Descend only
        // into the binding `pattern`, never the `type` annotation: the default
        // arm harvests id-like names from object-type fields (`user: { id }`)
        // and lifts typed-bounded scalar ids (`UserId: number`) into
        // `unit.params`, over-firing the user-input gate on non-route helpers.
        // Mirrors the Rust `parameter` arm plus the Go/Python id-like filter.
        //
        // The id-like drop is gated on the ANNOTATION, exactly like the Go
        // arm's `type_is_bounded_scalar` gate: only a payload-incompatible
        // primitive (`number` / `bigint` / `boolean`) makes an id-shaped name
        // a caller-passed scope key rather than user input.  Gating on the
        // name alone is unsound in TypeScript specifically, because TS
        // annotates EVERY parameter — `targetUserId: string` is the canonical
        // route-handed foreign-id shape, and dropping it left single-param
        // helpers with an empty `unit.params`, closing
        // `unit_has_user_input_evidence` and silencing
        // `js.auth.missing_ownership_check` on the whole TS helper layer.
        "required_parameter" | "optional_parameter" => {
            if let Some(pattern) = node.child_by_field_name("pattern") {
                if pattern.kind() == "identifier"
                    && let Some(type_node) = node.child_by_field_name("type")
                {
                    let name = text(pattern, bytes);
                    let drop_id_like = !include_id_like_typed
                        && is_ts_payload_incompatible_type(type_node, bytes)
                        && is_id_like_name(&name);
                    if !name.is_empty() && !out.contains(&name) && !drop_id_like {
                        out.push(name);
                    }
                } else {
                    collect_param_names(pattern, bytes, include_id_like_typed, out);
                }
            }
        }
        _ => {
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                collect_param_names(child, bytes, include_id_like_typed, out);
            }
        }
    }
}

/// Recognise Go parameter types that are categorically not user-input
/// bearing.  Used by the Go arm of [`collect_param_names`] to drop the
/// param entirely (rather than push its name into `unit.params` and
/// trip the framework-request-name allow-list in
/// `is_external_input_param_name`).
///
/// Conservative: only matches the stdlib `context.Context` /
/// `context.CancelFunc` interface idioms.  These are the dominant
/// cluster ─ ~1900 findings on `/Users/elipeter/oss/gitea` ─ and there
/// is no shape under which they carry user input.
///
/// Implementation note: tree-sitter-go's `qualified_type` exposes
/// `package` (identifier) and `name` (type_identifier) as named fields.
/// A `pointer_type` never matches: see the body.
fn is_go_non_user_input_type(type_node: Node<'_>, bytes: &[u8]) -> bool {
    // The stdlib `context.Context` is an interface and is passed by value.
    // A pointer to a type spelled `context.Context` is a framework's own
    // request context (gitea's `*context.Context`), which carries the request.
    if type_node.kind() != "qualified_type" {
        return false;
    }
    let pkg = type_node
        .child_by_field_name("package")
        .map(|n| text(n, bytes))
        .unwrap_or_default();
    let name = type_node
        .child_by_field_name("name")
        .map(|n| text(n, bytes))
        .unwrap_or_default();
    matches!(
        (pkg.as_str(), name.as_str()),
        ("context", "Context") | ("context", "CancelFunc")
    )
}

/// Go formals whose declared type is a framework request object
/// (`r *http.Request`, `ctx *gin.Context`, `c echo.Context`), as
/// `RequestParam` value refs.  The declared type, not the binding name, is
/// the evidence that the function handles an HTTP request: net/http
/// handlers conventionally name the request `r`, which the name allow-list
/// in `is_external_input_param_name_for_lang` cannot accept without opening
/// every Go function with an `r` parameter.  Only Go's
/// `parameter_declaration` carries both a `name` and a `type` field, so
/// other languages yield nothing.
pub(super) fn go_request_typed_param_refs(definition: Node<'_>, bytes: &[u8]) -> Vec<ValueRef> {
    let Some(params) = definition.child_by_field_name("parameters") else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut cursor = params.walk();
    for param in params.named_children(&mut cursor) {
        if param.kind() != "parameter_declaration" {
            continue;
        }
        let Some(type_node) = param.child_by_field_name("type") else {
            continue;
        };
        if crate::labels::go_request_receiver_prefix(&text(type_node, bytes)).is_none() {
            continue;
        }
        let mut name_cursor = param.walk();
        for name in param.children_by_field_name("name", &mut name_cursor) {
            out.push(ValueRef {
                source_kind: ValueSourceKind::RequestParam,
                name: text(name, bytes),
                base: None,
                field: None,
                index: None,
                span: span(name),
            });
        }
    }
    out
}

/// True iff a TypeScript parameter's type annotation names a
/// **payload-incompatible** primitive: `number`, `bigint`, or
/// `boolean`.  Same vocabulary as `cfg::params::ts_type_to_kind`'s
/// `TypeKind::Int` / `TypeKind::Bool` arms and as the
/// `typed_bounded_vars` set that
/// `auth_analysis::checks::is_typed_bounded_subject` reasons over; the
/// three must move in lockstep (the cfg helper is `pub(super)` to its
/// own module, so it cannot be shared directly).
///
/// Used by the TS arm of `collect_param_names` to decide whether an
/// id-shaped parameter name is a caller-passed scope key (`userId:
/// number`) or user-controlled input (`targetUserId: string`).
/// Deliberately narrow: only the bare primitive matches.  `string`,
/// `any`, unions, interfaces, and DTO classes are payload-carrying
/// shapes and keep their param name so the user-input gate stays open.
fn is_ts_payload_incompatible_type(type_node: Node<'_>, bytes: &[u8]) -> bool {
    let annotation = text(type_node, bytes);
    let stripped = annotation.trim().trim_start_matches(':').trim();
    matches!(stripped, "number" | "bigint" | "boolean")
}

/// True iff `type_node` names a Go bounded primitive scalar:
/// integer (`int*` / `uint*` / `byte` / `rune` / `uintptr`), floating
/// point (`float32` / `float64`), `bool`, or `string`.  Used by the
/// Go arm of `collect_param_names` to recognise the
/// "id-like name + scalar type" DAO-helper shape and refuse to lift
/// such params into `unit.params` for non-route units.
///
/// Conservative scope: only bare `type_identifier` matches here.  Pointer
/// types (`*Foo`) and generic types (`Map[K, V]`) are framework or
/// payload shapes, NOT bounded primitives, so they're left alone and
/// the param keeps its name.  This keeps real handler shapes that
/// happen to spell an id-like name on a complex type (`req
/// *RequestWithID`) from being silently dropped.  Named id types and
/// slices or maps of scalars are covered by [`is_go_id_carrier_type`].
fn is_go_bounded_scalar_type(type_node: Node<'_>, bytes: &[u8]) -> bool {
    if type_node.kind() != "type_identifier" {
        return false;
    }
    matches!(
        text(type_node, bytes).as_str(),
        "int"
            | "int8"
            | "int16"
            | "int32"
            | "int64"
            | "uint"
            | "uint8"
            | "uint16"
            | "uint32"
            | "uint64"
            | "uintptr"
            | "byte"
            | "rune"
            | "float32"
            | "float64"
            | "bool"
            | "string"
    )
}

/// True iff a Go parameter type is a value a caller passes in as an id:
/// a bounded scalar, a named id newtype (`type EndpointID int`, spelled
/// `portainer.EndpointID` or `TargetID`), or a slice, array, variadic or map
/// built from those (`[]int64`, `...TargetID`, `map[int64]int64`).
///
/// A newtype whose own name is id-like is an identifier type, not a request
/// object.  Route handlers keep every parameter, so real path params are
/// unaffected.
fn is_go_id_carrier_type(type_node: Node<'_>, bytes: &[u8]) -> bool {
    match type_node.kind() {
        "type_identifier" => {
            is_go_bounded_scalar_type(type_node, bytes) || is_id_like_name(&text(type_node, bytes))
        }
        "qualified_type" => type_node
            .child_by_field_name("name")
            .is_some_and(|name| is_id_like_name(&text(name, bytes))),
        "slice_type" | "array_type" => type_node
            .child_by_field_name("element")
            .is_some_and(|element| is_go_id_carrier_type(element, bytes)),
        "map_type" => {
            type_node
                .child_by_field_name("key")
                .is_some_and(|key| is_go_id_carrier_type(key, bytes))
                && type_node
                    .child_by_field_name("value")
                    .is_some_and(|value| is_go_id_carrier_type(value, bytes))
        }
        _ => false,
    }
}
