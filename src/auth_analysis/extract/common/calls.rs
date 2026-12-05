//! Call sites, sensitive operations, and checks derived from calls.

use super::sql::{
    collect_scan_targets, forget_address_taken_scan_values, go_sql_statement, sql_call,
};
use super::syntax::is_inline_function;
use super::values::{call_value_ref, member_value_ref, subscript_value_ref};
use super::{
    UnitState, call_name, extract_value_refs, is_function_like, is_handler_reference,
    named_children, span, string_literal_value, text,
};
use crate::auth_analysis::config::{AuthAnalysisRules, matches_name};
use crate::auth_analysis::model::{
    AuthCheck, AuthCheckKind, CallSite, ClosureArg, OperationKind, SensitiveOperation, SinkClass,
    ValueRef, ValueSourceKind,
};
use crate::labels::bare_method_name;
use std::collections::HashSet;
use tree_sitter::Node;

/// Per-node value-ref emission used inside `collect_unit_state`'s tree walk.
///
/// Returns the value-ref the node itself represents (a member chain, a
/// subscript, an accessor call's chain, or an identifier-like leaf), without
/// descending into descendants.  The caller's existing AST recursion handles
/// children; relying on that recursion turns the previously O(N²) per-body
/// walk into O(N).
pub(super) fn append_shallow_value_ref(
    node: Node<'_>,
    bytes: &[u8],
    roots: Option<&HashSet<String>>,
    refs: &mut Vec<ValueRef>,
) {
    match node.kind() {
        "member_expression"
        | "attribute"
        | "selector_expression"
        | "field_expression"
        | "field_access" => {
            if let Some(value) = member_value_ref(node, bytes) {
                refs.push(value);
            }
        }
        "subscript_expression" | "subscript" | "element_reference" | "index_expression" => {
            if let Some(value) = subscript_value_ref(node, bytes) {
                refs.push(value);
            }
        }
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            // Accessor-call chains (`cache.get(key)`, `req.params.id`) absorb
            // into a single chain ValueRef; non-accessor calls return None
            // here and rely on recursion to visit `function` + arg children
            // so each leaf identifier emits its own ref.
            if let Some(value) = call_value_ref(node, bytes, roots) {
                refs.push(value);
            }
        }
        // Bare identifier and Ruby `@foo` / `@@foo` / `$foo` leaves: emit a
        // single Identifier-kind ValueRef.  Mirrors `extract_value_refs`'s
        // identifier arm so `dedup_value_refs` collapses any cross-path
        // duplicates against existing emissions from sibling deep walks
        // (e.g. `collect_condition`'s `extract_value_refs(condition)`).
        "identifier"
        | "shorthand_property_identifier"
        | "instance_variable"
        | "class_variable"
        | "global_variable" => {
            refs.push(ValueRef {
                source_kind: ValueSourceKind::Identifier,
                name: text(node, bytes),
                base: None,
                field: None,
                index: None,
                span: span(node),
            });
        }
        _ => {}
    }
}

pub(super) fn collect_call(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    let callee = call_name(node, bytes);
    if callee.is_empty() {
        return;
    }

    let args = node
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default();
    let line = node.start_position().row + 1;
    let mut string_args: Vec<String> = args.iter().map(|arg| text(*arg, bytes)).collect();
    // Each argument's value-refs, computed exactly once.  `call_sites` stores
    // this per-argument grouping directly; the auth-check / sensitive-operation
    // `subjects` (built lazily below) derive from it by cloning.  The previous
    // form ran the recursive `extract_value_refs` AST walk over every argument
    // a SECOND time to seed `subjects` — pure duplicate work on the hottest
    // auth-extraction path (profiled: `collect_call` was the dominant caller of
    // alloc / memmove / from_utf8 on mm/channels/app).
    // A function-literal argument contributes no subjects: its parameters and
    // locals are bound when the callback runs, not at this call.  Calls made
    // inside the body are collected on their own as the walk descends.
    let args_value_refs: Vec<Vec<ValueRef>> = args
        .iter()
        .map(|arg| {
            if is_inline_function(*arg) {
                Vec::new()
            } else {
                extract_value_refs(*arg, bytes, state.request_roots.as_ref())
            }
        })
        .collect();

    let go_sql = if rules.is_go_lang() {
        go_call_facts(node, &callee, &args, bytes, state);
        go_sql_statement(&callee, &args, bytes)
            .map(|(statement, literal)| sql_call(statement, &args, literal, &args_value_refs))
    } else {
        None
    };

    // Borrow the call text.  The classification below reads it as `&str`, and
    // only a sensitive operation materializes it into an owned `String` (its
    // `text` field).  Ordinary calls — neither token-lookup nor sink, the
    // overwhelming majority — never allocate the whole-call text.
    let node_text: &str =
        crate::cfg::slice_str(bytes, node.start_byte(), node.end_byte()).unwrap_or("");

    // Split classification into OperationKind (what verb?) and
    // SinkClass (what resource?).  The sink class drives the
    // ownership gate; OperationKind is kept for partial-batch / stale-
    // session checks that care about read-vs-mutation semantics.
    let row_selector = state.rust_row_selectors.get(&node.id()).copied();
    let (op_kind, sink_class) = if row_selector.is_some() {
        (
            Some(OperationKind::Read),
            Some(SinkClass::DbCrossTenantRead),
        )
    } else if let Some(sql) = &go_sql {
        // The statement's verb decides, whatever the method is called.  A
        // session lookup authenticates the caller, like a token lookup.  An
        // `INSERT` picks no existing row, and a write that reaches session
        // rows by the credential the request carries can only reach the
        // caller's own, so neither has an owner to check.
        let statement = &sql.statement;
        if statement.verb.creates_rows()
            || (statement.verb.writes() && statement.is_session_keyed())
        {
            (None, None)
        } else if statement.verb.writes() {
            (Some(OperationKind::Mutation), Some(SinkClass::DbMutation))
        } else if statement.is_session_lookup() || rules.is_token_lookup_call(&callee, node_text) {
            (Some(OperationKind::TokenLookup), None)
        } else {
            (
                Some(OperationKind::Read),
                Some(SinkClass::DbCrossTenantRead),
            )
        }
    } else if rules.is_token_lookup_call(&callee, node_text) {
        (Some(OperationKind::TokenLookup), None)
    } else if rules.is_object_literal_lang()
        && callee.contains('.')
        && args.first().is_some_and(|arg| is_inline_function(*arg))
    {
        // `providers.find((p) => p.id === providerId)`: a predicate or
        // callback as the FIRST argument is the shape of the Array
        // higher-order methods.  ORM read APIs never take a function first;
        // callback-style drivers take it last.
        (None, None)
    } else if is_route_registration_call(&callee, &args, bytes) {
        // `m.Get("/blob/{sha}", repo.DownloadByID)` wires a handler to a
        // path.  The verb name and the id-shaped handler name make it look
        // like a lookup, but nothing is read or written.
        (None, None)
    } else if rules.is_object_literal_lang() && is_http_client_call(&callee, &args, bytes) {
        // `axios.delete(`/api/todos/${id}`)`, `api.get(url)`: an HTTP request,
        // not a query.  The verb name must not make it a data-layer call.
        let kind = if rules.is_read(&callee) && !rules.is_mutation(&callee) {
            OperationKind::Read
        } else {
            OperationKind::Mutation
        };
        (Some(kind), Some(SinkClass::OutboundNetwork))
    } else if let Some(class) =
        rules.classify_sink_class_with_models(&callee, &state.non_sink_vars, &state.orm_models)
    {
        let op = match class {
            SinkClass::DbCrossTenantRead => OperationKind::Read,
            // InMemoryLocal: keep the verb for telemetry but the
            // ownership gate ignores this class.
            SinkClass::InMemoryLocal => {
                if rules.is_mutation(&callee) {
                    OperationKind::Mutation
                } else {
                    OperationKind::Read
                }
            }
            // Publish / outbound / cache / DB mutation, treat as
            // write-shaped by default unless the callee name is a
            // read verb (e.g. `cache.get(tenant_id)`).
            _ => {
                if rules.is_read(&callee) && !rules.is_mutation(&callee) {
                    OperationKind::Read
                } else {
                    OperationKind::Mutation
                }
            }
        };
        (Some(op), Some(class))
    } else {
        (None, None)
    };

    let is_auth = rules.is_authorization_check(&callee);

    // `subjects` (call receiver ++ flattened argument value-refs) is consumed
    // ONLY by an auth check or a sensitive operation.  Build it lazily so
    // ordinary calls skip the receiver-chain walk and the per-ref clones
    // entirely.  Order is identical to the old eager form: receiver refs first,
    // then each argument's refs in argument order.
    let (subjects, receiver_subjects): (Vec<ValueRef>, usize) = if is_auth || op_kind.is_some() {
        let mut subjects = call_receiver_subjects(node, bytes, state.request_roots.as_ref());
        let receiver_subjects = subjects.len();
        subjects.reserve(args_value_refs.iter().map(Vec::len).sum());
        for refs in &args_value_refs {
            subjects.extend(refs.iter().cloned());
        }
        (subjects, receiver_subjects)
    } else {
        (Vec::new(), 0)
    };

    state.call_sites.push(CallSite {
        name: callee.clone(),
        // Move `string_args` into the call site; clone only when the auth check
        // below also needs it (the rare case).
        args: if is_auth {
            string_args.clone()
        } else {
            std::mem::take(&mut string_args)
        },
        span: span(node),
        args_value_refs,
    });

    if is_auth {
        state.auth_checks.push(AuthCheck {
            kind: classify_auth_check(&callee, rules),
            callee: callee.clone(),
            subjects: subjects.clone(),
            span: span(node),
            line,
            args: string_args,
            condition_text: None,
            is_route_level: false,
            dominates_body: false,
        });
    }

    if let Some(kind) = op_kind {
        let subjects = match row_selector {
            Some(slot) => state
                .call_sites
                .last()
                .and_then(|call| call.args_value_refs.get(slot))
                .cloned()
                .unwrap_or_default(),
            None => subjects,
        };
        // Go driver calls take a context first (`UpdateOne(ctx, filter, update)`),
        // so positions differ there; Go carries `request_roots`.
        let payload_subjects_start = if state.request_roots.is_none()
            && is_filter_then_update_callee(&callee)
            && call_sites_arg_count(&state.call_sites) >= 2
        {
            state
                .call_sites
                .last()
                .and_then(|c| c.args_value_refs.first())
                .map(|first| receiver_subjects + first.len())
        } else {
            None
        };
        state.operations.push(SensitiveOperation {
            kind,
            sink_class,
            callee,
            subjects,
            receiver_subjects,
            payload_subjects_start,
            span: span(node),
            line,
            text: node_text.to_string(),
            sql: go_sql,
        });
    }
}

/// Go facts a call contributes beyond its own classification: the targets of
/// a `Scan`, and the function literals it passes along (read by the post-pass
/// that finds admin-only wrappers).
fn go_call_facts(
    node: Node<'_>,
    callee: &str,
    args: &[Node<'_>],
    bytes: &[u8],
    state: &mut UnitState,
) {
    forget_address_taken_scan_values(args, bytes, state);
    if bare_method_name(callee) == "Scan" {
        collect_scan_targets(node, bytes, state);
    }
    for (index, arg) in args.iter().enumerate() {
        if is_inline_function(*arg) {
            state.closure_args.push(ClosureArg {
                callee: callee.to_string(),
                index,
                span: span(*arg),
            });
        }
    }
}

fn call_sites_arg_count(sites: &[CallSite]) -> usize {
    sites.last().map_or(0, |c| c.args_value_refs.len())
}

/// MongoDB / Mongoose write methods whose first argument is the query filter
/// and whose later arguments are the update or replacement document.
fn is_filter_then_update_callee(callee: &str) -> bool {
    let method = callee.rsplit('.').next().unwrap_or(callee);
    [
        "findoneandupdate",
        "findbyidandupdate",
        "findoneandreplace",
        "findbyidandreplace",
        "updateone",
        "updatemany",
        "replaceone",
        "find_one_and_update",
        "find_one_and_replace",
        "update_one",
        "update_many",
        "replace_one",
    ]
    .iter()
    .any(|m| method.eq_ignore_ascii_case(m))
}

/// `<client>.<verb>(<url>, ..)` in JS/TS: an HTTP client request.  Either the
/// receiver is a well-known client (`axios`, `got`, `ky`, `superagent`) or
/// the first argument is a URL or an absolute path (`/api/todos/${id}`,
/// `https://..`).
fn is_http_client_call(callee: &str, args: &[Node<'_>], bytes: &[u8]) -> bool {
    if !callee.contains('.') {
        return false;
    }
    let method = bare_method_name(callee).to_ascii_lowercase();
    if !matches!(
        method.as_str(),
        "get" | "post" | "put" | "patch" | "delete" | "del" | "head" | "options" | "request"
    ) {
        return false;
    }
    let root = callee.split('.').next().unwrap_or(callee);
    if matches!(
        root,
        "axios" | "got" | "ky" | "superagent" | "$http" | "http" | "https"
    ) {
        return true;
    }
    let Some(first) = args.first() else {
        return false;
    };
    if !matches!(first.kind(), "string" | "template_string") {
        return false;
    }
    let literal = text(*first, bytes);
    let literal = literal.trim_matches(['"', '\'', '`']);
    literal.starts_with('/') || literal.starts_with("http://") || literal.starts_with("https://")
}

/// `<router>.<verb>("/path", handler)`: an HTTP verb method whose first
/// argument is a path literal and whose last argument is a handler.
fn is_route_registration_call(callee: &str, args: &[Node<'_>], bytes: &[u8]) -> bool {
    if args.len() < 2 || !callee.contains('.') {
        return false;
    }
    let method = bare_method_name(callee);
    if ![
        "get",
        "post",
        "put",
        "delete",
        "patch",
        "head",
        "options",
        "any",
        "all",
        "handle",
        "handlefunc",
    ]
    .iter()
    .any(|verb| method.eq_ignore_ascii_case(verb))
    {
        return false;
    }
    let path_is_literal = string_literal_value(args[0], bytes).is_some_and(|p| p.starts_with('/'));
    let last = args[args.len() - 1];
    path_is_literal && (is_function_like(last) || is_handler_reference(last))
}

pub(super) fn collect_condition(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    let condition_text = text(node, bytes);
    if condition_text.is_empty() {
        return;
    }
    state.condition_texts.push(condition_text.clone());

    let subjects = extract_value_refs(node, bytes, state.request_roots.as_ref());
    let line = node.start_position().row + 1;

    if rules.has_expiry_field(&condition_text) {
        state.auth_checks.push(AuthCheck {
            kind: AuthCheckKind::TokenExpiry,
            callee: "(condition)".into(),
            subjects: subjects.clone(),
            span: span(node),
            line,
            args: Vec::new(),
            condition_text: Some(condition_text.clone()),
            is_route_level: false,
            dominates_body: false,
        });
    }

    if rules.has_recipient_field(&condition_text) {
        state.auth_checks.push(AuthCheck {
            kind: AuthCheckKind::TokenRecipient,
            callee: "(condition)".into(),
            subjects,
            span: span(node),
            line,
            args: Vec::new(),
            condition_text: Some(condition_text),
            is_route_level: false,
            dominates_body: false,
        });
    }
}

fn classify_auth_check(callee: &str, rules: &AuthAnalysisRules) -> AuthCheckKind {
    if rules.is_admin_guard(callee, &[]) || matches_name(callee, "isAdmin") {
        AuthCheckKind::AdminGuard
    } else if rules.is_login_guard(callee) {
        AuthCheckKind::LoginGuard
    } else if matches_name(callee, "checkMembership")
        || matches_name(callee, "hasWorkspaceMembership")
        || matches_name(callee, "isMember")
        || matches_name(callee, "requireMembership")
        || matches_name(callee, "check_membership")
        || matches_name(callee, "has_membership")
        || matches_name(callee, "has_membership?")
        || matches_name(callee, "require_membership")
        || matches_name(callee, "ensure_membership")
        || matches_name(callee, "member_of?")
        || matches_name(callee, "member?")
    {
        AuthCheckKind::Membership
    } else if matches_name(callee, "checkOwnership")
        || matches_name(callee, "isOwner")
        || matches_name(callee, "requireOwnership")
        || matches_name(callee, "check_ownership")
        || matches_name(callee, "has_ownership")
        || matches_name(callee, "require_ownership")
        || matches_name(callee, "ensure_ownership")
        || matches_name(callee, "is_owner")
        || matches_name(callee, "owner?")
        || matches_name(callee, "owns?")
    {
        AuthCheckKind::Ownership
    } else {
        AuthCheckKind::Other
    }
}

pub fn call_site_from_node(node: Node<'_>, bytes: &[u8]) -> CallSite {
    if matches!(
        node.kind(),
        "call_expression" | "call" | "method_invocation" | "method_call_expression"
    ) {
        let name = call_name(node, bytes);
        let arg_nodes = node
            .child_by_field_name("arguments")
            .map(named_children)
            .unwrap_or_default();
        let args = arg_nodes.iter().map(|arg| text(*arg, bytes)).collect();
        let args_value_refs = arg_nodes
            .iter()
            .map(|arg| extract_value_refs(*arg, bytes, None))
            .collect();
        CallSite {
            name,
            args,
            span: span(node),
            args_value_refs,
        }
    } else {
        CallSite {
            name: text(node, bytes),
            args: Vec::new(),
            span: span(node),
            args_value_refs: Vec::new(),
        }
    }
}

pub fn call_sites_from_value(node: Node<'_>, bytes: &[u8]) -> Vec<CallSite> {
    if matches!(node.kind(), "array" | "list" | "tuple") {
        named_children(node)
            .into_iter()
            .map(|child| call_site_from_node(child, bytes))
            .filter(|call| !call.name.is_empty())
            .collect()
    } else {
        let call = call_site_from_node(node, bytes);
        if call.name.is_empty() {
            Vec::new()
        } else {
            vec![call]
        }
    }
}

pub fn auth_check_from_call_site(
    call: &CallSite,
    line: usize,
    rules: &AuthAnalysisRules,
) -> Option<AuthCheck> {
    let kind = if rules.is_admin_guard(&call.name, &call.args) {
        AuthCheckKind::AdminGuard
    } else if rules.is_login_guard(&call.name) {
        AuthCheckKind::LoginGuard
    } else if rules.is_authorization_check(&call.name) {
        classify_auth_check(&call.name, rules)
    } else {
        return None;
    };

    Some(AuthCheck {
        kind,
        callee: call.name.clone(),
        subjects: Vec::new(),
        span: call.span,
        line,
        args: call.args.clone(),
        condition_text: None,
        is_route_level: false,
        dominates_body: false,
    })
}

/// How much a set of route-level checks proves, in the order the auth rules
/// ask for it: 0 nothing, 1 login, 2 authorization of the row, 3 admin.  An
/// admin guard also satisfies the ownership rule, so it ranks above an
/// ownership check.
///
/// Used to keep only the weakest alternative of a disjunction (`A or B` in
/// SpEL, `A | B` between DRF permission classes): the request gets through
/// when either holds, so neither alone can be claimed.
pub fn guarantee_level(calls: &[CallSite], rules: &AuthAnalysisRules) -> u8 {
    calls
        .iter()
        .filter_map(|call| auth_check_from_call_site(call, 0, rules))
        .map(|check| match check.kind {
            AuthCheckKind::AdminGuard => 3,
            AuthCheckKind::LoginGuard
            | AuthCheckKind::TokenExpiry
            | AuthCheckKind::TokenRecipient => 1,
            _ => 2,
        })
        .max()
        .unwrap_or(0)
}

pub(super) fn call_receiver_subjects(
    node: Node<'_>,
    bytes: &[u8],
    roots: Option<&HashSet<String>>,
) -> Vec<ValueRef> {
    let mut subjects = Vec::new();
    if let Some(receiver) = node
        .child_by_field_name("receiver")
        .or_else(|| node.child_by_field_name("object"))
        .or_else(|| node.child_by_field_name("argument"))
        .or_else(|| {
            node.child_by_field_name("function").and_then(|function| {
                function
                    .child_by_field_name("object")
                    .or_else(|| function.child_by_field_name("operand"))
                    .or_else(|| function.child_by_field_name("argument"))
            })
        })
    {
        subjects.extend(extract_value_refs(receiver, bytes, roots));
    }
    subjects
}
