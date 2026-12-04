//! Tracking the authenticated actor, session identity, and scoped aliases.

use super::bindings::first_identifier_name;
use super::values::{classify_member_chain, subscript_value_ref};
use super::{UnitState, call_name, member_chain, named_children, text};
use crate::auth_analysis::config::{AuthAnalysisRules, strip_quotes};
use crate::auth_analysis::model::ValueSourceKind;
use crate::auth_analysis::naming::{
    is_actor_ref_text, is_session_identity_key, is_session_identity_ref, is_session_store_receiver,
};
use crate::labels::bare_method_name;
use std::collections::HashSet;
use tree_sitter::Node;

/// A3: record `let V = CALL(..)` (or `.await?` / `?` / reference
/// chains wrapping such a call) where `CALL` matches a configured
/// login-guard or authorization-check name. `V` is then treated as the
/// authenticated actor, `V.id`-shaped subjects are actor context and
/// shouldn't be flagged as foreign scoped IDs.
pub(super) fn collect_self_actor_binding(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    // Rust `let_declaration` exposes `pattern`; JS/TS
    // `variable_declarator` exposes `name`. Try both so the same
    // recognition fires across languages.
    let Some(pattern) = node
        .child_by_field_name("pattern")
        .or_else(|| node.child_by_field_name("name"))
    else {
        return;
    };
    let Some(value) = node.child_by_field_name("value") else {
        return;
    };

    // Destructuring: `const { user } = ctx.session;` /
    // `const { user } = await getServerSession();` /
    // `const { id } = req.user;`.  These bind LOCAL variables that are
    // semantically the actor (or the actor's id), and the existing
    // single-ident path can't see them because `first_identifier_name`
    // either picks the wrong key when several are destructured or
    // misses the session-container RHS shape entirely.
    if pattern.kind() == "object_pattern" {
        collect_destructured_self_actor_binding(pattern, value, bytes, rules, state);
        return;
    }

    let Some(var_name) = first_identifier_name(pattern, bytes) else {
        return;
    };
    if var_name.is_empty() {
        return;
    }
    // `const user = ctx.state.user` / `req.user` / `ctx.state.auth.user`
    // copies the authenticated actor into a local.
    if value_is_self_actor_call(value, bytes, rules) || value_is_self_actor_base_chain(value, bytes)
    {
        state.self_actor_vars.insert(var_name);
    }
}

/// Pattern is `object_pattern` (JS/TS destructure).  Walk the keys and
/// classify the RHS to decide what each destructured local should
/// register as:
///
/// * `const { user } = ctx.session` / `const { user } = await
///   getServerSession()`, RHS is a session container, so a
///   destructured `user` (or `currentUser`) becomes the unit's
///   self-actor binding.
/// * `const { id } = req.user` / `const { userId } = session.user` ,
///   RHS is the canonical authed-user base from
///   `is_self_scoped_session_base_text`, so a destructured `id` /
///   `userId` / `user_id` / `uid` becomes a self-actor-id binding.
/// * `const { user } = await loginGuardCall()`, also accepted
///   because `value_is_self_actor_call` already covers the
///   `let user = require_auth(..)` shape; we lift that recognition
///   into the destructure case so callers can extract the actor in a
///   single statement.
///
/// Each `pair_pattern` entry distinguishes the destructured KEY (the
/// shape of the RHS source) from the bound LOCAL (what we add to the
/// state set).  Shorthand patterns reuse the key as the local.
fn collect_destructured_self_actor_binding(
    pattern: Node<'_>,
    value: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    // Two recognition paths run in sequence:
    //   1. Static classify_destructure_rhs: hard-coded session-container
    //      / self-actor-base / self-actor-call shapes.
    //   2. Dynamic self_scoped_session_bases lookup: if the RHS is a
    //      chain (or bare identifier) `<X>` and `<X>.user` was added to
    //      `self_scoped_session_bases` by an earlier TRPC param scan,
    //      the destructured `user` key is the actor.  Closes the
    //      cal.com `({ ctx, input }: Options) => { const { user } = ctx; }`
    //      shape where ctx is the TRPC-typed param.
    let kind = classify_destructure_rhs(value, bytes, rules);
    let trpc_ctx_path = lookup_trpc_ctx_destructure_match(value, bytes, state);

    if kind == DestructureRhsKind::None && trpc_ctx_path.is_none() {
        return;
    }

    for idx in 0..pattern.named_child_count() {
        let Some(child) = pattern.named_child(idx as u32) else {
            continue;
        };
        let (key, local) = match child.kind() {
            // `{ user }`, key and local are the same identifier.
            "shorthand_property_identifier_pattern" => {
                let name = text(child, bytes);
                (name.clone(), name)
            }
            // `{ user = default }`, left is the shorthand key/local.
            "object_assignment_pattern" => {
                let Some(left) = child.child_by_field_name("left") else {
                    continue;
                };
                let name = if matches!(
                    left.kind(),
                    "identifier" | "shorthand_property_identifier_pattern"
                ) {
                    text(left, bytes)
                } else {
                    first_identifier_name(left, bytes).unwrap_or_default()
                };
                (name.clone(), name)
            }
            // `{ user: localName }`, `key` and `value` fields are
            // distinct (key from RHS source, local in our scope).
            "pair_pattern" => {
                let key_node = child.child_by_field_name("key");
                let local_node = child.child_by_field_name("value");
                let (Some(k), Some(v)) = (key_node, local_node) else {
                    continue;
                };
                let key = text(k, bytes);
                let local = first_identifier_name(v, bytes).unwrap_or_default();
                (key, local)
            }
            _ => continue,
        };
        if kind != DestructureRhsKind::None {
            process_destructure_entry(&key, &local, kind, state);
        }
        // Dynamic-set lift: when the RHS resolves to an `<X>` whose
        // `<X>.user` was added to `self_scoped_session_bases`, the
        // destructured `user` key is the actor.  This closes the
        // chained TRPC shape `({ ctx }: Options) => { const { user }
        // = ctx; }` where the param-level pre-pass marked `ctx.user`
        // earlier in the unit.
        if let Some(rhs_path) = trpc_ctx_path.as_deref()
            && key.eq_ignore_ascii_case("user")
            && !local.is_empty()
        {
            let _ = rhs_path; // path itself is not stored; presence is the signal
            state.self_actor_vars.insert(local);
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DestructureRhsKind {
    /// RHS is a session container, the destructured `user` field
    /// resolves to the authenticated actor.  Examples: `ctx.session`,
    /// `req.session`, `session`, `await getServerSession()`,
    /// `getSession()`.
    SessionContainer,
    /// RHS is the authed-user base itself (`req.user`, `session.user`,
    /// `ctx.session.user`).  A destructured `id` field is the actor's
    /// own id.
    SelfActorBase,
    /// RHS is not a session/actor source, destructure is irrelevant
    /// for self-actor recognition.
    None,
}

/// When the destructure RHS is `<chain>` (an identifier or member
/// chain), return `Some(chain_text)` if `<chain_text>.user` was added
/// to `state.self_scoped_session_bases` by an earlier
/// `collect_trpc_ctx_param` call.  Used to mark the destructured
/// `user` shorthand as a self-actor binding when extracting it from a
/// TRPC ctx param's local, `({ ctx }: Options) => { const { user }
/// = ctx; }`.
fn lookup_trpc_ctx_destructure_match(
    node: Node<'_>,
    bytes: &[u8],
    state: &UnitState,
) -> Option<String> {
    if state.self_scoped_session_bases.is_empty() {
        return None;
    }
    let chain_text = chain_text_from_value(node, bytes)?;
    if chain_text.is_empty() {
        return None;
    }
    let candidate = format!("{chain_text}.user");
    if state.self_scoped_session_bases.contains(&candidate) {
        Some(chain_text)
    } else {
        None
    }
}

/// Reduce an RHS expression to its dotted chain text, walking through
/// `await`/parens/non-null wrappers.  Returns `None` for shapes that
/// aren't a pure identifier/member-chain (e.g. a call result, a
/// template literal, an object-literal expression).
fn chain_text_from_value(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" => {
            let t = text(node, bytes);
            if t.is_empty() { None } else { Some(t) }
        }
        "field_expression" | "member_expression" | "field_access" | "scoped_identifier" => {
            let chain = member_chain(node, bytes);
            if chain.is_empty() {
                None
            } else {
                Some(chain.join("."))
            }
        }
        "type_cast_expression"
        | "as_expression"
        | "cast_expression"
        | "parenthesized_expression"
        | "non_null_expression"
        | "await_expression"
        | "try_expression" => {
            let inner = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("expression"));
            if let Some(v) = inner
                && let Some(t) = chain_text_from_value(v, bytes)
            {
                return Some(t);
            }
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if let Some(t) = chain_text_from_value(child, bytes) {
                    return Some(t);
                }
            }
            None
        }
        _ => None,
    }
}

fn classify_destructure_rhs(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
) -> DestructureRhsKind {
    if value_is_self_actor_call(node, bytes, rules) {
        return DestructureRhsKind::SessionContainer;
    }
    if value_is_session_provider_chain(node, bytes) {
        return DestructureRhsKind::SessionContainer;
    }
    if value_is_self_actor_base_chain(node, bytes) {
        return DestructureRhsKind::SelfActorBase;
    }
    DestructureRhsKind::None
}

fn process_destructure_entry(
    key: &str,
    local: &str,
    kind: DestructureRhsKind,
    state: &mut UnitState,
) {
    if key.is_empty() || local.is_empty() {
        return;
    }
    let key_lower = key.to_ascii_lowercase();
    match kind {
        DestructureRhsKind::SessionContainer => {
            if matches!(key_lower.as_str(), "user" | "currentuser" | "current_user") {
                state.self_actor_vars.insert(local.to_string());
            }
        }
        DestructureRhsKind::SelfActorBase => {
            if matches!(key_lower.as_str(), "id" | "userid" | "user_id" | "uid") {
                state.self_actor_id_vars.insert(local.to_string());
            }
        }
        DestructureRhsKind::None => {}
    }
}

/// True when `node` (after walking through `await`/parens/non-null
/// wrappers) is a session-container expression, a chain ending in
/// `.session` / `.state.session` / a bare `session` identifier, or a
/// call to a known session-getter (`getServerSession()`,
/// `getSession()`).  Distinct from `value_is_self_actor_call` which
/// matches login-guard / authorization-check callees configured per
/// language.
fn value_is_session_provider_chain(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "field_expression" | "member_expression" | "field_access" | "scoped_identifier" => {
            let chain = member_chain(node, bytes);
            if chain.is_empty() {
                return false;
            }
            let joined = chain.join(".");
            // Bare session containers, `ctx.session`, `req.session`,
            // `request.session`, plus the Koa `ctx.state` shape.
            matches!(
                joined.as_str(),
                "ctx.session"
                    | "ctx.state"
                    | "ctx.state.auth"
                    | "req.session"
                    | "request.session"
                    | "session"
            )
        }
        "identifier" => {
            let name = text(node, bytes);
            matches!(name.as_str(), "session")
        }
        // Known session-getter calls.  Conservative list, only
        // recogniser shapes that are unambiguously session-providing
        // in the JS/TS ecosystem (NextAuth's `getServerSession` is the
        // dominant one).  `auth()` and `useSession()` are deliberately
        // omitted because their meaning is ambiguous outside of a
        // server-component context and adding them risks
        // over-suppression in non-NextAuth code.
        "call_expression" | "call" => {
            let callee = call_name(node, bytes);
            let last = bare_method_name(&callee);
            matches!(
                last,
                "getServerSession"
                    | "getSession"
                    | "getServerSideSession"
                    | "unstable_getServerSession"
            )
        }
        "type_cast_expression"
        | "as_expression"
        | "cast_expression"
        | "parenthesized_expression"
        | "non_null_expression"
        | "await_expression"
        | "try_expression" => {
            let inner = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("expression"));
            if let Some(v) = inner
                && value_is_session_provider_chain(v, bytes)
            {
                return true;
            }
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if value_is_session_provider_chain(child, bytes) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// True when `node` is the canonical authed-user base from
/// `is_self_scoped_session_base_text` (e.g. `req.user`, `session.user`,
/// `ctx.session.user`).  Used to recognise `const { id } = req.user`
/// so the destructured `id` becomes a self-actor-id.
fn value_is_self_actor_base_chain(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "field_expression" | "member_expression" | "field_access" | "scoped_identifier" => {
            let chain = member_chain(node, bytes);
            if chain.is_empty() {
                return false;
            }
            let joined = chain.join(".");
            is_self_scoped_session_base_text(&joined)
        }
        "type_cast_expression"
        | "as_expression"
        | "cast_expression"
        | "parenthesized_expression"
        | "non_null_expression"
        | "await_expression"
        | "try_expression" => {
            let inner = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("expression"));
            if let Some(v) = inner
                && value_is_self_actor_base_chain(v, bytes)
            {
                return true;
            }
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if value_is_self_actor_base_chain(child, bytes) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// Detect `let X = V.id` (or `(V.id as ..).into()`, `V.id.into()`,
/// `V.user_id`, `V.uid`, `V.userId`) where `V` is in `self_actor_vars`.
/// `X` is then a transitive copy of the authenticated actor's id and
/// is recorded in `self_actor_id_vars` so subjects of that name count
/// as actor context, not as foreign scoped IDs.
///
/// Closes a real-repo FP cluster: route handlers idiomatically reduce
/// the authed user to a scalar id and reuse it across many SQL params
/// (`let uid = user.id; query_all(.., &[uid]); query_all(.., &[uid])`).
/// The original `V.id`-shape recognition only covered direct subject
/// expressions; this captures the common copy-and-pass shape.
pub(super) fn collect_self_actor_id_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    // Rust `let_declaration` exposes `pattern`; JS/TS
    // `variable_declarator` exposes `name`.
    let Some(pattern) = node
        .child_by_field_name("pattern")
        .or_else(|| node.child_by_field_name("name"))
    else {
        return;
    };
    let Some(var_name) = first_identifier_name(pattern, bytes) else {
        return;
    };
    if var_name.is_empty() {
        return;
    }
    let Some(value) = node.child_by_field_name("value") else {
        return;
    };
    if value_is_self_actor_id_field(value, bytes, &state.self_actor_vars)
        || value_is_self_scoped_session_id_chain(value, bytes, &state.foreign_session_names)
    {
        state.self_actor_id_vars.insert(var_name);
    }
}

/// Does `node` resolve to a `V.id` / `V.user_id` / `V.uid` / `V.userId`
/// field access where `V` is in `actor_vars`?  Walks through common
/// wrappers: `try_expression`, `await_expression`, `parenthesized_expression`,
/// `reference_expression`, `type_cast_expression` (`v.id as i64`),
/// and `call_expression` for chained `.into()` / `.to_string()` etc.
fn value_is_self_actor_id_field(
    node: Node<'_>,
    bytes: &[u8],
    actor_vars: &HashSet<String>,
) -> bool {
    match node.kind() {
        "field_expression" | "member_expression" | "field_access" | "scoped_identifier" => {
            let receiver = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("object"));
            let field = node
                .child_by_field_name("field")
                .or_else(|| node.child_by_field_name("property"))
                .or_else(|| node.child_by_field_name("name"));
            let (Some(receiver), Some(field)) = (receiver, field) else {
                return false;
            };
            let receiver_name = text(receiver, bytes);
            let field_name = text(field, bytes);
            if !is_self_actor_id_field_name(&field_name) {
                return false;
            }
            // `local_user_view.person.id`: resolve the root of the receiver
            // chain, as the subject-level check does for `V.person.id`.
            let root = receiver_name
                .trim_start_matches(['&', '*'])
                .split(['.', ':'])
                .next()
                .unwrap_or(&receiver_name);
            let nested_id = matches!(
                field_name.to_ascii_lowercase().as_str(),
                "id" | "user_id" | "userid" | "uid"
            );
            actor_vars.contains(&receiver_name) || (nested_id && actor_vars.contains(root))
        }
        "type_cast_expression"
        | "as_expression"
        | "cast_expression"
        | "parenthesized_expression"
        | "try_expression"
        | "await_expression"
        | "reference_expression" => {
            let value = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("expression"));
            if let Some(v) = value
                && value_is_self_actor_id_field(v, bytes, actor_vars)
            {
                return true;
            }
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if value_is_self_actor_id_field(child, bytes, actor_vars) {
                    return true;
                }
            }
            false
        }
        // `(v.id as i64).into()` / `v.id.to_string()` / `v.id.clone()` ,
        // call on a self-actor id field still propagates self-actor-id.
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            let receiver = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("object"));
            if let Some(r) = receiver {
                // Function field of a method call is `receiver.method` ,
                // walk the receiver subtree for the self-actor id field.
                if value_is_self_actor_id_field(r, bytes, actor_vars) {
                    return true;
                }
                // Also check the receiver of a method-style chain:
                // `(v.id as i64).into()`, `function` is the
                // `field_expression` `(...).into`, whose `value` child
                // is the cast expression.
                if let Some(inner) = r
                    .child_by_field_name("value")
                    .or_else(|| r.child_by_field_name("object"))
                    && value_is_self_actor_id_field(inner, bytes, actor_vars)
                {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

fn is_self_actor_id_field_name(field: &str) -> bool {
    let lower = field.to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "id" | "user_id" | "userid" | "uid" | "email" | "username" | "handle"
    )
}

/// Recognise `let X = session.user.id` (or
/// `req.session.user.id` / `ctx.session.user.id` / `req.user.id` /
/// `request.user.id`, etc.), a copy of the authenticated actor's
/// own id field through one of the canonical session-context chains
/// (the same set `is_self_scoped_session_subject` accepts at use
/// time). Walks through wrappers (`await`, `?.`, parens, casts,
/// trivial method chains like `.toString()`).
///
/// Closes a real-repo FP cluster (cal.com Next.js handlers): the
/// idiomatic shape is `if (session?.user?.id) { const userId =
/// session.user.id; await repo.get(userId); }`. The use site sees
/// a plain `userId` subject, so without binding-time recognition the
/// classifier can't tell it's actor context.
fn value_is_self_scoped_session_id_chain(
    node: Node<'_>,
    bytes: &[u8],
    foreign: &HashSet<String>,
) -> bool {
    if !foreign.is_empty()
        && chain_root_name(node, bytes).is_some_and(|root| foreign.contains(&root))
    {
        return false;
    }
    match node.kind() {
        "field_expression" | "member_expression" | "field_access" | "scoped_identifier" => {
            // Build the dotted chain and reuse the same predicate the
            // subject classifier uses (`matches_session_context` +
            // self-scoped-base check). Doing it via the chain avoids
            // re-implementing the session-context grammar here.
            let chain = member_chain(node, bytes);
            if chain.len() < 2 {
                return false;
            }
            // `req.session.userId`, `session.user_id`: the identity key of a
            // session container.
            if is_session_identity_ref(&chain.join(".")) {
                return true;
            }
            let field = chain.last().expect("len >= 2");
            if !is_self_actor_id_field_name(field) {
                return false;
            }
            let base_chain = &chain[..chain.len() - 1];
            let base = base_chain.join(".");
            classify_member_chain(base_chain) == ValueSourceKind::Session
                && is_self_scoped_session_base_text(&base)
        }
        // `session['user_id']`, `session[:uid]`, `req.session["userId"]`.
        "subscript_expression" | "subscript" | "element_reference" => {
            subscript_value_ref(node, bytes).is_some_and(|value| {
                value.source_kind == ValueSourceKind::Session
                    && is_session_identity_ref(&value.name)
            })
        }
        "type_cast_expression"
        | "as_expression"
        | "cast_expression"
        | "parenthesized_expression"
        | "try_expression"
        | "await_expression"
        | "reference_expression"
        | "non_null_expression" => {
            let value = node
                .child_by_field_name("value")
                .or_else(|| node.child_by_field_name("expression"));
            if let Some(v) = value
                && value_is_self_scoped_session_id_chain(v, bytes, foreign)
            {
                return true;
            }
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if value_is_self_scoped_session_id_chain(child, bytes, foreign) {
                    return true;
                }
            }
            false
        }
        // `(req.user.id as number).toString()` / `session.user.id.toString()`
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            if is_session_identity_store_read(node, bytes) {
                return true;
            }
            let receiver = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("object"));
            if let Some(r) = receiver {
                if value_is_self_scoped_session_id_chain(r, bytes, foreign) {
                    return true;
                }
                if let Some(inner) = r
                    .child_by_field_name("value")
                    .or_else(|| r.child_by_field_name("object"))
                    && value_is_self_scoped_session_id_chain(inner, bytes, foreign)
                {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// `session.get('user_id')`, `ctx.Session.Get("uid")`, `session.fetch(:user_id)`:
/// a read of an identity key from a session store, whatever the language's
/// accessor spelling.  The key must be a string or symbol literal naming the
/// caller's own id, so `sess.Get(name)` and `ctx.Req.Form.Get("uid")` (the
/// request, not the store) do not qualify.
fn is_session_identity_store_read(call: Node<'_>, bytes: &[u8]) -> bool {
    let callee = call_name(call, bytes);
    let Some((receiver, method)) = callee.rsplit_once('.') else {
        return false;
    };
    if !matches!(method, "get" | "Get" | "fetch" | "Fetch") || !is_session_store_receiver(receiver)
    {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let Some(first) = args.named_child(0) else {
        return false;
    };
    if !matches!(
        first.kind(),
        "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "simple_symbol"
            | "string_content"
    ) {
        return false;
    }
    is_session_identity_key(&strip_quotes(&text(first, bytes)))
}

/// Left and right side of a one-name binding: Python/Ruby `uid = ...`, Go
/// `uid := ...` and `var uid = ...`.  The right side is the only expression
/// of a Go expression list; `None` for anything else.
fn single_binding_sides<'a>(node: Node<'a>, bytes: &[u8]) -> Option<(String, Node<'a>)> {
    let left = node
        .child_by_field_name("left")
        .or_else(|| node.child_by_field_name("name"))?;
    let right = node
        .child_by_field_name("right")
        .or_else(|| node.child_by_field_name("value"))?;
    let first_of = |n: Node<'a>| -> Option<Node<'a>> {
        if n.kind() == "expression_list" || n.kind() == "identifier_list" {
            n.named_child(0)
        } else {
            Some(n)
        }
    };
    let left = first_of(left)?;
    if !matches!(left.kind(), "identifier" | "instance_variable") {
        return None;
    }
    let right = if right.kind() == "expression_list" {
        if right.named_child_count() != 1 {
            return None;
        }
        right.named_child(0)?
    } else {
        right
    };
    Some((text(left, bytes), right))
}

/// `uid = session['user_id']`, `uid := sess.Get("uid")`, `id := uid.(int64)`:
/// the local holds the caller's own id from the session store, so it joins
/// `self_actor_id_vars`.  The walk is flow-insensitive, so every binding of the
/// name must be a session identity read: one binding to anything else, before
/// or after, keeps the name out.
pub(super) fn collect_session_identity_alias(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let Some((name, mut rhs)) = single_binding_sides(node, bytes) else {
        return;
    };
    note_foreign_session_name(&name, rhs, bytes, state);
    // A Go type assertion keeps the value: `idSess.(int64)`.
    while matches!(
        rhs.kind(),
        "type_assertion_expression" | "parenthesized_expression"
    ) {
        let Some(inner) = rhs
            .child_by_field_name("operand")
            .or_else(|| rhs.named_child(0))
        else {
            break;
        };
        rhs = inner;
    }
    let identity = if rhs.kind() == "identifier" {
        state.self_actor_id_vars.contains(&text(rhs, bytes))
    } else {
        value_is_self_scoped_session_id_chain(rhs, bytes, &state.foreign_session_names)
    };
    if identity && !state.non_identity_bound_vars.contains(&name) {
        state.self_actor_id_vars.insert(name);
    } else {
        state.self_actor_id_vars.remove(&name);
        state.actor_role_vars.remove(&name);
        state.non_identity_bound_vars.insert(name);
    }
}

/// Record a session-looking local that is bound to request input
/// (`session = request.GET`) or to an HTTP client session
/// (`session = requests.Session()`).
fn note_foreign_session_name(name: &str, rhs: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    if !is_session_store_receiver(name) {
        return;
    }
    let chain = member_chain(rhs, bytes);
    let foreign = if matches!(rhs.kind(), "call" | "call_expression") {
        matches!(
            chain.join(".").as_str(),
            "requests.Session"
                | "requests.session"
                | "httpx.Client"
                | "httpx.AsyncClient"
                | "aiohttp.ClientSession"
        )
    } else {
        // Anything read off the request object that is not its session.
        chain.first().is_some_and(|root| {
            matches!(
                root.to_ascii_lowercase().as_str(),
                "request" | "req" | "params" | "ctx" | "r"
            )
        }) && classify_member_chain(&chain) != ValueSourceKind::Session
            && !chain
                .iter()
                .any(|seg| matches!(seg.to_ascii_lowercase().as_str(), "session" | "sess"))
    };
    if foreign {
        state.foreign_session_names.insert(name.to_string());
    }
}

/// Leftmost identifier of an access chain (`session` in `session.get("k")`,
/// `session["k"]`).
fn chain_root_name(mut node: Node<'_>, bytes: &[u8]) -> Option<String> {
    loop {
        if node.kind() == "identifier" {
            return Some(text(node, bytes));
        }
        node = ["function", "receiver", "object", "operand", "value"]
            .iter()
            .find_map(|f| node.child_by_field_name(f))
            .or_else(|| node.named_child(0))?;
    }
}

/// Calls of a method chain, innermost receiver last: the method name and its
/// argument list.  Handles Python `call(attribute(..))` and Ruby
/// `call(receiver, method, arguments)`.
fn chain_calls<'a>(mut node: Node<'a>, bytes: &[u8]) -> Vec<(String, Option<Node<'a>>)> {
    let mut out = Vec::new();
    loop {
        match node.kind() {
            "call" => {
                if let Some(function) = node.child_by_field_name("function") {
                    let args = node.child_by_field_name("arguments");
                    if function.kind() == "attribute"
                        && let (Some(object), Some(attr)) = (
                            function.child_by_field_name("object"),
                            function.child_by_field_name("attribute"),
                        )
                    {
                        out.push((text(attr, bytes), args));
                        node = object;
                        continue;
                    }
                    out.push((text(function, bytes), args));
                    return out;
                }
                let Some(method) = node.child_by_field_name("method") else {
                    return out;
                };
                out.push((text(method, bytes), node.child_by_field_name("arguments")));
                match node.child_by_field_name("receiver") {
                    Some(receiver) => node = receiver,
                    None => return out,
                }
            }
            "attribute" => match node.child_by_field_name("object") {
                Some(object) => node = object,
                None => return out,
            },
            _ => return out,
        }
    }
}

/// True when some argument of the call is the caller: `visible_to_user(requestor)`,
/// `visible_to_user(user=request.user)`.
fn args_name_actor(args: Node<'_>, bytes: &[u8]) -> bool {
    named_children(args).into_iter().any(|arg| {
        let value = match arg.kind() {
            "keyword_argument" | "pair" => arg.child_by_field_name("value").unwrap_or(arg),
            _ => arg,
        };
        is_actor_ref_text(&text(value, bytes))
    })
}

/// True when a top-level keyword argument pins the rows to the caller:
/// `filter(owner=request.user)`, `where(user_id: current_user.id)`.  An
/// argument nested in `Q(a) | Q(b)` or a block does not count, since it may be
/// one branch of an `or`.
fn args_pin_actor(args: Node<'_>, bytes: &[u8]) -> bool {
    named_children(args).into_iter().any(|arg| {
        // Ruby wraps `where(user_id: x)` pairs in a `hash` only with braces.
        let pairs = if arg.kind() == "hash" {
            named_children(arg)
        } else {
            vec![arg]
        };
        pairs.into_iter().any(|pair| {
            matches!(pair.kind(), "keyword_argument" | "pair")
                && pair
                    .child_by_field_name("value")
                    .is_some_and(|value| is_actor_ref_text(&text(value, bytes)))
        })
    })
}

/// `scope = Project.visible`, `qs = Product.objects.visible_to_user(requestor)`,
/// `qs = Note.objects.filter(owner=request.user)`: the local holds a relation
/// the caller's authorization already confined, so a later
/// `scope.find(params[:id])` can only return rows the caller may see.
pub(super) fn collect_authorization_scoped_alias(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    if rules.authorization_scope_segments.is_empty() && rules.actor_scope_segments.is_empty() {
        return;
    }
    let Some((name, rhs)) = single_binding_sides(node, bytes) else {
        return;
    };
    let calls = chain_calls(rhs, bytes);
    let in_list = |list: &[String], method: &str| list.iter().any(|m| m == method);
    let mut scoped = calls.iter().any(|(method, args)| {
        in_list(&rules.authorization_scope_segments, method)
            || (in_list(&rules.actor_scope_segments, method)
                && args.is_some_and(|a| args_name_actor(a, bytes)))
            || (matches!(
                method.as_str(),
                "filter" | "where" | "filter_by" | "find_by" | "get"
            ) && args.is_some_and(|a| args_pin_actor(a, bytes)))
    });
    if !scoped {
        // `qs = qs.filter(..)` keeps the scope of the relation it extends.
        // A hop through `.model` / `.objects` / `_default_manager` leaves the
        // relation and reaches an unscoped manager again.
        let chain = member_chain(rhs, bytes);
        scoped = chain.len() > 1
            && state.scope_bound_vars.contains(&chain[0])
            && !state.unscoped_bound_vars.contains(&chain[0])
            && !chain[1..].iter().any(|seg| {
                matches!(
                    seg.as_str(),
                    "model"
                        | "objects"
                        | "_default_manager"
                        | "_base_manager"
                        | "class"
                        | "klass"
                        | "constructor"
                        | "__class__"
                )
            });
    }
    if scoped {
        state.scope_bound_vars.insert(name);
    } else {
        state.unscoped_bound_vars.insert(name);
    }
}

/// String-level analogue of `is_self_scoped_session_base` from
/// `checks.rs`. Kept here in the extract layer to avoid a layer
/// dependency; the two lists must stay in sync.
pub(super) fn is_self_scoped_session_base_text(base: &str) -> bool {
    matches!(
        base,
        "req.session.user"
            | "request.session.user"
            | "session.user"
            | "req.session.currentUser"
            | "request.session.currentUser"
            | "session.currentUser"
            | "req.user"
            | "request.user"
            | "req.currentUser"
            | "request.currentUser"
            | "ctx.session.user"
            | "ctx.session.currentUser"
            | "ctx.state.user"
            | "ctx.state.currentUser"
            | "ctx.state.auth.user"
    )
}

/// Does `node` (possibly wrapped in `?`/`.await`/`&`/`match`) resolve
/// to a call whose callee matches `is_login_guard` or
/// `is_authorization_check`? Used to detect `let user =
/// auth::require_auth(..).await?`-style bindings, including the
/// `let user = match require_auth() { Ok(u) => u, Err(_) => return ... }`
/// shape used by Worker / Cloudflare-style handlers that propagate
/// the auth failure response instead of using `?`.
fn value_is_self_actor_call(node: Node<'_>, bytes: &[u8], rules: &AuthAnalysisRules) -> bool {
    match node.kind() {
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            let callee = call_name(node, bytes);
            !callee.is_empty()
                && (rules.is_login_guard(&callee) || rules.is_authorization_check(&callee))
        }
        "try_expression"
        | "await_expression"
        | "reference_expression"
        | "parenthesized_expression"
        | "match_expression" => {
            // For `match SCRUTINEE { ... }`, the scrutinee is the
            // call we care about, if `require_auth().await` is being
            // matched, the `Ok(u) => u` arm gives us a self-actor
            // binding even when `?` isn't usable.  Walk all named
            // children, tree-sitter exposes both the scrutinee and
            // the arms.
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if value_is_self_actor_call(child, bytes, rules) {
                    return true;
                }
            }
            false
        }
        _ => false,
    }
}

/// A3: typed route-handler parameters whose declared type names the
/// authenticated user (e.g. `user: CurrentUser`, `admin: AdminUser`)
/// count as self-actor bindings. Recognized type last-segments:
/// `CurrentUser`, `SessionUser`, `AuthUser`, `AdminUser`,
/// `AuthenticatedUser`, `RequireAuth`, `RequireLogin`, `Authenticated`.
pub(super) fn collect_typed_extractor_self_actor(
    node: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) {
    let Some(pattern) = node.child_by_field_name("pattern") else {
        return;
    };
    let Some(var_name) = first_identifier_name(pattern, bytes) else {
        return;
    };
    if var_name.is_empty() {
        return;
    }
    let Some(ty_node) = node.child_by_field_name("type") else {
        return;
    };
    let ty_text = text(ty_node, bytes);
    if is_self_actor_type_text(&ty_text) {
        state.self_actor_vars.insert(var_name);
    }
}

/// Recognise type names that semantically mean "the authenticated
/// actor" as the type of a function parameter.  Used by
/// `collect_typed_extractor_self_actor` to seed `self_actor_vars` so
/// that downstream `V.id`-shaped subjects on a parameter of one of
/// these types count as actor context, not foreign scoped IDs.
///
/// The recogniser is intentionally type-only, no name heuristic on
/// the variable.  A handler signature
/// `pub async fn handler(.., local_user_view: LocalUserView)` is
/// recognised because the type name matches, not because the
/// parameter is conventionally named `local_user_view`.
///
/// **Two acceptance forms:**
///
/// 1. *Tight exact set*, names whose entire identity is "auth
///    subject": `Authenticated`, `Identity`, `Principal`.  Adding new
///    bare names to this set should be done sparingly; framework
///    types that include `User` should go through the structural
///    form instead.
///
/// 2. *Structural form*, a CamelCase identifier of the shape
///    `<PREFIX>User<SUFFIX>?` where `PREFIX` is one of `Local`,
///    `Current`, `Session`, `Auth`, `Authenticated`, `LoggedIn`,
///    `Admin`, and `SUFFIX` (optional) is one of `View`, `Info`,
///    `Context`, `Session`, `Token`.  Catches `LocalUserView`
///    (lemmy), `LocalUser`, `CurrentUser`, `LoggedInUser`,
///    `AuthenticatedUserContext`, etc.
///
/// **Deliberately *not* matched:**
/// * Bare `User`, too loose; `User` parameters are very often
///   deserialised payloads, not actor extractors.
/// * `UserView`, `UserPreferences`, same reason; the prefix is what
///   carries the auth signal, not the bare `User` segment.
pub(super) fn is_self_actor_type_text(ty: &str) -> bool {
    let trimmed = ty
        .trim()
        .trim_start_matches('&')
        .trim_start_matches("mut ")
        .trim();
    let after_colons = trimmed.rsplit("::").next().unwrap_or(trimmed);
    let base = after_colons
        .split('<')
        .next()
        .unwrap_or(after_colons)
        .trim();
    if matches!(base, "Authenticated" | "Identity" | "Principal") {
        return true;
    }
    matches_self_actor_user_form(base)
}

/// Structural form: `<PREFIX>User<SUFFIX>?` where PREFIX is in the
/// authority-prefix vocabulary and SUFFIX is in the
/// auth-context-suffix vocabulary (or absent).
///
/// Implementation: strip a leading PREFIX, require the remainder to
/// start with `User`, and accept either an exact `User` match or a
/// `User`+SUFFIX match.  Case-sensitive on the segment boundaries
/// because we want CamelCase types only, `localuser` wouldn't be a
/// real Rust type name and matching it would create ambiguity with
/// payload identifiers.
fn matches_self_actor_user_form(base: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "Local",
        "Current",
        "Session",
        "Authenticated",
        "Auth",
        "LoggedIn",
        "Admin",
    ];
    const SUFFIXES: &[&str] = &["View", "Info", "Context", "Session", "Token"];
    for prefix in PREFIXES {
        let Some(rest) = base.strip_prefix(prefix) else {
            continue;
        };
        let Some(after_user) = rest.strip_prefix("User") else {
            continue;
        };
        if after_user.is_empty() {
            return true;
        }
        if SUFFIXES.contains(&after_user) {
            return true;
        }
    }
    false
}
