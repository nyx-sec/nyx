//! Ownership comparisons and authorization derived from SQL statements.

use super::bindings::first_identifier_name;
use super::rows::unwrap_try_like;
use super::{UnitState, call_name, extract_value_refs, named_children, span, text};
use crate::auth_analysis::config::{AuthAnalysisRules, canonical_name, strip_quotes};
use crate::auth_analysis::model::{AuthCheck, AuthCheckKind, ValueRef, ValueSourceKind};
use crate::labels::bare_method_name;
use std::collections::HashSet;
use tree_sitter::Node;

/// B3: detect `let X = …prepare(LIT)…` / `let X = …query(LIT)…`
/// where the SQL literal classifies as authorization-gated.  When
/// matched: insert `X` into `state.authorized_sql_vars` and synthesise
/// a `Membership` `AuthCheck` at the `let`'s line whose subjects
/// include `X` and the value-refs from the SQL call's bind args
/// (e.g. `user.id` in `.bind(user.id)`).  Downstream uses of `X`'s
/// columns are then transitively covered through `row_field_vars`.
pub(super) fn collect_sql_authorized_binding(
    node: Node<'_>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
    state: &mut UnitState,
) {
    if rules.acl_tables.is_empty() && !sql_direct_user_id_enabled() {
        return;
    }
    let Some(pattern) = node.child_by_field_name("pattern") else {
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
    let Some((sql_call, bind_arg_refs)) = find_authorized_sql_call_in_chain(value, bytes, rules)
    else {
        return;
    };

    state.authorized_sql_vars.insert(var_name.clone());

    let mut subjects = bind_arg_refs;
    subjects.push(ValueRef {
        source_kind: ValueSourceKind::Identifier,
        name: var_name,
        base: None,
        field: None,
        index: None,
        span: span(node),
    });
    let line = node.start_position().row + 1;
    state.auth_checks.push(AuthCheck {
        kind: AuthCheckKind::Membership,
        callee: "(sql ACL)".into(),
        subjects,
        span: span(sql_call),
        line,
        args: Vec::new(),
        condition_text: None,
        is_route_level: false,
        dominates_body: false,
    });
}

/// Always true, the direct-user-id-predicate path in
/// `sql_semantics::classify_sql_query` doesn't depend on the ACL
/// table list, so we still want to walk `let X = …query(LIT)…`
/// chains even when the user hasn't configured any ACL tables.
/// Kept as a function so future tuning can disable this path.
fn sql_direct_user_id_enabled() -> bool {
    true
}

/// Walk down a chain of method calls (`a.b().c().d()`) looking for a
/// call whose method matches a SQL prepare/query verb and whose first
/// argument is a string literal classifying as auth-gated.  Returns
/// the matching call node along with the value-refs collected from
/// the *outer* chain's argument list (the call that bound the user
/// id, e.g. `.bind(user.id)`).
fn find_authorized_sql_call_in_chain<'tree>(
    value: Node<'tree>,
    bytes: &[u8],
    rules: &AuthAnalysisRules,
) -> Option<(Node<'tree>, Vec<ValueRef>)> {
    let mut bind_arg_refs: Vec<ValueRef> = Vec::new();
    let mut cur = unwrap_try_like(value);
    let mut steps = 0;
    while steps < 16 {
        steps += 1;
        if !matches!(
            cur.kind(),
            "call_expression" | "call" | "method_invocation" | "method_call_expression"
        ) {
            return None;
        }
        // Collect any non-literal arg value-refs from this call ,
        // these typically include the bound user id (e.g.
        // `.bind(user.id)` → adds `user.id` as a subject).
        if let Some(args_node) = cur.child_by_field_name("arguments") {
            for arg in named_children(args_node) {
                if matches!(
                    arg.kind(),
                    "string_literal" | "raw_string_literal" | "string"
                ) {
                    continue;
                }
                bind_arg_refs.extend(extract_value_refs(arg, bytes, None));
            }
        }

        let callee = call_name(cur, bytes);
        let last_segment = bare_method_name(&callee);
        if is_sql_prepare_method(last_segment) {
            // Check first arg is a string literal that classifies
            // as authorized.
            let args = cur
                .child_by_field_name("arguments")
                .map(named_children)
                .unwrap_or_default();
            if let Some(first_arg) = args.first().copied()
                && let Some(literal) = collect_string_literal_text(first_arg, bytes)
                && crate::auth_analysis::sql_semantics::classify_sql_query(
                    &literal,
                    &rules.acl_tables,
                )
                .is_some()
            {
                return Some((cur, bind_arg_refs));
            }
            // Method matched but arg isn't a literal we recognise
            // as authorized, bail.
            return None;
        }

        // Descend through the receiver/object of this call to look
        // for an inner SQL prepare.
        let next = cur
            .child_by_field_name("receiver")
            .or_else(|| {
                cur.child_by_field_name("function").and_then(|fun| {
                    fun.child_by_field_name("object")
                        .or_else(|| fun.child_by_field_name("operand"))
                        .or_else(|| fun.child_by_field_name("argument"))
                        .or_else(|| fun.child_by_field_name("value"))
                })
            })
            .or_else(|| cur.child_by_field_name("object"));
        let next = next?;
        cur = unwrap_try_like(next);
    }
    None
}

/// Recognised SQL prepare/query method names. Matched against the
/// last segment of the callee.  String comparison only, we don't
/// constrain the receiver to a specific type; known DB connection
/// receivers are classified by the sink-class type gate, and this
/// list is the orthogonal verb axis.
fn is_sql_prepare_method(method: &str) -> bool {
    matches!(
        method,
        "prepare"
            | "query"
            | "query_one"
            | "query_all"
            | "query_as"
            | "query_map"
            | "query_row"
            | "query_scalar"
            | "fetch"
            | "fetch_one"
            | "fetch_all"
            | "fetch_optional"
            | "fetch_scalar"
            | "execute"
            | "exec"
    )
}

/// Extract the string content from a Rust string literal node, joining
/// adjacent fragments (e.g. `"a" "b"` becomes `"ab"`).  Returns `None`
/// when the node isn't a string literal at all.
fn collect_string_literal_text(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "string_literal" | "raw_string_literal" => {
            let mut buf = String::new();
            let mut found = false;
            for child in named_children(node) {
                if child.kind() == "string_content" {
                    buf.push_str(&text(child, bytes));
                    found = true;
                }
            }
            if found {
                Some(buf)
            } else {
                Some(strip_quotes(&text(node, bytes)))
            }
        }
        "string" | "template_string" | "interpreted_string_literal" => {
            Some(strip_quotes(&text(node, bytes)))
        }
        _ => None,
    }
}

/// Detect the `if OWNER != SELF { return ... }` (or `==` with `else`
/// early-exit) row-level ownership-equality pattern and emit a
/// synthetic `AuthCheck { kind: Ownership }`.  The AuthCheck is
/// back-dated to the row's `let` line, and populated with the row's
/// original fetch arguments as subjects, so the row-fetching call
/// (e.g. `db.query_one(.., &[doc_id])`) is also covered.
pub(super) fn detect_ownership_equality_check(
    if_node: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) {
    let Some(condition_raw) = if_node.child_by_field_name("condition") else {
        return;
    };
    let Some(consequence) = if_node.child_by_field_name("consequence") else {
        return;
    };
    let alternative = if_node.child_by_field_name("alternative");
    let condition = unwrap_parens_local(condition_raw);
    if condition.kind() != "binary_expression" {
        return;
    }
    let Some(operator) = binary_operator_text(condition, bytes) else {
        return;
    };
    let is_ne = matches!(operator.as_str(), "!=" | "!==" | "ne");
    let is_eq = matches!(operator.as_str(), "==" | "===" | "eq");
    if !is_ne && !is_eq {
        return;
    }
    let Some((left, right)) = binary_operands(condition) else {
        return;
    };

    let fail_branch = if is_ne {
        consequence
    } else if let Some(alt) = alternative {
        resolve_else_block(alt)
    } else {
        return;
    };

    if !branch_has_early_exit(fail_branch, bytes) {
        return;
    }

    let left_refs = extract_value_refs(left, bytes, state.request_roots.as_ref());
    let right_refs = extract_value_refs(right, bytes, state.request_roots.as_ref());

    let (owner_ref, _self_ref) = match (
        pick_owner_field_ref(&left_refs),
        pick_self_actor_ref(&right_refs, &state.self_actor_vars),
    ) {
        (Some(o), Some(s)) => (o, s),
        _ => match (
            pick_owner_field_ref(&right_refs),
            pick_self_actor_ref(&left_refs, &state.self_actor_vars),
        ) {
            (Some(o), Some(s)) => (o, s),
            _ => return,
        },
    };

    // `if actor.id != orig.creator_id`: the owner field is read straight off
    // the fetched row, so the row is the root of the chain.
    let row_binding = state
        .row_field_vars
        .get(&owner_ref.name)
        .cloned()
        .or_else(|| {
            let root = owner_ref.base.as_deref()?.split('.').next()?;
            state
                .row_population_data
                .contains_key(root)
                .then(|| root.to_string())
        });
    let if_line = if_node.start_position().row + 1;
    let if_span = span(if_node);
    let condition_text = text(condition, bytes);

    // The binding the check reads is the nearest fetch of the row above it.
    let nearest_binding = row_binding.as_ref().and_then(|row| {
        let bindings = state.row_population_data.get(row)?;
        let nearest = bindings
            .iter()
            .filter(|(line, _)| *line <= if_line)
            .max_by_key(|(line, _)| *line)
            .or_else(|| bindings.first())?;
        Some((row, nearest))
    });
    let (check_line, mut subjects) = match nearest_binding {
        // Only the row itself is a subject. The ids the row was fetched with
        // are covered through the row-population reverse-walk; listing them
        // here would let the `data` base of `data.message_id` match any other
        // request field (`data.second_id`) as related.
        Some((row, (row_line, _))) => {
            let subjects = vec![ValueRef {
                source_kind: ValueSourceKind::Identifier,
                name: row.clone(),
                base: None,
                field: None,
                index: None,
                span: if_span,
            }];
            (*row_line, subjects)
        }
        None => match row_binding.as_ref() {
            Some(row) => (
                if_line,
                vec![ValueRef {
                    source_kind: ValueSourceKind::Identifier,
                    name: row.clone(),
                    base: None,
                    field: None,
                    index: None,
                    span: if_span,
                }],
            ),
            None => (if_line, Vec::new()),
        },
    };
    subjects.push(owner_ref);

    state.auth_checks.push(AuthCheck {
        kind: AuthCheckKind::Ownership,
        callee: "(row ownership equality)".into(),
        subjects,
        span: if_span,
        line: check_line,
        args: Vec::new(),
        condition_text: Some(condition_text),
        is_route_level: false,
        dominates_body: false,
    });
}

/// Go: `if me != targetID { return }`, or that comparison as one term of
/// `err != nil || me != targetID`, as a direct statement of a function body,
/// where `me` holds the caller's own id.  Past the guard the other operand
/// equals the caller's id: a request id that names the caller, or the owner
/// column of a row the caller owns.  Records an ownership check at the `if`
/// line on that request id, or on the ids the row was looked up by, so it
/// covers the operations after the guard.  The lookup that read the column
/// ran before the guard and is judged as before.  A guard nested in a branch
/// or one that falls through covers nothing.
pub(super) fn detect_go_actor_equality_guard(
    if_node: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) {
    if state.self_actor_id_vars.is_empty() {
        return;
    }
    let Some(condition) = if_node.child_by_field_name("condition") else {
        return;
    };
    if go_exit_guard_body(if_node, bytes).is_none() {
        return;
    }
    let is_actor = |node: Node<'_>| {
        node.kind() == "identifier" && state.self_actor_id_vars.contains(&text(node, bytes))
    };
    let mut subjects = Vec::new();
    for term in chain_terms(condition, "||", bytes) {
        if term.kind() != "binary_expression"
            || binary_operator_text(term, bytes).as_deref() != Some("!=")
        {
            continue;
        }
        let Some((left, right)) = binary_operands(term) else {
            continue;
        };
        let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
        let other = match (is_actor(left), is_actor(right)) {
            (true, false) => right,
            (false, true) => left,
            _ => continue,
        };
        // A field of a request struct (`body.UserID`) would make every other
        // field of the same struct look related, so only a plain local counts.
        if other.kind() != "identifier" {
            continue;
        }
        let name = text(other, bytes);
        match state.sql_scan_keys.get(&name) {
            // A column a lookup read: the guard pins the row that lookup
            // found, named by its row filters.  The lookup itself ran
            // before the guard.
            Some(Some(keys)) => subjects.extend(keys.iter().cloned()),
            // Read by a lookup but written again since, or found by
            // filters that are not known.
            Some(None) => {}
            None => {
                let rows = state
                    .row_derived_from
                    .get(&name)
                    .cloned()
                    .flatten()
                    .unwrap_or_default();
                for local in std::iter::once(name).chain(rows) {
                    subjects.push(ValueRef {
                        source_kind: ValueSourceKind::Identifier,
                        name: local,
                        base: None,
                        field: None,
                        index: None,
                        span: span(other),
                    });
                }
            }
        }
    }
    if subjects.is_empty() {
        return;
    }
    state.auth_checks.push(AuthCheck {
        kind: AuthCheckKind::Ownership,
        callee: "(actor id equality)".into(),
        subjects,
        span: span(if_node),
        line: if_node.start_position().row + 1,
        args: Vec::new(),
        condition_text: Some(text(condition, bytes)),
        is_route_level: false,
        dominates_body: false,
    });
}

/// Go: the function body an `if` guards, when the `if` is a direct statement
/// of that body and its consequence leaves the function (`if cond { return
/// }`).  Everything after it in the body runs only when `cond` is false.
pub(super) fn go_exit_guard_body<'t>(if_node: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    let consequence = if_node.child_by_field_name("consequence")?;
    // A Go block wraps its statements in a `statement_list`.
    let statements = match named_children(consequence).as_slice() {
        [list] if list.kind() == "statement_list" => *list,
        _ => consequence,
    };
    if !branch_has_early_exit(statements, bytes) {
        return None;
    }
    enclosing_function_body(if_node)
}

/// The body block when `stmt` is a direct statement of a Go function, method
/// or function literal body.
pub(super) fn enclosing_function_body(stmt: Node<'_>) -> Option<Node<'_>> {
    let mut parent = stmt.parent()?;
    if parent.kind() == "statement_list" {
        parent = parent.parent()?;
    }
    if parent.kind() != "block" {
        return None;
    }
    let function = parent.parent()?;
    matches!(
        function.kind(),
        "function_declaration" | "method_declaration" | "func_literal"
    )
    .then_some(parent)
}

/// The operands of a chain of `joiner` (`a || b || (c || d)` for `||`), in
/// source order, parentheses removed.  Any other expression is one term.
pub(super) fn chain_terms<'t>(node: Node<'t>, joiner: &str, bytes: &[u8]) -> Vec<Node<'t>> {
    let mut terms = Vec::new();
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        let node = unwrap_parens_local(node);
        if node.kind() == "binary_expression"
            && binary_operator_text(node, bytes).as_deref() == Some(joiner)
            && let Some((left, right)) = binary_operands(node)
        {
            stack.push(right);
            stack.push(left);
            continue;
        }
        terms.push(node);
    }
    terms
}

pub(super) fn unwrap_parens_local(node: Node<'_>) -> Node<'_> {
    if node.kind() == "parenthesized_expression"
        && let Some(inner) = node.named_child(0)
    {
        return unwrap_parens_local(inner);
    }
    node
}

pub(super) fn binary_operator_text(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if let Some(op) = node.child_by_field_name("operator") {
        let value = text(op, bytes);
        if !value.is_empty() {
            return Some(value);
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if !child.is_named() {
            let value = text(child, bytes);
            if !value.is_empty() {
                return Some(value);
            }
        }
    }
    None
}

pub(super) fn binary_operands<'tree>(node: Node<'tree>) -> Option<(Node<'tree>, Node<'tree>)> {
    if let (Some(left), Some(right)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
    ) {
        return Some((left, right));
    }
    let children = named_children(node);
    match children.as_slice() {
        [left, right] => Some((*left, *right)),
        _ => None,
    }
}

fn resolve_else_block(alt: Node<'_>) -> Node<'_> {
    // Rust wraps the else branch in an `else_clause` with the block
    // as a named child. Other grammars differ, so we walk defensively.
    if alt.kind() == "else_clause"
        && let Some(block) = named_children(alt).into_iter().next()
    {
        return block;
    }
    alt
}

pub(super) fn branch_has_early_exit(branch: Node<'_>, bytes: &[u8]) -> bool {
    named_children(branch)
        .into_iter()
        .any(|n| node_is_early_exit(n, bytes))
}

fn node_is_early_exit(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "return_expression" | "return_statement" => true,
        // Throwing aborts execution flow.  Common in JS/TS / Java
        // (`throw new ForbiddenException()`), Python (`raise ...`),
        // Ruby (`raise ...`).
        "throw_statement" | "throw_expression" | "raise_statement" => true,
        // A call whose callee name is in the framework denial set
        // (`notFound()` / `redirect()` / `abort()` / `forbidden()` /
        // `unauthorized()` / etc.) terminates the request.  These
        // helpers either throw under the hood (Next.js, Flask) or
        // exit the process (`process.exit`, `sys.exit`).
        "call_expression" | "call" | "method_invocation" => is_denial_call(node, bytes),
        "expression_statement" => named_children(node)
            .into_iter()
            .any(|n| node_is_early_exit(n, bytes)),
        _ => false,
    }
}

/// Recognise calls that act as request-terminating denial helpers.
///
/// The callee name is matched against a curated set of framework
/// idioms.  This is read in `node_is_early_exit` from inside the
/// row-ownership-equality detector, where the ambient context already
/// requires an `owner.field` vs. `self.id` binary comparison; the
/// denial-call match is only the early-exit witness, not the auth
/// signal itself.
fn is_denial_call(call_node: Node<'_>, bytes: &[u8]) -> bool {
    let Some(callee_node) = call_node
        .child_by_field_name("function")
        .or_else(|| call_node.child_by_field_name("name"))
    else {
        return false;
    };
    let callee_text = text(callee_node, bytes);
    let trimmed = callee_text.trim();
    let leaf = trimmed.rsplit('.').next().unwrap_or(trimmed);
    let leaf = leaf.rsplit("::").next().unwrap_or(leaf);
    matches!(
        leaf,
        "notFound"
            | "redirect"
            | "permanentRedirect"
            | "unauthorized"
            | "forbidden"
            | "abort"
            | "halt"
    )
}

pub(in crate::auth_analysis::extract) fn is_owner_field_subject(subject: &ValueRef) -> bool {
    let raw = match subject.source_kind {
        ValueSourceKind::ArrayIndex => subject.base.as_deref().unwrap_or(&subject.name),
        _ => subject
            .field
            .as_deref()
            .or(subject.base.as_deref())
            .unwrap_or(&subject.name),
    };
    is_owner_field_name(raw)
}

pub(super) fn is_owner_field_name(raw: &str) -> bool {
    let key = canonical_name(raw);
    matches!(
        key.as_str(),
        "userid"
            | "ownerid"
            | "authorid"
            | "createdby"
            | "uploaderid"
            | "updatedby"
            | "submittedby"
            | "assignedto"
            | "creatorid"
            | "postedby"
    )
}

pub(in crate::auth_analysis::extract) fn is_self_actor_subject(subject: &ValueRef) -> bool {
    // `req.user.id`, `session.user.id`, `ctx.session.user.id`, etc.
    if subject.source_kind == ValueSourceKind::Session
        && subject
            .base
            .as_deref()
            .is_some_and(is_self_session_base_local)
    {
        return true;
    }
    // Plain member chains that name the caller directly: `user.id`,
    // `current_user.id`, `actor.id`. A3 widens this set via
    // `self_actor_vars`.
    let Some(field) = subject.field.as_deref() else {
        return false;
    };
    if !field.eq_ignore_ascii_case("id") {
        return false;
    }
    let Some(base) = subject.base.as_deref() else {
        return false;
    };
    let last = base.rsplit('.').next().unwrap_or(base);
    matches!(
        last,
        "user" | "current_user" | "currentUser" | "actor" | "current_actor"
    )
}

fn is_self_session_base_local(base: &str) -> bool {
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
    )
}

fn pick_owner_field_ref(refs: &[ValueRef]) -> Option<ValueRef> {
    refs.iter().find(|v| is_owner_field_subject(v)).cloned()
}

/// The caller's id on one side of an owner comparison: the usual `req.user.id`
/// shapes, or an id field reached through a binding known to be the caller
/// (`local_user_view.person.id` with `local_user_view` in `self_actor_vars`).
fn pick_self_actor_ref(refs: &[ValueRef], self_actor_vars: &HashSet<String>) -> Option<ValueRef> {
    refs.iter()
        .find(|v| {
            is_self_actor_subject(v)
                || (v
                    .field
                    .as_deref()
                    .is_some_and(|f| matches!(f, "id" | "person_id" | "user_id"))
                    && v.base
                        .as_deref()
                        .and_then(|b| b.split('.').next())
                        .is_some_and(|root| self_actor_vars.contains(root)))
        })
        .cloned()
}
