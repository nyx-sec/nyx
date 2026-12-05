//! Row origins, field aliases, and propagation through row collections.

use super::bindings::first_identifier_name;
use super::{UnitState, call_name, extract_value_refs, member_chain, named_children, text};
use crate::auth_analysis::model::ValueRef;
use crate::labels::bare_method_name;
use tree_sitter::Node;

/// Track `let V = ROW.method(..)` or `let V = ROW.field` so later
/// row-level ownership-equality checks on `V` (or on another var read
/// from the same `ROW`) can be attributed back to `ROW`. See
/// `detect_ownership_equality_check` for the consumer.
pub(super) fn collect_row_field_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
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
    let Some(row_name) = extract_row_receiver_name(value, bytes) else {
        return;
    };
    state.row_field_vars.insert(var_name, row_name);
}

/// Track `let X = BASE.FIELD` (or `BASE.FIELD?` / `(BASE.FIELD).await`)
/// so a downstream sink whose subject is the bare identifier `X` can be
/// matched against row-population args that recorded the original
/// chain text.  Distinct from `collect_row_field_binding`, which only
/// records the receiver name (loses the field).
///
/// Only fires when the value resolves to a member-access node and the
/// resulting chain has at least two segments (`req.community_id`,
/// `data.user.id`, …), single-ident receivers are uninteresting and a
/// chain of length one would just duplicate the binding's own name.
///
/// Defensive: never overwrites an existing entry, first writer wins.
/// Re-binding the same local name (rare in idiomatic Rust) is treated
/// as a separate variable scope; the rest of the analysis already
/// works on the first binding seen during a top-down walk.
pub(super) fn collect_member_alias_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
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
    let target = unwrap_try_like(value);
    if !matches!(
        target.kind(),
        "member_expression"
            | "attribute"
            | "selector_expression"
            | "field_expression"
            | "field_access"
    ) {
        return;
    }
    let chain = member_chain(target, bytes);
    if chain.len() < 2 {
        return;
    }
    let chain_text = chain.join(".");
    state.var_alias_chain.entry(var_name).or_insert(chain_text);
}

/// Record the line and argument value-refs of a `let ROW = CALL(..)`.
/// When A2 synthesises an `AuthCheck` on `ROW` later, we back-date the
/// check to this line and merge the args into its subjects so the
/// original fetch (e.g. `db.query_one(.., &[doc_id])`) is also covered.
///
/// The recorded line is the **call**'s start line, not the
/// `let_declaration`'s.  These differ for multi-line bindings such as
///
/// ```ignore
/// let orig =                         // let_declaration starts here
///     CommentView::read(&mut pool, comment_id, ..).await?;  // call starts here
/// ```
///
/// `has_row_fetch_exemption` looks for a row var "declared at this
/// op's line", where `op.line` is the call site.  Recording the
/// let-line caused the multi-line shape to fall through the exemption
///, surfaced on lemmy's `comment/lock.rs:31`, where every fetch-then-
/// check route handler that wraps the read across two lines was
/// flagged despite a textual auth check on the resulting row.
pub(super) fn collect_row_population(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    // Most languages expose `pattern`/`value` on let / const / var
    // declarations.  Ruby `assignment` uses `left`/`right` instead.
    // JS/TS `variable_declarator` uses `name`/`value`.  Accept any of
    // them; when none is present the node isn't an RHS-bound binding
    // and we skip.
    let Some(pattern) = node
        .child_by_field_name("pattern")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("left"))
    else {
        return;
    };
    // `document.title = title.trim()` edits a field of a row that is already
    // bound.  Reading the object root out of the target would re-bind the row
    // to this call and move its fetch line.
    if is_member_like_target(pattern) {
        return;
    }
    let Some(value) = node
        .child_by_field_name("value")
        .or_else(|| node.child_by_field_name("right"))
    else {
        return;
    };
    if pattern.kind() == "array_pattern"
        && collect_promise_all_population(pattern, value, bytes, state)
    {
        return;
    }
    let Some(var_name) = first_identifier_name(pattern, bytes) else {
        return;
    };
    if var_name.is_empty() || var_name == "_" {
        return;
    }
    // Rust `let row = match fetch(id) { Some(r) => r, None => return .. };`
    // binds the fetched row or leaves.
    let value = if node.kind() == "let_declaration" {
        super::rust_flow::passthrough_match_scrutinee(value, bytes).unwrap_or(value)
    } else {
        value
    };
    for call_node in row_fetch_calls(value) {
        record_row_binding(&var_name, call_node, bytes, state);
    }
}

/// Binding names introduced by a declaration or loop pattern: plain
/// identifiers, destructured names and tuple elements.  `_` is skipped.
fn pattern_binding_names(node: Node<'_>, bytes: &[u8], out: &mut Vec<String>) {
    match node.kind() {
        "identifier" | "shorthand_property_identifier_pattern" | "variable_name" => {
            let name = text(node, bytes);
            if !name.is_empty() && name != "_" {
                out.push(name);
            }
        }
        // `{ key: name }` binds `name`, not `key`.
        "pair_pattern" => {
            if let Some(value) = node.child_by_field_name("value") {
                pattern_binding_names(value, bytes, out);
            }
        }
        _ => {
            for child in named_children(node) {
                pattern_binding_names(child, bytes, out);
            }
        }
    }
}

/// Leftmost identifier of a member or subscript chain (`res[0].id` gives
/// `res`).  `None` when the chain starts at a call, `this`, or a literal.
fn chain_root_identifier(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let mut cur = node;
    for _ in 0..32 {
        match cur.kind() {
            "identifier" => {
                let name = text(cur, bytes);
                return if name.is_empty() { None } else { Some(name) };
            }
            "member_expression"
            | "attribute"
            | "selector_expression"
            | "field_expression"
            | "field_access"
            | "subscript_expression"
            | "index_expression"
            | "subscript"
            | "element_reference" => {
                cur = ["object", "operand", "value", "argument"]
                    .iter()
                    .find_map(|field| cur.child_by_field_name(field))?;
            }
            "non_null_expression"
            | "parenthesized_expression"
            | "as_expression"
            | "type_assertion"
            | "satisfies_expression" => {
                cur = cur.named_child(0)?;
            }
            _ => return None,
        }
    }
    None
}

/// Roots of the variables a value expression is read from: a bare name, a
/// member or subscript chain, or every arm of a ternary or `a ?? b` fallback.
/// `None` when any arm is anything else (a call, a literal, a request value),
/// so a mixed expression never counts as read off a row.
fn row_source_roots(value: Node<'_>, bytes: &[u8]) -> Option<Vec<String>> {
    let node = unwrap_try_like(value);
    match node.kind() {
        "ternary_expression" => {
            let mut roots = Vec::new();
            for field in ["consequence", "alternative"] {
                roots.extend(row_source_roots(node.child_by_field_name(field)?, bytes)?);
            }
            Some(roots)
        }
        "binary_expression" => {
            let op = node.child_by_field_name("operator")?;
            if !matches!(op.kind(), "??" | "||") {
                return None;
            }
            let mut roots = Vec::new();
            for field in ["left", "right"] {
                roots.extend(row_source_roots(node.child_by_field_name(field)?, bytes)?);
            }
            Some(roots)
        }
        _ => chain_root_identifier(node, bytes).map(|root| vec![root]),
    }
}

/// Record the row provenance of `const id = res[0].id`, `const { a } = row`,
/// Go `x, y := row.A, row.B`.  A name bound to any other kind of value is
/// marked as not row-derived.  A call result is such a value: a fetch is
/// tracked by `collect_row_population`, and the checker looks there first.
pub(super) fn collect_row_derived_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let Some(pattern) = node
        .child_by_field_name("pattern")
        .or_else(|| node.child_by_field_name("name"))
        .or_else(|| node.child_by_field_name("left"))
    else {
        return;
    };
    if is_member_like_target(pattern) {
        return;
    }
    let Some(value) = node
        .child_by_field_name("value")
        .or_else(|| node.child_by_field_name("right"))
    else {
        return;
    };
    let mut names = Vec::new();
    pattern_binding_names(pattern, bytes, &mut names);
    if names.is_empty() {
        return;
    }
    // `a, b := x.A, x.B` pairs the names with the values by position.
    let paired: Option<Vec<Node<'_>>> = (pattern.kind() == "expression_list"
        && value.kind() == "expression_list"
        && pattern.named_child_count() == value.named_child_count()
        && value.named_child_count() > 1)
        .then(|| named_children(value));
    if let Some(values) = paired {
        let mut idents = Vec::new();
        for (name_node, value_node) in named_children(pattern).into_iter().zip(values) {
            idents.clear();
            pattern_binding_names(name_node, bytes, &mut idents);
            let roots = row_source_roots(value_node, bytes);
            for name in idents.drain(..) {
                note_row_derived(state, name, roots.clone());
            }
        }
        return;
    }
    let roots = row_source_roots(value, bytes);
    for name in names {
        note_row_derived(state, name, roots.clone());
    }
}

pub(super) fn note_row_derived(state: &mut UnitState, name: String, roots: Option<Vec<String>>) {
    match (state.row_derived_from.get_mut(&name), roots) {
        (Some(None), _) => {}
        (Some(Some(existing)), Some(roots)) => existing.extend(roots),
        (Some(slot), None) => *slot = None,
        (None, roots) => {
            state.row_derived_from.insert(name, roots);
        }
    }
}

/// `for (const row of rows)`, `for _, t := range tasks`, `for row in rows`,
/// `for (Row row : rows)`: the loop variable is an element of the collection.
pub(super) fn collect_row_derived_loop_binding(
    node: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) {
    let (Some(pattern), Some(value)) = (
        node.child_by_field_name("left")
            .or_else(|| node.child_by_field_name("pattern"))
            .or_else(|| node.child_by_field_name("name")),
        node.child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value")),
    ) else {
        return;
    };
    let roots = row_source_roots(value, bytes)
        .or_else(|| single_iter_source_name(value, bytes).map(|root| vec![root]));
    let mut names = Vec::new();
    pattern_binding_names(pattern, bytes, &mut names);
    for name in names {
        note_row_derived(state, name, roots.clone());
    }
}

/// `rows.map((row) => ..)`, `rows.forEach(function (row) {..})`: the callback
/// parameter is an element of the receiver.
pub(super) fn collect_row_derived_callback_param(
    node: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) {
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    if function.kind() != "member_expression" {
        return;
    }
    let Some(callback) = node
        .child_by_field_name("arguments")
        .and_then(|args| args.named_child(0))
        .filter(|arg| {
            matches!(
                arg.kind(),
                "arrow_function" | "function_expression" | "function"
            )
        })
    else {
        return;
    };
    let Some(method) = function
        .child_by_field_name("property")
        .map(|p| text(p, bytes))
    else {
        return;
    };
    if !matches!(
        method.as_str(),
        "map" | "forEach" | "filter" | "flatMap" | "some" | "every" | "find" | "findIndex"
    ) {
        return;
    }
    let Some(receiver) = function.child_by_field_name("object") else {
        return;
    };
    let Some(roots) = row_source_roots(receiver, bytes) else {
        return;
    };
    let param = callback.child_by_field_name("parameter").or_else(|| {
        callback
            .child_by_field_name("parameters")
            .and_then(|params| params.named_child(0))
    });
    let Some(param) = param else {
        return;
    };
    let mut names = Vec::new();
    pattern_binding_names(param, bytes, &mut names);
    for name in names {
        note_row_derived(state, name, Some(roots.clone()));
    }
}

fn is_member_like_target(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "member_expression"
            | "subscript_expression"
            | "attribute"
            | "subscript"
            | "selector_expression"
            | "index_expression"
            | "field_expression"
            | "field_access"
            | "element_reference"
    )
}

/// The row-fetch calls a right-hand side can evaluate to: the call itself,
/// or one per arm of `cond ? a : b` and `a ?? b` / `a || b`.
fn row_fetch_calls(value: Node<'_>) -> Vec<Node<'_>> {
    let node = unwrap_try_like(value);
    match node.kind() {
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            vec![node]
        }
        "ternary_expression" => ["consequence", "alternative"]
            .iter()
            .filter_map(|field| node.child_by_field_name(field))
            .flat_map(row_fetch_calls)
            .collect(),
        "binary_expression" => {
            let is_fallback = node
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.kind(), "??" | "||"));
            if !is_fallback {
                return Vec::new();
            }
            ["left", "right"]
                .iter()
                .filter_map(|field| node.child_by_field_name(field))
                .flat_map(row_fetch_calls)
                .collect()
        }
        _ => Vec::new(),
    }
}

/// Record one `ROW = CALL(args)` binding: the call's own line (not the
/// declaration's, which differs for a call wrapped onto the next line) and
/// the value-refs of its arguments.
pub(super) fn record_row_binding(
    var_name: &str,
    call_node: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) {
    let args = call_node
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default();
    let mut arg_refs: Vec<ValueRef> = Vec::new();
    for arg in args {
        arg_refs.extend(extract_value_refs(arg, bytes, state.request_roots.as_ref()));
    }
    let call_line = call_node.start_position().row + 1;
    state
        .row_fetch_callees
        .entry(call_line)
        .or_default()
        .push(call_name(call_node, bytes));
    state
        .row_population_data
        .entry(var_name.to_string())
        .or_default()
        .push((call_line, arg_refs));
}

/// `const [a, b] = await Promise.all([A.find(x), B.find(y)])`: bind each
/// name to the call at its own position.  Returns false when the right-hand
/// side is not a plain `Promise.all` / `Promise.allSettled` over an array
/// literal, so the caller falls back to the single-binding path.
fn collect_promise_all_population(
    pattern: Node<'_>,
    value: Node<'_>,
    bytes: &[u8],
    state: &mut UnitState,
) -> bool {
    let call = unwrap_try_like(value);
    if call.kind() != "call_expression" {
        return false;
    }
    let callee = call_name(call, bytes);
    if !matches!(callee.as_str(), "Promise.all" | "Promise.allSettled") {
        return false;
    }
    let Some(array) = call
        .child_by_field_name("arguments")
        .and_then(|args| args.named_child(0))
        .filter(|arg| arg.kind() == "array")
    else {
        return false;
    };
    if named_children(array)
        .iter()
        .any(|element| element.kind() == "spread_element")
    {
        return false;
    }

    // Pattern slots by position; holes (`[, b]`) advance the index.
    let mut slots: Vec<Option<String>> = vec![None];
    let mut cursor = pattern.walk();
    for child in pattern.children(&mut cursor) {
        if child.kind() == "," {
            slots.push(None);
        } else if child.is_named()
            && let Some(last) = slots.last_mut()
        {
            *last = first_identifier_name(child, bytes);
        }
    }
    for (slot, element) in slots.into_iter().zip(named_children(array)) {
        let Some(name) = slot else {
            continue;
        };
        for call_node in row_fetch_calls(element) {
            record_row_binding(&name, call_node, bytes, state);
        }
    }
    true
}

/// B3: `for ROW in X { … }`, when `X` (the iterator value) names a
/// SQL-authorized variable, mark `ROW` authorized too AND record
/// `row_field_vars[ROW] = X` so transitive subject coverage works
/// for column reads inside the loop body.
pub(super) fn collect_for_row_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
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
    // The iterated expression is often `&X`, `X.iter()`, `X.into_iter()`,
    // etc.  Walk through reference / common iterator-method wrappers
    // to recover the underlying var name.
    let Some(source_var) = single_iter_source_name(value, bytes) else {
        return;
    };
    state
        .row_field_vars
        .insert(var_name.clone(), source_var.clone());
    if state.authorized_sql_vars.contains(&source_var) {
        state.authorized_sql_vars.insert(var_name);
    }
}

/// Recover the source identifier under common iteration-shape
/// wrappers: `X`, `&X`, `&mut X`, `X.iter()`, `X.iter_mut()`,
/// `X.into_iter()`, `X.values()`, `X.keys()`.  Returns `None` for
/// arbitrary expressions (`fetch_rows()`, `make_iter() + 1`, …).
fn single_iter_source_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    match node.kind() {
        "identifier" => {
            let value = text(node, bytes);
            if value.is_empty() { None } else { Some(value) }
        }
        "reference_expression" | "parenthesized_expression" => {
            for idx in 0..node.named_child_count() {
                let Some(child) = node.named_child(idx as u32) else {
                    continue;
                };
                if let Some(name) = single_iter_source_name(child, bytes) {
                    return Some(name);
                }
            }
            None
        }
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            let callee = call_name(node, bytes);
            let last = bare_method_name(&callee);
            if !matches!(
                last,
                "iter" | "iter_mut" | "into_iter" | "values" | "keys" | "drain"
            ) {
                return None;
            }
            let receiver = node
                .child_by_field_name("receiver")
                .or_else(|| {
                    node.child_by_field_name("function").and_then(|fun| {
                        fun.child_by_field_name("object")
                            .or_else(|| fun.child_by_field_name("operand"))
                            .or_else(|| fun.child_by_field_name("argument"))
                            .or_else(|| fun.child_by_field_name("value"))
                    })
                })
                .or_else(|| node.child_by_field_name("object"))?;
            single_iter_source_name(receiver, bytes)
        }
        _ => None,
    }
}

/// B3: `let Y = ROW.method(..)` / `let Y = ROW.field` where `ROW` is
/// SQL-authorized, propagate authorized status to `Y` so any
/// downstream use (e.g. as a sink subject) is treated as covered.
/// `row_field_vars[Y] = ROW` is already populated by
/// `collect_row_field_binding`; this helper just propagates the
/// authorized-vars set along that edge.
pub(super) fn propagate_sql_authorized_through_field_read(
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
    let Some(value) = node.child_by_field_name("value") else {
        return;
    };
    let Some(source) = extract_row_receiver_name(value, bytes) else {
        return;
    };
    if state.authorized_sql_vars.contains(&source) {
        state.authorized_sql_vars.insert(var_name);
    }
}

/// Extract a single-segment receiver name for a value node of the shape
/// `ROW.method(..)` or `ROW.field`. Returns `None` when the receiver
/// isn't a simple identifier (e.g. deeper chains like `ctx.db.get(..)`).
fn extract_row_receiver_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let node = unwrap_try_like(node);
    match node.kind() {
        "call_expression" | "call" | "method_invocation" | "method_call_expression" => {
            let function = node
                .child_by_field_name("function")
                .or_else(|| node.child_by_field_name("method"));
            let function = function?;
            single_ident_receiver(function, bytes)
                .or_else(|| single_ident_from_call_receiver(node, bytes))
        }
        "field_expression"
        | "member_expression"
        | "attribute"
        | "selector_expression"
        | "field_access" => single_ident_receiver(node, bytes),
        _ => None,
    }
}

fn single_ident_receiver(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let object = node
        .child_by_field_name("value")
        .or_else(|| node.child_by_field_name("object"))
        .or_else(|| node.child_by_field_name("operand"))
        .or_else(|| node.child_by_field_name("receiver"))?;
    single_ident_text(object, bytes)
}

fn single_ident_from_call_receiver(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let receiver = node
        .child_by_field_name("receiver")
        .or_else(|| node.child_by_field_name("object"))?;
    single_ident_text(receiver, bytes)
}

fn single_ident_text(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    if matches!(
        node.kind(),
        "identifier" | "shorthand_property_identifier" | "field_identifier"
    ) {
        let value = text(node, bytes);
        if value.is_empty() { None } else { Some(value) }
    } else {
        None
    }
}

/// Strip `?` / `.await` / `&` / `&mut` wrappers from a value node,
/// returning the underlying call/field expression when present.
pub(super) fn unwrap_try_like(node: Node<'_>) -> Node<'_> {
    let mut cur = node;
    loop {
        match cur.kind() {
            "try_expression"
            | "await_expression"
            | "reference_expression"
            | "parenthesized_expression" => {
                let Some(inner) = cur
                    .child_by_field_name("expression")
                    .or_else(|| cur.named_child(0))
                else {
                    return cur;
                };
                cur = inner;
            }
            // Go `row, err := Fetch(..)`: the right-hand side is an
            // expression list holding the one call.
            "expression_list" if cur.named_child_count() == 1 => {
                let Some(inner) = cur.named_child(0) else {
                    return cur;
                };
                cur = inner;
            }
            _ => return cur,
        }
    }
}
