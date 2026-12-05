//! Rust facts for the ownership rule that need more than one node: locals a
//! session or token helper binds to the caller's identity, owner comparisons
//! that guard a fetched row, and `if` branches whose condition is a constant.
//!
//! [`scan_rust_unit`] walks the function once before the main extraction pass
//! (with an explicit stack, so it adds nothing to the recursive walk's frame).
//! Every fact it records is keyed by a local name only when the census shows
//! the name is bound exactly as the fact needs, so shadowing cannot carry a
//! fact over to another value.

mod local_rows;
mod role;

use super::ownership::{
    binary_operands, binary_operator_text, chain_terms, is_owner_field_name,
    is_owner_field_subject, is_self_actor_subject, unwrap_parens_local,
};
use super::{UnitState, extract_value_refs, named_children, span, text};
use crate::auth_analysis::config::canonical_name;
use crate::auth_analysis::model::{AuthCheck, AuthCheckKind, OperationKind, ValueRef};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Unqualified items available to functions in the root module. Collect them
/// once, including ambiguous and conditional declarations.
#[derive(Debug, Default, Clone)]
pub(super) struct FileFacts {
    role_types: Option<role::Types>,
    bools: HashMap<String, bool>,
    resolvers: HashSet<String>,
    always_none: HashSet<String>,
    row_selectors: HashMap<String, (usize, usize)>,
    prelude_wrappers: bool,
}

impl FileFacts {
    pub(super) fn scan(root: Node<'_>, bytes: &[u8]) -> Self {
        let mut facts = Self {
            role_types: role::Types::from_root(root, bytes),
            ..Self::default()
        };
        let items = named_children(root);
        let declared: HashSet<_> = items
            .iter()
            .filter_map(|item| item.child_by_field_name("name").map(|n| text(n, bytes)))
            .collect();
        // A lexical import can supply a different root crate name. Absolute
        // paths still resolve through the extern prelude.
        let has_imports = items.iter().any(|n| n.kind() == "use_declaration");
        let extern_alias = items.iter().any(|n| n.kind() == "extern_crate_declaration");
        facts.prelude_wrappers = !has_imports
            && !extern_alias
            && !items.iter().any(|n| n.kind() == "macro_invocation")
            && !["Ok", "Some", "r#Ok", "r#Some"]
                .iter()
                .any(|n| declared.contains(*n));
        let plain_sqlx = !has_imports
            && !declared.contains("sqlx")
            && !declared.contains("r#sqlx")
            && !items
                .iter()
                .any(|item| matches!(item.kind(), "extern_crate_declaration" | "macro_invocation"));
        let mut seen = HashSet::new();
        let mut ambiguous = HashSet::new();
        let mut attributed = false;
        for item in items {
            match item.kind() {
                "attribute_item" => {
                    attributed = true;
                    continue;
                }
                "line_comment" | "block_comment" => continue,
                _ => {}
            }
            let has_attr = std::mem::take(&mut attributed);
            let Some(name) = item.child_by_field_name("name") else {
                continue;
            };
            let name = text(name, bytes);
            if !seen.insert(name.clone()) || has_attr {
                ambiguous.insert(name);
                continue;
            }
            match item.kind() {
                "const_item" | "static_item" => {
                    if let Some(value) = literal_item(item, bytes) {
                        facts.bools.insert(name, value);
                    }
                }
                "function_item" => {
                    let Some(body) = item.child_by_field_name("body") else {
                        continue;
                    };
                    // Never let the helper's name override a return of raw input.
                    // A straight-line tail is sufficient for small accessors.
                    if body.named_child_count() != 1 {
                        continue;
                    }
                    let Some(value) = body.named_child(0) else {
                        continue;
                    };
                    if !extern_alias
                        && !name.starts_with("r#")
                        && let Some(selector) = sqlx_row_selector(item, value, bytes, plain_sqlx)
                    {
                        facts.row_selectors.insert(name.clone(), selector);
                    }
                    if resolver_reads_identity(item, value, bytes, &declared, has_imports) {
                        facts.resolvers.insert(name);
                    } else if value.kind() == "identifier"
                        && text(value, bytes) == "None"
                        && item.child_by_field_name("return_type").is_some_and(|ty| {
                            ty.kind() == "generic_type"
                                && ty
                                    .child_by_field_name("type")
                                    .is_some_and(|n| text(n, bytes) == "Option")
                        })
                    {
                        facts.always_none.insert(name);
                    }
                }
                _ => {}
            }
        }
        facts.row_selectors.retain(|name, _| {
            !ambiguous.contains(name) && !declared.contains(&format!("r#{name}"))
        });
        facts.bools.retain(|name, _| !ambiguous.contains(name));
        facts.resolvers.retain(|name| !ambiguous.contains(name));
        if has_imports || ["None", "Some", "Option"].iter().any(|n| seen.contains(*n)) {
            facts.always_none.clear();
        } else {
            facts.always_none.retain(|name| !ambiguous.contains(name));
        }
        facts
    }
}

/// A direct SQLx fetch whose only filter bind is a formal parameter. The
/// caller must await this helper before it performs the operation.
fn sqlx_row_selector(
    item: Node,
    tail: Node,
    bytes: &[u8],
    plain_sqlx: bool,
) -> Option<(usize, usize)> {
    if tail.kind() != "await_expression" {
        return None;
    }
    let fetch = tail.named_child(0)?;
    let field = fetch.child_by_field_name("function")?;
    let method = field.child_by_field_name("field")?.utf8_text(bytes).ok()?;
    if !matches!(method, "fetch_one" | "fetch_optional" | "fetch_all") {
        return None;
    }
    let bind = field.child_by_field_name("value")?;
    let field = bind.child_by_field_name("function")?;
    let args = bind.child_by_field_name("arguments")?;
    if field.child_by_field_name("field")?.utf8_text(bytes).ok()? != "bind"
        || args.named_child_count() != 1
    {
        return None;
    }
    let bound = args.named_child(0)?;
    if bound.kind() != "identifier" {
        return None;
    }
    let query = field.child_by_field_name("value")?;
    let mut function = query.child_by_field_name("function")?;
    if function.kind() == "generic_function" {
        function = function.child_by_field_name("function")?;
    }
    let source = function.utf8_text(bytes).ok()?;
    if !(source.starts_with("::")
        || (plain_sqlx && item.child_by_field_name("type_parameters").is_none()))
        || !matches!(
            source.trim_start_matches("::"),
            "sqlx::query" | "sqlx::query_as" | "sqlx::query_scalar"
        )
    {
        return None;
    }
    let args = query.child_by_field_name("arguments")?;
    if args.named_child_count() != 1 {
        return None;
    }
    let literal = args.named_child(0)?;
    if !matches!(literal.kind(), "string_literal" | "raw_string_literal")
        || literal.named_child_count() != 1
    {
        return None;
    }
    let content = literal.named_child(0)?;
    if content.kind() != "string_content" {
        return None;
    }
    let sql = content.utf8_text(bytes).ok()?;
    if !crate::auth_analysis::sql_semantics::selects_unscoped_row(
        sql,
        source.ends_with("::query_scalar"),
    ) {
        return None;
    }
    let parameters = item.child_by_field_name("parameters")?;
    let name = bound.utf8_text(bytes).ok()?;
    let mut cur = parameters.walk();
    let slot = parameters.named_children(&mut cur).position(|p| {
        p.child_by_field_name("pattern")
            .is_some_and(|n| n.kind() == "identifier" && n.utf8_text(bytes).ok() == Some(name))
    })?;
    Some((slot, parameters.named_child_count()))
}

fn literal_item(item: Node<'_>, bytes: &[u8]) -> Option<bool> {
    let value = item.child_by_field_name("value")?;
    (value.kind() == "boolean_literal"
        && !has_child_kind(item, "mutable_specifier")
        && text(item.child_by_field_name("type")?, bytes) == "bool")
        .then(|| text(value, bytes) == "true")
}

/// A return of the authenticated identity or an identity key read from a
/// framework session. The receiver must be the actual typed parameter.
fn resolver_reads_identity(
    item: Node<'_>,
    mut value: Node<'_>,
    bytes: &[u8],
    declared: &HashSet<String>,
    has_imports: bool,
) -> bool {
    for _ in 0..16 {
        match value.kind() {
            "try_expression"
            | "await_expression"
            | "parenthesized_expression"
            | "return_expression"
            | "expression_statement" => {
                let Some(inner) = value.named_child(0) else {
                    return false;
                };
                value = inner;
            }
            "call_expression" => {
                let Some(mut method) = value.child_by_field_name("function") else {
                    return false;
                };
                if method.kind() == "generic_function" {
                    let Some(function) = method.child_by_field_name("function") else {
                        return false;
                    };
                    method = function;
                }
                if method.kind() != "field_expression" {
                    return false;
                }
                let (Some(receiver), Some(field), Some(args)) = (
                    method.child_by_field_name("value"),
                    method.child_by_field_name("field"),
                    value.child_by_field_name("arguments"),
                ) else {
                    return false;
                };
                let field = text(field, bytes);
                if matches!(field.as_str(), "ok" | "unwrap" | "clone" | "to_owned")
                    && args.named_child_count() == 0
                {
                    value = receiver;
                    continue;
                }
                if receiver.kind() != "identifier" {
                    return false;
                }
                let Some(params) = item.child_by_field_name("parameters") else {
                    return false;
                };
                let receiver = text(receiver, bytes);
                let ty = named_children(params).into_iter().find_map(|param| {
                    let pattern = param.child_by_field_name("pattern")?;
                    if pattern.kind() != "identifier" || text(pattern, bytes) != receiver {
                        return None;
                    }
                    let mut ty = param.child_by_field_name("type")?;
                    if ty.kind() == "reference_type" {
                        ty = ty.child_by_field_name("type")?;
                    }
                    Some(text(ty, bytes))
                });
                let Some(ty) = ty.as_deref() else {
                    return false;
                };
                let ty = if let Some(absolute) = ty.strip_prefix("::") {
                    absolute
                } else if !has_imports
                    && ty
                        .split_once("::")
                        .is_some_and(|(root, _)| !declared.contains(root))
                {
                    ty
                } else {
                    return false;
                };
                return match (ty, field.as_str(), args.named_child_count()) {
                    ("actix_identity::Identity", "id", 0) => true,
                    ("actix_session::Session" | "tower_sessions::Session", "get", 1) => args
                        .named_child(0)
                        .and_then(|key| super::string_literal_value(key, bytes))
                        .is_some_and(|key| {
                            crate::auth_analysis::naming::is_session_identity_key(&key)
                        }),
                    _ => false,
                };
            }
            _ => return false,
        }
    }
    false
}

/// Census of one Rust function, then the facts read from it: identity locals
/// go to the actor sets, constant conditions mark the branch that never runs.
pub(super) fn scan_rust_unit<'a>(
    unit: Node<'a>,
    bytes: &[u8],
    file: Option<&FileFacts>,
    state: &mut UnitState<'a>,
) {
    let file = file.filter(|_| unit.parent().is_some_and(|n| n.kind() == "source_file"));
    let mut has_item_scope = false;
    let mut terminal_matches = Vec::new();
    let mut row_calls = HashMap::new();
    let mut row_returns = Vec::new();
    let mut opaque_calls = false;
    let mut candidates = Vec::new();
    let mut counts: HashMap<String, u32> = HashMap::new();
    let mut resolver_lets: HashMap<String, u32> = HashMap::new();
    let mut const_lets = Vec::new();
    let mut ifs: Vec<Node<'_>> = Vec::new();
    let mut stack = vec![unit];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "macro_invocation" | "extern_crate_declaration" => opaque_calls = true,
            "await_expression" if file.is_some_and(|f| !f.row_selectors.is_empty()) => {
                if let Some(call) = node.named_child(0)
                    && let Some(callee) = call.child_by_field_name("function")
                    && callee.kind() == "identifier"
                    && let Ok(name) = callee.utf8_text(bytes)
                    && let Some(&(slot, arity)) = file.and_then(|f| f.row_selectors.get(name))
                    && call
                        .child_by_field_name("arguments")
                        .is_some_and(|a| a.named_child_count() == arity)
                {
                    row_calls.insert(call.id(), (name, slot));
                }
            }
            "return_expression" if file.is_some_and(|f| !f.row_selectors.is_empty()) => {
                if std::iter::successors(node.parent(), |n| n.parent())
                    .find(|n| {
                        matches!(
                            n.kind(),
                            "function_item" | "closure_expression" | "async_block"
                        )
                    })
                    .is_some_and(|parent| parent == unit)
                {
                    row_returns.push(node);
                }
            }
            "let_declaration" => {
                if let Some(callee) = file.and_then(|facts| none_match_returns(node, bytes, facts))
                {
                    terminal_matches.push((node, callee));
                }
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    note_pattern_bindings(pattern, bytes, &mut counts);
                }
                if let Some((name, callee)) = resolver_let_name(node, bytes, file) {
                    candidates.push((name, callee));
                } else if let (Some(name), Some(value)) = (
                    plain_let_name(node, bytes),
                    node.child_by_field_name("value"),
                ) {
                    const_lets.push((
                        name,
                        value,
                        node.parent().map_or(0, |scope| scope.end_byte()),
                    ));
                }
            }
            "let_condition" | "match_arm" | "for_expression" | "parameter"
            | "closure_parameters" => {
                // `Some(row) => row` only hands the payload on, so the name
                // it binds is never read anywhere else.
                if !is_passthrough_arm(node, bytes) {
                    let pattern = match node.kind() {
                        "closure_parameters" => Some(node),
                        _ => node.child_by_field_name("pattern"),
                    };
                    if let Some(pattern) = pattern {
                        note_pattern_bindings(pattern, bytes, &mut counts);
                    }
                }
            }
            "assignment_expression" | "compound_assignment_expr" => {
                if let Some(left) = node.child_by_field_name("left")
                    && left.kind() == "identifier"
                {
                    *counts.entry(text(left, bytes)).or_default() += 1;
                }
            }
            "const_item" | "static_item" | "function_item" if node.id() != unit.id() => {
                if let Some(name) = node.child_by_field_name("name") {
                    *counts.entry(text(name, bytes)).or_default() += 1;
                }
            }
            "use_declaration" | "attribute_item" => has_item_scope = true,
            "if_expression" => ifs.push(node),
            _ => {}
        }
        let children = named_children(node);
        if node.kind() == "block" {
            for pair in children.windows(2) {
                state.rust_predecessors.insert(pair[1].id(), pair[0]);
            }
        }
        stack.extend(children.into_iter().rev());
    }

    if !has_item_scope {
        // A match that must return makes the following statements in this
        // block unreachable. Walk each affected block once.
        let mut blocks: HashMap<usize, (Node<'_>, usize)> = HashMap::new();
        for (stmt, callee) in terminal_matches {
            if counts.contains_key(&callee) {
                continue;
            }
            if let Some(block) = stmt.parent().filter(|p| p.kind() == "block") {
                blocks.entry(block.id()).or_insert((block, stmt.end_byte()));
            }
        }
        for (block, after) in blocks.into_values() {
            for stmt in named_children(block) {
                if stmt.start_byte() >= after && !stmt.kind().ends_with("_item") {
                    state.rust_dead_branches.insert(stmt.id());
                }
            }
        }
    }
    for (name, callee) in candidates {
        if !has_item_scope && !counts.contains_key(&callee) {
            *resolver_lets.entry(name).or_default() += 1;
        }
    }
    for (name, lets) in resolver_lets {
        if counts.get(&name) == Some(&lets) {
            state.self_actor_vars.insert(name.clone());
            state.self_actor_id_vars.insert(name);
        }
    }

    if !row_calls.is_empty() && !has_item_scope && !opaque_calls {
        state.rust_row_selectors = local_rows::find_returned_calls(
            unit,
            bytes,
            &row_calls,
            &counts,
            &const_lets,
            row_returns,
            file.is_some_and(|f| f.prelude_wrappers),
        );
    }

    let mut env = ConstEnv {
        locals: HashMap::new(),
        counts: &counts,
        file: file.filter(|_| !has_item_scope),
        at: 0,
    };
    for (name, value, end) in const_lets {
        if has_item_scope || counts.get(&name) != Some(&1) {
            continue;
        }
        env.at = value.start_byte();
        if let Some(b) = fold_bool(value, bytes, &mut env, 0) {
            env.locals.insert(name, (b, value.end_byte(), end));
        }
    }
    for if_node in ifs {
        if !has_item_scope
            && !opaque_calls
            && let Some(types) = file.and_then(|f| f.role_types.as_ref())
            && let Some(decision) = role::decision(unit, if_node, &counts, types, bytes)
        {
            state.client_role_decisions.push(decision);
        }
        let Some(condition) = if_node.child_by_field_name("condition") else {
            continue;
        };
        env.at = if_node.start_byte();
        let dead = match fold_bool(condition, bytes, &mut env, 0) {
            Some(false) => if_node.child_by_field_name("consequence"),
            Some(true) => if_node.child_by_field_name("alternative"),
            None => None,
        };
        if let Some(dead) = dead {
            state.rust_dead_branches.insert(dead.id());
        }
    }
    state.rust_binding_counts = counts;
}

/// A same-file function whose sole expression is None takes a direct,
/// unguarded None arm. An earlier catch-all arm would change that.
fn none_match_returns(node: Node<'_>, bytes: &[u8], facts: &FileFacts) -> Option<String> {
    let value = node.child_by_field_name("value")?;
    if value.kind() != "match_expression" {
        return None;
    }
    let call = value.child_by_field_name("value")?;
    let callee = call.child_by_field_name("function")?;
    if call.kind() != "call_expression" || callee.kind() != "identifier" {
        return None;
    }
    let name = text(callee, bytes);
    if !facts.always_none.contains(&name) {
        return None;
    }
    for arm in named_children(value.child_by_field_name("body")?) {
        let pattern = arm.child_by_field_name("pattern")?;
        if pattern.named_child_count() != 1
            || pattern.child_by_field_name("condition").is_some()
            || arm.named_child_count() != 2
        {
            return None;
        }
        let inner = pattern.named_child(0)?;
        if inner.kind() == "identifier" && text(inner, bytes) == "None" {
            return rust_statement_exits(arm.child_by_field_name("value")?, bytes).then_some(name);
        }
        if inner.kind() != "tuple_struct_pattern"
            || text(inner.child_by_field_name("type")?, bytes) != "Some"
        {
            return None;
        }
    }
    None
}

/// Count every name a pattern binds.  Constructor and path names
/// (`Some` in `Some(x)`) are counted too, which only makes the census more
/// cautious.
fn note_pattern_bindings(pattern: Node<'_>, bytes: &[u8], counts: &mut HashMap<String, u32>) {
    let mut stack = vec![pattern];
    while let Some(node) = stack.pop() {
        match node.kind() {
            "identifier" | "shorthand_field_identifier" => {
                *counts.entry(text(node, bytes)).or_default() += 1;
            }
            // A type annotation binds nothing.
            "type_identifier" | "primitive_type" | "generic_type" | "reference_type" => {}
            _ => stack.extend(named_children(node)),
        }
    }
}

/// `let NAME = ..` with a plain, immutable identifier pattern.
fn plain_let_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
    let pattern = node.child_by_field_name("pattern")?;
    if pattern.kind() != "identifier" || has_child_kind(node, "mutable_specifier") {
        return None;
    }
    Some(text(pattern, bytes))
}

fn has_child_kind(node: Node<'_>, kind: &str) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|c| c.kind() == kind)
}

/// The binding and callee of a proven identity read: `let uid =
/// session_user_id(&req)?;`, `let uid = match verify_jwt(&t) { Some(u) => u,
/// None => return .. };`, or `let Some(uid) = current_user_id() else {
/// return .. };`.
fn resolver_let_name(
    node: Node<'_>,
    bytes: &[u8],
    file: Option<&FileFacts>,
) -> Option<(String, String)> {
    let file = file?;
    let pattern = node.child_by_field_name("pattern")?;
    let value = node.child_by_field_name("value")?;
    if has_child_kind(node, "mutable_specifier") {
        return None;
    }
    let name = match (pattern.kind(), node.child_by_field_name("alternative")) {
        ("identifier", None) => text(pattern, bytes),
        // let-else: the pattern unwraps one value and the else block leaves.
        ("tuple_struct_pattern", Some(alternative)) if rust_block_exits(alternative, bytes) => {
            let ctor = pattern.child_by_field_name("type")?;
            if !matches!(text(ctor, bytes).as_str(), "Some" | "Ok") {
                return None;
            }
            match named_children(pattern).as_slice() {
                [_, inner] if inner.kind() == "identifier" => text(*inner, bytes),
                _ => return None,
            }
        }
        _ => return None,
    };
    let call = identity_value_call(value, bytes)?;
    let function = call.child_by_field_name("function")?;
    if function.kind() != "identifier" {
        return None;
    }
    let callee = text(function, bytes);
    file.resolvers.contains(&callee).then_some((name, callee))
}

/// The call a binding's value comes from, through `?`, `.await`, `&`,
/// parentheses, value-preserving method calls (`.unwrap()`, `.ok_or(..)`,
/// `.to_string()`) and a `match` whose arms either pass the payload through
/// or leave the function.
fn identity_value_call<'t>(value: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    let mut cur = value;
    for _ in 0..16 {
        match cur.kind() {
            "try_expression" | "await_expression" | "parenthesized_expression" => {
                cur = cur.named_child(0)?;
            }
            "reference_expression" => cur = cur.child_by_field_name("value")?,
            "match_expression" => cur = passthrough_match_scrutinee(cur, bytes)?,
            "call_expression" => {
                let function = cur.child_by_field_name("function")?;
                if function.kind() == "field_expression"
                    && let Some(method) = function.child_by_field_name("field")
                    && is_value_preserving_method(&text(method, bytes))
                {
                    cur = function.child_by_field_name("value")?;
                    continue;
                }
                return Some(cur);
            }
            _ => return None,
        }
    }
    None
}

fn is_value_preserving_method(method: &str) -> bool {
    matches!(
        method,
        "unwrap"
            | "expect"
            | "ok_or"
            | "ok_or_else"
            | "map_err"
            | "context"
            | "with_context"
            | "clone"
            | "to_string"
            | "to_owned"
    )
}

/// The scrutinee of a Rust `match` whose every arm either yields the value
/// its pattern bound (`Some(u) => u`, `Ok(u) => u`) or leaves the function
/// (`None => return ..`).  Then the match yields the scrutinee's payload or
/// nothing at all.
pub(super) fn passthrough_match_scrutinee<'t>(node: Node<'t>, bytes: &[u8]) -> Option<Node<'t>> {
    if node.kind() != "match_expression" {
        return None;
    }
    let scrutinee = node.child_by_field_name("value")?;
    let body = node.child_by_field_name("body")?;
    if node.end_byte() - node.start_byte() > MAX_GUARD_BYTES {
        return None;
    }
    let arms = named_children(body);
    if arms.is_empty() {
        return None;
    }
    for arm in arms {
        if arm.kind() != "match_arm" {
            return None;
        }
        let value = arm.child_by_field_name("value")?;
        let pattern = arm.child_by_field_name("pattern")?;
        if pattern.child_by_field_name("condition").is_some() {
            return None;
        }
        if rust_statement_exits(value, bytes) {
            // Returning a successful arm's row can disclose it before a later guard.
            let inner = pattern.named_child(0)?;
            if (inner.kind() == "identifier" && text(inner, bytes) == "None")
                || (inner.kind() == "tuple_struct_pattern"
                    && inner
                        .child_by_field_name("type")
                        .is_some_and(|ty| text(ty, bytes) == "Err"))
            {
                continue;
            }
            return None;
        }
        let bound = match_arm_payload_name(pattern, bytes)?;
        if value.kind() != "identifier" || text(value, bytes) != bound {
            return None;
        }
    }
    Some(scrutinee)
}

fn is_passthrough_arm(node: Node<'_>, bytes: &[u8]) -> bool {
    node.kind() == "match_arm"
        && node.child_by_field_name("value").is_some_and(|value| {
            value.kind() == "identifier"
                && node
                    .child_by_field_name("pattern")
                    .and_then(|p| match_arm_payload_name(p, bytes))
                    .is_some_and(|bound| bound == text(value, bytes))
        })
}

/// `Some(x)` / `Ok(x)` in a match arm: the one name the arm binds.
fn match_arm_payload_name(pattern: Node<'_>, bytes: &[u8]) -> Option<String> {
    let inner = if pattern.kind() == "match_pattern" {
        if pattern.child_by_field_name("condition").is_some() {
            return None;
        }
        pattern.named_child(0)?
    } else {
        pattern
    };
    if inner.kind() != "tuple_struct_pattern" {
        return None;
    }
    let ctor = inner.child_by_field_name("type")?;
    if !matches!(text(ctor, bytes).as_str(), "Some" | "Ok") {
        return None;
    }
    match named_children(inner).as_slice() {
        [_, payload] if payload.kind() == "identifier" => Some(text(*payload, bytes)),
        _ => None,
    }
}

/// Constant folding for `if` conditions: literals, `!`, `&&`, `||`, integer
/// comparisons, immutable locals bound once to a constant, and file-level
/// `const`/`static` booleans.  Anything else (a call, `cfg!(..)`, an
/// environment read, a field) is not constant.
struct ConstEnv<'c> {
    /// Value, end of initializer, and end of lexical scope for each local.
    locals: HashMap<String, (bool, usize, usize)>,
    counts: &'c HashMap<String, u32>,
    file: Option<&'c FileFacts>,
    /// Byte position being evaluated: a local only counts once bound.
    at: usize,
}

fn fold_bool(node: Node<'_>, bytes: &[u8], env: &mut ConstEnv<'_>, depth: u32) -> Option<bool> {
    if depth > 16 {
        return None;
    }
    match node.kind() {
        "boolean_literal" => Some(text(node, bytes) == "true"),
        "parenthesized_expression" => fold_bool(node.named_child(0)?, bytes, env, depth + 1),
        "unary_expression" => {
            if !text(node, bytes).trim_start().starts_with('!') {
                return None;
            }
            fold_bool(node.named_child(0)?, bytes, env, depth + 1).map(|b| !b)
        }
        "binary_expression" => {
            let op = binary_operator_text(node, bytes)?;
            let (left, right) = binary_operands(node)?;
            match op.as_str() {
                "&&" | "||" => {
                    let l = fold_bool(left, bytes, env, depth + 1);
                    let r = fold_bool(right, bytes, env, depth + 1);
                    // `false && x` and `true || x` are decided by one side.
                    let short = op == "||";
                    if l == Some(short) || r == Some(short) {
                        return Some(short);
                    }
                    l?;
                    r?;
                    Some(!short)
                }
                "==" | "!=" | "<" | ">" | "<=" | ">=" => {
                    if let (Some(a), Some(b)) =
                        (fold_int(left, bytes, 0), fold_int(right, bytes, 0))
                    {
                        return Some(match op.as_str() {
                            "==" => a == b,
                            "!=" => a != b,
                            "<" => a < b,
                            ">" => a > b,
                            "<=" => a <= b,
                            _ => a >= b,
                        });
                    }
                    let a = fold_bool(left, bytes, env, depth + 1)?;
                    let b = fold_bool(right, bytes, env, depth + 1)?;
                    match op.as_str() {
                        "==" => Some(a == b),
                        "!=" => Some(a != b),
                        _ => None,
                    }
                }
                _ => None,
            }
        }
        "identifier" => {
            let name = text(node, bytes);
            if env.counts.contains_key(&name) {
                // A local of that name: only a single immutable binding to a
                // constant, made before this point, is known.
                return env
                    .locals
                    .get(&name)
                    .and_then(|&(b, at, end)| (at <= env.at && env.at < end).then_some(b));
            }
            env.file?.bools.get(&name).copied()
        }
        _ => None,
    }
}

fn fold_int(node: Node<'_>, bytes: &[u8], depth: u32) -> Option<i128> {
    if depth > 8 {
        return None;
    }
    match node.kind() {
        "integer_literal" => {
            let raw: String = text(node, bytes).chars().filter(|c| *c != '_').collect();
            let digits: String = raw.chars().take_while(|c| c.is_ascii_digit()).collect();
            if digits.len() != raw.len() && !raw[digits.len()..].starts_with(['i', 'u']) {
                return None;
            }
            digits.parse().ok()
        }
        "parenthesized_expression" => fold_int(node.named_child(0)?, bytes, depth + 1),
        "unary_expression" if text(node, bytes).trim_start().starts_with('-') => {
            fold_int(node.named_child(0)?, bytes, depth + 1).map(|v| -v)
        }
        _ => None,
    }
}

/// Only intrinsic control flow proves an exit without name resolution.
fn rust_statement_exits(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "expression_statement" => node
            .named_child(0)
            .is_some_and(|n| rust_statement_exits(n, bytes)),
        "return_expression" => true,
        "block" => rust_block_exits(node, bytes),
        _ => false,
    }
}

/// The block ends in a return. A labelled block can skip it with a break.
fn rust_block_exits(block: Node<'_>, bytes: &[u8]) -> bool {
    !has_child_kind(block, "label")
        && named_children(block)
            .into_iter()
            .rev()
            .find(|n| !matches!(n.kind(), "line_comment" | "block_comment"))
            .is_some_and(|n| rust_statement_exits(n, bytes))
}

const MAX_GUARD_BYTES: usize = 8192;

/// Rust: `if row.owner_id != actor { return .. }` (one `!=` term of an `||`
/// chain), or `if row.owner_id == actor { .. } else { return .. }` (one `==`
/// term of an `&&` chain, also through `else if` branches that each test a
/// party field of the same row), where `actor` is the caller's id.  Past the
/// guard the row belongs to the caller.
///
/// The check is recorded at the `if` line, so it covers operations after the
/// guard and the fetch of the row (through the fetch-then-authorize
/// exemption), never another operation between the two.  When the owner is a
/// field of a fetched row the guard must dominate every use of that row: the
/// `if` and the row's only `let` are statements of the same block, nothing in
/// between touches the row other than `let` projections of its fields, the
/// failing branch does not touch it, and the fetch is a read.
#[inline(never)]
pub(super) fn detect_rust_owner_guard(if_node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    // Bound overlapping subtree visits when guards are nested or close together.
    if if_node.end_byte() - if_node.start_byte() > MAX_GUARD_BYTES {
        return;
    }
    let Some(condition) = if_node.child_by_field_name("condition") else {
        return;
    };
    let Some(consequence) = if_node.child_by_field_name("consequence") else {
        return;
    };
    // An `else if` is judged with the `if` that starts its chain.
    if if_node.parent().is_some_and(|p| p.kind() == "else_clause") {
        return;
    }
    // A mismatch must reach the failing branch whatever the other terms say.
    let (owner_ref, fail_branch) =
        if let Some(owner) = owner_actor_term(condition, "||", "!=", bytes, state) {
            (owner, consequence)
        } else if let Some((owner, fail)) = matching_chain(if_node, bytes, state) {
            (owner, fail)
        } else {
            return;
        };
    if !rust_block_exits(fail_branch, bytes) {
        return;
    }
    let if_line = if_node.start_position().row + 1;
    let root = owner_ref
        .base
        .as_deref()
        .map(|b| b.split('.').next().unwrap_or(b).to_string())
        .unwrap_or_else(|| owner_ref.name.clone());
    // `owner_id != me` reads a local projected from the row
    // (`let owner_id = row.owner_id`); `row.owner_id != me` reads the
    // row itself.
    let row = if owner_ref.base.is_none() {
        state
            .row_field_vars
            .get(&owner_ref.name)
            .filter(|row| state.row_population_data.contains_key(*row))
            .cloned()
    } else if state.row_population_data.contains_key(&root) {
        Some(root.clone())
    } else {
        None
    };
    let Some(row) = row else { return };
    if !guard_dominates_row(if_node, fail_branch, &row, &root, bytes, state) {
        return;
    }
    let row_ref = ValueRef {
        source_kind: crate::auth_analysis::model::ValueSourceKind::Identifier,
        name: row,
        base: None,
        field: None,
        index: None,
        span: span(if_node),
    };
    state.auth_checks.push(AuthCheck {
        kind: AuthCheckKind::Ownership,
        callee: "(row ownership equality)".into(),
        subjects: vec![row_ref, owner_ref],
        span: span(if_node),
        line: if_line,
        args: Vec::new(),
        condition_text: Some(text(condition, bytes)),
        is_route_level: false,
        dominates_body: false,
    });
}

/// `if row.owner_id == me { .. } else if row.recipient_id == me { .. } else {
/// return .. }`: every branch but the last is entered only when the caller
/// is a party to the row, and the last leaves.  Returns the first owner side
/// and the final `else` block, when all owner sides read the same row.
fn matching_chain<'t>(
    if_node: Node<'t>,
    bytes: &[u8],
    state: &UnitState,
) -> Option<(ValueRef, Node<'t>)> {
    let mut owners: Vec<ValueRef> = Vec::new();
    let mut cur = if_node;
    for _ in 0..16 {
        let condition = cur.child_by_field_name("condition")?;
        owners.push(owner_actor_term(condition, "&&", "==", bytes, state)?);
        let next = cur.child_by_field_name("alternative")?.named_child(0)?;
        match next.kind() {
            "if_expression" => cur = next,
            "block" => {
                let root = |v: &ValueRef| {
                    let chain = v.base.as_deref().unwrap_or(v.name.as_str());
                    chain.split('.').next().unwrap_or(chain).to_string()
                };
                let first = owners.first()?.clone();
                let same_row = owners.iter().all(|o| root(o) == root(&first));
                return same_row.then_some((first, next));
            }
            _ => return None,
        }
    }
    None
}

/// The owner side of the first `op` term of a `joiner` chain whose other side
/// is the caller's id.
fn owner_actor_term(
    condition: Node<'_>,
    joiner: &str,
    op: &str,
    bytes: &[u8],
    state: &UnitState,
) -> Option<ValueRef> {
    // A sibling expression can use the row before the equality is evaluated.
    let mut pending = vec![condition];
    while let Some(node) = pending.pop() {
        if !matches!(
            node.kind(),
            "binary_expression"
                | "parenthesized_expression"
                | "field_expression"
                | "field_identifier"
                | "identifier"
                | "boolean_literal"
                | "integer_literal"
                | "unary_expression"
        ) {
            return None;
        }
        pending.extend(named_children(node));
    }
    chain_terms(condition, joiner, bytes)
        .into_iter()
        .find_map(|term| {
            if term.kind() != "binary_expression"
                || binary_operator_text(term, bytes).as_deref() != Some(op)
            {
                return None;
            }
            let (left, right) = binary_operands(term)?;
            let left = direct_subject(left)?;
            let right = direct_subject(right)?;
            let left = extract_value_refs(left, bytes, None);
            let right = extract_value_refs(right, bytes, None);
            // Comparing the caller's id with itself proves nothing, so the
            // owner side must not be the caller.
            let pair = |owner: &[ValueRef], actor: &[ValueRef]| {
                (actor.iter().any(|v| is_rust_actor_ref(v, state)))
                    .then(|| {
                        owner
                            .iter()
                            .find(|v| is_rust_owner_ref(v) && !is_rust_actor_ref(v, state))
                            .cloned()
                    })
                    .flatten()
            };
            pair(&left, &right).or_else(|| pair(&right, &left))
        })
}

/// A call or arithmetic expression can mention an owner without yielding it.
fn direct_subject(node: Node<'_>) -> Option<Node<'_>> {
    let node = unwrap_parens_local(node);
    let mut base = node;
    while base.kind() == "field_expression" {
        base = base.child_by_field_name("value")?;
    }
    (base.kind() == "identifier").then_some(node)
}

/// The caller's id: `req.user.id`-style chains, a local bound to it, or an
/// identity field of a local bound to the caller (`claims.sub`,
/// `session.user`).
fn is_rust_actor_ref(v: &ValueRef, state: &UnitState) -> bool {
    if v.source_kind == crate::auth_analysis::model::ValueSourceKind::Session
        && is_self_actor_subject(v)
    {
        return true;
    }
    if v.base.is_none() && v.field.is_none() {
        return state.self_actor_id_vars.contains(&v.name);
    }
    let root = v.base.as_deref().map(|b| b.split('.').next().unwrap_or(b));
    root.is_some_and(|r| state.self_actor_vars.contains(r))
        && v.field.as_deref().is_some_and(|f| {
            matches!(
                f,
                "id" | "person_id" | "user_id" | "uid" | "user" | "sub" | "subject" | "username"
            )
        })
}

/// A field naming a party to the row: `owner_id`, `user_id`, `created_by`,
/// `recipient_id`, or a bare `owner` / `author` / `creator`.
fn is_rust_owner_ref(v: &ValueRef) -> bool {
    if v.base.as_deref().is_some_and(|base| base.contains('.')) {
        return false;
    }
    if is_owner_field_subject(v) {
        return true;
    }
    let raw = v.field.as_deref().unwrap_or(v.name.as_str());
    // The addressee of a message is a party to it as much as its sender.
    matches!(
        canonical_name(raw).as_str(),
        "owner" | "author" | "creator" | "recipientid" | "recipient"
    )
}

/// The `if` guards every use of `row`: see [`detect_rust_owner_guard`].
/// `owner_root` is what the condition reads, the row or a projection of it.
fn guard_dominates_row(
    if_node: Node<'_>,
    fail_branch: Node<'_>,
    row: &str,
    owner_root: &str,
    bytes: &[u8],
    state: &UnitState,
) -> bool {
    if state.rust_binding_counts.get(row) != Some(&1)
        || state.rust_binding_counts.get(owner_root) != Some(&1)
    {
        return false;
    }
    // The `if` is a statement of its own, or the value of one
    // (`let form = if .. else { return .. };`).
    let stmt = match if_node.parent() {
        Some(p) if p.kind() == "expression_statement" => p,
        Some(p)
            if p.kind() == "let_declaration"
                && p.child_by_field_name("value")
                    .is_some_and(|v| v.id() == if_node.id()) =>
        {
            p
        }
        _ => if_node,
    };
    if !stmt.parent().is_some_and(|n| n.kind() == "block") {
        return false;
    }
    let mut current = stmt.id();
    let mut between = Vec::new();
    let fetch = loop {
        let Some(&prev) = state.rust_predecessors.get(&current) else {
            return false;
        };
        if stmt.start_byte() - prev.start_byte() > MAX_GUARD_BYTES {
            return false;
        }
        if prev.kind() == "let_declaration"
            && prev
                .child_by_field_name("pattern")
                .is_some_and(|p| p.kind() == "identifier" && text(p, bytes) == row)
        {
            break prev;
        }
        current = prev.id();
        between.push(prev);
    };
    // The fetch must be a read: a write has already happened by the guard.
    let (first, last) = (fetch.start_position().row + 1, fetch.end_position().row + 1);
    if state
        .operations
        .iter()
        .rev()
        .take_while(|op| op.span.0 >= fetch.start_byte())
        .any(|op| op.line >= first && op.line <= last && op.kind == OperationKind::Mutation)
    {
        return false;
    }
    let mut touched: HashSet<String> = HashSet::from([row.to_string()]);
    for stmt in between.iter().rev() {
        if !mentions_any(*stmt, &touched, bytes) {
            continue;
        }
        match projection_let_name(*stmt, &touched, owner_root, bytes) {
            Some(name) => {
                touched.insert(name);
            }
            None => return false,
        }
    }
    touched.contains(owner_root) && !mentions_any(fail_branch, &touched, bytes)
}

/// `let NAME = row.field`, `let NAME = row.get("col")`, `let NAME =
/// row.field.clone()`: an immutable local that only reads the row.
fn projection_let_name(
    stmt: Node<'_>,
    rows: &HashSet<String>,
    owner: &str,
    bytes: &[u8],
) -> Option<String> {
    if stmt.kind() != "let_declaration" {
        return None;
    }
    let name = plain_let_name(stmt, bytes)?;
    let mut value = stmt.child_by_field_name("value")?;
    for _ in 0..16 {
        let (receiver, field) = match value.kind() {
            "identifier" if name != owner => {
                return rows.contains(&text(value, bytes)).then_some(name);
            }
            "field_expression" => (
                value.child_by_field_name("value")?,
                text(value.child_by_field_name("field")?, bytes),
            ),
            "parenthesized_expression" | "try_expression" => {
                value = value.named_child(0)?;
                continue;
            }
            "reference_expression" => {
                value = value.child_by_field_name("value")?;
                continue;
            }
            "call_expression" => {
                let method = value.child_by_field_name("function")?;
                if method.kind() != "field_expression" {
                    return None;
                }
                let receiver = method.child_by_field_name("value")?;
                let method = text(method.child_by_field_name("field")?, bytes);
                let args = value.child_by_field_name("arguments")?;
                if args.named_child_count() == 0
                    && matches!(
                        method.as_str(),
                        "clone" | "to_owned" | "as_ref" | "as_str" | "copied" | "cloned" | "unwrap"
                    )
                {
                    value = receiver;
                    continue;
                }
                if !is_column_getter(&method) || args.named_child_count() != 1 {
                    return None;
                }
                (
                    receiver,
                    super::string_literal_value(args.named_child(0)?, bytes)?,
                )
            }
            _ => return None,
        };
        let owner_column = is_owner_field_name(&field)
            || matches!(
                canonical_name(&field).as_str(),
                "owner" | "author" | "creator" | "recipientid" | "recipient"
            );
        return (receiver.kind() == "identifier"
            && rows.contains(&text(receiver, bytes))
            && (name != owner || owner_column))
            .then_some(name);
    }
    None
}

fn is_column_getter(method: &str) -> bool {
    matches!(method, "get" | "try_get")
        || method.strip_prefix("get_").is_some_and(|ty| {
            matches!(
                ty,
                "i8" | "i16"
                    | "i32"
                    | "i64"
                    | "i128"
                    | "u8"
                    | "u16"
                    | "u32"
                    | "u64"
                    | "u128"
                    | "str"
                    | "string"
                    | "uuid"
            )
        })
}

/// Some identifier in the subtree is one of `names`.
fn mentions_any(node: Node<'_>, names: &HashSet<String>, bytes: &[u8]) -> bool {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        // A macro can capture a local without an identifier node, as in a
        // format string. Its expansion is unavailable to this walk.
        if node.kind() == "macro_invocation"
            || (node.kind() == "identifier" && names.contains(&text(node, bytes)))
        {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}
