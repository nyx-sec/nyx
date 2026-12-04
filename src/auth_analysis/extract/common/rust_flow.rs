//! Rust facts for the ownership rule that need more than one node: locals a
//! session or token helper binds to the caller's identity, owner comparisons
//! that guard a fetched row, and `if` branches whose condition is a constant.
//!
//! [`scan_rust_unit`] walks the function once before the main extraction pass
//! (with an explicit stack, so it adds nothing to the recursive walk's frame).
//! Every fact it records is keyed by a local name only when the census shows
//! the name is bound exactly as the fact needs, so shadowing cannot carry a
//! fact over to another value.

use super::ownership::{
    binary_operands, binary_operator_text, chain_terms, is_owner_field_subject,
    is_self_actor_subject, unwrap_parens_local,
};
use super::{UnitState, call_name, extract_value_refs, named_children, span, text};
use crate::auth_analysis::config::canonical_name;
use crate::auth_analysis::model::{AuthCheck, AuthCheckKind, OperationKind, ValueRef};
use crate::auth_analysis::naming::is_id_like_name;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Census of one Rust function, then the facts read from it: identity locals
/// go to the actor sets, constant conditions mark the branch that never runs.
pub(super) fn scan_rust_unit(unit: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let mut counts: HashMap<String, u32> = HashMap::new();
    let mut resolver_lets: HashMap<String, u32> = HashMap::new();
    let mut const_lets: Vec<(String, Node<'_>)> = Vec::new();
    let mut ifs: Vec<Node<'_>> = Vec::new();
    // The flag marks the value of an identity-resolver `let`: the arms of
    // `match verify(&t) { Some(uid) => uid, .. }` bind names that end with
    // the match, so they do not count against the outer binding.
    let mut stack = vec![(unit, false)];
    while let Some((node, internal)) = stack.pop() {
        let mut value_internal = internal;
        match node.kind() {
            "let_declaration" => {
                if !internal {
                    if let Some(pattern) = node.child_by_field_name("pattern") {
                        note_pattern_bindings(pattern, bytes, &mut counts);
                    }
                    if let Some(name) = resolver_let_name(node, bytes) {
                        *resolver_lets.entry(name).or_default() += 1;
                        value_internal = true;
                    } else if let (Some(name), Some(value)) = (
                        plain_let_name(node, bytes),
                        node.child_by_field_name("value"),
                    ) {
                        const_lets.push((name, value));
                    }
                }
            }
            "let_condition" | "match_arm" | "for_expression" | "parameter"
            | "closure_parameters" => {
                // `Some(row) => row` only hands the payload on, so the name
                // it binds is never read anywhere else.
                if !internal && !is_passthrough_arm(node, bytes) {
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
            "if_expression" => ifs.push(node),
            _ => {}
        }
        let children = named_children(node);
        for child in children.into_iter().rev() {
            let flag = if node.kind() == "let_declaration"
                && node
                    .child_by_field_name("value")
                    .is_some_and(|v| v.id() == child.id())
            {
                value_internal
            } else {
                internal
            };
            stack.push((child, flag));
        }
    }

    for (name, lets) in resolver_lets {
        if counts.get(&name) == Some(&lets) {
            state.self_actor_vars.insert(name.clone());
            state.self_actor_id_vars.insert(name);
        }
    }

    let mut env = ConstEnv {
        locals: HashMap::new(),
        counts: &counts,
        file: HashMap::new(),
        root: source_root(unit),
        at: 0,
    };
    for (name, value) in const_lets {
        if counts.get(&name) != Some(&1) {
            continue;
        }
        env.at = value.start_byte();
        if let Some(b) = fold_bool(value, bytes, &mut env, 0) {
            env.locals.insert(name, (b, value.start_byte()));
        }
    }
    for if_node in ifs {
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

/// The name a `let` binds to the caller's identity: `let uid =
/// session_user_id(&req)?;`, `let uid = match verify_jwt(&t) { Some(u) => u,
/// None => return .. };`, or `let Some(uid) = current_user_id() else {
/// return .. };`.
fn resolver_let_name(node: Node<'_>, bytes: &[u8]) -> Option<String> {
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
    is_identity_resolver_call(call, bytes).then_some(name)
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
            | "into"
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
    let arms = named_children(body);
    if arms.is_empty() {
        return None;
    }
    for arm in arms {
        if arm.kind() != "match_arm" {
            return None;
        }
        let value = arm.child_by_field_name("value")?;
        if rust_statement_exits(value, bytes) {
            continue;
        }
        let pattern = arm.child_by_field_name("pattern")?;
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

/// A helper whose name says it returns the caller's identity from the
/// session or a credential: `get_session_user_id()`, `current_user(&req)`,
/// `user_id_from_token(&t)`, `verify_and_decode_jwt(&t)`, `get_session()`.
/// A helper that looks a user up by a value the request names
/// (`get_session_by_id(id)`, `token_for_user(uid)`) is not one, and neither
/// is one that makes or changes a credential (`create_session`).
fn is_identity_resolver_call(call: Node<'_>, bytes: &[u8]) -> bool {
    let callee = call_name(call, bytes);
    if !is_identity_resolver_name(&callee) {
        return false;
    }
    // An id-like argument (`session_user(&pool, &user_id)`) means the helper
    // looks someone up.  Credentials are fine: `user_from_session(&session_id)`.
    let Some(args) = call.child_by_field_name("arguments") else {
        return true;
    };
    !named_children(args).into_iter().any(|arg| {
        extract_value_refs(arg, bytes, None).iter().any(|v| {
            let leaf = v.field.as_deref().unwrap_or(v.name.as_str());
            is_id_like_name(leaf) && !is_credential_word_in(leaf)
        })
    })
}

const CREDENTIAL_WORDS: &[&str] = &[
    "session",
    "jwt",
    "token",
    "claims",
    "bearer",
    "cookie",
    "auth",
    "authenticated",
    "authed",
    "current",
    "logged",
    "login",
    "identity",
    "principal",
    "whoami",
];

fn is_credential_word_in(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    ["session", "jwt", "token", "cookie", "auth", "bearer"]
        .iter()
        .any(|w| lower.contains(w))
}

pub(super) fn is_identity_resolver_name(callee: &str) -> bool {
    let last = callee.rsplit(['.', ':']).next().unwrap_or(callee);
    let words = split_words(last);
    let has = |set: &[&str]| words.iter().any(|w| set.contains(&w.as_str()));
    const WRITE_VERBS: &[&str] = &[
        "create",
        "new",
        "issue",
        "generate",
        "sign",
        "encode",
        "make",
        "build",
        "mint",
        "revoke",
        "delete",
        "remove",
        "invalidate",
        "destroy",
        "set",
        "insert",
        "save",
        "store",
        "update",
        "refresh",
        "rotate",
        "reset",
        "list",
        "count",
        "all",
        "for",
    ];
    if has(WRITE_VERBS) {
        return false;
    }
    // `user_by_token`, `uid_from_request`: what follows names where the
    // identity comes from, and it must be a credential or the request.  What
    // comes before names what is returned.
    let mut head_len = words.len();
    for (i, w) in words.iter().enumerate() {
        if matches!(w.as_str(), "by" | "from" | "of" | "with") {
            let next = words.get(i + 1).map(String::as_str).unwrap_or("");
            if !CREDENTIAL_WORDS.contains(&next)
                && !matches!(next, "request" | "req" | "header" | "headers" | "ctx")
            {
                return false;
            }
            head_len = head_len.min(i);
        }
    }
    let head = &words[..head_len];
    let Some(tail) = head.last().map(String::as_str) else {
        return false;
    };
    let identity_tail = matches!(
        tail,
        "user"
            | "uid"
            | "userid"
            | "sub"
            | "subject"
            | "principal"
            | "identity"
            | "actor"
            | "caller"
            | "claims"
            | "session"
            | "viewer"
            | "whoami"
    ) || (tail == "id"
        && head.len() >= 2
        && matches!(
            head[head.len() - 2].as_str(),
            "user" | "account" | "actor" | "subject" | "principal" | "person" | "caller"
        ));
    // `verify_and_decode_jwt(&t)`, `decode_token(&t)`: the result of checking
    // a credential is whoever it names.
    let verified_credential = has(&["verify", "decode", "validate", "authenticate"])
        && matches!(tail, "jwt" | "token" | "bearer" | "claims" | "session");
    (identity_tail && has(CREDENTIAL_WORDS)) || verified_credential
}

/// `get_sessionUserId` → `["get", "session", "user", "id"]`.
fn split_words(name: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut cur = String::new();
    let mut prev_lower = false;
    for c in name.chars() {
        if c == '_' || c == '-' {
            if !cur.is_empty() {
                words.push(std::mem::take(&mut cur));
            }
            prev_lower = false;
            continue;
        }
        if c.is_ascii_uppercase() && prev_lower && !cur.is_empty() {
            words.push(std::mem::take(&mut cur));
        }
        prev_lower = c.is_ascii_lowercase() || c.is_ascii_digit();
        cur.push(c.to_ascii_lowercase());
    }
    if !cur.is_empty() {
        words.push(cur);
    }
    words
}

/// Constant folding for `if` conditions: literals, `!`, `&&`, `||`, integer
/// comparisons, immutable locals bound once to a constant, and file-level
/// `const`/`static` booleans.  Anything else (a call, `cfg!(..)`, an
/// environment read, a field) is not constant.
struct ConstEnv<'t, 'c> {
    /// Value and binding position of each constant local.
    locals: HashMap<String, (bool, usize)>,
    counts: &'c HashMap<String, u32>,
    file: HashMap<String, Option<bool>>,
    root: Option<Node<'t>>,
    /// Byte position being evaluated: a local only counts once bound.
    at: usize,
}

fn fold_bool(node: Node<'_>, bytes: &[u8], env: &mut ConstEnv<'_, '_>, depth: u32) -> Option<bool> {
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
                    .and_then(|&(b, at)| (at < env.at).then_some(b));
            }
            file_const_bool(&name, bytes, env, depth)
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

/// A file-level `const NAME: bool = <constant>;` or immutable `static`, when
/// it is the only item of that name and no `#[cfg(..)]` picks between
/// definitions.
fn file_const_bool(
    name: &str,
    bytes: &[u8],
    env: &mut ConstEnv<'_, '_>,
    depth: u32,
) -> Option<bool> {
    if let Some(known) = env.file.get(name) {
        return *known;
    }
    // Seed the cache first so a self-referencing item cannot loop.
    env.file.insert(name.to_string(), None);
    let root = env.root?;
    let mut found: Option<Node<'_>> = None;
    let mut prev: Option<Node<'_>> = None;
    let mut cfg_gated = false;
    for item in named_children(root) {
        if matches!(item.kind(), "const_item" | "static_item")
            && item
                .child_by_field_name("name")
                .is_some_and(|n| text(n, bytes) == name)
        {
            if found.is_some() {
                return None;
            }
            found = Some(item);
            cfg_gated = prev
                .is_some_and(|p| p.kind() == "attribute_item" && text(p, bytes).contains("cfg"));
        }
        prev = Some(item);
    }
    let item = found?;
    if cfg_gated
        || has_child_kind(item, "mutable_specifier")
        || item
            .child_by_field_name("type")
            .is_none_or(|t| text(t, bytes) != "bool")
    {
        return None;
    }
    let value = item.child_by_field_name("value")?;
    let saved_at = env.at;
    // File items see no locals.
    env.at = 0;
    let folded = fold_bool(value, bytes, env, depth + 1);
    env.at = saved_at;
    env.file.insert(name.to_string(), folded);
    folded
}

fn source_root(node: Node<'_>) -> Option<Node<'_>> {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        cur = parent;
    }
    (cur.kind() == "source_file").then_some(cur)
}

/// A statement that leaves the enclosing block for good: `return ..`,
/// `Err(..)?`, `bail!(..)`, `panic!(..)`, `continue`, `break`,
/// `std::process::exit(..)`.
pub(super) fn rust_statement_exits(node: Node<'_>, bytes: &[u8]) -> bool {
    match node.kind() {
        "expression_statement" => node
            .named_child(0)
            .is_some_and(|n| rust_statement_exits(n, bytes)),
        "return_expression" | "continue_expression" | "break_expression" => true,
        "try_expression" => node.named_child(0).is_some_and(|inner| {
            let inner = unwrap_parens_local(inner);
            inner.kind() == "call_expression"
                && inner
                    .child_by_field_name("function")
                    .is_some_and(|f| matches!(text(f, bytes).as_str(), "Err" | "Result::Err"))
        }),
        "macro_invocation" => node.child_by_field_name("macro").is_some_and(|m| {
            let name = text(m, bytes);
            let last = name.rsplit("::").next().unwrap_or(&name);
            matches!(
                last,
                "panic" | "unreachable" | "bail" | "todo" | "unimplemented"
            )
        }),
        "call_expression" => node.child_by_field_name("function").is_some_and(|f| {
            matches!(
                text(f, bytes).as_str(),
                "std::process::exit" | "process::exit"
            )
        }),
        "block" => rust_block_exits(node, bytes),
        _ => false,
    }
}

/// Some direct statement of the block leaves it.
pub(super) fn rust_block_exits(block: Node<'_>, bytes: &[u8]) -> bool {
    named_children(block)
        .into_iter()
        .any(|n| rust_statement_exits(n, bytes))
}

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
    // (`let owner_id = row.get("user_id")`); `row.owner_id != me` reads the
    // row itself.
    let row = if owner_ref.base.is_none() {
        state.row_field_vars.get(&owner_ref.name).cloned()
    } else if state.row_population_data.contains_key(&root) {
        Some(root.clone())
    } else {
        None
    };
    let mut subjects = Vec::new();
    if let Some(row) = row {
        if !guard_dominates_row(if_node, fail_branch, &row, &root, bytes, state) {
            return;
        }
        subjects.push(ValueRef {
            source_kind: crate::auth_analysis::model::ValueSourceKind::Identifier,
            name: row,
            base: None,
            field: None,
            index: None,
            span: span(if_node),
        });
    }
    subjects.push(owner_ref);
    state.auth_checks.push(AuthCheck {
        kind: AuthCheckKind::Ownership,
        callee: "(row ownership equality)".into(),
        subjects,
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
    chain_terms(condition, joiner, bytes)
        .into_iter()
        .find_map(|term| {
            if term.kind() != "binary_expression"
                || binary_operator_text(term, bytes).as_deref() != Some(op)
            {
                return None;
            }
            let (left, right) = binary_operands(term)?;
            let left = extract_value_refs(unwrap_parens_local(left), bytes, None);
            let right = extract_value_refs(unwrap_parens_local(right), bytes, None);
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

/// The caller's id: `req.user.id`-style chains, a local bound to it, or an
/// identity field of a local bound to the caller (`claims.sub`,
/// `session.user`).
fn is_rust_actor_ref(v: &ValueRef, state: &UnitState) -> bool {
    if is_self_actor_subject(v) {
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
    if state.rust_binding_counts.get(row) != Some(&1) {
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
    let Some(block) = stmt.parent().filter(|b| b.kind() == "block") else {
        return false;
    };
    let statements = named_children(block);
    let Some(guard_idx) = statements.iter().position(|s| s.id() == stmt.id()) else {
        return false;
    };
    let Some(let_idx) = statements[..guard_idx].iter().rposition(|s| {
        s.kind() == "let_declaration"
            && s.child_by_field_name("pattern")
                .is_some_and(|p| p.kind() == "identifier" && text(p, bytes) == row)
    }) else {
        return false;
    };
    // The fetch must be a read: a write has already happened by the guard.
    let fetch = statements[let_idx];
    let (first, last) = (fetch.start_position().row + 1, fetch.end_position().row + 1);
    if state
        .operations
        .iter()
        .any(|op| op.line >= first && op.line <= last && op.kind == OperationKind::Mutation)
    {
        return false;
    }
    let mut touched: HashSet<String> = HashSet::from([row.to_string()]);
    for stmt in &statements[let_idx + 1..guard_idx] {
        if !mentions_any(*stmt, &touched, bytes) {
            continue;
        }
        match projection_let_name(*stmt, &touched, bytes) {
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
fn projection_let_name(stmt: Node<'_>, rows: &HashSet<String>, bytes: &[u8]) -> Option<String> {
    if stmt.kind() != "let_declaration" {
        return None;
    }
    let name = plain_let_name(stmt, bytes)?;
    let mut cur = stmt.child_by_field_name("value")?;
    for _ in 0..16 {
        match cur.kind() {
            "identifier" => return rows.contains(&text(cur, bytes)).then_some(name),
            "field_expression" => cur = cur.child_by_field_name("value")?,
            "reference_expression" => cur = cur.child_by_field_name("value")?,
            "try_expression" | "parenthesized_expression" => cur = cur.named_child(0)?,
            "call_expression" => {
                let function = cur.child_by_field_name("function")?;
                let method = function.child_by_field_name("field")?;
                if function.kind() != "field_expression"
                    || !is_accessor_method(&text(method, bytes))
                {
                    return None;
                }
                // Arguments must not hand the row to anything.
                let args = cur.child_by_field_name("arguments")?;
                if mentions_any(args, rows, bytes) {
                    return None;
                }
                cur = function.child_by_field_name("value")?;
            }
            _ => return None,
        }
    }
    None
}

fn is_accessor_method(method: &str) -> bool {
    method == "get"
        || method.starts_with("get_")
        || matches!(
            method,
            "try_get"
                | "clone"
                | "to_string"
                | "to_owned"
                | "as_str"
                | "as_ref"
                | "as_deref"
                | "into"
                | "unwrap"
                | "copied"
                | "cloned"
        )
}

/// Some identifier in the subtree is one of `names`.
fn mentions_any(node: Node<'_>, names: &HashSet<String>, bytes: &[u8]) -> bool {
    let mut stack = vec![node];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" && names.contains(&text(node, bytes)) {
            return true;
        }
        stack.extend(named_children(node));
    }
    false
}

#[cfg(test)]
mod tests {
    use super::is_identity_resolver_name;

    #[test]
    fn identity_resolver_names() {
        for name in [
            "get_session_user_id",
            "session_uid",
            "current_user",
            "auth::current_user_id",
            "get_session",
            "verify_and_decode_jwt",
            "decode_token",
            "session_token_to_uid",
            "user_id_from_token",
            "find_user_by_session_token",
            "claims_from_jwt",
            "getSessionUserId",
        ] {
            assert!(is_identity_resolver_name(name), "{name}");
        }
        for name in [
            "get_user",
            "default_user_id",
            "get_session_by_id",
            "token_for_user",
            "create_session",
            "issue_token",
            "session_count",
            "jwt_secret",
            "get_user_from_email",
            "parse_jwt",
        ] {
            assert!(!is_identity_resolver_name(name), "{name}");
        }
    }
}
