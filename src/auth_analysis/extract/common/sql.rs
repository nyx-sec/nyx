//! Go calls that run a literal SQL statement (`database/sql`, sqlx, pgx,
//! gorm, xorm), and what those statements say about the caller.
//!
//! The SQL text is the evidence: `db.Exec("DELETE FROM items WHERE id = ?",
//! id)` deletes a row whatever the receiver is called, and the verb, not the
//! method name, says whether the call reads or writes.

use super::ownership::{
    binary_operands, binary_operator_text, chain_terms, enclosing_function_body,
    go_exit_guard_body, unwrap_parens_local,
};
use super::rows::{note_row_derived, record_row_binding};
use super::{UnitState, call_name, extract_value_refs, named_children, span, text};
use crate::auth_analysis::config::{names_privileged_role, strip_quotes};
use crate::auth_analysis::model::{AuthCheck, AuthCheckKind, SqlCall, ValueRef};
use crate::auth_analysis::sql_semantics::{SqlStatement, SqlVerb, parse_sql_statement};
use crate::labels::bare_method_name;
use tree_sitter::Node;

/// Methods that run the SQL text passed to them.  The literal is the first
/// argument (`Exec(q, ..)`), or follows a context or a scan destination
/// (`ExecContext(ctx, q, ..)`, sqlx `Get(&dest, q, ..)`, pgx
/// `conn.Exec(ctx, q, ..)`).
const GO_SQL_METHODS: &[&str] = &[
    "Exec",
    "ExecContext",
    "MustExec",
    "MustExecContext",
    "NamedExec",
    "NamedExecContext",
    "Query",
    "QueryContext",
    "QueryRow",
    "QueryRowContext",
    "Queryx",
    "QueryxContext",
    "QueryRowx",
    "QueryRowxContext",
    "NamedQuery",
    "NamedQueryContext",
    "Get",
    "GetContext",
    "Select",
    "SelectContext",
    "Raw",
];

/// The statement a Go call runs, and the index of the argument holding it:
/// the callee is a statement-running method and one of its first three
/// arguments is a string literal that reads as SQL.
pub(super) fn go_sql_statement(
    callee: &str,
    args: &[Node<'_>],
    bytes: &[u8],
) -> Option<(SqlStatement, usize)> {
    if !GO_SQL_METHODS.contains(&bare_method_name(callee)) || !callee.contains('.') {
        return None;
    }
    let (idx, (sql, complete)) = args
        .iter()
        .take(3)
        .enumerate()
        .find_map(|(idx, arg)| sql_literal_text(*arg, bytes).map(|lit| (idx, lit)))?;
    let mut statement = parse_sql_statement(&sql)?;
    // Text built at run time may hold more placeholders than the literal
    // part shows.
    if !complete {
        statement.placeholders.clear();
    }
    Some((statement, idx))
}

/// The text of a SQL string argument: a literal, or a `+` concatenation that
/// starts with one.  The flag is false when a non-literal part follows, so
/// only the leading text is known.
fn sql_literal_text(node: Node<'_>, bytes: &[u8]) -> Option<(String, bool)> {
    match node.kind() {
        "interpreted_string_literal" | "raw_string_literal" => {
            Some((strip_quotes(&text(node, bytes)), true))
        }
        "binary_expression" => {
            let op = node.child_by_field_name("operator")?;
            if text(op, bytes) != "+" {
                return None;
            }
            let (mut left, complete) = sql_literal_text(node.child_by_field_name("left")?, bytes)?;
            if !complete {
                return Some((left, false));
            }
            match node
                .child_by_field_name("right")
                .and_then(|right| sql_literal_text(right, bytes))
            {
                Some((right, complete)) => {
                    left.push_str(&right);
                    Some((left, complete))
                }
                None => Some((left, false)),
            }
        }
        "parenthesized_expression" => sql_literal_text(node.named_child(0)?, bytes),
        _ => None,
    }
}

/// Pair the statement with the value-refs of its bind arguments.  The binds
/// are left unknown when they cannot be lined up with the placeholders.
pub(super) fn sql_call(
    statement: SqlStatement,
    args: &[Node<'_>],
    literal: usize,
    args_value_refs: &[Vec<ValueRef>],
) -> SqlCall {
    let bind_args = args.get(literal + 1..).unwrap_or(&[]);
    let aligned = !bind_args.iter().any(|a| a.kind() == "variadic_argument")
        && if statement.placeholders.is_empty() {
            bind_args.is_empty()
        } else {
            statement.bind_count() == bind_args.len()
        };
    let binds = aligned.then(|| {
        args_value_refs
            .get(literal + 1..)
            .map(<[Vec<ValueRef>]>::to_vec)
            .unwrap_or_default()
    });
    SqlCall { statement, binds }
}

/// `row := db.QueryRow(LIT, ..)`, `rows, err := db.Query(LIT, ..)`: remember
/// the statement behind the result so a later `row.Scan(&x)` can be read.
/// `err := row.Scan(&x)` as a direct statement of the function body: remember
/// which lookup the error reports on.  Every other name the statement binds
/// forgets what it held, so a later `if err != nil` is only read against the
/// lookup when that lookup is the last thing bound to `err`.
pub(super) fn collect_sql_result_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left")
            .or_else(|| node.child_by_field_name("name")),
        node.child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value")),
    ) else {
        return;
    };
    let names = named_children_or_self(left);
    let rhs = named_children_or_self(right);
    let call = match rhs.as_slice() {
        [call] if call.kind() == "call_expression" => Some(*call),
        _ => None,
    };
    let result = call.and_then(|call| sql_result_of_call(call, bytes, state));
    let scan_error = match (names.as_slice(), call) {
        ([_], Some(call)) if enclosing_function_body(node).is_some() => {
            scan_source(call, bytes, state)
        }
        _ => None,
    };
    for (idx, name) in names.iter().enumerate() {
        if name.kind() != "identifier" {
            continue;
        }
        let name = text(*name, bytes);
        let first = idx == 0;
        state
            .sql_result_vars
            .insert(name.clone(), if first { result.clone() } else { None });
        state
            .sql_scan_errors
            .insert(name.clone(), if first { scan_error.clone() } else { None });
        if let Some(keys) = state.sql_scan_keys.get_mut(&name) {
            *keys = None;
        }
        state.sql_scan_values.insert(name, None);
    }
}

/// The lookup a `Scan` call reads: `db.QueryRow(LIT, ..).Scan(..)`, or
/// `row.Scan(..)` for a `row` bound to one.
fn scan_source(call: Node<'_>, bytes: &[u8], state: &UnitState) -> Option<SqlCall> {
    let function = call.child_by_field_name("function")?;
    if function.kind() != "selector_expression"
        || function
            .child_by_field_name("field")
            .is_none_or(|f| text(f, bytes) != "Scan")
    {
        return None;
    }
    let operand = function.child_by_field_name("operand")?;
    match operand.kind() {
        "call_expression" => sql_result_of_call(operand, bytes, state),
        "identifier" => state
            .sql_result_vars
            .get(&text(operand, bytes))
            .cloned()
            .flatten(),
        _ => None,
    }
}

/// `&x` arguments of a call other than a lookup's `Scan` may change `x`, so a
/// count or flag scanned into `x` earlier no longer says what the lookup
/// found.
pub(super) fn forget_address_taken_scan_values(
    args: &[Node<'_>],
    bytes: &[u8],
    state: &mut UnitState,
) {
    if state.sql_scan_values.is_empty() && state.sql_scan_keys.is_empty() {
        return;
    }
    for arg in args {
        let Some(name) = scan_target_name(*arg, bytes) else {
            continue;
        };
        if let Some(value) = state.sql_scan_values.get_mut(&name) {
            *value = None;
        }
        if let Some(keys) = state.sql_scan_keys.get_mut(&name) {
            *keys = None;
        }
    }
}

/// Go: an `if` that leaves the function when a lookup pinned to the caller
/// finds no row.  `err := db.QueryRow("SELECT 1 FROM members WHERE user_id =
/// ? AND project_id = ?", me, projectID).Scan(&one)` followed by `if err !=
/// nil { return }`, the same check written in the `if` initializer, or a
/// count or flag scanned out of it (`if n == 0 { return }`, `if !ok {
/// return }`).
///
/// One filter of the statement is bound to the caller's own id, so a row
/// exists only when the caller is tied to the values of the other filters,
/// and the rest of the function runs only then.  Records a membership check
/// on those values at the `if` line.  A lookup whose result is not tested,
/// or tested by a nested or falling-through `if`, covers nothing.
pub(super) fn detect_sql_lookup_gate(if_node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    if state.self_actor_id_vars.is_empty() {
        return;
    }
    let Some(condition) = if_node.child_by_field_name("condition") else {
        return;
    };
    if go_exit_guard_body(if_node, bytes).is_none() {
        return;
    }
    // `if err := row.Scan(&x); err != nil { .. }`
    let initializer = if_node
        .child_by_field_name("initializer")
        .and_then(|init| scan_error_binding(init, bytes, state));
    let mut subjects = Vec::new();
    for term in chain_terms(condition, "||", bytes) {
        let source = if let Some(name) = name_compared_with_nil(term, bytes) {
            match &initializer {
                Some((error, sql)) if *error == name => Some(sql.clone()),
                _ => state.sql_scan_errors.get(&name).cloned().flatten(),
            }
        } else if let Some(name) = name_tested_empty(term, bytes) {
            state.sql_scan_values.get(&name).cloned().flatten()
        } else {
            None
        };
        if let Some(sql) = source {
            subjects.extend(caller_scoped_binds(&sql, state));
        }
    }
    if subjects.is_empty() {
        return;
    }
    state.auth_checks.push(AuthCheck {
        kind: AuthCheckKind::Membership,
        callee: "(sql lookup gate)".into(),
        subjects,
        span: span(if_node),
        line: if_node.start_position().row + 1,
        args: Vec::new(),
        condition_text: Some(text(condition, bytes)),
        is_route_level: false,
        dominates_body: false,
    });
}

/// `err := row.Scan(&x)` or `err = row.Scan(&x)`: the error name and the
/// lookup it reports on.
fn scan_error_binding(
    node: Node<'_>,
    bytes: &[u8],
    state: &UnitState,
) -> Option<(String, SqlCall)> {
    if !matches!(
        node.kind(),
        "short_var_declaration" | "assignment_statement"
    ) {
        return None;
    }
    let left = named_children_or_self(node.child_by_field_name("left")?);
    let right = named_children_or_self(node.child_by_field_name("right")?);
    let ([name], [call]) = (left.as_slice(), right.as_slice()) else {
        return None;
    };
    if name.kind() != "identifier" || call.kind() != "call_expression" {
        return None;
    }
    Some((text(*name, bytes), scan_source(*call, bytes, state)?))
}

/// `err != nil` or `nil != err`: the name compared.
fn name_compared_with_nil(term: Node<'_>, bytes: &[u8]) -> Option<String> {
    if term.kind() != "binary_expression"
        || binary_operator_text(term, bytes).as_deref() != Some("!=")
    {
        return None;
    }
    let (left, right) = binary_operands(term)?;
    let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
    match (left.kind(), right.kind()) {
        ("identifier", "nil") => Some(text(left, bytes)),
        ("nil", "identifier") => Some(text(right, bytes)),
        _ => None,
    }
}

/// A test that holds when a scanned count or flag says the lookup found
/// nothing: `!found`, `n == 0`, `n < 1`, `n <= 0`, `found == false`.
fn name_tested_empty(term: Node<'_>, bytes: &[u8]) -> Option<String> {
    if term.kind() == "unary_expression" {
        let operator = term.child_by_field_name("operator")?;
        let operand = unwrap_parens_local(term.child_by_field_name("operand")?);
        return (text(operator, bytes) == "!" && operand.kind() == "identifier")
            .then(|| text(operand, bytes));
    }
    if term.kind() != "binary_expression" {
        return None;
    }
    let operator = binary_operator_text(term, bytes)?;
    let (left, right) = binary_operands(term)?;
    let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
    let literal = |n: Node<'_>| (n.kind() != "identifier").then(|| text(n, bytes));
    let (name, literal, operator) = match (left.kind(), literal(right), literal(left)) {
        ("identifier", Some(lit), _) => (text(left, bytes), lit, operator),
        (_, _, Some(lit)) if right.kind() == "identifier" => {
            // `0 == n` reads as `n == 0`; `1 > n` as `n < 1`.
            let flipped = match operator.as_str() {
                ">" => "<".to_string(),
                ">=" => "<=".to_string(),
                other => other.to_string(),
            };
            (text(right, bytes), lit, flipped)
        }
        _ => return None,
    };
    matches!(
        (operator.as_str(), literal.as_str()),
        ("==", "0") | ("==", "false") | ("<", "1") | ("<=", "0")
    )
    .then_some(name)
}

/// The bind values a `SELECT` ties to the caller: when one row filter is
/// bound to the caller's own id and every filter must hold, the values of
/// its other row filters.
fn caller_scoped_binds(sql: &SqlCall, state: &UnitState) -> Vec<ValueRef> {
    let Some(binds) = sql.binds.as_ref() else {
        return Vec::new();
    };
    if sql.statement.verb != SqlVerb::Select || !sql.statement.filters_all_hold() {
        return Vec::new();
    }
    let is_caller = |r: &ValueRef| r.base.is_none() && state.self_actor_id_vars.contains(&r.name);
    let mut pinned = false;
    let mut others = Vec::new();
    for ordinal in sql.statement.filter_ordinals() {
        let Some(refs) = binds.get(ordinal) else {
            continue;
        };
        if !refs.is_empty() && refs.iter().all(is_caller) {
            pinned = true;
        } else {
            others.extend(refs.iter().filter(|r| !is_caller(r)).cloned());
        }
    }
    if pinned { others } else { Vec::new() }
}

/// The bind values that pick the row of a `SELECT` whose every row filter
/// must hold: the row a later `Scan` reads is the one those values name.
fn row_filter_binds(sql: &SqlCall) -> Option<Vec<ValueRef>> {
    let binds = sql.binds.as_ref()?;
    if sql.statement.verb != SqlVerb::Select || !sql.statement.filters_all_hold() {
        return None;
    }
    let mut keys = Vec::new();
    for ordinal in sql.statement.filter_ordinals() {
        keys.extend(binds.get(ordinal)?.iter().cloned());
    }
    (!keys.is_empty()).then_some(keys)
}

/// The statement a call sits in, when the call is the whole expression of
/// it or the value it binds (`db.QueryRow(..).Scan(&n)`, `err :=
/// row.Scan(&n)`).
fn statement_of_call(call: Node<'_>) -> Option<Node<'_>> {
    let mut node = call;
    loop {
        let parent = node.parent()?;
        match parent.kind() {
            "expression_statement" | "short_var_declaration" | "assignment_statement" => {
                return Some(parent);
            }
            "expression_list" | "parenthesized_expression" => node = parent,
            _ => return None,
        }
    }
}

fn named_children_or_self(node: Node<'_>) -> Vec<Node<'_>> {
    if matches!(node.kind(), "expression_list" | "identifier_list") {
        named_children(node)
    } else {
        vec![node]
    }
}

fn sql_result_of_call(call: Node<'_>, bytes: &[u8], state: &UnitState) -> Option<SqlCall> {
    let callee = call_name(call, bytes);
    let args = call
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default();
    let (statement, literal) = go_sql_statement(&callee, &args, bytes)?;
    if statement.verb != SqlVerb::Select {
        return None;
    }
    let refs: Vec<Vec<ValueRef>> = args
        .iter()
        .map(|a| extract_value_refs(*a, bytes, state.request_roots.as_ref()))
        .collect();
    Some(sql_call(statement, &args, literal, &refs))
}

/// `db.QueryRow(LIT, ..).Scan(&a, &b)` and `row.Scan(&a, &b)`: the targets
/// hold columns of the fetched row.
///
/// Each target is recorded as read off that row, so the row model treats it
/// like a field of a fetched record.  When the statement is the caller's
/// session lookup, the user id it returns is the caller's own id and the
/// role it returns is the caller's role.  A role read from the users table
/// by the caller's own id is the caller's role as well.
pub(super) fn collect_scan_targets(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let Some(function) = node.child_by_field_name("function") else {
        return;
    };
    if function.kind() != "selector_expression"
        || function
            .child_by_field_name("field")
            .is_none_or(|f| text(f, bytes) != "Scan")
    {
        return;
    }
    let Some(operand) = function.child_by_field_name("operand") else {
        return;
    };
    let targets: Vec<Option<String>> = node
        .child_by_field_name("arguments")
        .map(named_children)
        .unwrap_or_default()
        .into_iter()
        .map(|arg| scan_target_name(arg, bytes))
        .collect();
    let source = match operand.kind() {
        "call_expression" => {
            for name in targets.iter().flatten() {
                record_row_binding(name, operand, bytes, state);
            }
            sql_result_of_call(operand, bytes, state)
        }
        "identifier" => {
            let row = text(operand, bytes);
            for name in targets.iter().flatten() {
                note_row_derived(state, name.clone(), Some(vec![row.clone()]));
            }
            state.sql_result_vars.get(&row).cloned().flatten()
        }
        _ => None,
    };
    // A count or flag scanned by a direct statement of the function body
    // says whether the lookup found a row; `detect_sql_lookup_gate` reads
    // a later test of it.
    let top_level = statement_of_call(node).is_some_and(|s| enclosing_function_body(s).is_some());
    let keys = source.as_ref().and_then(row_filter_binds);
    for name in targets.iter().flatten() {
        state
            .sql_scan_values
            .insert(name.clone(), source.clone().filter(|_| top_level));
        state.sql_scan_keys.insert(name.clone(), keys.clone());
    }
    let Some(source) = source else {
        return;
    };
    let columns = &source.statement.output_columns;
    if columns.len() != targets.len() {
        return;
    }
    let session = source.statement.is_session_lookup();
    let own_user_row = !session && reads_own_user_row(&source, state);
    if !session && !own_user_row {
        return;
    }
    for (column, target) in columns.iter().zip(&targets) {
        let (Some(column), Some(target)) = (column, target) else {
            continue;
        };
        if state.non_identity_bound_vars.contains(target) {
            continue;
        }
        let bare = column.rsplit('.').next().unwrap_or(column);
        if is_role_column(bare) {
            state.actor_role_vars.insert(target.clone());
        } else if session && is_caller_id_column(&source.statement, column, bare) {
            state.self_actor_id_vars.insert(target.clone());
        }
    }
}

/// `&x` in a `Scan` argument list.
fn scan_target_name(arg: Node<'_>, bytes: &[u8]) -> Option<String> {
    if arg.kind() != "unary_expression" {
        return None;
    }
    let operand = arg.child_by_field_name("operand")?;
    (operand.kind() == "identifier" && text(arg, bytes).starts_with('&'))
        .then(|| text(operand, bytes))
}

/// A `SELECT` on the users table whose every filter value is the caller's
/// own id: `SELECT role FROM users WHERE id = ?` bound to the session user.
fn reads_own_user_row(source: &SqlCall, state: &UnitState) -> bool {
    let statement = &source.statement;
    let Some(binds) = source.binds.as_ref() else {
        return false;
    };
    if statement.verb != SqlVerb::Select
        || statement.tables.len() != 1
        || !statement.touches_table(is_user_table_name)
    {
        return false;
    }
    let mut filters = statement.filter_ordinals().peekable();
    filters.peek().is_some()
        && filters.all(|ordinal| {
            binds.get(ordinal).is_some_and(|refs| {
                !refs.is_empty()
                    && refs
                        .iter()
                        .all(|r| r.base.is_none() && state.self_actor_id_vars.contains(&r.name))
            })
        })
}

fn is_user_table_name(name: &str) -> bool {
    matches!(
        name,
        "user" | "users" | "account" | "accounts" | "auth_user"
    )
}

fn is_role_column(column: &str) -> bool {
    matches!(column, "role" | "user_role" | "role_name")
}

/// The column of a session lookup that holds the signed-in user's id: the
/// session's `user_id`, or the `id` of a joined users table.
fn is_caller_id_column(statement: &SqlStatement, column: &str, bare: &str) -> bool {
    match bare {
        "user_id" | "userid" | "uid" | "account_id" => true,
        "id" => statement
            .column_table(column)
            .is_some_and(|t| is_user_table_name(t.bare_name())),
        _ => false,
    }
}

/// `if role != "admin" { return }` as a top-level statement of a function
/// body, or `if role == "admin" { .. }` anywhere, where `role` holds the
/// caller's role read from the database: the code it guards runs only for an
/// admin.  Records the guarded byte range.
///
/// The `!=` form must sit directly in a function body and leave the
/// function on failure, so it dominates everything after it.  Other terms
/// joined by `||` only make the exit more likely.  The `==` form guards its
/// own block; other terms joined by `&&` only narrow it.
pub(super) fn detect_actor_role_guard(if_node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    if state.actor_role_vars.is_empty() {
        return;
    }
    let (Some(condition), Some(consequence)) = (
        if_node.child_by_field_name("condition"),
        if_node.child_by_field_name("consequence"),
    ) else {
        return;
    };
    let some_term = |joiner: &str, op: &str| {
        chain_terms(condition, joiner, bytes)
            .into_iter()
            .any(|term| compares_admin_role(term, op, bytes, state))
    };
    if some_term("||", "!=")
        && let Some(body) = go_exit_guard_body(if_node, bytes)
    {
        state
            .admin_gated_spans
            .push((if_node.end_byte(), body.end_byte()));
    } else if some_term("&&", "==") {
        state.admin_gated_spans.push(span(consequence));
    }
}

/// `term` compares the caller's role with `op` against a privileged role
/// literal: `role != "admin"`, `"admin" == role`.
fn compares_admin_role(term: Node<'_>, op: &str, bytes: &[u8], state: &UnitState) -> bool {
    if term.kind() != "binary_expression"
        || binary_operator_text(term, bytes).as_deref() != Some(op)
    {
        return false;
    }
    let Some((left, right)) = binary_operands(term) else {
        return false;
    };
    let (left, right) = (unwrap_parens_local(left), unwrap_parens_local(right));
    let is_role =
        |n: Node<'_>| n.kind() == "identifier" && state.actor_role_vars.contains(&text(n, bytes));
    let is_admin_literal = |n: Node<'_>| {
        matches!(
            n.kind(),
            "interpreted_string_literal" | "raw_string_literal"
        ) && names_privileged_role(&strip_quotes(&text(n, bytes)))
    };
    (is_role(left) && is_admin_literal(right)) || (is_role(right) && is_admin_literal(left))
}
