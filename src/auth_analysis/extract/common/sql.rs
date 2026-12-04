//! Go calls that run a literal SQL statement (`database/sql`, sqlx, pgx,
//! gorm, xorm), and what those statements say about the caller.
//!
//! The SQL text is the evidence: `db.Exec("DELETE FROM items WHERE id = ?",
//! id)` deletes a row whatever the receiver is called, and the verb, not the
//! method name, says whether the call reads or writes.

use super::ownership::branch_has_early_exit;
use super::rows::{note_row_derived, record_row_binding};
use super::{UnitState, call_name, extract_value_refs, named_children, span, text};
use crate::auth_analysis::config::{names_privileged_role, strip_quotes};
use crate::auth_analysis::model::{SqlCall, ValueRef};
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
/// A name bound to anything else forgets it.
pub(super) fn collect_sql_result_binding(node: Node<'_>, bytes: &[u8], state: &mut UnitState) {
    let (Some(left), Some(right)) = (
        node.child_by_field_name("left")
            .or_else(|| node.child_by_field_name("name")),
        node.child_by_field_name("right")
            .or_else(|| node.child_by_field_name("value")),
    ) else {
        return;
    };
    let Some(name) = named_children_or_self(left)
        .first()
        .filter(|n| n.kind() == "identifier")
        .map(|n| text(*n, bytes))
    else {
        return;
    };
    let rhs = named_children_or_self(right);
    let result = match rhs.as_slice() {
        [call] if call.kind() == "call_expression" => sql_result_of_call(*call, bytes, state),
        _ => None,
    };
    state.sql_result_vars.insert(name, result);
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
    // A Go block wraps its statements in a `statement_list`.
    let statements = match named_children(consequence).as_slice() {
        [list] if list.kind() == "statement_list" => *list,
        _ => consequence,
    };
    if terms_hold_admin_role(condition, "||", "!=", bytes, state)
        && branch_has_early_exit(statements, bytes)
        && let Some(body) = enclosing_function_body(if_node)
    {
        state
            .admin_gated_spans
            .push((if_node.end_byte(), body.end_byte()));
    } else if terms_hold_admin_role(condition, "&&", "==", bytes, state) {
        state.admin_gated_spans.push(span(consequence));
    }
}

/// Some term of a `joiner`-chain compares the caller's role with `op` against
/// a privileged role literal.
fn terms_hold_admin_role(
    node: Node<'_>,
    joiner: &str,
    op: &str,
    bytes: &[u8],
    state: &UnitState,
) -> bool {
    let node = unwrap_parens(node);
    if node.kind() != "binary_expression" {
        return false;
    }
    let (Some(left), Some(right), Some(operator)) = (
        node.child_by_field_name("left"),
        node.child_by_field_name("right"),
        node.child_by_field_name("operator"),
    ) else {
        return false;
    };
    let operator = text(operator, bytes);
    if operator == joiner {
        return terms_hold_admin_role(left, joiner, op, bytes, state)
            || terms_hold_admin_role(right, joiner, op, bytes, state);
    }
    if operator != op {
        return false;
    }
    let (left, right) = (unwrap_parens(left), unwrap_parens(right));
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

fn unwrap_parens(node: Node<'_>) -> Node<'_> {
    let mut node = node;
    while node.kind() == "parenthesized_expression" {
        match node.named_child(0) {
            Some(inner) => node = inner,
            None => break,
        }
    }
    node
}

/// The body block when `stmt` is a direct statement of a function or
/// function literal body.
fn enclosing_function_body(stmt: Node<'_>) -> Option<Node<'_>> {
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
