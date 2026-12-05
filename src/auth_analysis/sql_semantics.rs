//! SQL literal semantics.
//!
//! A focused, lightweight SQL detector that classifies a literal SQL
//! query as **authorization-gated** when one of two patterns holds:
//!
//! 1. **JOIN-through-ACL**: `SELECT … FROM <T> JOIN <ACL> ON … WHERE
//!    <ACL>.user_id = ?N` where `<ACL>` is in the configured ACL-table
//!    list (`group_members`, `org_memberships`, …). The JOIN proves
//!    that every returned row belongs to a tenant the bound `?N` user
//!    is a member of.
//!
//! 2. **Direct ownership**: `WHERE … user_id = ?N` (with optional
//!    additional predicates like `WHERE id = ?M AND user_id = ?N`).
//!    The `user_id = ?N` predicate proves every returned row is owned
//!    by the bound user.
//!
//! Detection is conservative: ambiguous shapes return `None`, and the
//! caller (in `extract::common::collect_row_population`) only synthesizes
//! an `AuthCheck` when classification is positive. False negatives
//! (missing real auth) are safe; false positives (spuriously claiming
//! auth) are not.
//!
//! No SQL parser dependency: the rules below operate on lower-cased
//! whitespace-normalised text and pattern-match the relevant clauses.

mod row_select;
pub(crate) use row_select::selects_unscoped_row;

/// Classification of a literal SQL query for authorization purposes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SqlAuthClassification {
    /// Query is auth-gated. The JOIN (or direct WHERE) pins returned
    /// rows to the bound user. We don't track *which* bind position
    /// here, the caller treats whichever bind value flows into the
    /// query as the user-id witness; that's safe because the caller
    /// already requires the row binding to come from a `let X = …`
    /// site we can name.
    Authorized,
}

/// Classify `sql` as auth-gated under the configured ACL tables.
/// Returns `Some(Authorized)` when one of the recognized patterns
/// holds, `None` otherwise (conservative, unknown shapes are treated
/// as unauthorized).
pub fn classify_sql_query(sql: &str, acl_tables: &[String]) -> Option<SqlAuthClassification> {
    let normalized = normalize_sql(sql);
    if !normalized.trim_start().starts_with("select") {
        // For B3 we only authorize SELECT queries, INSERT/UPDATE/DELETE
        // need their own analysis and aren't in scope. (A literal
        // `DELETE … WHERE user_id = ?N` could be safely authorized,
        // but the call sites we care about for FP suppression are
        // reads.)
        return None;
    }

    if matches_join_through_acl(&normalized, acl_tables) {
        return Some(SqlAuthClassification::Authorized);
    }
    if matches_direct_user_id_predicate(&normalized) {
        return Some(SqlAuthClassification::Authorized);
    }
    None
}

/// `SELECT … FROM <T> [AS] <ALIAS>? JOIN <ACL> [AS] <GA>? ON … WHERE
/// <GA?>.user_id = ?N`, verifies that an ACL table appears in a JOIN
/// clause and that the WHERE clause contains a `<…>.user_id = ?` (or
/// bare `user_id = ?`) predicate.  Order of the WHERE predicates
/// doesn't matter; AND/OR connectors are ignored.
fn matches_join_through_acl(sql: &str, acl_tables: &[String]) -> bool {
    let Some(where_idx) = sql.find(" where ") else {
        return false;
    };
    let from_to_where = &sql[..where_idx];
    let where_clause = &sql[where_idx + " where ".len()..];

    let has_acl_join = acl_tables.iter().any(|t| {
        let lower = t.to_ascii_lowercase();
        // " join <acl>" or " join <acl> "
        from_to_where.contains(&format!(" join {} ", lower))
            || from_to_where.ends_with(&format!(" join {}", lower))
            || from_to_where.contains(&format!(" inner join {} ", lower))
            || from_to_where.contains(&format!(" left join {} ", lower))
            || from_to_where.contains(&format!(" right join {} ", lower))
    });
    if !has_acl_join {
        return false;
    }

    where_clause_contains_user_id_bind(where_clause)
}

/// Direct ownership: `SELECT … FROM <T> WHERE … user_id = ?N`, no
/// JOIN.  Covers single-table reads where the row already carries the
/// owning user id (`SELECT … FROM docs WHERE user_id = ?1`).  We do
/// NOT require `id = ?M` to also be present; the `user_id = ?N`
/// predicate alone is sufficient, since any row returned must be
/// owned by the bound user.
///
/// Refuses to fire when a JOIN is present, the JOIN target may not
/// be in the ACL list, so the WHERE predicate (which may apply to
/// the joined table, e.g. `WHERE al.user_id = ?N` against an
/// `audit_log` JOIN) doesn't actually pin the primary rows to the
/// caller.  The JOIN-through-ACL path handles those cases explicitly.
fn matches_direct_user_id_predicate(sql: &str) -> bool {
    let Some(where_idx) = sql.find(" where ") else {
        return false;
    };
    let from_to_where = &sql[..where_idx];
    if from_to_where.contains(" join ") {
        return false;
    }
    let where_clause = &sql[where_idx + " where ".len()..];
    where_clause_contains_user_id_bind(where_clause)
}

/// Does the WHERE clause contain `<table?>.user_id = ?<digits>` (or
/// `<table?>.user_id = $<digits>` for postgres-style placeholders, or
/// `<table?>.user_id = :name` for named binds)?  The optional table
/// qualifier handles `gm.user_id` (alias-qualified) and bare `user_id`.
fn where_clause_contains_user_id_bind(where_clause: &str) -> bool {
    // Strip ORDER BY / LIMIT / GROUP BY / HAVING tails so we don't
    // hunt past the WHERE clause for a `user_id = ?` that isn't
    // actually a predicate.
    let where_only = strip_trailing_clauses(where_clause);
    let needles = ["user_id", "userid"];
    for needle in needles {
        for (idx, _) in where_only.match_indices(needle) {
            // Make sure this is a column boundary on the left side
            // (avoid matching `posted_user_id` or `target_user_id`
            //, those don't pin to the actor).
            let before = where_only[..idx].chars().last();
            if !is_column_boundary_left(before) {
                continue;
            }
            // Skip past `user_id`. Trim whitespace then look for `=`.
            let rest = &where_only[idx + needle.len()..];
            let rest = rest.trim_start();
            if !rest.starts_with('=') {
                continue;
            }
            let after_eq = rest[1..].trim_start();
            if looks_like_bind_param(after_eq) {
                return true;
            }
        }
    }
    false
}

fn is_column_boundary_left(ch: Option<char>) -> bool {
    match ch {
        None => true,
        Some(c) => matches!(c, ' ' | '\t' | '(' | '.' | ',' | '\n' | '\r'),
    }
}

fn looks_like_bind_param(after_eq: &str) -> bool {
    let bytes = after_eq.as_bytes();
    if bytes.is_empty() {
        return false;
    }
    match bytes[0] {
        // ?N (sqlite/sqlx anonymous), accept ?, ?1, ?2…
        b'?' => true,
        // $N (postgres style), require a digit after.
        b'$' => bytes.get(1).is_some_and(|b| b.is_ascii_digit()),
        // :name (named bind), require an identifier char after.
        b':' => bytes
            .get(1)
            .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_'),
        _ => false,
    }
}

/// Cut off ORDER BY / LIMIT / GROUP BY / HAVING tails so the WHERE
/// scan stays inside the predicate region.
fn strip_trailing_clauses(where_clause: &str) -> &str {
    let candidates = [" order by ", " limit ", " group by ", " having "];
    let mut end = where_clause.len();
    for cand in candidates {
        if let Some(idx) = where_clause.find(cand) {
            end = end.min(idx);
        }
    }
    &where_clause[..end]
}

/// The statement kind, read from the first keyword of the text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlVerb {
    Select,
    Insert,
    Update,
    Delete,
    Replace,
    Merge,
}

impl SqlVerb {
    /// The statement changes stored rows.
    pub fn writes(self) -> bool {
        !matches!(self, SqlVerb::Select)
    }

    /// The statement adds rows (`INSERT`, `REPLACE`, `MERGE`) rather than
    /// picking existing ones.
    pub fn creates_rows(self) -> bool {
        matches!(self, SqlVerb::Insert | SqlVerb::Replace | SqlVerb::Merge)
    }
}

/// The top-level clause a bind placeholder sits in.  A placeholder inside a
/// subquery belongs to the clause the subquery appears in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SqlClause {
    /// The select list or a `RETURNING` list.
    Output,
    /// `FROM`, `JOIN` and `USING` sources.
    From,
    /// `JOIN .. ON` conditions.
    On,
    /// `UPDATE .. SET` assignments.
    Set,
    /// `INSERT .. VALUES` tuples.
    Values,
    Where,
    /// `ORDER BY`, `LIMIT`, `GROUP BY` and anything else.
    Other,
}

/// A table named in `FROM`, `JOIN`, `INTO` or `UPDATE`, lower-cased, with
/// its alias when one is given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlTable {
    pub name: String,
    pub alias: Option<String>,
}

impl SqlTable {
    /// The table name without a schema qualifier.
    pub fn bare_name(&self) -> &str {
        self.name.rsplit('.').next().unwrap_or(&self.name)
    }
}

/// One occurrence of a bind placeholder.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlPlaceholder {
    /// Which bind value fills it, counted from 0 (`?` in order of
    /// appearance, `$N` as N - 1).
    pub ordinal: usize,
    pub clause: SqlClause,
    /// The column it is compared with (`owner_id = ?`), assigned to
    /// (`SET email = ?`) or inserted into (`INSERT INTO t (a) VALUES (?)`),
    /// lower-cased and with any qualifier kept (`s.token`).
    pub column: Option<String>,
}

/// What a literal SQL statement does: its verb, the tables it touches, the
/// columns it returns and where each bind value goes.  Read without a SQL
/// parser, so unusual text gives `None` or a partial answer rather than a
/// wrong one: the fields a caller relies on are only filled when the text
/// is plain enough to read them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SqlStatement {
    pub verb: SqlVerb,
    pub tables: Vec<SqlTable>,
    /// The select list, one entry per result column: the column reference
    /// when the item is a plain column (`u.id`, `role`), `None` for any
    /// other expression.  Empty when the list holds `*`, so positions cannot
    /// be matched to columns.
    pub output_columns: Vec<Option<String>>,
    /// Every placeholder occurrence.  Empty when the binds cannot be put in
    /// order (named binds, a mix of styles, or text built at run time).
    pub placeholders: Vec<SqlPlaceholder>,
    /// The `WHERE` clause text, lower-cased, without the keyword.
    pub where_clause: String,
}

impl SqlStatement {
    /// Ordinals of the bind values that select rows: every placeholder
    /// outside the written columns and the output list.  An `UPDATE .. SET
    /// owner_id = ?` value is data being stored, not a filter.
    pub fn filter_ordinals(&self) -> impl Iterator<Item = usize> + '_ {
        self.placeholders
            .iter()
            .filter(|p| {
                !matches!(
                    p.clause,
                    SqlClause::Set | SqlClause::Values | SqlClause::Output
                )
            })
            .map(|p| p.ordinal)
    }

    /// Every row filter of the `WHERE` must hold: the clause has no `OR`, so
    /// a filter bound to one value narrows the rows whatever the other
    /// filters say.  `WHERE id = ? OR owner_id = ?` picks a row by either.
    pub fn filters_all_hold(&self) -> bool {
        !self
            .where_clause
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|word| word == "or")
    }

    /// How many bind values the placeholders take, 0 when they could not be
    /// put in order.
    pub fn bind_count(&self) -> usize {
        self.placeholders
            .iter()
            .map(|p| p.ordinal + 1)
            .max()
            .unwrap_or(0)
    }

    /// The table an alias or name in this statement stands for.
    pub fn resolve_table(&self, qualifier: &str) -> Option<&SqlTable> {
        self.tables.iter().find(|t| {
            t.alias.as_deref() == Some(qualifier)
                || t.name == qualifier
                || t.bare_name() == qualifier
        })
    }

    /// Some table the statement reads or writes satisfies `pred`.
    pub fn touches_table(&self, pred: impl Fn(&str) -> bool) -> bool {
        self.tables.iter().any(|t| pred(t.bare_name()))
    }

    /// The table a column reference belongs to: its qualifier's table, or
    /// the only table of the statement for an unqualified name.
    pub fn column_table(&self, column: &str) -> Option<&SqlTable> {
        match column.rsplit_once('.') {
            Some((qualifier, _)) => self.resolve_table(qualifier),
            None if self.tables.len() == 1 => self.tables.first(),
            None => None,
        }
    }

    /// A `SELECT` that finds the caller's session by the credential the
    /// request carries: a session table filtered on a token or session-key
    /// column (`SELECT user_id FROM sessions WHERE token = ?`).  This is how
    /// a handler authenticates, not a lookup of someone else's data.
    pub fn is_session_lookup(&self) -> bool {
        self.verb == SqlVerb::Select && self.is_session_keyed()
    }

    /// The statement picks session rows by the credential the request
    /// carries, so the only session it can reach is the caller's own:
    /// `SELECT user_id FROM sessions WHERE token = ?`, `UPDATE sessions SET
    /// last_seen = ? WHERE id = ?`, `DELETE FROM sessions WHERE token = ?`.
    pub fn is_session_keyed(&self) -> bool {
        self.touches_table(is_session_table_name)
            && self.placeholders.iter().any(|p| {
                matches!(p.clause, SqlClause::Where | SqlClause::On)
                    && p.column.as_deref().is_some_and(|c| {
                        let bare = c.rsplit('.').next().unwrap_or(c);
                        is_session_credential_column(bare)
                            && self
                                .column_table(c)
                                .is_some_and(|t| is_session_table_name(t.bare_name()))
                    })
            })
    }

    /// The statement finds rows by a secret the request carries: the caller's
    /// session credential, or a token column (`WHERE token = ?`,
    /// `WHERE reset_token = $1`).  Knowing the value is what grants the row.
    pub fn is_secret_keyed(&self) -> bool {
        self.is_session_keyed()
            || self.placeholders.iter().any(|p| {
                matches!(p.clause, SqlClause::Where | SqlClause::On)
                    && p.column.as_deref().is_some_and(|c| {
                        let bare = c.rsplit('.').next().unwrap_or(c);
                        bare == "token" || bare.ends_with("_token")
                    })
            })
    }
}

/// A table holding login sessions: `sessions`, `user_sessions`,
/// `session_tokens`.
pub fn is_session_table_name(name: &str) -> bool {
    let name = name.trim_matches(['`', '"', '[', ']']);
    name == "session"
        || name == "sessions"
        || name.starts_with("session_")
        || name.ends_with("_session")
        || name.ends_with("_sessions")
}

/// The column a session row is found by: the token the client holds.
fn is_session_credential_column(column: &str) -> bool {
    column == "token"
        || column.ends_with("_token")
        || matches!(
            column,
            "id" | "sid" | "key" | "session_id" | "sessionid" | "session_key" | "session_hash"
        )
}

/// Read the statement a SQL literal holds.  `None` when the text does not
/// start with a recognised verb (`WITH` queries, DDL, anything not SQL).
pub fn parse_sql_statement(sql: &str) -> Option<SqlStatement> {
    let tokens = tokenize_sql(sql);
    parse_sql_tokens(sql, &tokens, None)
}

/// Check the exact synthetic bind inserted at a Rust format hole. Other binds
/// in the statement carry their own values. SQL comments and quoted identifiers
/// cannot produce a bind token at the candidate byte.
pub(crate) fn is_sql_value_at(sql: &str, byte: usize) -> bool {
    // The tokenizer does not interpret dollar-quoted strings or MySQL # comments.
    if sql.contains('#')
        || sql
            .match_indices('$')
            .any(|(i, _)| !sql.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit))
    {
        return false;
    }
    let tokens = tokenize_sql(sql);
    let [body @ .., last] = tokens.as_slice() else {
        return false;
    };
    if body.iter().any(|t| t.kind == SqlTok::Punct(';')) {
        return false;
    }
    let tokens = if last.kind == SqlTok::Punct(';') {
        body
    } else {
        &tokens
    };
    parse_sql_tokens(sql, tokens, Some(byte)).is_some_and(|stmt| {
        matches!(stmt.placeholders.as_slice(), [p] if p.column.is_some()
            && matches!(p.clause, SqlClause::Where | SqlClause::On | SqlClause::Set | SqlClause::Values))
    })
}

fn parse_sql_tokens(
    sql: &str,
    tokens: &[SqlToken],
    value_at: Option<usize>,
) -> Option<SqlStatement> {
    let first_word = tokens.iter().position(|t| t.kind != SqlTok::Punct('('))?;
    let verb = match tokens[first_word].text.as_str() {
        "select" => SqlVerb::Select,
        "insert" => SqlVerb::Insert,
        "update" => SqlVerb::Update,
        "delete" => SqlVerb::Delete,
        "replace" => SqlVerb::Replace,
        "merge" => SqlVerb::Merge,
        _ => return None,
    };
    let mut stmt = SqlStatement {
        verb,
        tables: Vec::new(),
        output_columns: Vec::new(),
        placeholders: Vec::new(),
        where_clause: String::new(),
    };
    let mut clause = match verb {
        SqlVerb::Select => SqlClause::Output,
        _ => SqlClause::Other,
    };
    let mut depth = 0usize;
    // A table name is expected next (after FROM, JOIN, INTO, UPDATE, or a
    // comma in a FROM list).
    let mut expect_table = matches!(verb, SqlVerb::Update);
    let mut after_table = false;
    let mut insert_columns: Vec<String> = Vec::new();
    let mut reading_insert_columns = false;
    let mut value_pos = 0usize;
    let mut output_item: Vec<&SqlToken> = Vec::new();
    let mut seq_ordinal = 0usize;
    let mut seq_style = false;
    let mut num_style = false;
    let mut unordered = false;
    let mut where_start: Option<usize> = None;
    let mut where_end: Option<usize> = None;
    let mut saw_set = false;

    for (idx, tok) in tokens.iter().enumerate().skip(first_word + 1) {
        match tok.kind {
            SqlTok::Punct('(') => {
                // `count(id)` in a select list is an expression, not the
                // column `count` with alias `id`.
                if clause == SqlClause::Output {
                    output_item.push(tok);
                }
                if reading_insert_columns || (after_table && verb_takes_column_list(verb, clause)) {
                    reading_insert_columns = depth == 0;
                } else if clause == SqlClause::Values && depth == 0 {
                    value_pos = 0;
                }
                expect_table = false;
                after_table = false;
                depth += 1;
                continue;
            }
            SqlTok::Punct(')') => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    reading_insert_columns = false;
                }
                continue;
            }
            SqlTok::Punct(',') => {
                if depth == 0 && clause == SqlClause::Output && verb == SqlVerb::Select {
                    push_output_item(&mut stmt, &output_item);
                    output_item.clear();
                } else if depth == 0 && clause == SqlClause::From {
                    expect_table = true;
                } else if depth == 1 && clause == SqlClause::Values {
                    value_pos += 1;
                }
                after_table = false;
                continue;
            }
            SqlTok::Placeholder(style) => {
                let ordinal = match style {
                    PlaceholderStyle::Seq => {
                        seq_style = true;
                        seq_ordinal += 1;
                        seq_ordinal - 1
                    }
                    PlaceholderStyle::Num(n) => {
                        num_style = true;
                        n.saturating_sub(1)
                    }
                    PlaceholderStyle::Named => {
                        unordered = true;
                        0
                    }
                };
                if let Some(byte) = value_at {
                    if tok.start != byte || tok.end != byte + 1 {
                        continue;
                    }
                    if clause == SqlClause::Values
                        && !(depth == 1
                            && matches!(
                                idx.checked_sub(1)
                                    .and_then(|i| tokens.get(i))
                                    .map(|t| &t.kind),
                                Some(SqlTok::Punct('(' | ','))
                            )
                            && matches!(
                                tokens.get(idx + 1).map(|t| &t.kind),
                                Some(SqlTok::Punct(')' | ','))
                            ))
                    {
                        continue;
                    }
                }
                let column = match clause {
                    SqlClause::Values => insert_columns.get(value_pos).cloned(),
                    _ => compared_column(&tokens[..idx]),
                };
                stmt.placeholders.push(SqlPlaceholder {
                    ordinal,
                    clause,
                    column,
                });
                if clause == SqlClause::Output && depth == 0 {
                    output_item.push(tok);
                }
                continue;
            }
            _ => {}
        }
        if reading_insert_columns {
            if tok.kind == SqlTok::Word {
                insert_columns.push(tok.text.clone());
            }
            continue;
        }
        if depth > 0 {
            if clause == SqlClause::Output {
                output_item.push(tok);
            }
            continue;
        }
        if tok.kind == SqlTok::Word {
            let keyword = tok.text.as_str();
            let next_clause = match keyword {
                "from" | "join" => Some(SqlClause::From),
                "using" if verb == SqlVerb::Delete => Some(SqlClause::From),
                "into" => Some(SqlClause::Other),
                "on" if clause == SqlClause::From => Some(SqlClause::On),
                "where" => Some(SqlClause::Where),
                "set" if verb == SqlVerb::Update || clause == SqlClause::Other => {
                    Some(SqlClause::Set)
                }
                "values" | "value" => Some(SqlClause::Values),
                "returning" => Some(SqlClause::Output),
                "order" | "group" | "limit" | "having" | "offset" | "union" | "for" => {
                    Some(SqlClause::Other)
                }
                _ => None,
            };
            if let Some(next) = next_clause {
                saw_set |= next == SqlClause::Set;
                if clause == SqlClause::Output && verb == SqlVerb::Select && stmt.tables.is_empty()
                {
                    push_output_item(&mut stmt, &output_item);
                    output_item.clear();
                }
                if clause == SqlClause::Where && where_end.is_none() {
                    where_end = Some(tok.start);
                }
                if next == SqlClause::Where && where_start.is_none() {
                    where_start = Some(tok.end);
                }
                expect_table = matches!(keyword, "from" | "join" | "into" | "using");
                after_table = false;
                clause = next;
                continue;
            }
            if expect_table {
                stmt.tables.push(SqlTable {
                    name: tok.text.clone(),
                    alias: None,
                });
                expect_table = false;
                after_table = true;
                continue;
            }
            if after_table {
                if tok.text == "as" {
                    continue;
                }
                if !is_sql_keyword(&tok.text)
                    && let Some(table) = stmt.tables.last_mut()
                {
                    table.alias = Some(tok.text.clone());
                }
                after_table = false;
                continue;
            }
        }
        if clause == SqlClause::Output {
            output_item.push(tok);
        }
    }
    if clause == SqlClause::Output && verb == SqlVerb::Select && !output_item.is_empty() {
        push_output_item(&mut stmt, &output_item);
    }
    if stmt
        .output_columns
        .iter()
        .any(|c| c.as_deref() == Some("*"))
    {
        stmt.output_columns.clear();
    }
    // A string that merely starts with a verb ("update the list") names no
    // table, and an UPDATE without SET is not one.
    if stmt.tables.is_empty() || (verb == SqlVerb::Update && !saw_set) {
        return None;
    }
    if value_at.is_none() && (unordered || (seq_style && num_style)) {
        stmt.placeholders.clear();
    }
    if let Some(start) = where_start {
        let end = where_end.unwrap_or(sql.len()).max(start);
        stmt.where_clause = sql
            .get(start..end)
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
    }
    Some(stmt)
}

/// `INSERT INTO t (a, b)` and `REPLACE INTO t (a, b)` name the written
/// columns in parentheses right after the table.
fn verb_takes_column_list(verb: SqlVerb, clause: SqlClause) -> bool {
    matches!(verb, SqlVerb::Insert | SqlVerb::Replace | SqlVerb::Merge)
        && clause == SqlClause::Other
}

/// One item of the select list: a plain column reference (optionally
/// followed by an alias) or any other expression.
fn push_output_item(stmt: &mut SqlStatement, item: &[&SqlToken]) {
    // `SELECT DISTINCT a, b`: the modifier belongs to the whole list.
    let item = match item {
        [first, rest @ ..] if first.text == "distinct" || first.text == "all" => rest,
        _ => item,
    };
    let column = match item {
        [] => return,
        [only] if only.kind == SqlTok::Word || only.kind == SqlTok::Punct('*') => {
            Some(only.text.clone())
        }
        [col, alias] if col.kind == SqlTok::Word && alias.kind == SqlTok::Word => {
            Some(col.text.clone())
        }
        [col, as_kw, alias]
            if col.kind == SqlTok::Word && as_kw.text == "as" && alias.kind == SqlTok::Word =>
        {
            Some(col.text.clone())
        }
        _ => None,
    };
    stmt.output_columns.push(column.map(|c| {
        if c.ends_with(".*") {
            "*".to_string()
        } else {
            c
        }
    }));
}

/// The column of `col = ?` (or `col = $1`) just before a placeholder.  Only a
/// plain equality counts: `col <> ?`, `col > ?` and `col IN (?)` give `None`.
fn compared_column(before: &[SqlToken]) -> Option<String> {
    let [.., col, eq] = before else {
        return None;
    };
    (eq.kind == SqlTok::Punct('=') && col.kind == SqlTok::Word && !is_sql_keyword(&col.text))
        .then(|| col.text.clone())
}

fn is_sql_keyword(word: &str) -> bool {
    matches!(
        word,
        "select"
            | "from"
            | "where"
            | "join"
            | "inner"
            | "left"
            | "right"
            | "full"
            | "outer"
            | "cross"
            | "on"
            | "and"
            | "or"
            | "not"
            | "set"
            | "values"
            | "into"
            | "as"
            | "using"
            | "order"
            | "group"
            | "limit"
            | "having"
            | "returning"
            | "union"
            | "natural"
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PlaceholderStyle {
    /// `?`
    Seq,
    /// `$1`
    Num(usize),
    /// `:name`, `@name`
    Named,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SqlTok {
    Word,
    Str,
    Number,
    Placeholder(PlaceholderStyle),
    Punct(char),
}

#[derive(Debug, Clone)]
struct SqlToken {
    kind: SqlTok,
    /// Lower-cased word, or the punctuation character.
    text: String,
    start: usize,
    end: usize,
}

/// Split SQL text into words (identifiers and keywords, lower-cased, with
/// `a.b` kept together and quotes removed), string and number literals,
/// placeholders and single punctuation characters.  Comments are dropped.
fn tokenize_sql(sql: &str) -> Vec<SqlToken> {
    let bytes = sql.as_bytes();
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < bytes.len() {
        let c = bytes[i];
        let start = i;
        if c.is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if c == b'-' && bytes.get(i + 1) == Some(&b'-') {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if c == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i < bytes.len() && !(bytes[i] == b'*' && bytes.get(i + 1) == Some(&b'/')) {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if c == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                        continue;
                    }
                    break;
                }
                i += 1;
            }
            i = (i + 1).min(bytes.len());
            out.push(SqlToken {
                kind: SqlTok::Str,
                text: String::new(),
                start,
                end: i,
            });
            continue;
        }
        if c == b'?' {
            i += 1;
            out.push(SqlToken {
                kind: SqlTok::Placeholder(PlaceholderStyle::Seq),
                text: "?".into(),
                start,
                end: i,
            });
            continue;
        }
        if c == b'$' && bytes.get(i + 1).is_some_and(u8::is_ascii_digit) {
            i += 1;
            let digits_start = i;
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            let n = sql[digits_start..i].parse().unwrap_or(0);
            out.push(SqlToken {
                kind: SqlTok::Placeholder(PlaceholderStyle::Num(n)),
                text: sql[start..i].into(),
                start,
                end: i,
            });
            continue;
        }
        // `:name` and `@name`; a Postgres cast `x::int` is two colons.
        if (c == b':' || c == b'@')
            && bytes
                .get(i + 1)
                .is_some_and(|b| b.is_ascii_alphabetic() || *b == b'_')
            && !(c == b':' && i > 0 && bytes[i - 1] == b':')
        {
            i += 1;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            out.push(SqlToken {
                kind: SqlTok::Placeholder(PlaceholderStyle::Named),
                text: sql[start..i].into(),
                start,
                end: i,
            });
            continue;
        }
        if c.is_ascii_alphabetic() || c == b'_' || c == b'"' || c == b'`' || c == b'[' {
            let mut word = String::new();
            while i < bytes.len() {
                let b = bytes[i];
                if b == b'"' || b == b'`' || b == b'[' {
                    let close = if b == b'[' { b']' } else { b };
                    i += 1;
                    while i < bytes.len() && bytes[i] != close {
                        word.push(bytes[i].to_ascii_lowercase() as char);
                        i += 1;
                    }
                    i = (i + 1).min(bytes.len());
                } else if b.is_ascii_alphanumeric() || b == b'_' || b == b'.' {
                    word.push(b.to_ascii_lowercase() as char);
                    i += 1;
                } else if b == b'*' && word.ends_with('.') {
                    word.push('*');
                    i += 1;
                } else {
                    break;
                }
            }
            out.push(SqlToken {
                kind: SqlTok::Word,
                text: word,
                start,
                end: i,
            });
            continue;
        }
        if c.is_ascii_digit() {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'.') {
                i += 1;
            }
            out.push(SqlToken {
                kind: SqlTok::Number,
                text: String::new(),
                start,
                end: i,
            });
            continue;
        }
        // Multi-byte UTF-8 outside quotes is not SQL syntax; skip the whole
        // character so slicing stays on boundaries.
        let len = sql[i..].chars().next().map_or(1, char::len_utf8);
        i += len;
        if c.is_ascii() {
            out.push(SqlToken {
                kind: SqlTok::Punct(c as char),
                text: (c as char).to_string(),
                start,
                end: i,
            });
        }
    }
    out
}

/// Lower-case + collapse whitespace + flatten line breaks so the
/// patterns above can use single-space tokens.
fn normalize_sql(sql: &str) -> String {
    let mut out = String::with_capacity(sql.len());
    let mut prev_space = true;
    // Surround with leading/trailing space so " where " etc. searches
    // hit boundary cases at the very start/end.
    out.push(' ');
    for ch in sql.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch.to_ascii_lowercase());
            prev_space = false;
        }
    }
    if !out.ends_with(' ') {
        out.push(' ');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::{
        SqlAuthClassification, SqlClause, SqlVerb, classify_sql_query, parse_sql_statement,
    };

    fn acl() -> Vec<String> {
        vec![
            "group_members".into(),
            "org_memberships".into(),
            "workspace_members".into(),
            "tenant_members".into(),
            "members".into(),
            "share_grants".into(),
        ]
    }

    #[test]
    fn join_through_group_members_with_user_bind_is_authorized() {
        let sql = "SELECT d.id, d.group_id, d.title \
                   FROM docs d \
                   JOIN group_members gm ON gm.group_id = d.group_id \
                   WHERE gm.user_id = ?1 \
                   ORDER BY d.updated_at DESC";
        assert_eq!(
            classify_sql_query(sql, &acl()),
            Some(SqlAuthClassification::Authorized)
        );
    }

    #[test]
    fn join_through_workspace_members_with_postgres_bind() {
        let sql = "SELECT t.* \
                   FROM tickets t \
                   INNER JOIN workspace_members wm ON wm.workspace_id = t.workspace_id \
                   WHERE wm.user_id = $1";
        assert_eq!(
            classify_sql_query(sql, &acl()),
            Some(SqlAuthClassification::Authorized)
        );
    }

    #[test]
    fn direct_user_id_predicate_is_authorized() {
        let sql = "SELECT id, name FROM peers WHERE user_id = ?1";
        assert_eq!(
            classify_sql_query(sql, &acl()),
            Some(SqlAuthClassification::Authorized)
        );
    }

    #[test]
    fn direct_id_and_user_id_predicate_is_authorized() {
        let sql = "SELECT title FROM docs WHERE id = ?1 AND user_id = ?2";
        assert_eq!(
            classify_sql_query(sql, &acl()),
            Some(SqlAuthClassification::Authorized)
        );
    }

    #[test]
    fn named_bind_is_authorized() {
        let sql = "SELECT * FROM peers WHERE user_id = :uid";
        assert_eq!(
            classify_sql_query(sql, &acl()),
            Some(SqlAuthClassification::Authorized)
        );
    }

    #[test]
    fn join_against_non_acl_table_is_not_authorized() {
        // `audit_log` is not in the configured ACL list, JOIN doesn't
        // pin rows to the bound user, so the query is unauthorized.
        let sql = "SELECT d.* FROM docs d \
                   JOIN audit_log al ON al.doc_id = d.id \
                   WHERE al.user_id = ?1";
        assert_eq!(classify_sql_query(sql, &acl()), None);
    }

    #[test]
    fn select_without_user_id_predicate_is_not_authorized() {
        let sql = "SELECT * FROM docs WHERE id = ?1";
        assert_eq!(classify_sql_query(sql, &acl()), None);
    }

    #[test]
    fn non_select_query_is_not_authorized() {
        // INSERT/UPDATE/DELETE are not in scope for B3 even when the
        // WHERE clause names the user.
        let sql = "DELETE FROM docs WHERE user_id = ?1";
        assert_eq!(classify_sql_query(sql, &acl()), None);
    }

    #[test]
    fn similar_column_names_do_not_trip_user_id_match() {
        // `posted_user_id` shouldn't satisfy the `user_id = ?` check ,
        // that column doesn't pin to the actor.
        let sql = "SELECT * FROM posts WHERE posted_user_id = ?1";
        assert_eq!(classify_sql_query(sql, &acl()), None);
    }

    #[test]
    fn order_by_after_user_id_is_handled() {
        let sql = "SELECT * FROM peers WHERE user_id = ?1 ORDER BY created_at DESC LIMIT 50";
        assert_eq!(
            classify_sql_query(sql, &acl()),
            Some(SqlAuthClassification::Authorized)
        );
    }

    #[test]
    fn empty_acl_list_disables_join_pattern_but_keeps_direct() {
        let join_sql = "SELECT * FROM docs d \
                        JOIN group_members gm ON gm.group_id = d.group_id \
                        WHERE gm.user_id = ?1";
        let direct_sql = "SELECT * FROM peers WHERE user_id = ?1";
        let empty: Vec<String> = Vec::new();
        // No ACL configured → join pattern can't fire, but direct
        // predicate still authorizes.
        assert_eq!(classify_sql_query(join_sql, &empty), None);
        assert_eq!(
            classify_sql_query(direct_sql, &empty),
            Some(SqlAuthClassification::Authorized)
        );
    }
    #[test]
    fn parse_delete_reads_verb_table_and_filter_bind() {
        let stmt = parse_sql_statement("DELETE FROM documents WHERE id = $1 AND owner_id = $2")
            .expect("parsed");
        assert_eq!(stmt.verb, SqlVerb::Delete);
        assert_eq!(stmt.tables[0].name, "documents");
        assert_eq!(stmt.bind_count(), 2);
        assert_eq!(stmt.filter_ordinals().collect::<Vec<_>>(), vec![0, 1]);
        assert_eq!(stmt.placeholders[1].column.as_deref(), Some("owner_id"));
        assert_eq!(stmt.where_clause, "id = $1 and owner_id = $2");
        assert!(stmt.filters_all_hold());
    }

    #[test]
    fn where_joined_with_or_does_not_pin_every_filter() {
        let either = parse_sql_statement("DELETE FROM notes WHERE id = $1 OR owner_id = $2")
            .expect("parsed");
        assert!(!either.filters_all_hold());
        let grouped =
            parse_sql_statement("SELECT 1 FROM members WHERE (user_id = ?)or(team_id = ?)")
                .expect("parsed");
        assert!(!grouped.filters_all_hold());
        let ordered = parse_sql_statement(
            "SELECT 1 FROM members WHERE user_id = ? AND origin = ? ORDER BY id",
        )
        .expect("parsed");
        assert!(ordered.filters_all_hold());
    }

    #[test]
    fn parse_update_separates_set_values_from_filters() {
        let stmt = parse_sql_statement("UPDATE projects SET owner_id = ?, name = ? WHERE id = ?")
            .expect("parsed");
        assert_eq!(stmt.verb, SqlVerb::Update);
        assert_eq!(stmt.placeholders[0].clause, SqlClause::Set);
        assert_eq!(stmt.placeholders[0].column.as_deref(), Some("owner_id"));
        assert_eq!(stmt.filter_ordinals().collect::<Vec<_>>(), vec![2]);
    }

    #[test]
    fn parse_insert_maps_values_to_columns() {
        let stmt = parse_sql_statement("INSERT INTO notes (owner_id, body) VALUES ($1, $2)")
            .expect("parsed");
        assert_eq!(stmt.verb, SqlVerb::Insert);
        assert_eq!(stmt.tables[0].name, "notes");
        let cols: Vec<_> = stmt
            .placeholders
            .iter()
            .map(|p| (p.clause, p.column.clone()))
            .collect();
        assert_eq!(
            cols,
            vec![
                (SqlClause::Values, Some("owner_id".to_string())),
                (SqlClause::Values, Some("body".to_string())),
            ]
        );
        assert_eq!(stmt.filter_ordinals().count(), 0);
    }

    #[test]
    fn parse_select_reads_output_columns_and_aliases() {
        let stmt = parse_sql_statement(
            "SELECT s.user_id, u.role, count(x) FROM sessions s JOIN users u ON u.id = s.user_id \
             WHERE s.token = ? AND s.expires_at > now()",
        )
        .expect("parsed");
        assert_eq!(
            stmt.output_columns,
            vec![
                Some("s.user_id".to_string()),
                Some("u.role".to_string()),
                None
            ]
        );
        assert_eq!(stmt.tables[0].alias.as_deref(), Some("s"));
        assert_eq!(stmt.tables[1].alias.as_deref(), Some("u"));
        assert_eq!(
            stmt.column_table("u.role").map(|t| t.name.as_str()),
            Some("users")
        );
        assert!(stmt.is_session_lookup());
        assert!(stmt.where_clause.contains("expires_at"));
    }

    #[test]
    fn session_lookup_needs_credential_filter_on_session_table() {
        let by_user = parse_sql_statement("SELECT token FROM sessions WHERE user_id = ?").unwrap();
        assert!(!by_user.is_session_lookup());
        let reset =
            parse_sql_statement("SELECT user_id FROM password_resets WHERE token = ?").unwrap();
        assert!(!reset.is_session_lookup());
        let logout = parse_sql_statement("DELETE FROM sessions WHERE token = $1").unwrap();
        assert!(logout.is_session_keyed() && !logout.is_session_lookup());
        assert!(SqlVerb::Insert.creates_rows() && !SqlVerb::Delete.creates_rows());
        let session =
            parse_sql_statement("SELECT user_id FROM user_sessions WHERE token = ?").unwrap();
        assert!(session.is_session_lookup());
    }

    #[test]
    fn parse_rejects_text_that_is_not_a_statement() {
        assert!(parse_sql_statement("update the list of items").is_none());
        assert!(parse_sql_statement("select one of the options").is_none());
        assert!(parse_sql_statement("CREATE TABLE t (id int)").is_none());
    }

    #[test]
    fn named_or_mixed_binds_leave_placeholders_empty() {
        let named = parse_sql_statement("DELETE FROM t WHERE id = :id").unwrap();
        assert!(named.placeholders.is_empty());
        let mixed = parse_sql_statement("DELETE FROM t WHERE id = ? AND a = $2").unwrap();
        assert_eq!(mixed.bind_count(), 0);
    }

    #[test]
    fn select_star_has_no_output_columns() {
        let stmt = parse_sql_statement("SELECT d.* FROM docs d WHERE d.id = ?").unwrap();
        assert!(stmt.output_columns.is_empty());
        assert_eq!(stmt.filter_ordinals().collect::<Vec<_>>(), vec![0]);
    }
}
