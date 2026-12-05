use super::{
    PlaceholderStyle, SqlClause, SqlTok, SqlToken, SqlVerb, is_sql_keyword, parse_sql_tokens,
    tokenize_sql,
};

/// A bind alone can select a row whose stored data is returned. A separate
/// access predicate, a projection of the bind, or a constant result supplies
/// no such evidence. Only inspect SQL whose whole shape we can account for.
pub(crate) fn selects_unscoped_row(sql: &str, scalar: bool) -> bool {
    // The tokenizer handles standard quoting. SQL dialects disagree about
    // backslashes, dollar-quoted strings and nested block comments.
    if sql.contains(['\\', '#'])
        || sql.contains("/*")
        || sql
            .match_indices('$')
            .any(|(i, _)| !sql.as_bytes().get(i + 1).is_some_and(u8::is_ascii_digit))
    {
        return false;
    }
    let tokens = tokenize_sql(sql);
    let tokens = match tokens.as_slice() {
        [rest @ .., last] if last.kind == SqlTok::Punct(';') => rest,
        all => all,
    };
    let Some(stmt) = parse_sql_tokens(sql, tokens, None) else {
        return false;
    };
    let [filter] = stmt.placeholders.as_slice() else {
        return false;
    };
    let Some(column) = filter.column.as_deref() else {
        return false;
    };
    let bare = column.rsplit('.').next().unwrap_or(column);
    if stmt.verb != SqlVerb::Select
        || stmt.tables.len() != 1
        || stmt.is_secret_keyed()
        || filter.ordinal != 0
        || filter.clause != SqlClause::Where
        || !crate::auth_analysis::naming::is_id_like_name(bare)
        || stmt.column_table(column).is_none()
    {
        return false;
    }
    let Some(from) = tokens.iter().position(|t| t.text == "from") else {
        return false;
    };
    let Some(where_at) = tokens.iter().position(|t| t.text == "where") else {
        return false;
    };
    if from < 2 || where_at <= from || tokens[0].text != "select" {
        return false;
    }
    let table = &stmt.tables[0];
    let source = &tokens[from + 1..where_at];
    let plain_table = match source {
        [name] => name.text == table.name,
        [name, alias] => name.text == table.name && Some(&alias.text) == table.alias.as_ref(),
        [name, kw, alias] => {
            name.text == table.name && kw.text == "as" && Some(&alias.text) == table.alias.as_ref()
        }
        _ => false,
    };
    if !plain_table {
        return false;
    }
    let is_data = |item: &[SqlToken]| {
        let col = match item {
            [col] => col,
            [col, alias] if alias.kind == SqlTok::Word => col,
            [col, kw, alias] if kw.text == "as" && alias.kind == SqlTok::Word => col,
            _ => return false,
        };
        if col.kind == SqlTok::Punct('*') {
            return true;
        }
        let name = col.text.rsplit('.').next().unwrap_or("");
        col.kind == SqlTok::Word
            && stmt.column_table(&col.text).is_some()
            && name != bare
            && !is_sql_keyword(name)
            && !matches!(
                name,
                "true"
                    | "false"
                    | "null"
                    | "user"
                    | "session_user"
                    | "current_user"
                    | "current_date"
                    | "current_time"
                    | "current_timestamp"
                    | "localtime"
                    | "localtimestamp"
                    | "current_role"
                    | "current_catalog"
                    | "current_schema"
            )
    };
    let projection = &tokens[1..from];
    let projection = match projection {
        [kw, rest @ ..] if matches!(kw.text.as_str(), "distinct" | "all") => rest,
        _ => projection,
    };
    let items = projection.split(|t| t.kind == SqlTok::Punct(','));
    if !items.take(if scalar { 1 } else { usize::MAX }).any(is_data) {
        return false;
    }
    let predicate = match &tokens[where_at + 1..] {
        [rest @ .., limit, n]
            if limit.text == "limit"
                && n.kind == SqlTok::Number
                && sql[n.start..n.end].parse::<u64>().is_ok_and(|n| n > 0) =>
        {
            rest
        }
        rest => rest,
    };
    // In an OR, the selector may itself be a sufficient alternative. Restrict
    // the other arms to simple column tests, so nested scopes cannot leak in.
    let mut selects = false;
    for arm in predicate.split(|t| t.text == "or") {
        match arm {
            [col, eq, bind]
                if col.text == column
                    && eq.kind == SqlTok::Punct('=')
                    && matches!(
                        bind.kind,
                        SqlTok::Placeholder(PlaceholderStyle::Num(1) | PlaceholderStyle::Seq)
                    ) =>
            {
                selects = true
            }
            [col]
                if col.kind == SqlTok::Word
                    && !matches!(col.text.as_str(), "true" | "false" | "null") => {}
            _ => return false,
        }
    }
    selects
}

#[cfg(test)]
mod tests {
    use super::selects_unscoped_row;

    #[test]
    fn row_data_and_unrestricted_filter_both_reach_the_result() {
        for sql in [
            "SELECT title FROM notes WHERE id = $1",
            "SELECT n.* FROM notes AS n WHERE n.id = ? LIMIT 1",
            "SELECT title FROM notes WHERE featured OR id = $1",
        ] {
            assert!(selects_unscoped_row(sql, false), "{sql}");
        }
        for sql in [
            "SELECT id FROM notes WHERE id = $1",
            "SELECT CURRENT_USER FROM notes WHERE id = $1",
            "SELECT title FROM notes WHERE id = $1 AND owner_name = CURRENT_USER",
            "SELECT title FROM notes WHERE id = $1 AND is_public",
            "SELECT title FROM notes WHERE id = $1 LIMIT 0",
            "SELECT title FROM notes WHERE key = $1",
            "SELECT title FROM sessions WHERE id = $1",
            "SELECT title FROM notes WHERE id = $2",
            "SELECT title FROM notes WHERE id = $1 UNION SELECT NULL",
            "SELECT title FROM notes WHERE EXISTS (SELECT true WHERE id = $1)",
        ] {
            assert!(!selects_unscoped_row(sql, false), "{sql}");
        }
        let multiple = "SELECT 1, title FROM notes WHERE id = $1";
        assert!(selects_unscoped_row(multiple, false));
        assert!(!selects_unscoped_row(multiple, true));
    }
}
