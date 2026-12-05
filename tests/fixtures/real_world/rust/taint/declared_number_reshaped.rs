// A declared number prints as digits only while nothing reshapes it: a
// cast to `char` or a `char` constructor yields any character, a `-` right
// before the hole turns a negative value into a `--` SQL comment, and a
// parameter named `format` is a value, not the macro's name.
use diesel::prelude::*;
use http::HeaderMap;
use std::process::Command;

fn echo_cast(headers: &HeaderMap) {
    let raw = headers.get("x-code").unwrap().to_str().map(str::to_string).unwrap();
    let code: u32 = raw.parse().unwrap_or(65);
    let _ = Command::new("sh").arg("-c").arg(format!("echo {}", code as u8 as char)).output();
}

fn echo_from_u32(headers: &HeaderMap) {
    let raw = headers.get("x-code").unwrap().to_str().map(str::to_string).unwrap();
    let code: u32 = raw.parse().unwrap_or(65);
    let script = format!("echo {}", char::from_u32(code).unwrap_or('a'));
    let _ = Command::new("sh").arg("-c").arg(script).output();
}

fn debit(conn: &mut PgConnection, headers: &HeaderMap) -> QueryResult<usize> {
    let raw = headers.get("x-amount").unwrap().to_str().map(str::to_string).unwrap();
    let amount: i64 = raw.parse().unwrap_or(0);
    let sql = format!("UPDATE accounts SET balance = balance-{} WHERE id = 1", amount);
    diesel::sql_query(sql).execute(conn)
}

fn by_kind(conn: &mut PgConnection, format: &str) -> QueryResult<usize> {
    let sql = format!("SELECT * FROM t WHERE kind = '{}'", format);
    diesel::sql_query(sql).execute(conn)
}

fn list(conn: &mut PgConnection, headers: &HeaderMap) -> QueryResult<usize> {
    let raw = headers.get("x-kind").unwrap().to_str().map(str::to_string).unwrap();
    by_kind(conn, &raw)
}
