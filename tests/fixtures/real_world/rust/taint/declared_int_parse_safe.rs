// A `let` with an integer type annotation fed by `parse`: the compiler
// checks the type, so the value prints as a decimal number in SQL text and
// shell scripts, also through arithmetic and `format!`.
use diesel::prelude::*;
use http::HeaderMap;
use std::process::Command;

fn page(conn: &mut PgConnection, headers: &HeaderMap) -> QueryResult<usize> {
    let raw = headers.get("x-page").unwrap().to_str().map(str::to_string).unwrap();
    let page: u32 = raw.parse().unwrap_or(1).max(1);
    let raw_size = headers.get("x-size").unwrap().to_str().map(str::to_string).unwrap();
    let size: u32 = raw_size.parse().unwrap_or(20).min(100);
    let offset = (page - 1) * size;
    let sql = format!("SELECT * FROM posts LIMIT {} OFFSET {}", size, offset);
    diesel::sql_query(sql).execute(conn)
}

fn by_id(conn: &mut PgConnection, headers: &HeaderMap) -> QueryResult<usize> {
    let raw = headers.get("x-id").unwrap().to_str().map(str::to_string).unwrap();
    let id: u64 = match raw.parse::<u64>() {
        Ok(v) => v,
        Err(_) => return Ok(0),
    };
    diesel::sql_query(format!("SELECT * FROM users WHERE id = {}", id)).execute(conn)
}

fn pause(headers: &HeaderMap) {
    let raw = headers.get("x-secs").unwrap().to_str().map(str::to_string).unwrap();
    let secs: u64 = raw.parse().unwrap_or(1);
    let script = format!("sleep {}", secs);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}

fn by_id_or_default(conn: &mut PgConnection, headers: &HeaderMap) -> QueryResult<usize> {
    let raw = headers.get("x-id").unwrap().to_str().map(str::to_string).unwrap();
    let id: u64 = match raw.parse::<u64>() {
        Ok(v) => v,
        Err(_) => 1,
    };
    diesel::sql_query(format!("SELECT * FROM users WHERE id = {}", id)).execute(conn)
}
