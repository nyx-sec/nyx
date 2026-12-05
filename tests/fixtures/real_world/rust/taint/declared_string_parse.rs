// `parse` into a `String` is an identity conversion, so the value still
// carries the caller's text into the SQL.  A script that splices the raw
// value next to a declared number is as open as one without the number, and
// a cast turns a number into any character.
use diesel::prelude::*;
use http::HeaderMap;
use std::process::Command;

fn page(conn: &mut PgConnection, headers: &HeaderMap) -> QueryResult<usize> {
    let raw = headers.get("x-page").unwrap().to_str().map(str::to_string).unwrap();
    let page: String = raw.parse().unwrap();
    let sql = format!("SELECT * FROM posts WHERE tag = '{}'", page);
    diesel::sql_query(sql).execute(conn)
}

fn pause(headers: &HeaderMap) {
    let raw = headers.get("x-secs").unwrap().to_str().map(str::to_string).unwrap();
    let secs: u64 = raw.parse().unwrap_or(1);
    let script = format!("sleep {} {}", secs, raw);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}

fn quote_char(headers: &HeaderMap) {
    let raw = headers.get("x-code").unwrap().to_str().map(str::to_string).unwrap();
    let code: u32 = raw.parse().unwrap_or(65);
    let c = code as u8 as char;
    let script = format!("echo {}", c);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}
