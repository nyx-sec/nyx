// The filter keeps `'` and spaces, so `x' OR '1'='1` survives it.
pub fn find_user(req: &http::Request<Vec<u8>>) {
    let raw = req
        .headers()
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let name: String = raw
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '\'' || *c == ' ')
        .collect();
    let sql = format!("SELECT id FROM users WHERE name = '{}'", name);
    let _q = sqlx::query(&sql);
}
