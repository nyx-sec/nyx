// Proceed-on-success shape: the query runs only inside the branch where
// every character is a letter or digit.
pub fn find_user(req: &http::Request<Vec<u8>>) {
    let name = req
        .headers()
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if name.chars().all(char::is_alphanumeric) {
        let sql = format!("SELECT id FROM users WHERE name = '{}'", name);
        let _q = sqlx::query(&sql);
    }
}
