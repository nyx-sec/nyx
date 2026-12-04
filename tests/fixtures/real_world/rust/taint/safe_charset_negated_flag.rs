use std::fs;

// The flag holds the failed scan, and the function leaves when it is set.
pub fn read(req: &http::Request<Vec<u8>>) -> String {
    let name = req
        .headers()
        .get("x-name")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let bad = !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
    if bad {
        return String::new();
    }
    fs::read_to_string(format!("/srv/data/{}", name)).unwrap_or_default()
}
