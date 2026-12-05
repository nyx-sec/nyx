use std::fs;

// Past `!(len_ok && scan)` both hold, so the name is one component of
// letters, digits and `_`.
pub fn read(req: &http::Request<Vec<u8>>) -> String {
    let name = req
        .headers()
        .get("x-name")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !(name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')) {
        return String::new();
    }
    fs::read_to_string(format!("/srv/data/{}", name)).unwrap_or_default()
}
