use std::fs;

// The guarded arm runs when the name is NOT alphanumeric and yields it.
pub fn fetch(req: &http::Request<Vec<u8>>) -> String {
    let raw = req
        .headers()
        .get("x-file")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let name = match raw.as_str() {
        v if !v.chars().all(|c| c.is_ascii_alphanumeric()) => v.to_owned(),
        _ => return String::new(),
    };
    fs::read_to_string(format!("/srv/files/{}", name)).unwrap_or_default()
}
