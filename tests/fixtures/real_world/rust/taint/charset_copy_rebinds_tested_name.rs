use std::fs;

// `t` is rebound by a plain copy of the second header before the check, so
// the check says nothing about `keep`, the first header.
pub fn read(req: &http::Request<Vec<u8>>) -> String {
    let t = req
        .headers()
        .get("x-a")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let keep = t;
    let w = req
        .headers()
        .get("x-b")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let t = w;
    if !t.chars().all(|c| c.is_ascii_alphanumeric()) {
        return String::new();
    }
    fs::read_to_string(format!("/srv/{}", keep)).unwrap_or_default()
}
