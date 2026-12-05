use std::fs;

// The guard checks the arm binding `v`; the outer `v` that reaches the file
// read is a different, unchecked header.
pub fn read(req: &http::Request<Vec<u8>>) -> String {
    let v = req
        .headers()
        .get("x-a")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    let raw = req
        .headers()
        .get("x-b")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("")
        .to_string();
    let _len = match raw.as_str() {
        v if v.chars().all(|c| c.is_ascii_alphanumeric()) => v.len(),
        _ => return String::new(),
    };
    fs::read_to_string(format!("/srv/{}", v)).unwrap_or_default()
}
