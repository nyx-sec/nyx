use std::fs;

// `t` is one of two headers after the branch; the check covers whichever it
// holds.
pub fn read(req: &http::Request<Vec<u8>>, alt: bool) -> String {
    let a = req.headers().get("x-a").and_then(|v| v.to_str().ok()).unwrap_or("");
    let b = req.headers().get("x-b").and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut t = a;
    if alt {
        t = b;
    }
    if !t.chars().all(|c| c.is_ascii_alphanumeric()) {
        return String::new();
    }
    fs::read_to_string(format!("/srv/{}", t)).unwrap_or_default()
}
