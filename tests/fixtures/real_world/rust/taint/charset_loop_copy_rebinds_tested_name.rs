use std::fs;

// Inside the loop `t` is rebound by a plain copy before the check, so the
// check says nothing about `keep`, the value `t` held at the loop head.
pub fn read(req: &http::Request<Vec<u8>>, n: usize) -> Vec<String> {
    let a = req.headers().get("x-a").and_then(|v| v.to_str().ok()).unwrap_or("");
    let b = req.headers().get("x-b").and_then(|v| v.to_str().ok()).unwrap_or("");
    let mut t = a;
    let mut out = Vec::new();
    let mut i = 0;
    while i < n {
        let keep = t;
        t = b;
        if !t.chars().all(|c| c.is_ascii_alphanumeric()) {
            return out;
        }
        let r = fs::read_to_string(format!("/srv/{}", keep));
        out.push(r.unwrap_or_default());
        i += 1;
    }
    out
}
