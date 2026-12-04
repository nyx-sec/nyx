use std::fs;
use std::path::Path;

// The match guard admits `/`, so the bound name can be an absolute path that
// replaces the data directory in `join`.
pub fn download(req: &http::Request<Vec<u8>>) -> String {
    let raw = req
        .headers()
        .get("x-file")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let name = match raw.as_str() {
        v if v.chars().all(|c| c.is_ascii_alphanumeric() || c == '/') => v.to_string(),
        _ => return String::new(),
    };
    fs::read_to_string(Path::new("/srv/data").join(&name)).unwrap_or_default()
}
