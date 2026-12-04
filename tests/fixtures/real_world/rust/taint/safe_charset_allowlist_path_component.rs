use std::fs;
use std::path::Path;

// Letters, digits, `_` and `-` cannot form a separator or `..`, so the name
// stays one component under the data directory.
pub fn download(req: &http::Request<Vec<u8>>) -> String {
    let name = req
        .headers()
        .get("x-file")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
        return String::new();
    }
    fs::read_to_string(Path::new("/srv/data").join(&name)).unwrap_or_default()
}
