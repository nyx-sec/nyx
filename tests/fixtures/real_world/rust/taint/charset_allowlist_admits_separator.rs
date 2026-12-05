use std::fs;
use std::path::Path;

// The allow-list admits `/`, so `/etc/passwd` passes it, and joining an
// absolute path replaces the data directory.  The check is no path guard.
pub fn download(req: &http::Request<Vec<u8>>) -> String {
    let name = req
        .headers()
        .get("x-file")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '/' || c == '_') {
        return String::new();
    }
    fs::read_to_string(Path::new("/srv/data").join(&name)).unwrap_or_default()
}
