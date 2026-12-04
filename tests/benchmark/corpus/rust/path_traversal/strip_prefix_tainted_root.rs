// rust-path_traversal-strip-prefix-tainted-root: The canonical path is checked
// against a root the caller also controls, so any file passes.
use actix_web::HttpRequest;
use std::path::{Path, PathBuf};

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let dir = req.headers().get("x-dir").unwrap().to_str().unwrap().to_string();
    let root = PathBuf::from(&dir);
    let canonical = match Path::new(&name).canonicalize() {
        Ok(p) => p,
        Err(_) => return String::new(),
    };
    if canonical.strip_prefix(&root).is_err() {
        return String::new();
    }
    std::fs::read_to_string(&canonical).unwrap_or_default()
}
