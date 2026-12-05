// rust-safe-canonical-strip-prefix-is-err: Path::strip_prefix compares whole
// components; after canonicalize, an is_err early return keeps the path under
// the base.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let base = Path::new("/srv/files");
    let resolved = match base.join(&name).canonicalize() {
        Ok(p) => p,
        Err(_) => return String::new(),
    };
    if resolved.strip_prefix(base).is_err() {
        return String::new();
    }
    std::fs::read_to_string(&resolved).unwrap_or_default()
}
