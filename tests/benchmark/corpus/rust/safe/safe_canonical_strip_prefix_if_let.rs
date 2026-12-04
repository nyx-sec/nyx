// rust-safe-canonical-strip-prefix-if-let: The read runs only inside `if let
// Ok(_) = resolved.strip_prefix(base)` on a canonical path.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let base = Path::new("/srv/files");
    let resolved = match base.join(&name).canonicalize() {
        Ok(p) => p,
        Err(_) => return String::new(),
    };
    if let Ok(_) = resolved.strip_prefix(base) {
        return std::fs::read_to_string(&resolved).unwrap_or_default();
    }
    String::new()
}
