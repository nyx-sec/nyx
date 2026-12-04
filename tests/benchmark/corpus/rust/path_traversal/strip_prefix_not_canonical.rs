// rust-path_traversal-strip-prefix-not-canonical: strip_prefix on a joined
// path that was never canonicalized: /srv/files/../x still starts with
// /srv/files.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let base = Path::new("/srv/files");
    let full = base.join(&name);
    if full.strip_prefix(base).is_err() {
        return String::new();
    }
    std::fs::read_to_string(&full).unwrap_or_default()
}
