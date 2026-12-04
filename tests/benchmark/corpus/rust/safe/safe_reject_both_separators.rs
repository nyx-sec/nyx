// rust-safe-reject-both-separators: A name with no `..`, no '/' and no '\'
// is relative on every platform, so the join stays under the base.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return String::new();
    }
    let target = Path::new("/srv/files").join(&name);
    std::fs::read_to_string(&target).unwrap_or_default()
}
