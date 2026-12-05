// rust-path_traversal-reject-one-separator: Only '\' is rejected; a name
// starting with '/' replaces the base in Path::join.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") || name.contains('\\') {
        return String::new();
    }
    let target = Path::new("/srv/files").join(&name);
    std::fs::read_to_string(&target).unwrap_or_default()
}
