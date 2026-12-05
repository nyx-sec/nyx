// rust-path_traversal-file-name-raw-fallback: When the path has no leaf the
// raw header is used, so `..` reaches the join.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let leaf = Path::new(&name).file_name().and_then(|n| n.to_str()).unwrap_or(&name);
    let target = Path::new("/srv/files").join(leaf);
    std::fs::read_to_string(&target).unwrap_or_default()
}
