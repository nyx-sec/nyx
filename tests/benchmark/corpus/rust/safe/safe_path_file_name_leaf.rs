// rust-safe-path-file-name-leaf: Path::file_name yields one normal component,
// never `..` or a root, so joining it under a fixed directory stays inside
// it.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let leaf = Path::new(&name).file_name().and_then(|n| n.to_str()).unwrap_or("");
    let target = Path::new("/srv/files").join(leaf);
    std::fs::read_to_string(&target).unwrap_or_default()
}
