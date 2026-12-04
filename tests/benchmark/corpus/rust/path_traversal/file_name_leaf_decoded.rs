// rust-path_traversal-file-name-leaf-decoded: The leaf is taken before
// decoding, so %2f and %2e%2e come back as separators and dotdot.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let leaf = Path::new(&name).file_name().and_then(|n| n.to_str()).unwrap_or("");
    let decoded = urlencoding::decode(leaf).unwrap().into_owned();
    let target = Path::new("/srv/files").join(&decoded);
    std::fs::read_to_string(&target).unwrap_or_default()
}
