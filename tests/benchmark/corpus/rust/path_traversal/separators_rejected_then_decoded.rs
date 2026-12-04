// rust-path_traversal-separators-rejected-then-decoded: Both separators and
// dotdot are rejected on the encoded name, then decoding brings them back.
use actix_web::HttpRequest;
use std::path::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") || name.contains('/') || name.contains('\\') {
        return String::new();
    }
    let decoded = urlencoding::decode(&name).unwrap().into_owned();
    let target = Path::new("/srv/files").join(&decoded);
    std::fs::read_to_string(&target).unwrap_or_default()
}
