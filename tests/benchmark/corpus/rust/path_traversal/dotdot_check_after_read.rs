// rust-path_traversal-dotdot-check-after-read: The `..` test runs after the
// file was already read.
use actix_web::HttpRequest;
pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let target = format!("/srv/files/{}", name);
    let body = std::fs::read_to_string(&target).unwrap_or_default();
    if name.contains("..") {
        return String::new();
    }
    body
}
