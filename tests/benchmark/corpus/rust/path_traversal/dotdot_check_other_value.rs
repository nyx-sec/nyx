// rust-path_traversal-dotdot-check-other-value: The `..` test reads a
// different header than the one placed in the path.
use actix_web::HttpRequest;
pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let other = req.headers().get("x-other").unwrap().to_str().unwrap().to_string();
    if other.contains("..") {
        return String::new();
    }
    let target = format!("/srv/files/{}", name);
    std::fs::read_to_string(&target).unwrap_or_default()
}
