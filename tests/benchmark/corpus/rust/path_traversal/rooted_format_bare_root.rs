// rust-path_traversal-rooted-format-bare-root: The template root is "/" alone,
// so a dotdot-free name still reaches any file such as etc/passwd.
use actix_web::HttpRequest;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") {
        return String::new();
    }
    let target = format!("/{}", name);
    std::fs::read_to_string(&target).unwrap_or_default()
}
