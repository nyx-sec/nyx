// rust-path_traversal-rooted-format-no-separator: The root /srv/files has no
// trailing '/', so the name extends its last component: /srv/files-old is
// reachable.
use actix_web::HttpRequest;
pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") {
        return String::new();
    }
    let target = format!("/srv/files{}", name);
    std::fs::read_to_string(&target).unwrap_or_default()
}
