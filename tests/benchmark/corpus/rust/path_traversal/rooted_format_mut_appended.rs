// rust-path_traversal-rooted-format-mut-appended: The rooted template is
// bound mutably and a second, unchecked header is appended before the read.
use actix_web::HttpRequest;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let suffix = req.headers().get("x-suffix").unwrap().to_str().unwrap().to_string();
    if name.contains("..") {
        return String::new();
    }
    let mut target = format!("/srv/files/{}", name);
    target.push_str(&suffix);
    std::fs::read_to_string(&target).unwrap_or_default()
}
