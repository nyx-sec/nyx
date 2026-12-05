// rust-safe-rooted-format-dotdot-free: format! places a `..`-free value as
// whole components after the rooted directory /srv/files/, so the path stays
// under it.
use actix_web::HttpRequest;
pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") {
        return String::new();
    }
    let target = format!("/srv/files/{}", name);
    std::fs::read_to_string(&target).unwrap_or_default()
}
