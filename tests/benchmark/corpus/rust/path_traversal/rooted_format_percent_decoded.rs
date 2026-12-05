// rust-path_traversal-rooted-format-percent-decoded: A method chain that ends
// in to_string still decodes first, so the dotdot check on the raw name no
// longer holds for the path that is read.
use actix_web::HttpRequest;
use percent_encoding::percent_decode_str;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") {
        return String::new();
    }
    let target = format!("/srv/files/{}", name);
    let decoded = percent_decode_str(&target).decode_utf8_lossy().to_string();
    std::fs::read_to_string(&decoded).unwrap_or_default()
}
