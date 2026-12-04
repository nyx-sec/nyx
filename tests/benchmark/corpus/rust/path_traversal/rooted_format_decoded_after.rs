// rust-path_traversal-rooted-format-decoded-after: The dotdot check runs on
// the encoded text; decoding the joined path afterwards turns %2e%2e into "..".
use actix_web::HttpRequest;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    if name.contains("..") {
        return String::new();
    }
    let target = format!("/srv/files/{}", name);
    let decoded = urlencoding::decode(&target).unwrap().into_owned();
    std::fs::read_to_string(&decoded).unwrap_or_default()
}
