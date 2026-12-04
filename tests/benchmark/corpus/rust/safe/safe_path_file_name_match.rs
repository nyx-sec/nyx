// rust-safe-path-file-name-match: The leaf of a PathBuf, converted with
// to_string_lossy in a match whose None arm returns, is a single component.
use actix_web::HttpRequest;
use std::path::PathBuf;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let leaf = match PathBuf::from(&name).file_name() {
        Some(n) => n.to_string_lossy().to_string(),
        None => return String::new(),
    };
    let target = PathBuf::from("/srv/files").join(&leaf);
    std::fs::read_to_string(&target).unwrap_or_default()
}
