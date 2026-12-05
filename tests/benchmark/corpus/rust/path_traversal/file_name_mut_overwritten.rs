// rust-path_traversal-file-name-mut-overwritten: The leaf is bound mutably
// and a helper writes the raw name back through a &mut borrow.
use actix_web::HttpRequest;
use std::path::Path;

fn replace_with(dst: &mut String, src: &str) {
    *dst = src.to_string();
}

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let mut leaf = Path::new(&name).file_name().unwrap().to_string_lossy().to_string();
    replace_with(&mut leaf, &name);
    let target = Path::new("/srv/files").join(&leaf);
    std::fs::read_to_string(&target).unwrap_or_default()
}
