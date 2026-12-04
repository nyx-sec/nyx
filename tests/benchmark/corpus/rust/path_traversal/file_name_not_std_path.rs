// rust-path_traversal-file-name-not-std-path: A file_name method on a user
// type returns the raw text, not a path leaf.
use actix_web::HttpRequest;
use std::path::Path;

struct Part {
    name: String,
}

impl Part {
    fn file_name(&self) -> Option<&str> {
        Some(&self.name)
    }
}

pub fn handle(req: HttpRequest) -> String {
    let part = Part {
        name: req.headers().get("x-name").unwrap().to_str().unwrap().to_string(),
    };
    let leaf = part.file_name().unwrap_or("");
    let target = Path::new("/srv/files").join(leaf);
    std::fs::read_to_string(&target).unwrap_or_default()
}
