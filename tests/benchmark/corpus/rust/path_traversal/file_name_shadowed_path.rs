// rust-path_traversal-file-name-shadowed-path: Path here is a local type
// whose file_name returns the raw text, not std::path::Path.
use actix_web::HttpRequest;

mod store {
    pub struct Path(String);

    impl Path {
        pub fn new(text: &str) -> Path {
            Path(text.to_string())
        }

        pub fn file_name(&self) -> Option<&str> {
            Some(&self.0)
        }
    }
}

use store::Path;

pub fn handle(req: HttpRequest) -> String {
    let name = req.headers().get("x-name").unwrap().to_str().unwrap().to_string();
    let leaf = Path::new(&name).file_name().unwrap_or("");
    let target = std::path::Path::new("/srv/files").join(leaf);
    std::fs::read_to_string(&target).unwrap_or_default()
}
