// Twin of path_traversal/method_typed_self_arc_sink.rs: the tainted value
// goes to the `label` parameter, which is only printed, and the file name is
// a constant.  With the typed receiver counted as `self`, argument i maps to
// positional parameter i, so this stays quiet.

use std::env;
use std::fs;
use std::sync::Arc;

pub struct FileServer {
    root: String,
}

impl FileServer {
    pub fn serve(self: Arc<Self>, name: String, label: &str) -> Vec<u8> {
        println!("{} {}", self.root, label);
        fs::read(name).unwrap_or_default()
    }
}

fn main() {
    let label = env::var("DOWNLOAD_LABEL").unwrap();
    let server = Arc::new(FileServer { root: String::from("/srv") });
    let data = server.serve(String::from("index.html"), &label);
    println!("{}", data.len());
}
