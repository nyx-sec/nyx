// A method with a typed receiver (`self: Arc<Self>`, the usual shape of a
// handle spawned onto a worker) whose positional parameter reaches a file
// read.  The typed receiver is the method's `self` formal, so the call
// `server.serve(name)` binds the summary with `name` as parameter 0.

use http::HeaderMap;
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

fn handle(headers: &HeaderMap) {
    let name = headers.get("requested-file").unwrap().to_str().map(str::to_string).unwrap();
    let server = Arc::new(FileServer { root: String::from("/srv") });
    let data = server.serve(name, "download");
    println!("{}", data.len());
}
