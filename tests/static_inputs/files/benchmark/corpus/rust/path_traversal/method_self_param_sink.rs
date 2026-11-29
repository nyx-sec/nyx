// A `&self` method whose positional parameter reaches a file read.  The
// method's formal list counts `self`, the call site passes it as the
// receiver, so the call must still bind the method's summary.

use http::HeaderMap;
use std::fs;

pub struct Store {
    root: String,
}

impl Store {
    pub fn load(&self, name: &str, label: &str) -> String {
        println!("{} {}", self.root, label);
        fs::read_to_string(name).unwrap_or_default()
    }
}

fn handle(headers: &HeaderMap) {
    let input = headers.get("file-name").unwrap().to_str().map(str::to_string).unwrap();
    let store = Store { root: String::from("/srv") };
    let body = store.load(&input, "report");
    println!("{}", body);
}
