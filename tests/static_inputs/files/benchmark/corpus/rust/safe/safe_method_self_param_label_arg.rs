// Twin of path_traversal/method_self_param_sink.rs: the tainted value goes
// to the `label` parameter, which is only printed, and the path parameter
// is a constant.  Binding the method summary must map argument i to
// positional parameter i (not counting `self`), so this stays quiet.

use std::env;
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

fn main() {
    let input = env::var("FILE_NAME").unwrap();
    let store = Store { root: String::from("/srv") };
    let body = store.load("report.txt", &input);
    println!("{}", body);
}
