// Twin of path_traversal/hyper_param_root_push.rs: the environment value
// is pushed onto a different formal, and the formal that is read only gets
// a constant segment.

use std::env;
use std::fs;
use std::path::PathBuf;

pub fn load_index(mut root: PathBuf, mut trail: Vec<String>) -> Vec<u8> {
    let page = env::var("PAGE").unwrap_or_default();
    trail.push(page);
    root.push("index.html");
    fs::read(&root).unwrap_or_default()
}
