// The request header goes into trail. Reading root uses a constant segment.

use http::HeaderMap;
use std::fs;
use std::path::PathBuf;

pub fn load_index(mut root: PathBuf, mut trail: Vec<String>, headers: &HeaderMap) -> Vec<u8> {
    let page = headers.get("page").and_then(|value| value.to_str().ok());
    trail.push(page.unwrap_or_default().to_owned());
    root.push("index.html");
    fs::read(&root).unwrap_or_default()
}
