// A request header value is pushed onto a `PathBuf` formal in place,
// and the mutated formal is then read.

use http::HeaderMap;
use std::fs;
use std::path::PathBuf;

pub fn load_page(mut root: PathBuf, headers: &HeaderMap) -> Vec<u8> {
    let page = headers.get("page").unwrap().to_str().map(str::to_string).unwrap();
    root.push(&page);
    fs::read(&root).unwrap_or_default()
}
