// `paths.get(1)` calls `Vec::get` on a vector of constants.  The local free
// function `get(key, default)` reads the environment and has one more
// formal than the call has arguments, the count a method call with its
// receiver would match.  A method call never reaches a free function, so the
// file name stays a constant.

use std::env;
use std::fs;

// Reads a setting from the environment, falling back to `default`.
fn get(key: &str, default: &str) -> String {
    env::var(key).unwrap_or_else(|_| default.to_string())
}

fn main() {
    let paths = vec!["index.html", "about.html"];
    let page = paths.get(1);
    let name = page.copied().unwrap_or("index.html");
    let body = fs::read_to_string(name).unwrap_or_default();
    println!("{} {}", body.len(), get("HOME", "/"));
}
