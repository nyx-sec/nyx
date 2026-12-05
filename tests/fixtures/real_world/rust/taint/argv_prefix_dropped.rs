// A literal root keeps an argv word from reading as an option only while
// the word still begins with it.  A slice past the root, or a `let mut`
// string cut down through `&mut self`, hands `cat` the caller's text,
// which can start with `-`.
use http::HeaderMap;
use std::process::Command;

fn sliced(headers: &HeaderMap) {
    let raw = headers.get("x-file").unwrap().to_str().map(str::to_string).unwrap();
    let path = format!("/srv/{}", raw);
    let name = &path[5..];
    let _ = Command::new("cat").arg(name).output();
}

fn drained(headers: &HeaderMap) {
    let raw = headers.get("x-file").unwrap().to_str().map(str::to_string).unwrap();
    let mut path = format!("/srv/{}", raw);
    path.drain(..5);
    let _ = Command::new("cat").arg(&path).output();
}
