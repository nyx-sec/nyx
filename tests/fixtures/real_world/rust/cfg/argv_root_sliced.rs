// The literal root keeps the argv word from reading as an option, but the
// slice past it hands `cat` the caller's name, which can start with `-`.
use std::process::Command;

pub fn show(name: &str) {
    let path = format!("/srv/files/{}", name);
    let word = &path[11..];
    let _ = Command::new("cat").arg(word).output();
}

pub fn show_root(name: &str) {
    let path = format!("/srv/files/{}", name);
    let word = &path;
    let _ = Command::new("cat").arg(word).output();
}
