// A fixed program that takes caller data only as argv words.  `cat` runs
// without a shell, so the value cannot become a command, and a
// canonicalized path is absolute, so it cannot start with `-` and be read
// as an option.
use http::HeaderMap;
use std::path::Path;
use std::process::Command;

fn show_report(headers: &HeaderMap) {
    let raw = headers.get("x-report").unwrap().to_str().map(str::to_string).unwrap();
    let canonical = match Path::new(&raw).canonicalize() {
        Ok(p) => p,
        Err(_) => return,
    };
    let _ = Command::new("cat").arg(canonical).output();
}

fn show_under_root(headers: &HeaderMap) {
    let name = headers.get("x-name").unwrap().to_str().map(str::to_string).unwrap();
    let path = format!("/srv/reports/{}", name);
    let _ = Command::new("cat").arg(&path).output();
}

fn show_copy(headers: &HeaderMap) {
    let name = headers.get("x-name").unwrap().to_str().map(str::to_string).unwrap();
    let path = format!("/srv/reports/{}", name);
    let word = &path;
    let _ = Command::new("cat").arg(word).output();
}

fn show_or_panic(headers: &HeaderMap) {
    let raw = headers.get("x-report").unwrap().to_str().map(str::to_string).unwrap();
    let p = match Path::new(&raw).canonicalize() {
        Ok(p) => p,
        Err(e) => panic!("bad report path: {e}"),
    };
    let _ = Command::new("cat").arg(&p).output();
}
