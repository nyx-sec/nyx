// Argument injection: `cat` runs without a shell, but a raw caller value
// can start with `-` and be read as an option.  A program that runs
// commands through its options (`find -exec`) or a shell stays command
// injection whatever the word looks like.
use http::HeaderMap;
use std::path::Path;
use std::process::Command;

fn show_report(headers: &HeaderMap) {
    let raw = headers.get("x-report").unwrap().to_str().map(str::to_string).unwrap();
    let _ = Command::new("cat").arg(&raw).output();
}

fn search(headers: &HeaderMap) {
    let raw = headers.get("x-dir").unwrap().to_str().map(str::to_string).unwrap();
    let dir = format!("/srv/{}", raw);
    let _ = Command::new("find").arg(&dir).output();
}

fn count_lines(headers: &HeaderMap) {
    let raw = headers.get("x-report").unwrap().to_str().map(str::to_string).unwrap();
    let canonical = match Path::new(&raw).canonicalize() {
        Ok(p) => p,
        Err(_) => return,
    };
    let script = format!("wc -l {}", canonical.display());
    let _ = Command::new("sh").arg("-c").arg(script).output();
}
