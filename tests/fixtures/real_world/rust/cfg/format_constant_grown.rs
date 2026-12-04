// `format!` over constants builds a constant, but a `let mut` string can
// still grow through `push_str`, which no assignment shows.
use std::process::Command;

pub fn list(extra: &str) {
    let mut script = format!("ls {}", "/tmp");
    script.push_str(extra);
    let _ = Command::new("sh").arg("-c").arg(&script).output();
}
