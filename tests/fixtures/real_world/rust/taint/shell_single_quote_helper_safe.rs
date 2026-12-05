// The complete single-quote escape idiom: wrap the value in single quotes
// and replace every `'` by `'\''`.  The result is one literal shell word,
// and the script places it where a word belongs.
use http::HeaderMap;
use std::process::Command;

fn shell_quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', "'\\''"))
}

fn list_dir(headers: &HeaderMap) {
    let raw = headers.get("x-dir").unwrap().to_str().map(str::to_string).unwrap();
    let quoted = shell_quote(&raw);
    let script = format!("ls -- {}", quoted);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}
