// An incomplete quoting helper: the value has its single quotes escaped
// but is wrapped in double quotes, where the shell still expands `$(...)`
// and backticks.
use http::HeaderMap;
use std::process::Command;

fn shell_quote(s: &str) -> String {
    format!("\"{}\"", s.replace('\'', "'\\''"))
}

fn list_dir(headers: &HeaderMap) {
    let raw = headers.get("x-dir").unwrap().to_str().map(str::to_string).unwrap();
    let quoted = shell_quote(&raw);
    let script = format!("ls -- {}", quoted);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}
