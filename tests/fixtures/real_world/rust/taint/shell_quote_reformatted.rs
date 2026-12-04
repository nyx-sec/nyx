use http::HeaderMap;
use std::process::Command;

fn quote_word(text: &str) -> String {
    format!("'{}'", text.replace('\'', "'\\''"))
}

fn show_label(headers: &HeaderMap) {
    let raw = headers.get("x-label").unwrap().to_str().unwrap().to_string();
    let word = quote_word(&raw);
    let script = format!("echo \"{}\"", word);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}

fn show_option(headers: &HeaderMap) {
    let raw = headers.get("x-option").unwrap().to_str().unwrap().to_string();
    let word = quote_word(&raw);
    let script = format!("ls {}", word);
    let _ = Command::new("sh").arg("-c").arg(script).output();
}
