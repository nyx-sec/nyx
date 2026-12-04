use std::process::Command;

// The check result is bound to a flag first.  Letters, digits and `_` hold
// no shell metacharacter, so the word is inert in the `sh -c` string.
pub fn greet(req: &http::Request<Vec<u8>>) {
    let user = req
        .headers()
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let valid = user.chars().all(|c| c.is_alphanumeric() || c == '_');
    if !valid {
        return;
    }
    Command::new("sh")
        .arg("-c")
        .arg(format!("echo hello {}", user))
        .status()
        .unwrap();
}
