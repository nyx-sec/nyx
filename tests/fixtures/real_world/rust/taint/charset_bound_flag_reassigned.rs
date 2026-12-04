use std::process::Command;

// The flag tested the first header; the name is rebound to a second,
// unchecked header before it reaches the shell.
pub fn greet(req: &http::Request<Vec<u8>>) {
    let user = req
        .headers()
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let valid = user.chars().all(|c| c.is_alphanumeric());
    let user = req
        .headers()
        .get("x-display")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !valid {
        return;
    }
    Command::new("sh")
        .arg("-c")
        .arg(format!("echo hello {}", user))
        .status()
        .unwrap();
}
