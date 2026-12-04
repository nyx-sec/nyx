use std::process::Command;

// The admitted set holds a space and `;`, so `x; rm -rf ~` passes.
pub fn greet(req: &http::Request<Vec<u8>>) {
    let user = req
        .headers()
        .get("x-user")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let valid = user
        .chars()
        .all(|c| c.is_alphanumeric() || matches!(c, '_' | ' ' | ';'));
    if !valid {
        return;
    }
    Command::new("sh")
        .arg("-c")
        .arg(format!("echo hello {}", user))
        .status()
        .unwrap();
}
