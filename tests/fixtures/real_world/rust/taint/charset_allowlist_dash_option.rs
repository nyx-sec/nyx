use std::process::Command;

// `-` is admitted, so the value can be an option: `-ohack.php` makes curl
// write the response to a file of the caller's choosing.
pub fn fetch(req: &http::Request<Vec<u8>>) {
    let opt = req
        .headers()
        .get("x-opt")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    if !opt.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.') {
        return;
    }
    Command::new("curl")
        .arg(&opt)
        .arg("https://example.com/")
        .status()
        .unwrap();
}
