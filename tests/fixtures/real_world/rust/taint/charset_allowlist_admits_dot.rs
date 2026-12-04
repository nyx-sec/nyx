use std::fs;

// `.` is admitted, so `..` passes the check and names the parent of the
// data directory.
pub fn remove(req: &http::Request<Vec<u8>>) {
    let name = req
        .headers()
        .get("x-file")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ok = name.chars().all(|c| c.is_alphanumeric() || c == '.' || c == '_');
    if !ok {
        return;
    }
    fs::remove_dir_all(format!("/srv/data/{}", name)).unwrap();
}
