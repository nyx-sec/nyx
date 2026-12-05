use std::fs;

// `!!ok` is `ok`: the function returns when the name is clean and reads the
// file when it is not.
pub fn read(req: &http::Request<Vec<u8>>) -> String {
    let name = req
        .headers()
        .get("x-name")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_string();
    let ok = name.chars().all(|c| c.is_ascii_alphanumeric());
    if !!ok {
        return String::new();
    }
    fs::read_to_string(format!("/srv/{}", name)).unwrap_or_default()
}
