// Twin of path_traversal/open_options_append_path.rs: the file path is a
// constant and the request header is only written as data.

use std::fs::OpenOptions;
use std::io::Write;

pub fn append_log(req: &HttpRequest) -> std::io::Result<()> {
    let name = req.headers().get("x-log-file").unwrap();
    let mut file = OpenOptions::new().create(true).append(true).open("/var/log/app.log")?;
    file.write_all(name.as_bytes())?;
    Ok(())
}
