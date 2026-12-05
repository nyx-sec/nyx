// A request header names the file that `OpenOptions` opens for append.

use std::fs::OpenOptions;
use std::io::Write;

pub fn append_log(req: &HttpRequest) -> std::io::Result<()> {
    let name = req.headers().get("x-log-file").unwrap();
    let mut file = OpenOptions::new().create(true).append(true).open(name)?;
    file.write_all(b"entry\n")?;
    Ok(())
}
