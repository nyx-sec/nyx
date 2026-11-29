// `p.with_extension("json")` calls the std `PathBuf` method.  The local free
// function of the same name takes one more argument than the call passes,
// which is exactly the count a method call with its receiver would match,
// but a method call never reaches a free function.  The tainted path keeps
// flowing through the std method into the file read.

use http::HeaderMap;
use std::fs;
use std::path::PathBuf;

// Local helper named like the std method; it ignores its first argument.
fn with_extension(_base: &str, ext: &str) -> String {
    format!("default.{}", ext)
}

fn handle(headers: &HeaderMap) {
    let user = headers.get("user-file").unwrap().to_str().map(str::to_string).unwrap();
    let p = PathBuf::from(&user);
    let q = p.with_extension("json");
    let data = fs::read(&q).unwrap_or_default();
    println!("{} {}", data.len(), with_extension("a", "b"));
}
