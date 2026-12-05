// A method with a `self: Box<Self>` receiver runs its positional parameter
// as a program.  The call `exec.launch(&program)` passes the boxed value as
// `self` and binds the method summary.

use http::HeaderMap;
use std::process::Command;

pub struct Launcher;

impl Launcher {
    pub fn launch(self: Box<Self>, program: &str) {
        Command::new(program).spawn().unwrap();
    }
}

fn handle(headers: &HeaderMap) {
    let program = headers.get("program").unwrap().to_str().map(str::to_string).unwrap();
    let exec = Box::new(Launcher);
    exec.launch(&program);
}
