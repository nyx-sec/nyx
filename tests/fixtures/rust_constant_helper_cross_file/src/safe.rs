use crate::programs::{lookup_tool, program_for};
use std::process::Command;

// The header value only selects one of the helpers' literals.
pub fn run_mode(headers: &HeaderMap) {
    let mode = headers.get("x-mode").unwrap().to_str().unwrap();
    Command::new(program_for(mode)).status().unwrap();
}

pub fn run_tool(headers: &HeaderMap) {
    let id = headers.get("x-tool").unwrap().to_str().unwrap();
    let tool = lookup_tool(id);
    let program = tool.unwrap_or("true");
    Command::new(program).status().unwrap();
}
