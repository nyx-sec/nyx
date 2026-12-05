use crate::programs::{program_filled, program_or_mode, tool_or_id};
use std::process::Command;

// The helpers can hand the header value back, so it reaches the program.
pub fn run_mode(headers: &HeaderMap) {
    let mode = headers.get("x-mode").unwrap().to_str().unwrap();
    Command::new(program_or_mode(mode)).status().unwrap();
}

pub fn run_tool(headers: &HeaderMap) {
    let id = headers.get("x-tool").unwrap().to_str().unwrap();
    let tool = tool_or_id(id);
    let program = tool.unwrap_or("true");
    Command::new(program).status().unwrap();
}

pub fn run_filled(headers: &HeaderMap) {
    let mode = headers.get("x-mode").unwrap().to_str().unwrap();
    Command::new(program_filled(mode)).status().unwrap();
}
