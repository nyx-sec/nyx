use std::env;
use std::process::Command;

pub fn run_tool() {
    let user = headers.get("tool").unwrap().to_str().map(str::to_string).unwrap();
    let tool = env::var("TOOL").unwrap_or(user);
    Command::new("sh").arg("-c").arg(&tool).status().unwrap();
}

pub fn run_default() {
    let tool = env::var("TOOL").unwrap_or(String::from("true"));
    Command::new("sh").arg("-c").arg(&tool).status().unwrap();
}
