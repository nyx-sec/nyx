use std::process::Command;

fn run_tool() {
    let tool = std::env::var("APP_TOOL").unwrap();
    Command::new("sh").arg("-c").arg(&tool).status().unwrap();
}
