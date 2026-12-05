use std::process::Command;

// The same computed-name read in the program itself stays a source.
fn run(name: &str) {
    let tool = std::env::var(name).unwrap();
    Command::new("sh").arg("-c").arg(&tool).status().unwrap();
}

fn main() {
    run("APP_TOOL");
}
