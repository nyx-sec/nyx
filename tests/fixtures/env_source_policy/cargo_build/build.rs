use std::process::Command;

// A build script runs under cargo on the developer's or CI's machine.  The
// name is computed, so only the cargo-run exemption can clear this read.
fn main() {
    let name = format!("{}_TOOL", std::env::var("CARGO_PKG_NAME").unwrap());
    let tool = std::env::var(&name).unwrap();
    Command::new("sh").arg("-c").arg(&tool).status().unwrap();
}
