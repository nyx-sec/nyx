use std::process::Command;

// `;` is admitted, so the check does not guard the shell script.
pub fn list(input: &str) {
    if !input.chars().all(|c| c.is_alphanumeric() || c == ';' || c == '-') {
        return;
    }
    Command::new("sh")
        .arg("-c")
        .arg(format!("ls {}", input))
        .status()
        .unwrap();
}
