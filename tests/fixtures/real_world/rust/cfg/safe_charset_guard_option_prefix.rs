use std::process::Command;

// Letters, digits and `-` hold no shell metacharacter, so each check is a
// guard for the command sink below it.
pub fn echo_inline(input: &str) {
    if !input.chars().all(|c| c.is_alphanumeric() || c == '_' || c == '-') {
        return;
    }
    Command::new("echo").arg(input).status().unwrap();
}

pub fn echo_flag(input: &str) {
    let ok = input.chars().all(|c| c.is_alphanumeric() || c == '-');
    if !ok {
        return;
    }
    Command::new("echo").arg(input).status().unwrap();
}
