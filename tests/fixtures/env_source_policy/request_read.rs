use std::process::Command;

fn run_query() {
    let query = std::env::var("QUERY_STRING").unwrap();
    Command::new("sh").arg("-c").arg(&query).status().unwrap();
}
