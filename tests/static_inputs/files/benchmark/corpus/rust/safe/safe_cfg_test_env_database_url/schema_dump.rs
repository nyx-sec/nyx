#![cfg(test)]
//! Compiled only for `cargo test`: the database URL comes from the
//! environment of the developer or CI job running the tests, so this schema
//! dump is not part of any deployed build.

use crate::settings::Settings;
use std::process::Command;

pub fn dump_schema() -> Vec<u8> {
    let settings = Settings::load();
    let db_url = settings.get_database_url();
    let script = format!("pg_dump --schema-only {}", db_url);
    Command::new("sh").arg("-c").arg(script).output().unwrap().stdout
}
