// Product code that pastes a request-provided database URL into a shell
// command.  `settings.get_database_url(headers)` binds the `&self` method
// summary from settings.rs, which carries the request-header source
// (method-call summary binding across files).

use crate::settings::Settings;
use std::process::Command;
use http::HeaderMap;
pub fn dump_schema(headers: &HeaderMap) -> Vec<u8> {
    let settings = Settings::load();
    let db_url = settings.get_database_url(headers);
    let script = format!("pg_dump --schema-only {}", db_url);
    Command::new("sh").arg("-c").arg(script).output().unwrap().stdout
}
