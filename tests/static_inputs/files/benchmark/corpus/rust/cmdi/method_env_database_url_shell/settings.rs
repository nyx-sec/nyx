// Process settings.  The database URL can be overridden by a request
// header.

use http::HeaderMap;

pub struct Settings {
    database: String,
}

impl Settings {
    pub fn load() -> Settings {
        Settings {
            database: String::from("postgres://localhost/app"),
        }
    }

    pub fn get_database_url(&self, headers: &HeaderMap) -> String {
        if let Some(url) = headers.get("x-database-url").and_then(|v| v.to_str().ok()) {
            url.to_string()
        } else {
            self.database.clone()
        }
    }
}
