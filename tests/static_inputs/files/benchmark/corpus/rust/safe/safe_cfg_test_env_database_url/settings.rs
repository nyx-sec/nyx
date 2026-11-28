// Process settings.  The database URL can be overridden from the
// environment.

use std::env;

pub struct Settings {
    database: String,
}

impl Settings {
    pub fn load() -> Settings {
        Settings {
            database: String::from("postgres://localhost/app"),
        }
    }

    pub fn get_database_url(&self) -> String {
        if let Ok(url) = env::var("APP_DATABASE_URL") {
            url
        } else {
            self.database.clone()
        }
    }
}
