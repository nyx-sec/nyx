use std::env;
use std::fs;

const DEFAULT_CONFIG_FILE: &str = "config/config.toml";

// The config location comes from the process environment set by the
// operator at startup; reading that file is the intended behaviour.
pub fn load_config() -> std::io::Result<String> {
    let path = env::var("APP_CONFIG_LOCATION").unwrap_or_else(|_| DEFAULT_CONFIG_FILE.to_string());
    let plain = fs::read_to_string(path)?;
    Ok(plain)
}
