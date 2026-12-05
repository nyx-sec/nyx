//! Scan records and triage are shared by the CLI and the optional HTTP server.

pub mod health;
pub mod models;
pub mod progress;
pub mod scan_log;
pub mod triage_sync;

#[cfg(feature = "serve")]
pub mod app;
#[cfg(feature = "serve")]
pub mod assets;
#[cfg(feature = "serve")]
pub mod debug;
#[cfg(feature = "serve")]
pub mod error;
#[cfg(feature = "serve")]
pub mod jobs;
#[cfg(feature = "serve")]
pub mod observability;
#[cfg(feature = "serve")]
pub mod owasp;
#[cfg(feature = "serve")]
pub mod routes;
#[cfg(feature = "serve")]
pub mod security;

#[cfg(feature = "serve")]
pub use app::{AppState, build_router};
