//! SQLite-backed persistence for the incremental index and scan history.
//!
//! The index stores content hashes, findings and analysis artifacts so later
//! scans can reuse work for unchanged files. The connection pool uses WAL
//! journaling and per-connection settings tuned for large codebases.

pub mod index;
