#![allow(clippy::too_many_arguments, clippy::type_complexity)]

mod analysis_cache;
mod bodies;
mod connection;
mod facts;
mod file_cache;
mod files;
#[cfg(feature = "serve")]
pub(crate) mod finding_history;
mod scans;
mod schema;
mod summaries;
mod triage;
mod write_queue;

#[cfg(test)]
mod tests;

pub use bodies::{SsaBodyLoadRow, SsaBodyRow, encode_ssa_body_rows};
pub use connection::ENGINE_VERSION;
pub(crate) use connection::UI_RESOLVER_SOURCES;
pub use files::IssueRow;
pub use scans::ScanRecord;
pub use schema::SCHEMA_VERSION;
pub use triage::{AuditEntry, SuppressionRule};
pub(crate) use write_queue::{IndexWriteQueue, IndexWriteSender};

use r2d2::PooledConnection;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::Connection;

#[cfg_attr(not(feature = "serve"), allow(dead_code))]
pub(crate) struct IndexedSymbol {
    pub id: i64,
    pub name: String,
    pub arity: i64,
    pub lang: String,
    pub namespace: String,
    pub container: String,
    pub kind: String,
    pub disambig: Option<u32>,
}

pub struct Indexer {
    conn: PooledConnection<SqliteConnectionManager>,
    project: String,
}

impl Indexer {
    fn c(&self) -> &Connection {
        &self.conn
    }
}
