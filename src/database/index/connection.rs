use super::{
    Indexer,
    schema::{SCHEMA, SCHEMA_VERSION},
};
use crate::errors::{NyxError, NyxResult};
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

/// How long each SQLite connection waits for the single writer slot.
///
/// Indexed scans can have dozens of Rayon workers finishing analysis at
/// once. SQLite still permits only one writer, so a timeout here turns that
/// burst into short backpressure instead of surfacing SQLITE_BUSY.
const SQLITE_BUSY_TIMEOUT: Duration = Duration::from_secs(60);

/// Engine version used to detect stale caches across upgrades.
pub const ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// `nyx_metadata` key holding the [`crate::utils::Config::analysis_cache_key`]
/// the cached per-file results were produced under.
const ANALYSIS_CACHE_KEY: &str = "analysis_cache_key";
pub(crate) const UI_RESOLVER_SOURCES: &str = "ui_resolver_sources";

/// Delete every cached per-file analysis result and file hash, so the
/// next scan re-extracts each file.
fn wipe_analysis_cache(conn: &Connection) -> NyxResult<()> {
    conn.execute_batch(
        "DELETE FROM issues;
         DELETE FROM function_summaries;
         DELETE FROM ssa_function_summaries;
         DELETE FROM ssa_function_bodies;
         DELETE FROM auth_check_summaries;
         DELETE FROM cross_package_imports;
         DELETE FROM caller_scope_edges;
         DELETE FROM router_facts;
         DELETE FROM pass2_units;
         DELETE FROM surface_probes;
         DELETE FROM files;",
    )?;
    Ok(())
}

/// SQLite database files start with this 16-byte ASCII magic.
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

// SQLite stores the application ID in the database itself, including
// when a caller supplies a custom filename or connection pool.
const STATIC_INDEX: i32 = i32::from_be_bytes(*b"NyxS");
const CANONICAL_INDEX: i32 = i32::from_be_bytes(*b"NyxC");
const BUILD_INDEX: i32 = if cfg!(feature = "dynamic") {
    CANONICAL_INDEX
} else {
    STATIC_INDEX
};

/// An unmarked, populated database predates the private static index.
/// Keep treating it as canonical without rewriting its header.
fn index_owner(conn: &Connection) -> NyxResult<Option<i32>> {
    // Keep both reads in one SQLite snapshot when checking a borrowed pool.
    let mut stmt = conn.prepare_cached(
        "SELECT CASE WHEN application_id != 0 THEN application_id
                     WHEN EXISTS(SELECT 1 FROM main.sqlite_schema) THEN ?1
                END FROM pragma_application_id",
    )?;
    Ok(stmt.query_row([CANONICAL_INDEX], |row| row.get(0))?)
}

fn require_index_owner(owner: Option<i32>, expected: i32) -> NyxResult<()> {
    if owner == Some(expected) {
        Ok(())
    } else {
        Err("Incompatible Nyx index. Use a separate SQLite file for this analysis build.".into())
    }
}

fn open_index_for_build(conn: &mut Connection, expected: i32) -> NyxResult<()> {
    // Serialize first use of an explicitly supplied empty path. The other
    // build must observe the owner's marker before either initializes tables.
    let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
    match index_owner(&tx)? {
        Some(owner) => require_index_owner(Some(owner), expected)?,
        None => tx.pragma_update(None, "application_id", expected)?,
    }
    tx.commit()?;
    Ok(())
}

#[cfg(test)]
pub(super) fn open_empty_index_fixture(path: &Path) -> Connection {
    let mut conn = Connection::open(path).unwrap();
    open_index_for_build(&mut conn, BUILD_INDEX).unwrap();
    conn
}

/// Reject obviously non-SQLite files before handing them to the
/// connection pool, where the same rejection costs minutes instead of
/// microseconds on some corruption shapes.
///
/// Returns `Ok(())` when:
///   * the file does not exist (the pool will `CREATE` it),
///   * the file is zero-length (SQLite treats this as a fresh DB),
///   * the first 16 bytes match the SQLite magic header,
///   * the file is shorter than the magic but non-empty (extremely
///     unusual; we defer to SQLite rather than gating arbitrarily).
///
/// Returns `Err(NyxError::Sql(...))` carrying `SQLITE_NOTADB` when the
/// header is present but does not match.
fn preflight_header(database_path: &Path) -> NyxResult<()> {
    let Ok(meta) = fs::metadata(database_path) else {
        return Ok(());
    };
    if !meta.is_file() {
        return Ok(());
    }
    if meta.len() < SQLITE_MAGIC.len() as u64 {
        return Ok(());
    }
    let mut head = [0u8; 16];
    let mut f = fs::File::open(database_path)?;
    f.read_exact(&mut head)?;
    if &head != SQLITE_MAGIC {
        return Err(NyxError::Sql(rusqlite::Error::SqliteFailure(
            rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_NOTADB),
            Some(format!(
                "file at {} is not a SQLite database (header magic mismatch)",
                database_path.display(),
            )),
        )));
    }
    Ok(())
}

fn table_columns(conn: &Connection, table: &str) -> rusqlite::Result<HashSet<String>> {
    let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))?;
    let rows = stmt.query_map([], |row| row.get(1))?;
    Ok(rows.filter_map(Result::ok).collect())
}

fn table_has_columns(conn: &Connection, table: &str, required: &[&str]) -> bool {
    table_columns(conn, table)
        .is_ok_and(|columns| required.iter().all(|column| columns.contains(*column)))
}

impl Indexer {
    pub fn init(database_path: &Path) -> NyxResult<Arc<Pool<SqliteConnectionManager>>> {
        let _span = tracing::info_span!("db_init", path = %database_path.display()).entered();

        // Fast-fail when the existing file is clearly not a SQLite
        // database.  Without this guard, certain corruption shapes
        // (truncated header, header overwritten with arbitrary bytes,
        // mid-page damage that preserves magic) can keep SQLite busy
        // for 150-200 seconds inside the PRAGMA / schema execution
        // below before it surfaces SQLITE_NOTADB or SQLITE_CORRUPT.
        // A zero-length file is treated as a fresh DB by SQLite, so we
        // only validate when the file is large enough to hold the
        // 16-byte magic header.
        preflight_header(database_path)?;

        // NO_MUTEX is safe because r2d2 ensures each pooled connection
        // is only ever used by one thread at a time.  Combined with WAL
        // mode this allows concurrent readers + a single writer without
        // the global serialization that FULL_MUTEX causes.
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        {
            let mut conn = Self::open_configured_connection(database_path, flags)?;
            open_index_for_build(&mut conn, BUILD_INDEX)?;
            conn.pragma_update(None, "journal_mode", "WAL")?;
            conn.execute_batch(SCHEMA)?;

            // Migrate: if the function_summaries table is missing any required
            // column (arity for older schemas; container/disambig/kind for the
            // richer FuncKey identity), drop and recreate it so the data layout
            // matches the current model.
            if !table_has_columns(
                &conn,
                "function_summaries",
                &["arity", "container", "disambig", "kind"],
            ) {
                tracing::info!(
                    "migrating function_summaries: recreating table with identity columns"
                );
                conn.execute_batch("DROP TABLE IF EXISTS function_summaries;")?;
                conn.execute_batch(SCHEMA)?;
            }

            // Migrate: verify SSA tables carry namespace + container/disambig/kind.
            if !table_has_columns(
                &conn,
                "ssa_function_summaries",
                &["namespace", "container", "disambig", "kind"],
            ) {
                tracing::info!("migrating ssa_function_summaries: recreating tables");
                conn.execute_batch("DROP TABLE IF EXISTS ssa_function_summaries;")?;
                conn.execute_batch("DROP TABLE IF EXISTS ssa_function_bodies;")?;
                conn.execute_batch(SCHEMA)?;
            }

            // ssa_function_bodies may have been created with the old column set
            // even when ssa_function_summaries is current (e.g. partial
            // migrations).  Check and recreate independently.
            if !table_has_columns(
                &conn,
                "ssa_function_bodies",
                &["namespace", "container", "disambig", "kind", "body_fp"],
            ) {
                tracing::info!("migrating ssa_function_bodies: recreating table");
                conn.execute_batch("DROP TABLE IF EXISTS ssa_function_bodies;")?;
                conn.execute_batch(SCHEMA)?;
            }

            // Phase 10 — `entry_kind` column on (ssa_)function_summaries.
            // Non-destructive `ALTER TABLE ... ADD COLUMN` so existing
            // rows survive the upgrade.  The column is nullable; the
            // INSERT paths write the JSON-encoded `EntryKind` text or
            // NULL when the function is not an entry point.
            Self::ensure_column(&conn, "function_summaries", "entry_kind", "TEXT")?;
            Self::ensure_column(&conn, "ssa_function_summaries", "entry_kind", "TEXT")?;
            let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            Self::ensure_column(&tx, "scan_metrics", "pass2_units_reused", "INTEGER")?;
            Self::ensure_column(&tx, "scan_metrics", "pass2_units_analyzed", "INTEGER")?;
            tx.commit()?;

            for (table, label) in [
                ("auth_check_summaries", "auth_check_summaries table"),
                ("cross_package_imports", "cross_package_imports table"),
                (
                    "caller_scope_edges",
                    "caller_scope_edges / router_facts tables",
                ),
                ("surface_map", "surface_map table"),
            ] {
                let exists = conn
                    .query_row(
                        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
                        [table],
                        |_| Ok(true),
                    )
                    .optional()?
                    .unwrap_or(false);
                if !exists {
                    tracing::info!("creating {label}");
                    conn.execute_batch(SCHEMA)?;
                }
            }

            // Schema version check: invalidate cached summary tables
            // when the on-disk artefact layout has changed in an
            // incompatible way, independently of the engine version.
            // Runs before `check_engine_version` so the engine-version
            // branch below does not race with a stale schema.
            Self::check_schema_version(&mut conn)?;

            // Engine version check: invalidate all caches when the scanner
            // version changes so stale serialized data cannot be loaded.
            Self::check_engine_version(&conn)?;
        }

        let manager = SqliteConnectionManager::file(database_path)
            .with_flags(flags)
            .with_init(Self::configure_connection);
        // r2d2's default `max_size` is 10, which can stall rayon
        // workers on machines with more cores than that during the
        // parallel indexing pass.  Size the pool to comfortably hold
        // a connection per rayon thread plus a small slack.
        //
        // `NYX_INDEX_POOL_MAX` overrides the auto-sized default. Use it in
        // fd-constrained environments (test sandboxes, containers with low
        // ulimit) where many parallel indexed scans would otherwise exhaust
        // EMFILE: each pooled SQLite WAL connection costs ~3 fds (db + -wal
        // + -shm), so 30 parallel scans × 16 conns × 3 fds = 1440 fds.
        let max_conns = std::env::var("NYX_INDEX_POOL_MAX")
            .ok()
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|n| *n >= 1)
            .unwrap_or_else(|| (num_cpus::get() as u32 + 4).max(16));
        let pool = Arc::new(Pool::builder().max_size(max_conns).build(manager)?);
        Ok(pool)
    }

    fn open_configured_connection(
        database_path: &Path,
        flags: OpenFlags,
    ) -> rusqlite::Result<Connection> {
        let mut conn = Connection::open_with_flags(database_path, flags)?;
        Self::configure_connection(&mut conn)?;
        Ok(conn)
    }

    fn configure_connection(conn: &mut Connection) -> rusqlite::Result<()> {
        conn.busy_timeout(SQLITE_BUSY_TIMEOUT)?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.pragma_update(None, "synchronous", "NORMAL")?;
        conn.pragma_update(None, "cache_size", -8000i64)?; // 8 MB
        conn.pragma_update(None, "temp_store", "MEMORY")?;
        conn.pragma_update(None, "mmap_size", 268_435_456i64)?; // 256 MB
        Ok(())
    }

    /// Add a column to an existing table when it is missing.
    ///
    /// Non-destructive: leaves all existing rows untouched, populating
    /// the new column with NULL.  Used to thread additive schema
    /// changes (Phase 10's `entry_kind`) into pre-existing databases
    /// without forcing a full cache rebuild.
    fn ensure_column(
        conn: &Connection,
        table: &str,
        column: &str,
        sqlite_type: &str,
    ) -> NyxResult<()> {
        if table_columns(conn, table)?.contains(column) {
            return Ok(());
        }
        tracing::info!("adding column {column} to {table}");
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {column} {sqlite_type}"
        ))?;
        Ok(())
    }

    /// Check stored schema version against the compiled-in value.
    ///
    /// On mismatch (including first-time open), wipe the cached
    /// summary tables so pre-schema-bump artefacts cannot be
    /// rehydrated against the current engine.  Intentionally does
    /// not drop `files`, `scans`, or triage data: those are not
    /// layout-sensitive across this bump.
    fn check_schema_version(connection: &mut Connection) -> NyxResult<()> {
        let conn =
            connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM nyx_metadata WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;

        let current = SCHEMA_VERSION;

        match stored {
            Some(ref v) if v == current => {
                // Schema version matches, nothing to do.
            }
            _ => {
                let old = stored.as_deref().unwrap_or("<none>");
                tracing::info!(
                    "db schema version changed ({old} → {current}), clearing summary caches"
                );
                // Recreate the summary tables to refresh their identity constraints.
                conn.execute_batch(
                    "DROP TABLE IF EXISTS ssa_function_bodies;
                     DROP TABLE IF EXISTS function_summaries;
                     DROP TABLE IF EXISTS ssa_function_summaries;
                     DROP TABLE IF EXISTS auth_check_summaries;
                     DELETE FROM files;
                     DROP TABLE IF EXISTS cross_package_imports;
                     DROP TABLE IF EXISTS caller_scope_edges;
                     DROP TABLE IF EXISTS router_facts;
                     DROP TABLE IF EXISTS pass2_units;",
                )?;
                conn.execute_batch(SCHEMA)?;
                conn.execute(
                    "INSERT OR REPLACE INTO nyx_metadata (key, value) VALUES ('schema_version', ?1)",
                    params![current],
                )?;
            }
        }
        conn.commit()?;
        Ok(())
    }

    /// Check stored engine version against the running binary.
    /// On mismatch (or missing row), wipe all cached analysis data so
    /// every file is rescanned with the new engine.
    fn check_engine_version(conn: &Connection) -> NyxResult<()> {
        let stored: Option<String> = conn
            .query_row(
                "SELECT value FROM nyx_metadata WHERE key = 'engine_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;

        let current = ENGINE_VERSION;

        match stored {
            Some(ref v) if v == current => {
                // Version matches, nothing to do.
            }
            _ => {
                let old = stored.as_deref().unwrap_or("<none>");
                tracing::info!("engine version changed ({old} → {current}), rebuilding index");

                // Wipe all cached summaries and file hashes so everything
                // gets rescanned.
                wipe_analysis_cache(conn)?;

                conn.execute(
                    "INSERT OR REPLACE INTO nyx_metadata (key, value) VALUES ('engine_version', ?1)",
                    params![current],
                )?;
            }
        }
        Ok(())
    }

    /// Drop every cached per-file analysis result when `key` (see
    /// [`crate::utils::Config::analysis_cache_key`]) differs from the
    /// key the cache was built with, then record `key`.  Returns `true`
    /// when the cache was dropped.  A database without a key (new, or
    /// written by an older build) counts as a mismatch.
    pub fn reconcile_analysis_cache_key(&self, key: &str) -> NyxResult<bool> {
        let stored = self.get_metadata(ANALYSIS_CACHE_KEY)?;
        if stored.as_deref() == Some(key) {
            return Ok(false);
        }
        tracing::info!("analysis settings changed, dropping cached summaries");
        wipe_analysis_cache(self.c())?;
        self.set_metadata(ANALYSIS_CACHE_KEY, key)?;
        Ok(true)
    }

    /// Only a completed UI scan vouches for the indexed imports for this
    /// source inventory. A CLI scan or interrupted refresh clears that claim.
    pub(crate) fn begin_resolver_scan(&self, ui_sources: Option<&str>) -> NyxResult<()> {
        let previous = self.get_metadata(UI_RESOLVER_SOURCES)?;
        if previous.is_some() {
            self.delete_metadata(UI_RESOLVER_SOURCES)?;
        }
        if ui_sources.is_some() && previous.as_deref() != ui_sources {
            wipe_analysis_cache(self.c())?;
        }
        Ok(())
    }

    /// Persist the current engine version into metadata.
    ///
    /// Called after a successful scan to ensure the metadata row exists
    /// even for a freshly created database.
    pub fn write_engine_version(pool: &Pool<SqliteConnectionManager>) -> NyxResult<()> {
        let conn = pool.get()?;
        require_index_owner(index_owner(&conn)?, BUILD_INDEX)?;
        conn.execute(
            "INSERT OR REPLACE INTO nyx_metadata (key, value) VALUES ('engine_version', ?1)",
            params![ENGINE_VERSION],
        )?;
        Ok(())
    }

    /// Force a specific engine version into the metadata table.
    /// Used by tests to simulate version mismatch scenarios.
    #[cfg(test)]
    pub fn set_engine_version(
        pool: &Pool<SqliteConnectionManager>,
        version: &str,
    ) -> NyxResult<()> {
        let conn = pool.get()?;
        conn.execute(
            "INSERT OR REPLACE INTO nyx_metadata (key, value) VALUES ('engine_version', ?1)",
            params![version],
        )?;
        Ok(())
    }

    /// Read the stored engine version from metadata. Returns None if not set.
    #[cfg(test)]
    pub fn get_stored_engine_version(
        pool: &Pool<SqliteConnectionManager>,
    ) -> NyxResult<Option<String>> {
        let conn = pool.get()?;
        let v: Option<String> = conn
            .query_row(
                "SELECT value FROM nyx_metadata WHERE key = 'engine_version'",
                [],
                |r| r.get(0),
            )
            .optional()?;
        Ok(v)
    }

    /// Count rows in a table for a given project. Test helper.
    #[cfg(test)]
    pub fn count_rows(
        pool: &Pool<SqliteConnectionManager>,
        table: &str,
        project: &str,
    ) -> NyxResult<i64> {
        let conn = pool.get()?;
        // table name can't be parameterized; this is test-only code with trusted inputs.
        let sql = format!("SELECT COUNT(*) FROM {table} WHERE project = ?1");
        let count: i64 = conn.query_row(&sql, params![project], |r| r.get(0))?;
        Ok(count)
    }

    /// Create a pool with init (schema + migrations + version check) for testing.
    /// This is `init()` but exposed under a clearer name for tests.
    #[cfg(test)]
    pub fn init_for_test(database_path: &Path) -> NyxResult<Arc<Pool<SqliteConnectionManager>>> {
        Self::init(database_path)
    }

    pub fn from_pool(project: &str, pool: &Pool<SqliteConnectionManager>) -> NyxResult<Self> {
        let conn = pool.get()?;
        require_index_owner(index_owner(&conn)?, BUILD_INDEX)?;
        Ok(Self {
            conn,
            project: project.to_owned(),
        })
    }

    /// Get a single metadata value by key. Returns None if absent.
    pub fn get_metadata(&self, key: &str) -> NyxResult<Option<String>> {
        let conn = self.c();
        let mut stmt = conn.prepare("SELECT value FROM nyx_metadata WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        if let Some(row) = rows.next()? {
            Ok(Some(row.get(0)?))
        } else {
            Ok(None)
        }
    }

    /// Set a metadata value (insert-or-replace).
    pub fn set_metadata(&self, key: &str, value: &str) -> NyxResult<()> {
        self.c().execute(
            "INSERT OR REPLACE INTO nyx_metadata (key, value) VALUES (?1, ?2)",
            params![key, value],
        )?;
        Ok(())
    }

    /// Remove a metadata key. Returns true if a row was deleted.
    pub fn delete_metadata(&self, key: &str) -> NyxResult<bool> {
        let n = self
            .c()
            .execute("DELETE FROM nyx_metadata WHERE key = ?1", params![key])?;
        Ok(n > 0)
    }

    // Maintenance utilities
    pub fn clear(&self) -> NyxResult<()> {
        self.delete_metadata(UI_RESOLVER_SOURCES)?;
        self.c().execute_batch(
            r#"
    PRAGMA foreign_keys = OFF;

    DROP TABLE IF EXISTS issues;
    DROP TABLE IF EXISTS files;
    DROP TABLE IF EXISTS function_summaries;
    DROP TABLE IF EXISTS ssa_function_summaries;
    DROP TABLE IF EXISTS ssa_function_bodies;
    DROP TABLE IF EXISTS auth_check_summaries;
    DROP TABLE IF EXISTS cross_package_imports;
    DROP TABLE IF EXISTS caller_scope_edges;
    DROP TABLE IF EXISTS router_facts;
    DROP TABLE IF EXISTS pass2_units;
    DROP TABLE IF EXISTS surface_probes;

    PRAGMA foreign_keys = ON;
    VACUUM;
    "#,
        )?;

        self.c().execute_batch(SCHEMA)?;
        Ok(())
    }

    pub fn vacuum(&self) -> NyxResult<()> {
        self.c().execute("VACUUM;", [])?;
        Ok(())
    }
}

#[cfg(test)]
mod index_ownership_tests {
    use super::*;

    #[test]
    fn custom_path_has_one_owner_across_simultaneous_first_opens() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("chosen-by-caller.db");
        let start = std::sync::Barrier::new(2);
        let open = |owner| {
            let mut conn = Connection::open(&path).unwrap();
            conn.busy_timeout(SQLITE_BUSY_TIMEOUT).unwrap();
            start.wait();
            open_index_for_build(&mut conn, owner).is_ok()
        };
        std::thread::scope(|scope| {
            let first = scope.spawn(|| open(CANONICAL_INDEX));
            let accepted_static = open(STATIC_INDEX);
            assert_ne!(first.join().unwrap(), accepted_static);
            let conn = Connection::open(&path).unwrap();
            let winner = if accepted_static {
                STATIC_INDEX
            } else {
                CANONICAL_INDEX
            };
            assert_eq!(index_owner(&conn).unwrap(), Some(winner));
        });
    }

    #[test]
    fn unmarked_legacy_data_stays_canonical() {
        let mut conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE saved(value); INSERT INTO saved VALUES(42)")
            .unwrap();
        assert!(open_index_for_build(&mut conn, STATIC_INDEX).is_err());
        open_index_for_build(&mut conn, CANONICAL_INDEX).unwrap();
        let id: i32 = conn
            .pragma_query_value(None, "application_id", |r| r.get(0))
            .unwrap();
        assert_eq!(id, 0);
        assert_eq!(
            conn.query_row("SELECT value FROM saved", [], |r| r.get::<_, i32>(0))
                .unwrap(),
            42
        );
    }

    #[test]
    fn foreign_index_is_rejected_before_migrations_or_pool_access() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("renamed.db");
        let other = if BUILD_INDEX == STATIC_INDEX {
            CANONICAL_INDEX
        } else {
            STATIC_INDEX
        };
        let mut conn = Connection::open(&path).unwrap();
        open_index_for_build(&mut conn, other).unwrap();
        conn.execute_batch("CREATE TABLE saved(value); INSERT INTO saved VALUES(42)")
            .unwrap();
        assert!(Indexer::init(&path).is_err());
        let pool = Pool::builder()
            .max_size(1)
            .build(SqliteConnectionManager::file(&path))
            .unwrap();
        assert!(Indexer::from_pool("project", &pool).is_err());
        assert!(Indexer::write_engine_version(&pool).is_err());
        assert_eq!(
            conn.query_row("SELECT value FROM saved", [], |r| r.get::<_, i32>(0))
                .unwrap(),
            42
        );
        assert_eq!(
            conn.query_row("SELECT count(*) FROM sqlite_schema", [], |r| r
                .get::<_, i32>(0))
                .unwrap(),
            1
        );
    }
}
