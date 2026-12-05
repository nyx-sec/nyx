use super::Indexer;
use crate::errors::NyxResult;
use rusqlite::{OptionalExtension, Row, params};
use std::path::Path;

/// A scan record for DB persistence.
#[derive(Debug, Clone)]
pub struct ScanRecord {
    pub id: String,
    pub status: String,
    pub scan_root: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub duration_secs: Option<f64>,
    pub engine_version: Option<String>,
    pub languages: Option<String>,
    pub files_scanned: Option<i64>,
    pub files_skipped: Option<i64>,
    pub finding_count: Option<i64>,
    pub findings_json: Option<String>,
    pub timing_json: Option<String>,
    pub error: Option<String>,
}

impl ScanRecord {
    fn from_row(row: &Row<'_>) -> rusqlite::Result<Self> {
        Ok(Self {
            id: row.get(0)?,
            status: row.get(1)?,
            scan_root: row.get(2)?,
            started_at: row.get(3)?,
            finished_at: row.get(4)?,
            duration_secs: row.get(5)?,
            engine_version: row.get(6)?,
            languages: row.get(7)?,
            files_scanned: row.get(8)?,
            files_skipped: row.get(9)?,
            finding_count: row.get(10)?,
            findings_json: row.get(11)?,
            timing_json: row.get(12)?,
            error: row.get(13)?,
        })
    }
}

impl Indexer {
    /// Insert a new scan record.
    pub fn insert_scan(&self, record: &ScanRecord) -> NyxResult<()> {
        self.c().execute(
            "INSERT OR REPLACE INTO scans (id, status, scan_root, started_at, finished_at,
             duration_secs, engine_version, languages, files_scanned, files_skipped,
             finding_count, findings_json, timing_json, error)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)",
            params![
                record.id,
                record.status,
                record.scan_root,
                record.started_at,
                record.finished_at,
                record.duration_secs,
                record.engine_version,
                record.languages,
                record.files_scanned,
                record.files_skipped,
                record.finding_count,
                record.findings_json,
                record.timing_json,
                record.error,
            ],
        )?;
        Ok(())
    }

    /// Update a scan record status and completion fields.
    pub fn update_scan(
        &self,
        id: &str,
        status: &str,
        finished_at: Option<&str>,
        duration_secs: Option<f64>,
        finding_count: Option<i64>,
        findings_json: Option<&str>,
        timing_json: Option<&str>,
        error: Option<&str>,
        files_scanned: Option<i64>,
        files_skipped: Option<i64>,
        languages: Option<&str>,
    ) -> NyxResult<()> {
        self.update_scan_with_fingerprints(
            id,
            status,
            finished_at,
            duration_secs,
            finding_count,
            findings_json,
            None,
            timing_json,
            error,
            files_scanned,
            files_skipped,
            languages,
        )
    }

    pub(crate) fn update_scan_with_fingerprints(
        &self,
        id: &str,
        status: &str,
        finished_at: Option<&str>,
        duration_secs: Option<f64>,
        finding_count: Option<i64>,
        findings_json: Option<&str>,
        fingerprints: Option<&[String]>,
        timing_json: Option<&str>,
        error: Option<&str>,
        files_scanned: Option<i64>,
        files_skipped: Option<i64>,
        languages: Option<&str>,
    ) -> NyxResult<()> {
        let tx = self.c().unchecked_transaction()?;
        tx.execute(
            "UPDATE scans SET status = ?2, finished_at = ?3, duration_secs = ?4,
             finding_count = ?5, findings_json = ?6, timing_json = ?7, error = ?8,
             files_scanned = ?9, files_skipped = ?10, languages = ?11
             WHERE id = ?1",
            params![
                id,
                status,
                finished_at,
                duration_secs,
                finding_count,
                findings_json,
                timing_json,
                error,
                files_scanned,
                files_skipped,
                languages,
            ],
        )?;
        tx.execute(
            "DELETE FROM scan_finding_fingerprints WHERE scan_id = ?1",
            [id],
        )?;
        if let Some(fingerprints) = fingerprints.filter(|_| findings_json.is_some()) {
            let mut insert = tx.prepare(
                "INSERT INTO scan_finding_fingerprints(scan_id, finding_index, fingerprint)
                 VALUES (?1, ?2, ?3)",
            )?;
            if fingerprints.is_empty() {
                // Distinguish an indexed clean scan from a pre-index snapshot.
                insert.execute(params![id, -1, ""])?;
            }
            for (index, fingerprint) in fingerprints.iter().enumerate() {
                insert.execute(params![id, index as i64, fingerprint])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Get a single scan record by ID.
    pub fn get_scan(&self, id: &str) -> NyxResult<Option<ScanRecord>> {
        let result = self
            .c()
            .query_row(
                "SELECT id, status, scan_root, started_at, finished_at, duration_secs,
                 engine_version, languages, files_scanned, files_skipped, finding_count,
                 findings_json, timing_json, error
                 FROM scans WHERE id = ?1",
                params![id],
                ScanRecord::from_row,
            )
            .optional()?;
        Ok(result)
    }

    /// Triage and suppression rows in a legacy database have no project column.
    pub fn has_scans_outside_root(&self, root: &Path) -> NyxResult<bool> {
        Ok(self.c().query_row(
            "SELECT EXISTS(SELECT 1 FROM scans WHERE scan_root <> ?1)",
            params![root.to_string_lossy().as_ref()],
            |row| row.get(0),
        )?)
    }

    /// Most recent completed snapshot for this root. Multiple roots with
    /// the same directory name can share a legacy database.
    pub fn latest_scan_findings(
        &self,
        root: &Path,
        newer_than: Option<&str>,
    ) -> NyxResult<Option<(String, Option<String>, String)>> {
        Ok(self
            .c()
            .query_row(
                "SELECT id, started_at, findings_json FROM scans
             WHERE scan_root = ?1 AND status = 'completed' AND findings_json IS NOT NULL
               AND (?2 IS NULL OR started_at > ?2)
             ORDER BY started_at DESC, rowid DESC LIMIT 1",
                params![root.to_string_lossy().as_ref(), newer_than],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?)
    }

    /// List scan records, most recent first, up to `limit`.
    pub fn list_scans(&self, limit: i64) -> NyxResult<Vec<ScanRecord>> {
        self.list_scans_matching(None, None, limit, true)
    }

    pub fn list_scans_for_root(&self, root: &Path, limit: i64) -> NyxResult<Vec<ScanRecord>> {
        self.list_scans_matching(Some(root), None, limit, true)
    }

    /// Scan lists only need metadata. Leave the saved evidence in SQLite.
    pub fn list_scan_metadata_for_root(
        &self,
        root: &Path,
        limit: i64,
    ) -> NyxResult<Vec<ScanRecord>> {
        self.list_scans_matching(Some(root), None, limit, false)
    }

    pub fn list_completed_scans_for_root(
        &self,
        root: &Path,
        limit: i64,
    ) -> NyxResult<Vec<ScanRecord>> {
        self.list_scans_matching(Some(root), Some("completed"), limit, true)
    }

    fn list_scans_matching(
        &self,
        root: Option<&Path>,
        status: Option<&str>,
        limit: i64,
        include_findings: bool,
    ) -> NyxResult<Vec<ScanRecord>> {
        let mut stmt = self.c().prepare(
            "SELECT id, status, scan_root, started_at, finished_at, duration_secs,
             engine_version, languages, files_scanned, files_skipped, finding_count,
             CASE WHEN ?4 THEN findings_json END, timing_json, error
             FROM scans WHERE (?2 IS NULL OR scan_root = ?2) AND (?3 IS NULL OR status = ?3)
             ORDER BY started_at DESC, rowid DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(
                params![
                    limit,
                    root.map(|path| path.to_string_lossy().into_owned()),
                    status,
                    include_findings
                ],
                ScanRecord::from_row,
            )?
            .filter_map(Result::ok)
            .collect();
        Ok(rows)
    }

    /// Delete a scan and its associated metrics/logs (FK CASCADE).
    pub fn delete_scan(&self, id: &str) -> NyxResult<usize> {
        let rows = self
            .c()
            .execute("DELETE FROM scans WHERE id = ?1", params![id])?;
        Ok(rows)
    }

    /// Insert scan metrics for a completed scan.
    pub fn insert_scan_metrics(
        &self,
        scan_id: &str,
        metrics: &crate::server::progress::ScanMetricsSnapshot,
    ) -> NyxResult<()> {
        self.c().execute(
            "INSERT OR REPLACE INTO scan_metrics (scan_id, cfg_nodes, call_edges,
             functions_analyzed, summaries_reused, unresolved_calls,
             pass2_units_reused, pass2_units_analyzed)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                scan_id,
                metrics.cfg_nodes as i64,
                metrics.call_edges as i64,
                metrics.functions_analyzed as i64,
                metrics.summaries_reused as i64,
                metrics.unresolved_calls as i64,
                metrics.pass2_units_reused.map(|n| n as i64),
                metrics.pass2_units_analyzed.map(|n| n as i64),
            ],
        )?;
        Ok(())
    }

    /// Get scan metrics by scan ID.
    pub fn get_scan_metrics(
        &self,
        scan_id: &str,
    ) -> NyxResult<Option<crate::server::progress::ScanMetricsSnapshot>> {
        let result = self
            .c()
            .query_row(
                "SELECT cfg_nodes, call_edges, functions_analyzed,
                 summaries_reused, unresolved_calls, pass2_units_reused, pass2_units_analyzed
                 FROM scan_metrics WHERE scan_id = ?1",
                params![scan_id],
                |row| {
                    Ok(crate::server::progress::ScanMetricsSnapshot {
                        cfg_nodes: row.get::<_, i64>(0)? as u64,
                        call_edges: row.get::<_, i64>(1)? as u64,
                        functions_analyzed: row.get::<_, i64>(2)? as u64,
                        summaries_reused: row.get::<_, i64>(3)? as u64,
                        unresolved_calls: row.get::<_, i64>(4)? as u64,
                        pass2_units_reused: row.get::<_, Option<i64>>(5)?.map(|n| n as u64),
                        pass2_units_analyzed: row.get::<_, Option<i64>>(6)?.map(|n| n as u64),
                    })
                },
            )
            .optional()?;
        Ok(result)
    }

    /// Insert scan log entries.
    pub fn insert_scan_logs(
        &self,
        scan_id: &str,
        logs: &[crate::server::scan_log::ScanLogEntry],
    ) -> NyxResult<()> {
        let mut stmt = self.c().prepare(
            "INSERT INTO scan_logs (scan_id, timestamp, level, message, file_path, detail)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        )?;
        for log in logs {
            stmt.execute(params![
                scan_id,
                crate::utils::time::rfc3339(log.timestamp),
                log.level.to_string(),
                log.message,
                log.file_path,
                log.detail,
            ])?;
        }
        Ok(())
    }

    /// Get scan logs, optionally filtered by level.
    pub fn get_scan_logs(
        &self,
        scan_id: &str,
        level_filter: Option<&str>,
    ) -> NyxResult<Vec<crate::server::scan_log::ScanLogEntry>> {
        let (sql, params_vec): (&str, Vec<Box<dyn rusqlite::types::ToSql>>) =
            if let Some(level) = level_filter {
                (
                    "SELECT timestamp, level, message, file_path, detail
                     FROM scan_logs WHERE scan_id = ?1 AND level = ?2
                     ORDER BY id ASC",
                    vec![Box::new(scan_id.to_string()), Box::new(level.to_string())],
                )
            } else {
                (
                    "SELECT timestamp, level, message, file_path, detail
                     FROM scan_logs WHERE scan_id = ?1
                     ORDER BY id ASC",
                    vec![Box::new(scan_id.to_string())],
                )
            };

        let mut stmt = self.c().prepare(sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params_vec.iter().map(|p| p.as_ref()).collect();
        let rows = stmt
            .query_map(params_refs.as_slice(), |row| {
                let ts_str: String = row.get(0)?;
                let level_str: String = row.get(1)?;
                Ok((
                    ts_str,
                    level_str,
                    row.get::<_, String>(2)?,
                    row.get::<_, Option<String>>(3)?,
                    row.get::<_, Option<String>>(4)?,
                ))
            })?
            .filter_map(Result::ok)
            .filter_map(|(ts_str, level_str, message, file_path, detail)| {
                let timestamp = crate::utils::time::parse_rfc3339(&ts_str)?;
                let level = level_str.parse().ok()?;
                Some(crate::server::scan_log::ScanLogEntry {
                    timestamp,
                    level,
                    message,
                    file_path,
                    detail,
                })
            })
            .collect();
        Ok(rows)
    }
}
