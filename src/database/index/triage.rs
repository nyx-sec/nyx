use super::Indexer;
use crate::commands::scan::Diag;
use crate::errors::NyxResult;
use rusqlite::{OptionalExtension, params};
use std::path::Path;

/// A triage audit log entry.
#[derive(Debug, Clone, serde::Serialize)]
pub struct AuditEntry {
    pub id: i64,
    pub fingerprint: String,
    pub action: String,
    pub previous_state: String,
    pub new_state: String,
    pub note: String,
    pub timestamp: String,
}

/// A pattern-based suppression rule.
#[derive(Debug, Clone, serde::Serialize)]
pub struct SuppressionRule {
    pub id: i64,
    pub suppress_by: String,
    pub match_value: String,
    pub state: String,
    pub note: String,
    pub created_at: String,
}

impl Indexer {
    pub(crate) fn begin_triage_write(&self) -> NyxResult<rusqlite::Transaction<'_>> {
        Ok(rusqlite::Transaction::new_unchecked(
            self.c(),
            rusqlite::TransactionBehavior::Immediate,
        )?)
    }

    /// Get the triage state for a single finding fingerprint.
    /// Returns (state, note, updated_at) or None if no triage state exists.
    #[allow(dead_code)]
    pub fn get_triage_state(
        &self,
        fingerprint: &str,
    ) -> NyxResult<Option<(String, String, String)>> {
        let result = self
            .c()
            .query_row(
                "SELECT state, note, updated_at FROM triage_states WHERE fingerprint = ?1",
                params![fingerprint],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()?;
        Ok(result)
    }

    /// Set the triage state for a single finding. Upserts the state and
    /// appends an audit log entry. Returns the previous state (or "open").
    pub fn set_triage_state(
        &self,
        fingerprint: &str,
        state: &str,
        note: &str,
        action: &str,
    ) -> NyxResult<String> {
        let mut previous =
            self.update_triage_states([(fingerprint, "")], state, Some(note), action)?;
        Ok(previous.remove(0).1)
    }

    /// Bulk set triage state and replace each note. Returns (fingerprint, previous_state).
    pub fn set_triage_states_bulk(
        &self,
        fingerprints: &[String],
        state: &str,
        note: &str,
        action: &str,
    ) -> NyxResult<Vec<(String, String)>> {
        self.update_triage_states(
            fingerprints.iter().map(|fp| (fp.as_str(), "")),
            state,
            Some(note),
            action,
        )
    }

    /// Apply decisions and their audit entries in one transaction. When the
    /// note is omitted, preserve each stored note. A finding without a row
    /// yet inherits its note from the scan or suppression rule.
    pub(crate) fn update_triage_states<'a>(
        &self,
        findings: impl IntoIterator<Item = (&'a str, &'a str)>,
        state: &str,
        note: Option<&str>,
        action: &str,
    ) -> NyxResult<Vec<(String, String)>> {
        let tx = self.begin_triage_write()?;
        let now = crate::utils::time::now_rfc3339();
        let mut results = Vec::new();
        {
            let mut previous = tx.prepare(
                "SELECT state, note FROM triage_states WHERE fingerprint = ?1
                 UNION ALL SELECT 'open', note FROM triage_notes WHERE fingerprint = ?1 LIMIT 1",
            )?;
            let mut clear_note = tx.prepare("DELETE FROM triage_notes WHERE fingerprint = ?1")?;
            let mut upsert = tx.prepare(
                "INSERT INTO triage_states (fingerprint, state, note, updated_at)
                 VALUES (?1, ?2, ?3, ?4)
                 ON CONFLICT(fingerprint) DO UPDATE
                 SET state = excluded.state, note = excluded.note, updated_at = excluded.updated_at",
            )?;
            let mut audit = tx.prepare(
                "INSERT INTO triage_audit_log (fingerprint, action, previous_state, new_state, note, timestamp)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            )?;
            for (fp, inherited_note) in findings {
                let (prev_state, prev_note): (String, String) = previous
                    .query_row([fp], |row| Ok((row.get(0)?, row.get(1)?)))
                    .optional()?
                    .unwrap_or_else(|| ("open".into(), inherited_note.to_owned()));
                let next_note = note.unwrap_or(&prev_note);
                upsert.execute(params![fp, state, next_note, now])?;
                clear_note.execute([fp])?;
                audit.execute(params![fp, action, prev_state, state, next_note, now])?;
                results.push((fp.to_owned(), prev_state));
            }
        }
        tx.commit()?;
        Ok(results)
    }

    /// Edit a note without creating a triage decision. A saved decision and
    /// its audit entry are read and written under the same SQLite writer lock.
    pub(crate) fn set_triage_note(
        &self,
        fingerprint: &str,
        finding: &Diag,
        scan_root: &Path,
        note: &str,
        action: &str,
    ) -> NyxResult<()> {
        let tx = self.begin_triage_write()?;
        let now = crate::utils::time::now_rfc3339();
        let state: Option<String> = tx.query_row(
            "UPDATE triage_states SET note = ?2, updated_at = ?3 WHERE fingerprint = ?1 RETURNING state",
            params![fingerprint, note, now],
            |row| row.get(0),
        ).optional()?;
        let state = match state {
            Some(stored) => stored,
            None => {
                tx.execute(
                    "INSERT INTO triage_notes (fingerprint, scan_root, portable_fingerprint, note) VALUES (?1, ?2, ?3, ?4)
                     ON CONFLICT(fingerprint) DO UPDATE SET note = excluded.note",
                    params![fingerprint, scan_root.to_string_lossy(), crate::server::models::compute_portable_fingerprint(finding, scan_root), note],
                )?;
                let rules = self.get_suppression_rules()?;
                crate::server::models::triage_override(
                    fingerprint,
                    &finding.id,
                    &finding.path,
                    &Default::default(),
                    &rules,
                )
                .map_or_else(
                    || crate::server::models::triage_state_for_diag(finding),
                    |(state, _)| state,
                )
                .to_owned()
            }
        };
        tx.execute(
            "INSERT INTO triage_audit_log (fingerprint, action, previous_state, new_state, note, timestamp)
             VALUES (?1, ?2, ?3, ?3, ?4, ?5)",
            params![fingerprint, action, state, note, now],
        )?;
        tx.commit()?;
        Ok(())
    }

    /// Notes on findings whose status still comes from a scan or suppression rule.
    #[cfg(any(feature = "serve", test))]
    pub(crate) fn get_triage_notes(&self) -> NyxResult<std::collections::HashMap<String, String>> {
        let mut stmt = self
            .c()
            .prepare("SELECT fingerprint, note FROM triage_notes")?;
        Ok(stmt
            .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))?
            .collect::<Result<_, _>>()?)
    }

    /// Include standalone notes on findings absent from the latest scan.
    pub(crate) fn portable_triage_notes(
        &self,
        scan_root: &Path,
    ) -> NyxResult<std::collections::BTreeMap<String, String>> {
        let mut stmt = self
            .c()
            .prepare("SELECT portable_fingerprint, note FROM triage_notes WHERE scan_root = ?1")?;
        Ok(stmt
            .query_map([scan_root.to_string_lossy()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })?
            .collect::<Result<_, _>>()?)
    }

    /// Load all triage states as a map: fingerprint → (state, note, updated_at).
    pub fn get_all_triage_states(
        &self,
    ) -> NyxResult<std::collections::HashMap<String, (String, String, String)>> {
        let mut stmt = self
            .c()
            .prepare("SELECT fingerprint, state, note, updated_at FROM triage_states")?;
        let rows = stmt
            .query_map([], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .filter_map(Result::ok)
            .map(|(fp, state, note, updated)| (fp, (state, note, updated)))
            .collect();
        Ok(rows)
    }

    /// List triage states with optional state filter, paginated.
    /// Returns (entries, total_count).
    pub fn list_triage_states(
        &self,
        state_filter: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> NyxResult<(Vec<(String, String, String, String)>, i64)> {
        let (sql, count_sql, params_vec): (&str, &str, Vec<Box<dyn rusqlite::types::ToSql>>) =
            if let Some(state) = state_filter {
                (
                    "SELECT fingerprint, state, note, updated_at FROM triage_states
                     WHERE state = ?1 ORDER BY updated_at DESC LIMIT ?2 OFFSET ?3",
                    "SELECT COUNT(*) FROM triage_states WHERE state = ?1",
                    vec![
                        Box::new(state.to_string()),
                        Box::new(limit),
                        Box::new(offset),
                    ],
                )
            } else {
                (
                    "SELECT fingerprint, state, note, updated_at FROM triage_states
                     ORDER BY updated_at DESC LIMIT ?1 OFFSET ?2",
                    "SELECT COUNT(*) FROM triage_states",
                    vec![Box::new(limit), Box::new(offset)],
                )
            };

        let total: i64 = if let Some(state) = state_filter {
            self.c()
                .query_row(count_sql, params![state], |row| row.get(0))?
        } else {
            self.c().query_row(count_sql, [], |row| row.get(0))?
        };

        let mut stmt = self.c().prepare(sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params_vec.iter().map(|p| p.as_ref()).collect();
        let rows = stmt
            .query_map(params_refs.as_slice(), |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                ))
            })?
            .filter_map(Result::ok)
            .collect();
        Ok((rows, total))
    }

    /// Get the audit log, optionally filtered by fingerprint, paginated.
    /// Returns (entries, total_count).
    pub fn get_audit_log(
        &self,
        fingerprint_filter: Option<&str>,
        limit: i64,
        offset: i64,
    ) -> NyxResult<(Vec<AuditEntry>, i64)> {
        let (sql, count_sql, params_vec): (&str, &str, Vec<Box<dyn rusqlite::types::ToSql>>) =
            if let Some(fp) = fingerprint_filter {
                (
                    "SELECT id, fingerprint, action, previous_state, new_state, note, timestamp
                     FROM triage_audit_log WHERE fingerprint = ?1
                     ORDER BY timestamp DESC LIMIT ?2 OFFSET ?3",
                    "SELECT COUNT(*) FROM triage_audit_log WHERE fingerprint = ?1",
                    vec![Box::new(fp.to_string()), Box::new(limit), Box::new(offset)],
                )
            } else {
                (
                    "SELECT id, fingerprint, action, previous_state, new_state, note, timestamp
                     FROM triage_audit_log ORDER BY timestamp DESC LIMIT ?1 OFFSET ?2",
                    "SELECT COUNT(*) FROM triage_audit_log",
                    vec![Box::new(limit), Box::new(offset)],
                )
            };

        let total: i64 = if let Some(fp) = fingerprint_filter {
            self.c()
                .query_row(count_sql, params![fp], |row| row.get(0))?
        } else {
            self.c().query_row(count_sql, [], |row| row.get(0))?
        };

        let mut stmt = self.c().prepare(sql)?;
        let params_refs: Vec<&dyn rusqlite::types::ToSql> =
            params_vec.iter().map(|p| p.as_ref()).collect();
        let rows = stmt
            .query_map(params_refs.as_slice(), |row| {
                Ok(AuditEntry {
                    id: row.get(0)?,
                    fingerprint: row.get(1)?,
                    action: row.get(2)?,
                    previous_state: row.get(3)?,
                    new_state: row.get(4)?,
                    note: row.get(5)?,
                    timestamp: row.get(6)?,
                })
            })?
            .filter_map(Result::ok)
            .collect();
        Ok((rows, total))
    }

    /// Add a pattern-based suppression rule.
    pub fn add_suppression_rule(
        &self,
        suppress_by: &str,
        match_value: &str,
        state: &str,
        note: &str,
    ) -> NyxResult<i64> {
        self.upsert_suppression_rule(suppress_by, match_value, state, Some(note))
    }

    pub(crate) fn upsert_suppression_rule(
        &self,
        suppress_by: &str,
        match_value: &str,
        state: &str,
        note: Option<&str>,
    ) -> NyxResult<i64> {
        let now = crate::utils::time::now_rfc3339();
        self.c().execute(
            "INSERT OR REPLACE INTO triage_suppression_rules
             (suppress_by, match_value, state, note, created_at)
             VALUES (?1, ?2, ?3, COALESCE(?4, (SELECT note FROM triage_suppression_rules
                    WHERE suppress_by = ?1 AND match_value = ?2), ''), ?5)",
            params![suppress_by, match_value, state, note, now],
        )?;
        Ok(self.c().last_insert_rowid())
    }

    /// Get all suppression rules.
    pub fn get_suppression_rules(&self) -> NyxResult<Vec<SuppressionRule>> {
        let mut stmt = self.c().prepare(
            "SELECT id, suppress_by, match_value, state, note, created_at
             FROM triage_suppression_rules ORDER BY created_at DESC",
        )?;
        let rows = stmt
            .query_map([], |row| {
                Ok(SuppressionRule {
                    id: row.get(0)?,
                    suppress_by: row.get(1)?,
                    match_value: row.get(2)?,
                    state: row.get(3)?,
                    note: row.get(4)?,
                    created_at: row.get(5)?,
                })
            })?
            .filter_map(Result::ok)
            .collect();
        Ok(rows)
    }

    /// Delete a suppression rule by ID. Returns true if a row was deleted.
    pub fn delete_suppression_rule(&self, id: i64) -> NyxResult<bool> {
        let count = self.c().execute(
            "DELETE FROM triage_suppression_rules WHERE id = ?1",
            params![id],
        )?;
        Ok(count > 0)
    }

    /// Record the first time a finding fingerprint was observed. Idempotent ,
    /// the earliest call wins via INSERT OR IGNORE. Used by the overview
    /// backlog-age computation; ts should be the originating scan's
    /// `started_at` (RFC-3339).
    pub fn record_finding_first_seen(&self, fingerprint: &str, ts: &str) -> NyxResult<()> {
        self.c().execute(
            "INSERT OR IGNORE INTO finding_first_seen (fingerprint, first_seen_at) VALUES (?1, ?2)",
            params![fingerprint, ts],
        )?;
        Ok(())
    }

    /// Bulk variant. Inserts ignoring conflicts.
    pub fn record_finding_first_seen_bulk(&self, entries: &[(String, String)]) -> NyxResult<()> {
        if entries.is_empty() {
            return Ok(());
        }
        let conn = self.c();
        let tx = conn.unchecked_transaction()?;
        {
            let mut stmt = tx.prepare(
                "INSERT OR IGNORE INTO finding_first_seen (fingerprint, first_seen_at) VALUES (?1, ?2)",
            )?;
            for (fp, ts) in entries {
                stmt.execute(params![fp, ts])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Look up first-seen timestamps for a set of fingerprints. Missing
    /// entries are simply absent from the returned map.
    pub fn get_first_seen_map(
        &self,
        fingerprints: &[String],
    ) -> NyxResult<std::collections::HashMap<String, String>> {
        if fingerprints.is_empty() {
            return Ok(std::collections::HashMap::new());
        }
        // SQLite IN-clause cap is high but parameter count is bounded, chunk
        // for safety with large fingerprint sets.
        let mut out = std::collections::HashMap::with_capacity(fingerprints.len());
        let conn = self.c();
        for chunk in fingerprints.chunks(500) {
            let placeholders = (1..=chunk.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!(
                "SELECT fingerprint, first_seen_at FROM finding_first_seen WHERE fingerprint IN ({placeholders})"
            );
            let mut stmt = conn.prepare(&sql)?;
            let params: Vec<&dyn rusqlite::ToSql> =
                chunk.iter().map(|s| s as &dyn rusqlite::ToSql).collect();
            let rows = stmt.query_map(params.as_slice(), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?))
            })?;
            for r in rows.flatten() {
                out.insert(r.0, r.1);
            }
        }
        Ok(out)
    }
}
