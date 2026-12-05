//! Finding presence in completed scan snapshots. A scan-local position is only
//! a link target. Across scans we use the same fingerprint as Compare.
use super::Indexer;
use crate::commands::scan::Diag;
use crate::errors::NyxResult;
use crate::server::models::compute_fingerprint;
use rusqlite::{Connection, OptionalExtension, params};
use serde::Serialize;
use std::path::Path;

const HISTORY_LENGTH: i64 = 8;
// Older builds stored only full evidence blobs. Limit compatibility reads to
// eight MiB per scan; indexed snapshots of any size use the compact keys.
const LEGACY_SNAPSHOT_BYTES: i64 = 8 * 1024 * 1024;

#[derive(Serialize)]
pub(crate) struct HistoryCell {
    scan_id: String,
    started_at: Option<String>,
    status: &'static str,
    match_count: Option<i64>,
    finding_index: Option<i64>,
}

struct HistoryScan {
    id: String,
    started_at: Option<String>,
    indexed: bool,
}

impl HistoryScan {
    fn cell(self, matches: Option<(i64, Option<i64>)>) -> HistoryCell {
        let (status, match_count, finding_index) = match matches {
            None => ("unavailable", None, None),
            Some((0, _)) => ("absent", Some(0), None),
            Some((count, index)) => ("seen", Some(count), index.filter(|_| count == 1)),
        };
        HistoryCell {
            scan_id: self.id,
            started_at: self.started_at,
            status,
            match_count,
            finding_index,
        }
    }
}

impl Indexer {
    /// Keep membership, the viewed fingerprint and all links in one SQLite
    /// snapshot. A just-completed in-memory job can precede its database write.
    pub(crate) fn finding_history(
        &self,
        root: &Path,
        scan_id: &str,
        index: usize,
        live: Option<(Option<String>, &[Diag])>,
    ) -> NyxResult<Option<Vec<HistoryCell>>> {
        let Ok(sql_index) = i64::try_from(index) else {
            return Ok(None);
        };
        let tx = self.c().unchecked_transaction()?;
        let root = root.to_string_lossy();
        let header = tx
            .query_row(
                "SELECT rowid, started_at, status,
                    EXISTS(SELECT 1 FROM scan_finding_fingerprints WHERE scan_id = scans.id)
             FROM scans WHERE id = ?1 AND scan_root = ?2",
                params![scan_id, root],
                |r| {
                    Ok((
                        r.get::<_, i64>(0)?,
                        r.get(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, bool>(3)?,
                    ))
                },
            )
            .optional()?;
        let (row_id, started_at, indexed) = match header {
            Some((row, at, status, indexed)) if status == "completed" => (row, at, indexed),
            db => match &live {
                Some((at, _)) => (db.map_or(i64::MAX, |r| r.0), at.clone(), false),
                None => return Ok(None),
            },
        };
        let anchor = HistoryScan {
            id: scan_id.to_owned(),
            started_at,
            indexed,
        };
        // Split timestamp ties from earlier timestamps so both ranges seek
        // directly into the index, including when viewing a very old run.
        let mut latest = tx.prepare(
            "WITH tied AS (
                SELECT id, started_at, rowid AS seq FROM scans
                WHERE scan_root = ?1 AND status = 'completed' AND IFNULL(started_at, '') = ?2
                  AND rowid < ?3 AND id <> ?4 ORDER BY rowid DESC LIMIT ?5
             ), earlier AS (
                SELECT id, started_at, rowid AS seq FROM scans
                WHERE scan_root = ?1 AND status = 'completed' AND IFNULL(started_at, '') < ?2
                  AND id <> ?4 ORDER BY IFNULL(started_at, '') DESC, rowid DESC LIMIT ?5
             )
             SELECT id, started_at,
                    EXISTS(SELECT 1 FROM scan_finding_fingerprints WHERE scan_id = recent.id)
             FROM (SELECT * FROM tied UNION ALL SELECT * FROM earlier) AS recent
             ORDER BY IFNULL(started_at, '') DESC, seq DESC LIMIT ?5",
        )?;
        let window = params![
            root,
            anchor.started_at.as_deref().unwrap_or(""),
            row_id,
            scan_id,
            HISTORY_LENGTH - 1
        ];
        let mut prior = latest
            .query_map(window, |row| {
                Ok(HistoryScan {
                    id: row.get(0)?,
                    started_at: row.get(1)?,
                    indexed: row.get(2)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;

        // Old snapshots have no fingerprint index. Only those comparisons need
        // the viewed rule and path to filter the raw JSON candidates.
        let live_diags = live.map(|(_, diags)| diags);
        let saved_diag = if live_diags.is_none() && (!indexed || prior.iter().any(|s| !s.indexed)) {
            let (size, count, json): (Option<i64>, Option<i64>, Option<String>) = tx.query_row(
                "SELECT octet_length(findings_json), finding_count, CASE WHEN octet_length(findings_json) <= ?3
                 THEN json_extract(findings_json, ?2) END FROM scans WHERE id = ?1",
                params![scan_id, format!("$[{index}]"), LEGACY_SNAPSHOT_BYTES],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )?;
            if !indexed && size.is_some_and(|size| size > LEGACY_SNAPSHOT_BYTES) {
                if count.is_some_and(|count| sql_index >= count) {
                    return Ok(None);
                }
                // The evidence can be opened on its detail page, but this
                // bounded lookup cannot establish its identity across scans.
                return Ok(Some(Vec::new()));
            }
            json.as_deref()
                .map(serde_json::from_str::<Diag>)
                .transpose()
                .map_err(|error| error.to_string())?
        } else {
            None
        };
        let diag = live_diags
            .and_then(|diags| diags.get(index))
            .or(saved_diag.as_ref());
        let fingerprint = if let Some(diag) = diag {
            compute_fingerprint(diag)
        } else if indexed {
            let saved_key = tx
                .query_row(
                    "SELECT fingerprint FROM scan_finding_fingerprints
                 WHERE scan_id = ?1 AND finding_index = ?2",
                    params![scan_id, sql_index],
                    |row| row.get::<_, String>(0),
                )
                .optional()?;
            let Some(key) = saved_key else {
                return Ok(None);
            };
            key
        } else {
            return Ok(None);
        };

        prior.reverse();
        let mut cells = Vec::with_capacity(prior.len() + 1);
        for scan in prior.into_iter().chain([anchor]) {
            let matches = if scan.indexed {
                Some(tx.query_row(
                    "SELECT COUNT(*), MIN(finding_index) FROM scan_finding_fingerprints
                     WHERE scan_id = ?1 AND fingerprint = ?2",
                    params![scan.id, fingerprint],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )?)
            } else if let Some(diags) = live_diags.filter(|_| scan.id == scan_id) {
                let count = diags
                    .iter()
                    .filter(|d| compute_fingerprint(d) == fingerprint)
                    .count();
                Some((count as i64, Some(sql_index)))
            } else {
                legacy_matches(&tx, &scan.id, diag, &fingerprint)?
            };
            cells.push(scan.cell(matches));
        }
        // If the viewed scan itself has duplicates, a prior occurrence cannot
        // be assigned to this particular member of the fingerprint group.
        if cells.last().is_some_and(|cell| cell.match_count != Some(1)) {
            for cell in &mut cells {
                cell.finding_index = None;
            }
        }
        Ok(Some(cells))
    }
}

/// Older releases stored only the diagnostic JSON. SQLite streams just the
/// candidate diagnostics for this rule and file to Rust. An absent, corrupt or
/// incomplete snapshot cannot establish that a fingerprint was absent.
fn legacy_matches(
    conn: &Connection,
    scan_id: &str,
    needle: Option<&Diag>,
    fingerprint: &str,
) -> NyxResult<Option<(i64, Option<i64>)>> {
    let valid: bool = conn.query_row(
        "SELECT CASE WHEN octet_length(findings_json) <= ?2 THEN
           CASE WHEN json_valid(findings_json) THEN json_type(findings_json) = 'array' AND
                (finding_count IS NULL OR finding_count = json_array_length(findings_json))
           ELSE 0 END
         ELSE 0 END FROM scans WHERE id = ?1",
        params![scan_id, LEGACY_SNAPSHOT_BYTES],
        |r| r.get(0),
    )?;
    if !valid {
        return Ok(None);
    }
    let mut stmt = conn.prepare_cached(
        "SELECT d.key, d.value FROM scans, json_each(scans.findings_json) AS d
         WHERE scans.id = ?1 AND CASE WHEN d.type = 'object' THEN
            (?2 IS NULL OR json_type(d.value, '$.id') IS NOT 'text' OR json_type(d.value, '$.path') IS NOT 'text'
             OR (json_extract(d.value, '$.id') = ?2 AND json_extract(d.value, '$.path') = ?3))
         ELSE 1 END",
    )?;
    let mut rows = stmt.query(params![
        scan_id,
        needle.map(|d| &d.id),
        needle.map(|d| &d.path)
    ])?;
    let mut count = 0;
    let mut position = None;
    while let Some(row) = rows.next()? {
        let Ok(raw) = row.get_ref(1)?.as_str() else {
            return Ok(None);
        };
        let Ok(diag) = serde_json::from_str::<Diag>(raw) else {
            return Ok(None);
        };
        if compute_fingerprint(&diag) == fingerprint {
            count += 1;
            position = Some(row.get(0)?);
        }
    }
    Ok(Some((count, position)))
}
