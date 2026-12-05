use super::Indexer;
use crate::commands::scan::Diag;
use crate::errors::NyxResult;
use crate::patterns::Severity;
use rusqlite::{OptionalExtension, params};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{SystemTime, UNIX_EPOCH};

/// A single issue row, ready for insertion.
#[derive(Debug, Clone)]
pub struct IssueRow<'a> {
    pub rule_id: &'a str,
    pub severity: &'a str,
    pub line: i64,
    pub col: i64,
}

impl Indexer {
    /// Return true when the file *content* or *mtime* changed since the last scan.
    ///
    /// Short-circuits on mtime: if the stored mtime matches the
    /// filesystem mtime, the file is assumed unchanged (skip hash).
    /// Production scans use `should_scan_with_hash`, which avoids the
    /// redundant `digest_file` read; this variant exists for tests.
    #[cfg(test)]
    pub fn should_scan(&self, path: &Path) -> NyxResult<bool> {
        let meta = fs::metadata(path)?;
        let mtime = meta.modified()?.duration_since(UNIX_EPOCH)?.as_secs() as i64;

        let row: Option<(Vec<u8>, i64)> = self
            .conn
            .query_row(
                "SELECT hash, mtime FROM files WHERE project = ?1 AND path = ?2",
                params![self.project, path.to_string_lossy()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;

        Ok(match row {
            Some((stored_hash, stored_mtime)) => {
                if stored_mtime != mtime {
                    // mtime changed, must re-scan
                    true
                } else {
                    // mtime matches, compare hash only if cheap
                    // (the caller already read the file and can use
                    // should_scan_with_hash instead for full accuracy)
                    let digest = Self::digest_file(path)?;
                    stored_hash != digest
                }
            }
            None => true,
        })
    }

    /// Like `should_scan` but accepts a pre-computed hash to avoid
    /// redundant file reads.
    pub fn should_scan_with_hash(&self, path: &Path, hash: &[u8]) -> NyxResult<bool> {
        let row: Option<Vec<u8>> = self
            .conn
            .query_row(
                "SELECT hash FROM files WHERE project = ?1 AND path = ?2",
                params![self.project, path.to_string_lossy()],
                |r| r.get(0),
            )
            .optional()?;

        Ok(match row {
            Some(stored_hash) => stored_hash != hash,
            None => true,
        })
    }

    /// Insert or update the `files` row and return its id.
    pub fn upsert_file(&self, path: &Path) -> NyxResult<i64> {
        let bytes = fs::read(path)?;
        let hash = Self::digest_bytes(&bytes);
        self.upsert_file_with_hash(path, &hash)
    }

    /// Insert or update the `files` row using a pre-computed hash.
    /// Avoids redundant file reads when the caller already has the hash.
    pub fn upsert_file_with_hash(&self, path: &Path, hash: &[u8]) -> NyxResult<i64> {
        let meta = fs::metadata(path)?;
        let mtime = meta.modified()?.duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let scanned_at = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let path_str = path.to_string_lossy();

        // Use a single statement: upsert then query the id.
        self.c().execute(
            "INSERT INTO files (project, path, hash, mtime, scanned_at)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(project,path) DO UPDATE
             SET hash = excluded.hash,
                 mtime = excluded.mtime,
                 scanned_at = excluded.scanned_at",
            params![self.project, path_str, hash, mtime, scanned_at],
        )?;

        let id: i64 = self.c().query_row(
            "SELECT id FROM files WHERE project = ?1 AND path = ?2",
            params![self.project, path_str],
            |r| r.get(0),
        )?;
        Ok(id)
    }

    /// Replace all issues for `file_id` with the supplied set.
    ///
    /// Dedups rows by the same PRIMARY KEY the `issues` table enforces
    /// (`file_id, rule_id, line, col`) to defend against upstream bugs
    /// that produce same-keyed diagnostics with differing severity or
    /// cosmetic fields. The first-seen row wins; upstream
    /// `ParsedSource::finalize_diags` sorts so that high
    /// severity comes first, and this fallback preserves that ordering.
    pub fn replace_issues<'a>(
        &mut self,
        file_id: i64,
        issues: impl IntoIterator<Item = IssueRow<'a>>,
    ) -> NyxResult<()> {
        let tx = self.conn.transaction()?;
        tx.execute("DELETE FROM issues WHERE file_id = ?", params![file_id])?;

        {
            let mut stmt = tx.prepare(
                "INSERT INTO issues (file_id, rule_id, severity, line, col)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
            )?;
            let mut seen: std::collections::HashSet<(String, i64, i64)> =
                std::collections::HashSet::new();
            for iss in issues {
                if !seen.insert((iss.rule_id.to_string(), iss.line, iss.col)) {
                    continue;
                }
                stmt.execute(params![
                    file_id,
                    iss.rule_id,
                    iss.severity,
                    iss.line,
                    iss.col
                ])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Recompute a finding's [`crate::patterns::FindingCategory`] from
    /// its rule id alone.
    ///
    /// The `issues` table persists only `(rule_id, severity, line, col)`,
    /// not the category, so cached rows served by
    /// [`Self::get_issues_from_file`] must reconstruct it.  Hardcoding
    /// `Security` here resurrects quality findings (e.g.
    /// `rs.quality.unwrap`) past the `include_quality` filter and the
    /// quality-rollup, producing cold/warm non-determinism for unchanged
    /// files.  Mapping is best-effort and falls back to `Security`:
    ///
    /// * structural / state-machine ids (`state-*`, `cfg-*`) route through
    ///   [`crate::patterns::FindingCategory::for_structural_rule`]
    ///   (reliability for leaks/error-fallthrough, security otherwise);
    /// * AST-pattern ids look up their declared
    ///   [`crate::patterns::PatternCategory`] in a one-time index built
    ///   over every language's pattern registry;
    /// * everything else (taint flows, etc.) stays `Security`.
    fn category_for_rule_id(rule_id: &str) -> crate::patterns::FindingCategory {
        use crate::patterns::FindingCategory;
        use std::sync::OnceLock;

        // Structural / state-machine findings are not AST patterns and
        // carry no language slug; classify them by id directly.
        if rule_id.starts_with("state-") || rule_id.starts_with("cfg-") {
            return FindingCategory::for_structural_rule(rule_id);
        }

        // Lazily build a rule_id -> FindingCategory index across every
        // language's static pattern registry.  Distinct ids only; alias
        // slugs share the same pattern slice so duplicate inserts are a
        // no-op.
        static PATTERN_CATEGORIES: OnceLock<std::collections::HashMap<String, FindingCategory>> =
            OnceLock::new();
        let map = PATTERN_CATEGORIES.get_or_init(|| {
            let mut m = std::collections::HashMap::new();
            for lang in [
                "rust",
                "typescript",
                "javascript",
                "c",
                "cpp",
                "java",
                "go",
                "php",
                "python",
                "ruby",
            ] {
                for p in crate::patterns::load(lang) {
                    m.insert(p.id.to_string(), p.reporting_category());
                }
            }
            m
        });

        map.get(rule_id)
            .copied()
            .unwrap_or(FindingCategory::Security)
    }

    /// Gets the issues for a specific file so we don't have to rescan
    pub fn get_issues_from_file(&self, path: &Path) -> NyxResult<Vec<Diag>> {
        let file_id: i64 = self.c().query_row(
            "SELECT id FROM files WHERE project = ?1 AND path = ?2",
            params![self.project, path.to_string_lossy()],
            |r| r.get(0),
        )?;

        let mut stmt = self.c().prepare(
            "SELECT rule_id, severity, line, col
     FROM issues
     WHERE file_id = ?1",
        )?;

        let issue_iter = stmt.query_map([file_id], |row| {
            let sev_str: String = row.get(1)?;
            let severity = Severity::from_str(&sev_str).unwrap_or_else(|_| {
                tracing::warn!(
                    severity = %sev_str,
                    "unknown severity in DB row; defaulting to Medium"
                );
                Severity::Medium
            });
            let rule_id: String = row.get::<_, String>(0)?;
            let category = Self::category_for_rule_id(&rule_id);
            Ok(Diag {
                path: path.to_string_lossy().to_string(),
                id: rule_id, // rule_id
                line: row.get::<_, i64>(2)? as usize,
                col: row.get::<_, i64>(3)? as usize,
                severity,
                category,
                path_validated: false,
                guard_kind: None,
                message: None,
                labels: vec![],
                confidence: None,
                evidence: None,
                rank_score: None,
                rank_reason: None,
                exposure: None,
                suppressed: false,
                suppression: None,
                triage_state: "open".to_string(),
                triage_note: String::new(),
                rollup: None,
                finding_id: String::new(),
                alternative_finding_ids: Vec::new(),
                stable_hash: 0,
            })
        })?;

        Ok(issue_iter.filter_map(Result::ok).collect())
    }

    /// Remove a file and all derived persisted state for this project.
    ///
    /// This deletes the file row, issues, and all persisted summary rows so
    /// incremental scans can prune deleted files from the index cleanly.
    pub fn remove_file_and_related(&mut self, path: &Path) -> NyxResult<()> {
        let tx = self.conn.transaction()?;
        let path_str = path.to_string_lossy();

        let file_id: Option<i64> = tx
            .query_row(
                "SELECT id FROM files WHERE project = ?1 AND path = ?2",
                params![self.project, path_str.as_ref()],
                |r| r.get(0),
            )
            .optional()?;

        if let Some(file_id) = file_id {
            tx.execute("DELETE FROM issues WHERE file_id = ?1", params![file_id])?;
            tx.execute("DELETE FROM files WHERE id = ?1", params![file_id])?;
        }

        tx.execute(
            "DELETE FROM function_summaries WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        tx.execute(
            "DELETE FROM ssa_function_summaries WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        tx.execute(
            "DELETE FROM ssa_function_bodies WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        tx.execute(
            "DELETE FROM auth_check_summaries WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        tx.execute(
            "DELETE FROM cross_package_imports WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        // Both fact sets must go with the file.  `all_authorized` is a
        // conjunction, so a deleted file's leftover authorized-caller edge
        // would keep a callee's lift alive after its only authorized
        // caller is gone, silencing a real missing-ownership finding.
        tx.execute(
            "DELETE FROM caller_scope_edges WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        tx.execute(
            "DELETE FROM router_facts WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;
        tx.execute(
            "DELETE FROM surface_probes WHERE project = ?1 AND file_path = ?2",
            params![self.project, path_str.as_ref()],
        )?;

        tx.commit()?;
        Ok(())
    }

    /// gets files from the database
    pub fn get_files(&self, project: &str) -> NyxResult<Vec<PathBuf>> {
        let mut stmt = self.c().prepare(
            "SELECT path
     FROM files
     WHERE project = ?1",
        )?;

        let file_iter = stmt.query_map([project], |row| row.get::<_, String>(0))?;

        Ok(file_iter
            .map(|p| p.map(PathBuf::from))
            .collect::<Result<_, _>>()?)
    }

    #[cfg(test)]
    fn digest_file(path: &Path) -> NyxResult<Vec<u8>> {
        let mut hasher = blake3::Hasher::new();
        let mut file = fs::File::open(path)?;
        std::io::copy(&mut file, &mut hasher)?;
        Ok(hasher.finalize().as_bytes().to_vec())
    }

    /// Hash already-read bytes without re-reading from disk.
    pub fn digest_bytes(bytes: &[u8]) -> Vec<u8> {
        let mut hasher = blake3::Hasher::new();
        hasher.update(bytes);
        hasher.finalize().as_bytes().to_vec()
    }
}
