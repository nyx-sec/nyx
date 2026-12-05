use super::{Indexer, SsaBodyRow};
use crate::errors::{NyxError, NyxResult};
use rusqlite::{Transaction, params};
use std::borrow::Cow;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

type SummaryRow<S> = (
    String,
    usize,
    String,
    String,
    String,
    Option<u32>,
    crate::symbol::FuncKind,
    Option<u32>,
    S,
);

struct FileCacheWrite<'a> {
    tx: Transaction<'a>,
    project: &'a str,
    path_str: Cow<'a, str>,
    file_hash: &'a [u8],
    now: i64,
}

impl FileCacheWrite<'_> {
    fn replace_summaries(&self, summaries: &[crate::summary::FuncSummary]) -> NyxResult<()> {
        self.tx.execute(
            "DELETE FROM function_summaries WHERE project = ?1 AND file_path = ?2",
            params![self.project, self.path_str],
        )?;

        let mut stmt = self.tx.prepare(
            "INSERT OR REPLACE INTO function_summaries
                (project, file_path, file_hash, name, arity, lang,
                 container, disambig, kind, summary, entry_kind, updated_at, variadic_min_arity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, COALESCE(?13, -1))",
        )?;

        for s in summaries {
            let json = serde_json::to_string(s)
                .map_err(|e| NyxError::Msg(format!("summary serialise: {e}")))?;
            let disambig_sql = s.disambig.map(|d| d as i64);
            let entry_kind_sql = s
                .entry_kind
                .as_ref()
                .map(|ek| serde_json::to_string(ek).unwrap_or_else(|_| String::new()))
                .filter(|s| !s.is_empty());
            stmt.execute(params![
                self.project,
                self.path_str,
                self.file_hash,
                s.name,
                s.param_count as i64,
                s.lang,
                s.container,
                disambig_sql,
                s.kind.as_str(),
                json,
                entry_kind_sql,
                self.now,
                s.variadic_min_arity
            ])?;
        }
        Ok(())
    }

    fn replace_ssa_summaries(
        &self,
        summaries: Option<&[SummaryRow<crate::summary::ssa_summary::SsaFuncSummary>]>,
    ) -> NyxResult<()> {
        self.tx.execute(
            "DELETE FROM ssa_function_summaries WHERE project = ?1 AND file_path = ?2",
            params![self.project, self.path_str],
        )?;
        if let Some(summaries) = summaries {
            let mut stmt = self.tx.prepare(
                "INSERT OR REPLACE INTO ssa_function_summaries
                    (project, file_path, file_hash, name, arity, lang, namespace,
                     container, disambig, kind, summary, entry_kind, updated_at, variadic_min_arity)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, COALESCE(?14, -1))",
            )?;

            for (
                name,
                arity,
                lang,
                namespace,
                container,
                disambig,
                kind,
                variadic_min_arity,
                summary,
            ) in summaries
            {
                let json = serde_json::to_string(summary)
                    .map_err(|e| NyxError::Msg(format!("SSA summary serialise: {e}")))?;
                let disambig_sql = disambig.map(|d| d as i64);
                let entry_kind_sql = summary
                    .entry_kind
                    .as_ref()
                    .map(|ek| serde_json::to_string(ek).unwrap_or_else(|_| String::new()))
                    .filter(|s| !s.is_empty());
                stmt.execute(params![
                    self.project,
                    self.path_str,
                    self.file_hash,
                    name,
                    *arity as i64,
                    lang,
                    namespace,
                    container,
                    disambig_sql,
                    kind.as_str(),
                    json,
                    entry_kind_sql,
                    self.now,
                    variadic_min_arity
                ])?;
            }
        }
        Ok(())
    }

    fn replace_ssa_bodies(&self, bodies: Option<&[SsaBodyRow]>) -> NyxResult<()> {
        self.tx.execute(
            "DELETE FROM ssa_function_bodies WHERE project = ?1 AND file_path = ?2",
            params![self.project, self.path_str],
        )?;
        if let Some(bodies) = bodies {
            let mut stmt = self.tx.prepare(
                "INSERT OR REPLACE INTO ssa_function_bodies
                    (project, file_path, file_hash, name, arity, lang, namespace,
                     container, disambig, kind, body, param_count, block_count,
                     body_fp, shape_fp, updated_at, variadic_min_arity)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13,
                         ?14, ?15, ?16, COALESCE(?17, -1))",
            )?;

            for (
                name,
                arity,
                lang,
                namespace,
                container,
                disambig,
                kind,
                variadic_min_arity,
                body,
            ) in bodies
            {
                stmt.execute(params![
                    self.project,
                    self.path_str,
                    self.file_hash,
                    name,
                    *arity as i64,
                    lang,
                    namespace,
                    container,
                    disambig.map(|d| d as i64),
                    kind.as_str(),
                    body.bytes,
                    body.param_count as i64,
                    body.block_count as i64,
                    body.fp as i64,
                    body.shape_fp as i64,
                    self.now,
                    variadic_min_arity
                ])?;
            }
        }
        Ok(())
    }

    fn replace_auth_summaries(
        &self,
        summaries: &[SummaryRow<crate::auth_analysis::model::AuthCheckSummary>],
    ) -> NyxResult<()> {
        self.tx.execute(
            "DELETE FROM auth_check_summaries WHERE project = ?1 AND file_path = ?2",
            params![self.project, self.path_str],
        )?;

        let mut stmt = self.tx.prepare(
            "INSERT OR REPLACE INTO auth_check_summaries
                (project, file_path, file_hash, name, arity, lang, namespace,
                 container, disambig, kind, summary, updated_at, variadic_min_arity)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, COALESCE(?13, -1))",
        )?;

        for (
            name,
            arity,
            lang,
            namespace,
            container,
            disambig,
            kind,
            variadic_min_arity,
            summary,
        ) in summaries
        {
            let json = serde_json::to_string(summary)
                .map_err(|e| NyxError::Msg(format!("auth summary serialise: {e}")))?;
            let disambig_sql = disambig.map(|d| d as i64);
            stmt.execute(params![
                self.project,
                self.path_str,
                self.file_hash,
                name,
                *arity as i64,
                lang,
                namespace,
                container,
                disambig_sql,
                kind.as_str(),
                json,
                self.now,
                variadic_min_arity
            ])?;
        }
        Ok(())
    }
}

impl Indexer {
    fn file_cache_write<'a>(
        &'a mut self,
        file_path: &'a Path,
        file_hash: &'a [u8],
    ) -> NyxResult<FileCacheWrite<'a>> {
        let tx = self.conn.transaction()?;
        let path_str = file_path.to_string_lossy();
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        Ok(FileCacheWrite {
            tx,
            project: &self.project,
            path_str,
            file_hash,
            now,
        })
    }

    /// Atomically replace all function summaries for a single file.
    ///
    /// Deletes every existing summary row for `(project, file_path)` then
    /// inserts the new set.  This keeps the table in sync when a file is
    /// re‑parsed and its functions change.
    pub fn replace_summaries_for_file(
        &mut self,
        file_path: &Path,
        file_hash: &[u8],
        summaries: &[crate::summary::FuncSummary],
    ) -> NyxResult<()> {
        let write = self.file_cache_write(file_path, file_hash)?;
        write.replace_summaries(summaries)?;
        write.tx.commit().map_err(Into::into)
    }

    /// Atomically replace all SSA function summaries for a single file.
    ///
    /// The input tuple is
    /// `(name, arity, lang, namespace, container, disambig, kind, variadic_min_arity, summary)`, matching the fields required to reconstruct a full [`crate::symbol::FuncKey`]
    /// on load.
    pub fn replace_ssa_summaries_for_file(
        &mut self,
        file_path: &Path,
        file_hash: &[u8],
        summaries: &[(
            String,
            usize,
            String,
            String,
            String,
            Option<u32>,
            crate::symbol::FuncKind,
            Option<u32>,
            crate::summary::ssa_summary::SsaFuncSummary,
        )],
    ) -> NyxResult<()> {
        let write = self.file_cache_write(file_path, file_hash)?;
        write.replace_ssa_summaries(Some(summaries))?;
        write.tx.commit().map_err(Into::into)
    }

    /// Atomically replace all SSA callee bodies for a single file.
    ///
    /// Persists cross-file callee bodies for interprocedural symex.
    /// Bodies are serialized as MessagePack (rmp-serde, named-field
    /// encoding) BLOBs, JSON proved too costly at indexing time on
    /// large SSA structures, and bincode's positional format trips
    /// over the `#[serde(skip_serializing_if = ...)]` attributes
    /// scattered through `OptimizeResult` and friends.
    /// Input tuple: `(name, arity, lang, namespace, container, disambig, kind, variadic_min_arity, body)`.
    pub fn replace_ssa_bodies_for_file(
        &mut self,
        file_path: &Path,
        file_hash: &[u8],
        bodies: &[SsaBodyRow],
    ) -> NyxResult<()> {
        let write = self.file_cache_write(file_path, file_hash)?;
        write.replace_ssa_bodies(Some(bodies))?;
        write.tx.commit().map_err(Into::into)
    }

    /// Atomically replace all `AuthCheckSummary` rows for a single file.
    ///
    /// Mirrors [`Self::replace_ssa_summaries_for_file`].  Each input tuple
    /// is `(name, arity, lang, namespace, container, disambig, kind, variadic_min_arity, summary)`,
    /// the full identity needed to reconstruct the callee's
    /// [`crate::symbol::FuncKey`] on load.
    pub fn replace_auth_summaries_for_file(
        &mut self,
        file_path: &Path,
        file_hash: &[u8],
        summaries: &[(
            String,
            usize,
            String,
            String,
            String,
            Option<u32>,
            crate::symbol::FuncKind,
            Option<u32>,
            crate::auth_analysis::model::AuthCheckSummary,
        )],
    ) -> NyxResult<()> {
        let write = self.file_cache_write(file_path, file_hash)?;
        write.replace_auth_summaries(summaries)?;
        write.tx.commit().map_err(Into::into)
    }

    /// Atomically replace all analysis artifacts for a file in one transaction.
    ///
    /// Every table clears its previous rows even when the new input for that
    /// table is empty. Otherwise removed functions and obsolete authorization
    /// facts would keep influencing cross-file analysis.
    pub fn replace_all_for_file(
        &mut self,
        file_path: &Path,
        file_hash: &[u8],
        func_summaries: &[crate::summary::FuncSummary],
        ssa_summaries: &[(
            String,
            usize,
            String,
            String,
            String,
            Option<u32>,
            crate::symbol::FuncKind,
            Option<u32>,
            crate::summary::ssa_summary::SsaFuncSummary,
        )],
        ssa_bodies: &[SsaBodyRow],
        auth_summaries: &[(
            String,
            usize,
            String,
            String,
            String,
            Option<u32>,
            crate::symbol::FuncKind,
            Option<u32>,
            crate::auth_analysis::model::AuthCheckSummary,
        )],
        cross_package_imports: Option<(
            &str,
            &std::collections::HashMap<String, crate::symbol::FuncKey>,
        )>,
        caller_scope_edges: &[crate::auth_analysis::persist::CallerScopeEdgeRow],
        router_facts: Option<(&str, &crate::auth_analysis::persist::PerFileRouterFactsRow)>,
    ) -> NyxResult<()> {
        let write = self.file_cache_write(file_path, file_hash)?;
        write.replace_summaries(func_summaries)?;
        // The batch path can skip preparing SSA inserts for empty inputs.
        write.replace_ssa_summaries((!ssa_summaries.is_empty()).then_some(ssa_summaries))?;
        write.replace_ssa_bodies((!ssa_bodies.is_empty()).then_some(ssa_bodies))?;
        write.replace_auth_summaries(auth_summaries)?;

        let FileCacheWrite {
            tx,
            project,
            path_str,
            file_hash,
            now,
        } = write;
        tx.execute(
            "DELETE FROM cross_package_imports WHERE project = ?1 AND file_path = ?2",
            params![project, path_str],
        )?;
        if let Some((namespace, map)) = cross_package_imports
            && !map.is_empty()
        {
            let blob = rmp_serde::to_vec_named(map)
                .map_err(|e| NyxError::Msg(format!("cross_package_imports serialise: {e}")))?;
            tx.execute(
                "INSERT OR REPLACE INTO cross_package_imports
                    (project, file_path, file_hash, namespace, imports, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![project, path_str, file_hash, namespace, blob, now],
            )?;
        }

        // caller_scope_edges / router_facts: unconditional per-file DELETE
        // then INSERT only when non-empty, matching the
        // cross_package_imports contract above.  The unconditional DELETE
        // is what keeps the rebuilt accumulator correct across edits: a
        // file that loses its authorized route handler must stop
        // contributing its authorized edges.
        tx.execute(
            "DELETE FROM caller_scope_edges WHERE project = ?1 AND file_path = ?2",
            params![project, path_str],
        )?;
        if !caller_scope_edges.is_empty() {
            let blob = rmp_serde::to_vec_named(caller_scope_edges)
                .map_err(|e| NyxError::Msg(format!("caller_scope_edges serialise: {e}")))?;
            tx.execute(
                "INSERT OR REPLACE INTO caller_scope_edges
                    (project, file_path, file_hash, edges, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5)",
                params![project, path_str, file_hash, blob, now],
            )?;
        }

        tx.execute(
            "DELETE FROM router_facts WHERE project = ?1 AND file_path = ?2",
            params![project, path_str],
        )?;
        if let Some((module_id, facts)) = router_facts {
            let blob = rmp_serde::to_vec_named(facts)
                .map_err(|e| NyxError::Msg(format!("router_facts serialise: {e}")))?;
            tx.execute(
                "INSERT OR REPLACE INTO router_facts
                    (project, file_path, file_hash, module_id, facts, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
                params![project, path_str, file_hash, module_id, blob, now],
            )?;
        }

        tx.commit()?;
        Ok(())
    }
}
