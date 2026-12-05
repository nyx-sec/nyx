use super::{IndexedSymbol, Indexer};
use crate::errors::NyxResult;
#[cfg(feature = "serve")]
use rusqlite::OptionalExtension;
use rusqlite::params;

impl Indexer {
    /// Load every function summary for this project.
    ///
    /// Reads all JSON strings from SQLite in one pass, then
    /// deserializes them in parallel with rayon for large result sets.
    pub fn load_all_summaries(&self) -> NyxResult<Vec<crate::summary::FuncSummary>> {
        let mut stmt = self
            .c()
            .prepare("SELECT summary FROM function_summaries WHERE project = ?1")?;

        let jsons: Vec<String> = stmt
            .query_map([&self.project], |row| row.get::<_, String>(0))?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read summary row: {e}");
                    None
                }
            })
            .collect();

        // Parallel JSON deserialization for large sets
        if jsons.len() > 256 {
            use rayon::prelude::*;
            let results: Vec<_> = jsons
                .par_iter()
                .filter_map(|json| {
                    serde_json::from_str::<crate::summary::FuncSummary>(json)
                        .map_err(|e| {
                            tracing::warn!("failed to deserialize summary JSON: {e}");
                            e
                        })
                        .ok()
                })
                .collect();
            Ok(results)
        } else {
            let mut out = Vec::with_capacity(jsons.len());
            for json in &jsons {
                match serde_json::from_str::<crate::summary::FuncSummary>(json) {
                    Ok(s) => out.push(s),
                    Err(e) => {
                        tracing::warn!("failed to deserialize summary JSON: {e}");
                    }
                }
            }
            Ok(out)
        }
    }

    /// Load every SSA function summary for this project.
    ///
    /// Returns rows with full metadata for `FuncKey` reconstruction:
    /// `(file_path, name, lang, arity, namespace, container, disambig, kind, variadic_min_arity, SsaFuncSummary)`.
    pub fn load_all_ssa_summaries(
        &self,
    ) -> NyxResult<
        Vec<(
            String,
            String,
            String,
            i64,
            String,
            String,
            Option<u32>,
            crate::symbol::FuncKind,
            Option<u32>,
            crate::summary::ssa_summary::SsaFuncSummary,
        )>,
    > {
        let mut stmt = self.c().prepare(
            "SELECT file_path, name, lang, arity, namespace,
                    container, disambig, kind, summary, NULLIF(variadic_min_arity, -1)
             FROM ssa_function_summaries WHERE project = ?1",
        )?;

        let rows: Vec<(
            String,
            String,
            String,
            i64,
            String,
            String,
            Option<i64>,
            String,
            String,
            Option<u32>,
        )> = stmt
            .query_map([&self.project], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, Option<u32>>(9)?,
                ))
            })?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read SSA summary row: {e}");
                    None
                }
            })
            .collect();

        if rows.len() > 256 {
            use rayon::prelude::*;
            let results: Vec<_> = rows
                .par_iter()
                .filter_map(
                    |(
                        fp,
                        name,
                        lang,
                        arity,
                        ns,
                        container,
                        disambig,
                        kind,
                        json,
                        variadic_min_arity,
                    )| {
                        serde_json::from_str::<crate::summary::ssa_summary::SsaFuncSummary>(json)
                            .map_err(|e| {
                                tracing::warn!("failed to deserialize SSA summary JSON: {e}");
                                e
                            })
                            .ok()
                            .map(|s| {
                                (
                                    fp.clone(),
                                    name.clone(),
                                    lang.clone(),
                                    *arity,
                                    ns.clone(),
                                    container.clone(),
                                    disambig.map(|d| d as u32),
                                    crate::symbol::FuncKind::from_slug(kind),
                                    *variadic_min_arity,
                                    s,
                                )
                            })
                    },
                )
                .collect();
            Ok(results)
        } else {
            let mut out = Vec::with_capacity(rows.len());
            for (fp, name, lang, arity, ns, container, disambig, kind, json, variadic_min_arity) in
                &rows
            {
                match serde_json::from_str::<crate::summary::ssa_summary::SsaFuncSummary>(json) {
                    Ok(s) => {
                        out.push((
                            fp.clone(),
                            name.clone(),
                            lang.clone(),
                            *arity,
                            ns.clone(),
                            container.clone(),
                            disambig.map(|d| d as u32),
                            crate::symbol::FuncKind::from_slug(kind),
                            *variadic_min_arity,
                            s,
                        ));
                    }
                    Err(e) => {
                        tracing::warn!("failed to deserialize SSA summary JSON: {e}");
                    }
                }
            }
            Ok(out)
        }
    }

    /// Load symbol metadata (name, arity, lang, namespace, container, kind)
    /// for a single file.
    ///
    /// Lighter than `load_all_ssa_summaries`, skips JSON deserialization of
    /// the full summary body and filters by file_path in the query.  `kind`
    /// is the [`crate::symbol::FuncKind`] slug (`"fn"`, `"method"`,
    /// `"closure"`, ...) so consumers can distinguish anonymous functions
    /// from named ones.
    pub fn load_ssa_summaries_for_file(
        &self,
        file_path: &str,
    ) -> NyxResult<Vec<(String, i64, String, String, String, String)>> {
        Ok(self
            .indexed_symbols_for_file(file_path)?
            .into_iter()
            .map(|s| (s.name, s.arity, s.lang, s.namespace, s.container, s.kind))
            .collect())
    }

    pub(crate) fn indexed_symbols_for_file(
        &self,
        file_path: &str,
    ) -> NyxResult<Vec<IndexedSymbol>> {
        let mut stmt = self.c().prepare(
            "SELECT id, name, arity, lang, namespace, container, kind, disambig
             FROM ssa_function_summaries
             WHERE project = ?1 AND file_path = ?2
             ORDER BY name, container, arity, kind, disambig, id",
        )?;
        let rows = stmt.query_map(params![self.project, file_path], |row| {
            Ok(IndexedSymbol {
                id: row.get(0)?,
                name: row.get(1)?,
                arity: row.get(2)?,
                lang: row.get(3)?,
                namespace: row.get(4)?,
                container: row.get(5)?,
                kind: row.get(6)?,
                disambig: row.get(7)?,
            })
        })?;
        Ok(rows.collect::<Result<_, _>>()?)
    }

    /// Fetch one indexed SSA payload and its matching declaration, if unique.
    /// The content hash prevents combining rows from different file revisions.
    #[cfg(feature = "serve")]
    pub(crate) fn indexed_symbol_summaries(
        &self,
        file_path: &str,
        id: i64,
    ) -> NyxResult<Option<(String, i64, Option<String>)>> {
        self.c()
            .query_row(
                "SELECT s.summary, s.arity,
                    (SELECT CASE WHEN count(*) = 1 THEN f.summary END
                     FROM function_summaries f
                     WHERE f.project = s.project AND f.file_path = s.file_path
                       AND f.name = s.name AND f.container = s.container AND f.arity = s.arity
                       AND f.variadic_min_arity = s.variadic_min_arity AND f.disambig IS s.disambig AND f.kind = s.kind AND f.lang = s.lang
                       AND f.file_hash = s.file_hash)
                 FROM ssa_function_summaries s
                 WHERE s.id = ?1 AND s.project = ?2 AND s.file_path = ?3",
                params![id, self.project, file_path],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .optional()
            .map_err(Into::into)
    }

    /// Load every `AuthCheckSummary` for this project.
    ///
    /// Returns rows with full metadata for `FuncKey` reconstruction:
    /// `(file_path, name, lang, arity, namespace, container, disambig, kind, variadic_min_arity, AuthCheckSummary)`.
    pub fn load_all_auth_summaries(
        &self,
    ) -> NyxResult<
        Vec<(
            String,
            String,
            String,
            i64,
            String,
            String,
            Option<u32>,
            crate::symbol::FuncKind,
            Option<u32>,
            crate::auth_analysis::model::AuthCheckSummary,
        )>,
    > {
        let mut stmt = self.c().prepare(
            "SELECT file_path, name, lang, arity, namespace,
                    container, disambig, kind, summary, NULLIF(variadic_min_arity, -1)
             FROM auth_check_summaries WHERE project = ?1",
        )?;

        let rows: Vec<(
            String,
            String,
            String,
            i64,
            String,
            String,
            Option<i64>,
            String,
            String,
            Option<u32>,
        )> = stmt
            .query_map([&self.project], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<i64>>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                    row.get::<_, Option<u32>>(9)?,
                ))
            })?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read auth summary row: {e}");
                    None
                }
            })
            .collect();

        let mut out = Vec::with_capacity(rows.len());
        for (fp, name, lang, arity, ns, container, disambig, kind, json, variadic_min_arity) in
            &rows
        {
            match serde_json::from_str::<crate::auth_analysis::model::AuthCheckSummary>(json) {
                Ok(s) => {
                    out.push((
                        fp.clone(),
                        name.clone(),
                        lang.clone(),
                        *arity,
                        ns.clone(),
                        container.clone(),
                        disambig.map(|d| d as u32),
                        crate::symbol::FuncKind::from_slug(kind),
                        *variadic_min_arity,
                        s,
                    ));
                }
                Err(e) => {
                    tracing::warn!("failed to deserialize auth summary JSON: {e}");
                }
            }
        }
        Ok(out)
    }
}
