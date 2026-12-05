use super::Indexer;
use crate::errors::NyxResult;

impl Indexer {
    /// Load every persisted caller-scope edge for this project.
    ///
    /// Ordered by `file_path` so the replayed fold sequence is a canonical
    /// total order.  The fold itself is associative and commutative
    /// (`has_caller` OR, `all_authorized` AND, `lifted_checks` union), so
    /// order cannot change the accumulator's value; pinning it only makes
    /// the resulting `lifted_checks` *sequence* deterministic, which the
    /// non-indexed rayon reduce does not guarantee.
    pub fn load_all_caller_scope_edges(
        &self,
    ) -> NyxResult<Vec<crate::auth_analysis::persist::CallerScopeEdgeRow>> {
        let mut stmt = self.c().prepare(
            "SELECT edges FROM caller_scope_edges
             WHERE project = ?1 ORDER BY file_path",
        )?;
        let blobs: Vec<Vec<u8>> = stmt
            .query_map([&self.project], |row| row.get::<_, Vec<u8>>(0))?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read caller_scope_edges row: {e}");
                    None
                }
            })
            .collect();

        let mut out = Vec::new();
        for blob in blobs {
            match rmp_serde::from_slice::<Vec<crate::auth_analysis::persist::CallerScopeEdgeRow>>(
                &blob,
            ) {
                Ok(rows) => out.extend(rows),
                Err(e) => {
                    tracing::warn!("failed to deserialize caller_scope_edges blob: {e}");
                }
            }
        }
        Ok(out)
    }

    /// Load every persisted per-file router-fact snapshot for this
    /// project, as `(module_id, facts)`.
    pub fn load_all_router_facts(
        &self,
    ) -> NyxResult<Vec<(String, crate::auth_analysis::persist::PerFileRouterFactsRow)>> {
        let mut stmt = self.c().prepare(
            "SELECT module_id, facts FROM router_facts
             WHERE project = ?1 ORDER BY file_path",
        )?;
        let rows: Vec<(String, Vec<u8>)> = stmt
            .query_map([&self.project], |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, Vec<u8>>(1)?))
            })?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read router_facts row: {e}");
                    None
                }
            })
            .collect();

        let mut out = Vec::with_capacity(rows.len());
        for (module_id, blob) in rows {
            match rmp_serde::from_slice::<crate::auth_analysis::persist::PerFileRouterFactsRow>(
                &blob,
            ) {
                Ok(facts) => out.push((module_id, facts)),
                Err(e) => {
                    tracing::warn!("failed to deserialize router_facts blob: {e}");
                }
            }
        }
        Ok(out)
    }

    /// Load every persisted per-file Phase-09 cross-package import map
    /// for this project.
    ///
    /// Returns rows as `(file_path, namespace, imports_map)`.  Used by
    /// pass 2 of indexed scans to populate
    /// `GlobalSummaries::cross_package_imports_by_namespace`, recovering
    /// the per-file import view that
    /// [`crate::taint::ssa_transfer::CalleeSsaBody::cross_package_imports`]
    /// loses across SQLite round-trip (`#[serde(skip)]`).
    pub fn load_all_cross_package_imports(
        &self,
    ) -> NyxResult<
        Vec<(
            String,
            String,
            std::collections::HashMap<String, crate::symbol::FuncKey>,
        )>,
    > {
        let mut stmt = self.c().prepare(
            "SELECT file_path, namespace, imports
             FROM cross_package_imports WHERE project = ?1",
        )?;

        let rows: Vec<(String, String, Vec<u8>)> = stmt
            .query_map([&self.project], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, Vec<u8>>(2)?,
                ))
            })?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read cross_package_imports row: {e}");
                    None
                }
            })
            .collect();

        let mut out = Vec::with_capacity(rows.len());
        for (fp, ns, blob) in rows {
            match rmp_serde::from_slice::<std::collections::HashMap<String, crate::symbol::FuncKey>>(
                &blob,
            ) {
                Ok(map) => out.push((fp, ns, map)),
                Err(e) => {
                    tracing::warn!("failed to deserialize cross_package_imports blob: {e}");
                }
            }
        }
        Ok(out)
    }
}
