use super::Indexer;
use crate::errors::{NyxError, NyxResult};

/// One `ssa_function_bodies` row as the write paths take it:
/// `(name, arity, lang, namespace, container, disambig, kind, variadic_min_arity, body)`.
pub type SsaBodyRow = (
    String,
    usize,
    String,
    String,
    String,
    Option<u32>,
    crate::symbol::FuncKind,
    Option<u32>,
    crate::summary::EncodedBody,
);

/// Write rows for a file's extracted callee bodies.  Encoding and
/// fingerprinting happen here, on the calling pass-1 worker, instead
/// of on the single index writer thread.
pub fn encode_ssa_body_rows(
    bodies: impl IntoIterator<
        Item = (
            crate::symbol::FuncKey,
            crate::taint::ssa_transfer::CalleeSsaBody,
        ),
    >,
) -> NyxResult<Vec<SsaBodyRow>> {
    bodies
        .into_iter()
        .map(|(key, body)| {
            let encoded = crate::summary::EncodedBody::encode(&body)
                .map_err(|e| NyxError::Msg(format!("SSA body serialise: {e}")))?;
            Ok((
                key.name,
                key.arity.unwrap_or(0),
                key.lang.as_str().to_string(),
                key.namespace,
                key.container,
                key.disambig,
                key.kind,
                key.variadic_min_arity,
                encoded,
            ))
        })
        .collect()
}

/// A loaded `ssa_function_bodies` row:
/// `(file_path, name, lang, arity, namespace, container, disambig, kind, variadic_min_arity, body)`.
pub type SsaBodyLoadRow<B> = (
    String,
    String,
    String,
    i64,
    String,
    String,
    Option<u32>,
    crate::symbol::FuncKind,
    Option<u32>,
    B,
);

impl Indexer {
    /// Load every SSA callee body for this project, decoded.
    ///
    /// Returns rows with full metadata for `FuncKey` reconstruction:
    /// `(file_path, name, lang, arity, namespace, container, disambig, kind, variadic_min_arity, CalleeSsaBody)`.
    /// Rows whose body does not decode are skipped with a warning.
    pub fn load_all_ssa_bodies(
        &self,
    ) -> NyxResult<Vec<SsaBodyLoadRow<crate::taint::ssa_transfer::CalleeSsaBody>>> {
        use rayon::prelude::*;
        let rows = self.load_all_encoded_ssa_bodies()?;
        Ok(rows
            .into_par_iter()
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
                    variadic_min_arity,
                    body,
                )| {
                    body.decode()
                        .map_err(|e| tracing::warn!("failed to deserialize SSA body: {e}"))
                        .ok()
                        .map(|b| {
                            (
                                fp,
                                name,
                                lang,
                                arity,
                                ns,
                                container,
                                disambig,
                                kind,
                                variadic_min_arity,
                                b,
                            )
                        })
                },
            )
            .collect())
    }

    /// Load every SSA callee body for this project without decoding
    /// it, with the fingerprints and counts stored beside it.  Same row
    /// shape as [`Self::load_all_ssa_bodies`].
    pub fn load_all_encoded_ssa_bodies(
        &self,
    ) -> NyxResult<Vec<SsaBodyLoadRow<crate::summary::EncodedBody>>> {
        let mut stmt = self.c().prepare(
            "SELECT file_path, name, lang, arity, namespace, container, disambig,
                    kind, body, param_count, block_count, body_fp, shape_fp, NULLIF(variadic_min_arity, -1)
             FROM ssa_function_bodies WHERE project = ?1",
        )?;
        let rows = stmt
            .query_map([&self.project], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, Option<i64>>(6)?.map(|d| d as u32),
                    crate::symbol::FuncKind::from_slug(&row.get::<_, String>(7)?),
                    row.get::<_, Option<u32>>(13)?,
                    crate::summary::EncodedBody {
                        bytes: row.get::<_, Vec<u8>>(8)?,
                        param_count: row.get::<_, i64>(9)? as usize,
                        block_count: row.get::<_, i64>(10)? as usize,
                        fp: row.get::<_, i64>(11)? as u64,
                        shape_fp: row.get::<_, i64>(12)? as u64,
                    },
                ))
            })?
            .filter_map(|r| match r {
                Ok(v) => Some(v),
                Err(e) => {
                    tracing::warn!("failed to read SSA body row: {e}");
                    None
                }
            })
            .collect();
        Ok(rows)
    }
}
