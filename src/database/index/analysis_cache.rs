use super::Indexer;
use crate::errors::{NyxError, NyxResult};
use rusqlite::{OptionalExtension, params};
use std::time::{SystemTime, UNIX_EPOCH};

impl Indexer {
    /// Persist a [`crate::surface::SurfaceMap`] for this project.
    ///
    /// Replaces any previously-persisted map; the table holds one row
    /// per project.  The map is canonicalised before serialisation so
    /// `replace_surface_map` + `load_surface_map` round-trip is
    /// byte-identical for structurally identical maps.
    pub fn replace_surface_map(&mut self, map: &crate::surface::SurfaceMap) -> NyxResult<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let mut canon = map.clone();
        let bytes = canon
            .to_json()
            .map_err(|e| NyxError::Msg(format!("surface map serialise: {e}")))?;
        self.c().execute(
            "INSERT OR REPLACE INTO surface_map (project, map_json, updated_at)
             VALUES (?1, ?2, ?3)",
            params![self.project, bytes, now],
        )?;
        Ok(())
    }

    /// Load the persisted [`crate::surface::SurfaceMap`] for this
    /// project, or `None` when no map has been written.
    pub fn load_surface_map(&self) -> NyxResult<Option<crate::surface::SurfaceMap>> {
        let Some(bytes) = self.load_surface_map_bytes()? else {
            return Ok(None);
        };
        let map = crate::surface::SurfaceMap::from_json(&bytes)
            .map_err(|e| NyxError::Msg(format!("surface map deserialise: {e}")))?;
        Ok(Some(map))
    }

    /// Return the raw JSON bytes stored for the surface map without
    /// deserialising.  Used by the round-trip parity tests so they
    /// can compare on-disk bytes across rescans.
    pub fn load_surface_map_bytes(&self) -> NyxResult<Option<Vec<u8>>> {
        let row: Option<Vec<u8>> = self
            .c()
            .query_row(
                "SELECT map_json FROM surface_map WHERE project = ?1",
                params![self.project],
                |r| r.get::<_, Vec<u8>>(0),
            )
            .optional()?;
        Ok(row)
    }

    /// Every cached pass-2 unit of this project as `(unit_key, payload)`.
    pub fn load_pass2_units(&self) -> NyxResult<Vec<(String, Vec<u8>)>> {
        let mut stmt = self
            .c()
            .prepare("SELECT unit_key, payload FROM pass2_units WHERE project = ?1")?;
        let rows = stmt.query_map(params![self.project], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        Ok(rows.collect::<Result<Vec<_>, _>>()?)
    }

    /// Write `upserts` and delete every cached unit whose key is not in
    /// `keep`, in one transaction.
    pub fn write_pass2_units(
        &mut self,
        upserts: &[(String, Vec<u8>)],
        keep: &std::collections::HashSet<String>,
    ) -> NyxResult<()> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs() as i64;
        let tx = self.conn.transaction()?;
        {
            let mut put = tx.prepare(
                "INSERT OR REPLACE INTO pass2_units (project, unit_key, payload, updated_at)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (key, payload) in upserts {
                put.execute(params![self.project, key, payload, now])?;
            }
            let stale: Vec<String> = {
                let mut stmt = tx.prepare("SELECT unit_key FROM pass2_units WHERE project = ?1")?;
                let keys = stmt
                    .query_map(params![self.project], |r| r.get::<_, String>(0))?
                    .collect::<Result<Vec<_>, _>>()?;
                keys.into_iter().filter(|k| !keep.contains(k)).collect()
            };
            let mut del =
                tx.prepare("DELETE FROM pass2_units WHERE project = ?1 AND unit_key = ?2")?;
            for key in &stale {
                del.execute(params![self.project, key])?;
            }
        }
        tx.commit()?;
        Ok(())
    }

    /// Drop every cached pass-2 unit of this project.
    pub fn clear_pass2_units(&self) -> NyxResult<()> {
        self.c().execute(
            "DELETE FROM pass2_units WHERE project = ?1",
            params![self.project],
        )?;
        Ok(())
    }

    /// Cached surface probe results as `path -> (content hash, payload)`.
    pub fn load_surface_probes(
        &self,
    ) -> NyxResult<std::collections::HashMap<String, (Vec<u8>, Vec<u8>)>> {
        let mut stmt = self.c().prepare(
            "SELECT file_path, file_hash, payload FROM surface_probes WHERE project = ?1",
        )?;
        let rows = stmt.query_map(params![self.project], |r| {
            Ok((
                r.get::<_, String>(0)?,
                (r.get::<_, Vec<u8>>(1)?, r.get::<_, Vec<u8>>(2)?),
            ))
        })?;
        Ok(rows.collect::<Result<std::collections::HashMap<_, _>, _>>()?)
    }

    /// Store surface probe results, one transaction for the batch.
    pub fn write_surface_probes(&mut self, rows: &[(String, Vec<u8>, Vec<u8>)]) -> NyxResult<()> {
        if rows.is_empty() {
            return Ok(());
        }
        let tx = self.conn.transaction()?;
        {
            let mut put = tx.prepare(
                "INSERT OR REPLACE INTO surface_probes (project, file_path, file_hash, payload)
                 VALUES (?1, ?2, ?3, ?4)",
            )?;
            for (path, hash, payload) in rows {
                put.execute(params![self.project, path, hash, payload])?;
            }
        }
        tx.commit()?;
        Ok(())
    }
}
