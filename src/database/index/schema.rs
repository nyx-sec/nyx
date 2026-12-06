/// DB schema (foreign‑keys enabled).
pub(super) const SCHEMA: &str = r#"
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS files (id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            path TEXT NOT NULL,
            hash BLOB NOT NULL,
            mtime INTEGER NOT NULL,
            scanned_at INTEGER NOT NULL,
            UNIQUE(project, path)
        );

        CREATE TABLE IF NOT EXISTS issues (file_id INTEGER NOT NULL
                              REFERENCES files(id)
                              ON DELETE CASCADE,
            rule_id TEXT NOT NULL,
            severity TEXT NOT NULL,
            line INTEGER NOT NULL,
            col INTEGER NOT NULL,
            PRIMARY KEY (file_id, rule_id, line, col));

        CREATE TABLE IF NOT EXISTS function_summaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            name TEXT NOT NULL,
            arity INTEGER NOT NULL DEFAULT -1,
            variadic_min_arity INTEGER NOT NULL DEFAULT -1,
            lang TEXT NOT NULL,
            container TEXT NOT NULL DEFAULT '',
            disambig INTEGER,
            kind TEXT NOT NULL DEFAULT 'fn',
            summary TEXT NOT NULL,
            entry_kind TEXT,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path, name, container, arity, variadic_min_arity, disambig, kind)
        );

        CREATE TABLE IF NOT EXISTS ssa_function_summaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            name TEXT NOT NULL,
            arity INTEGER NOT NULL DEFAULT -1,
            variadic_min_arity INTEGER NOT NULL DEFAULT -1,
            lang TEXT NOT NULL,
            namespace TEXT NOT NULL DEFAULT '',
            container TEXT NOT NULL DEFAULT '',
            disambig INTEGER,
            kind TEXT NOT NULL DEFAULT 'fn',
            summary TEXT NOT NULL,
            entry_kind TEXT,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path, name, container, arity, variadic_min_arity, disambig, kind)
        );

        CREATE TABLE IF NOT EXISTS auth_check_summaries (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            name TEXT NOT NULL,
            arity INTEGER NOT NULL DEFAULT -1,
            variadic_min_arity INTEGER NOT NULL DEFAULT -1,
            lang TEXT NOT NULL,
            namespace TEXT NOT NULL DEFAULT '',
            container TEXT NOT NULL DEFAULT '',
            disambig INTEGER,
            kind TEXT NOT NULL DEFAULT 'fn',
            summary TEXT NOT NULL,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path, name, container, arity, variadic_min_arity, disambig, kind)
        );

        CREATE TABLE IF NOT EXISTS ssa_function_bodies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            name TEXT NOT NULL,
            arity INTEGER NOT NULL DEFAULT -1,
            variadic_min_arity INTEGER NOT NULL DEFAULT -1,
            lang TEXT NOT NULL,
            namespace TEXT NOT NULL DEFAULT '',
            container TEXT NOT NULL DEFAULT '',
            disambig INTEGER,
            kind TEXT NOT NULL DEFAULT 'fn',
            body BLOB NOT NULL,
            param_count INTEGER NOT NULL DEFAULT 0,
            block_count INTEGER NOT NULL DEFAULT 0,
            body_fp INTEGER NOT NULL DEFAULT 0,
            shape_fp INTEGER NOT NULL DEFAULT 0,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path, name, container, arity, variadic_min_arity, disambig, kind)
        );

        CREATE TABLE IF NOT EXISTS cross_package_imports (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            namespace TEXT NOT NULL,
            imports BLOB NOT NULL,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path)
        );

        -- Cross-file authorization fact sets, one blob row per source file.
        --
        -- Raw per-file EDGES, never a folded accumulator.  `all_authorized` is
        -- a conjunction and AND is not invertible, so a stored accumulator
        -- could never be corrected when one contributing file is edited or
        -- deleted.  Storing edges and rebuilding the fold on every scan makes
        -- the accumulator a pure function of the surviving rows, exactly as
        -- the non-indexed pass-1 fold rebuilds it from the files it analysed.
        CREATE TABLE IF NOT EXISTS caller_scope_edges (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            edges BLOB NOT NULL,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path)
        );

        -- `module_id` is stored rather than derived from `file_path` so a
        -- future change to `router_facts::module_id_for_storage` cannot
        -- silently reinterpret rows written by an older build.
        CREATE TABLE IF NOT EXISTS router_facts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            module_id TEXT NOT NULL,
            facts BLOB NOT NULL,
            updated_at INTEGER NOT NULL,
            UNIQUE(project, file_path)
        );

        CREATE TABLE IF NOT EXISTS scans (
            id TEXT PRIMARY KEY,
            status TEXT NOT NULL,
            scan_root TEXT NOT NULL,
            started_at TEXT,
            finished_at TEXT,
            duration_secs REAL,
            engine_version TEXT,
            languages TEXT,
            files_scanned INTEGER,
            files_skipped INTEGER,
            finding_count INTEGER,
            findings_json TEXT,
            timing_json TEXT,
            error TEXT
        );

        CREATE INDEX IF NOT EXISTS idx_scans_history
            ON scans(scan_root, status, IFNULL(started_at, ''));
        CREATE TABLE IF NOT EXISTS scan_finding_fingerprints (
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            finding_index INTEGER NOT NULL,
            fingerprint TEXT NOT NULL,
            PRIMARY KEY (scan_id, finding_index)
        ) WITHOUT ROWID;
        CREATE INDEX IF NOT EXISTS idx_scan_finding_matches
            ON scan_finding_fingerprints(scan_id, fingerprint);

        CREATE TABLE IF NOT EXISTS scan_metrics (
            scan_id TEXT PRIMARY KEY REFERENCES scans(id) ON DELETE CASCADE,
            cfg_nodes INTEGER,
            call_edges INTEGER,
            functions_analyzed INTEGER,
            summaries_reused INTEGER,
            unresolved_calls INTEGER,
            pass2_units_reused INTEGER,
            pass2_units_analyzed INTEGER
        );

        CREATE TABLE IF NOT EXISTS scan_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
            timestamp TEXT NOT NULL,
            level TEXT NOT NULL,
            message TEXT NOT NULL,
            file_path TEXT,
            detail TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_scan_logs_scan ON scan_logs(scan_id);

        CREATE TABLE IF NOT EXISTS triage_states (
            fingerprint TEXT PRIMARY KEY,
            state TEXT NOT NULL DEFAULT 'open',
            note TEXT NOT NULL DEFAULT '',
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS triage_notes (
            fingerprint TEXT PRIMARY KEY,
            scan_root TEXT NOT NULL,
            portable_fingerprint TEXT NOT NULL,
            note TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS triage_audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            fingerprint TEXT NOT NULL,
            action TEXT NOT NULL,
            previous_state TEXT NOT NULL,
            new_state TEXT NOT NULL,
            note TEXT NOT NULL DEFAULT '',
            timestamp TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_triage_audit_fp ON triage_audit_log(fingerprint);
        CREATE INDEX IF NOT EXISTS idx_triage_audit_ts ON triage_audit_log(timestamp);

        CREATE TABLE IF NOT EXISTS nyx_metadata (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS triage_suppression_rules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            suppress_by TEXT NOT NULL,
            match_value TEXT NOT NULL,
            state TEXT NOT NULL DEFAULT 'suppressed',
            note TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE(suppress_by, match_value)
        );

        -- First time we observed each finding fingerprint. Lazy-populated by the
        -- overview endpoint when computing backlog age — INSERT OR IGNORE means
        -- only the earliest scan that mentioned a fingerprint sticks.
        CREATE TABLE IF NOT EXISTS finding_first_seen (
            fingerprint TEXT PRIMARY KEY,
            first_seen_at TEXT NOT NULL
        );

        -- Dynamic verdict cache (§12 Q5).
        -- Keyed on (spec_hash, entry_content_hash, transitive_import_digest).
        -- Invalidation: any of entry content, import digest, toolchain_id,
        -- corpus_version, or spec_format_version change → DELETE row → re-run.
        CREATE TABLE IF NOT EXISTS dynamic_verdict_cache (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            spec_hash TEXT NOT NULL,
            entry_content_hash TEXT NOT NULL,
            transitive_import_digest TEXT NOT NULL,
            toolchain_id TEXT NOT NULL,
            corpus_version INTEGER NOT NULL,
            spec_format_version INTEGER NOT NULL,
            verdict_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE(spec_hash, entry_content_hash, transitive_import_digest,
                   toolchain_id, corpus_version, spec_format_version)
        );

        CREATE INDEX IF NOT EXISTS idx_dynamic_verdict_cache_spec_hash
            ON dynamic_verdict_cache(spec_hash);

        -- Phase 21: persisted attack-surface map.  One row per project.
        -- Stored as canonical JSON so the round-trip is byte-identical
        -- across rescans (see `SurfaceMap::to_json`).
        CREATE TABLE IF NOT EXISTS surface_map (
            project TEXT PRIMARY KEY,
            map_json BLOB NOT NULL,
            updated_at INTEGER NOT NULL
        );

        -- Incremental pass 2: one row per analysis unit (a file, or a
        -- recursive batch of files).  `payload` is opaque to this layer; see
        -- `commands::incremental`.
        CREATE TABLE IF NOT EXISTS pass2_units (
            project TEXT NOT NULL,
            unit_key TEXT NOT NULL,
            payload BLOB NOT NULL,
            updated_at INTEGER NOT NULL,
            PRIMARY KEY (project, unit_key)
        );

        -- Per-file attack-surface probe results, reused while the file's
        -- content hash is unchanged.
        CREATE TABLE IF NOT EXISTS surface_probes (
            project TEXT NOT NULL,
            file_path TEXT NOT NULL,
            file_hash BLOB NOT NULL,
            payload BLOB NOT NULL,
            PRIMARY KEY (project, file_path)
        );

        -- Indexes on (project, file_path) for the per-file replace_* paths.
        -- Without these, every DELETE WHERE project=? AND file_path=? does a
        -- full table scan, which dominates indexing time as the cache grows.
        CREATE INDEX IF NOT EXISTS idx_function_summaries_project_file
            ON function_summaries(project, file_path);
        CREATE INDEX IF NOT EXISTS idx_ssa_function_summaries_project_file
            ON ssa_function_summaries(project, file_path);
        CREATE INDEX IF NOT EXISTS idx_ssa_function_bodies_project_file
            ON ssa_function_bodies(project, file_path);
        CREATE INDEX IF NOT EXISTS idx_auth_check_summaries_project_file
            ON auth_check_summaries(project, file_path);
        CREATE INDEX IF NOT EXISTS idx_cross_package_imports_project_file
            ON cross_package_imports(project, file_path);
    "#;

/// On-disk schema version for cached analysis data.
///
/// Bumped independently of `ENGINE_VERSION` whenever the serialized
/// layout or identity of a cached artefact changes in an incompatible
/// way, e.g. a `FuncKey` field semantic change that would cause old
/// summaries to misbehave when rehydrated.
///
/// History:
/// * `"1"`, initial.
/// * `"2"`, 0.5.0: `FuncKey.disambig` changed from the function-node
///   byte offset to a depth-first structural index.  Pre-0.5.0 caches
///   store byte-offset disambigs and would fail to match bodies built
///   by the new engine, so they are silently rebuilt on open.
/// * `"3"`, `ssa_function_bodies.body` changed from JSON TEXT to
///   bincode BLOB.  Old JSON payloads cannot be deserialised by the
///   new engine, so they are silently rebuilt on open.
/// * `"4"`, `Cap` widened from u16 to u32 to accommodate cap bits
///   ≥ 14 (LDAP_INJECTION, XPATH_INJECTION, HEADER_INJECTION,
///   OPEN_REDIRECT, SSTI, XXE, PROTOTYPE_POLLUTION).  The `Cap`
///   deserialiser accepts both u16- and u32-width JSON values, so
///   pre-bump caches load without crashing, but the cached
///   `source_caps` / `sanitizer_caps` / `sink_caps` blobs were
///   produced before any of these caps could appear and would
///   underreport rules that emit them.  Bumping forces a rescan so
///   newly-emitted gates and sinks land in the cache with the wider
///   footprint.
///
/// * `5`, added the `caller_scope_edges` and `router_facts` tables so
///   the cross-file authorization fact sets survive into the indexed
///   scan path.  The bump is what makes the new tables actually fill:
///   creating them is not enough, because on an existing DB every file
///   hash still matches, indexed pass 1 skips extraction wholesale, and
///   the tables would stay empty forever.  Only the schema-version wipe
///   clears `files` and forces the one full re-extract that populates
///   them.
/// * `6`, `ConditionExpr::BoolTest` gained a `negated` field so `if !x`
///   keeps its negation.  Cached `ssa_function_bodies` are bincode, which
///   cannot fill a missing field, so pre-bump bodies are rebuilt.
/// * `7`, `ssa_function_bodies` stores each body's parameter count,
///   block count and fingerprints beside the encoding, so an indexed
///   scan can hold bodies undecoded.  Pre-bump rows have no
///   fingerprints and are rebuilt, and cached pass-2 units are dropped
///   with them.
/// * `8` (static-only builds), `FuncSummary` gained `input_call_leaves` (calls made with a
///   value by functions that read attacker input or by top-level code)
///   and `reads_input`.  Like `5`, the fields only fill on a full
///   re-extract: unchanged files skip pass 1, so
///   without the bump their summaries would keep them empty.
/// * `9` (`8` in builds with the `dynamic` feature), `FuncSummary` gained
///   `param_lifetimes`, the per-parameter release and read effects of C and
///   C++ functions.  Rows written before it lack the field, which reads as
///   "not summarised", so the bump makes unchanged files fill it.
/// * `10` (`9` in dynamic builds), C and C++ parameter summaries identify
///   exact aggregate elements and definite heap releases.
/// * `12` (`11` in dynamic builds), store the required and total fixed slots
///   of C-style variadic functions.
/// * `13` (static-only builds), re-extract Python predicate signatures from unchanged files.
/// * `14` (static-only builds), record credential getter and response roles on Rust methods.
/// * `15` (static-only builds), refresh roles on conditionally defined Rust methods.
/// * `16` (static-only builds), include successful responses without an HTTP body.
/// * `17` (static-only builds), re-extract TypeScript constructor field and provider metadata.
/// * `18` (static-only builds), retain physical package sink paths and refresh property-key summaries.
/// * `19` (static-only builds), rebuild property-write summaries for inherited receivers.
/// * `20` (static-only builds), refresh query provenance in property-write summaries.
/// * `23` (static-only builds), distinguish credential cookie lookups from keyed header lookups.
pub const SCHEMA_VERSION: &str = if cfg!(feature = "dynamic") {
    "11"
} else {
    "23"
};
