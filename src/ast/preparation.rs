//! Scan-local reuse of parsing and CFG construction across unindexed passes.

use super::parsed_file::ParsedFile;
use super::paths::scan_relative_path;
use super::source::ParsedSource;
use crate::cfg::{FileCfg, NodeInfo};
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

// An admission budget, not a measurement of live heap bytes. Take both the
// tree size and the number of graph nodes into account, including space for
// graph edges and the strings and vectors owned by those nodes.
const PREPARATION_BUDGET: usize = 64 * 1024 * 1024;
const MIN_PREPARATION_WEIGHT: usize = 4096;

pub(crate) struct Capture {
    remaining: AtomicUsize,
    files: Mutex<FxHashMap<PathBuf, Snapshot>>,
}

impl Capture {
    pub(crate) fn from_env() -> Option<Self> {
        // The Keycloak A/B showed a small wall-time gain with higher peak RSS.
        // Keep the memory trade-off opt-in.
        let enabled = std::env::var("NYX_REUSE_PASS2_PREPARATION").as_deref() == Ok("1");
        enabled.then(|| Self::with_budget(PREPARATION_BUDGET))
    }

    fn with_budget(budget: usize) -> Self {
        Self {
            remaining: AtomicUsize::new(budget),
            files: Mutex::new(FxHashMap::default()),
        }
    }

    pub(crate) fn finish(self) -> PreparedFiles {
        PreparedFiles {
            files: self.files.into_inner().unwrap_or_else(|e| e.into_inner()),
            hits: AtomicUsize::new(0),
        }
    }

    fn record(&self, parsed: &ParsedFile<'_>) {
        if self.remaining.load(Ordering::Relaxed) < MIN_PREPARATION_WEIGHT {
            return;
        }
        let source = &parsed.source;
        // Resolution for these languages probes the filesystem for import
        // targets. Unchanged importer bytes alone cannot validate that view.
        if matches!(source.lang_slug, "javascript" | "typescript") {
            return;
        }
        let cfg_nodes = parsed
            .file_cfg
            .bodies
            .iter()
            .map(|body| body.graph.node_count())
            .sum::<usize>();
        let rules = &parsed.lang_rules;
        let label_weight =
            rules.extra_labels.len() * std::mem::size_of::<crate::labels::RuntimeLabelRule>();
        let rules_weight = rules
            .extra_labels
            .iter()
            .flat_map(|rule| &rule.matchers)
            .chain(&rules.terminators)
            .chain(&rules.event_handlers)
            .map(|text| text.len() + std::mem::size_of::<String>())
            .sum::<usize>()
            .saturating_add(label_weight);
        let weight = source
            .bytes
            .len()
            .saturating_mul(8)
            .saturating_add(
                source
                    .tree
                    .root_node()
                    .descendant_count()
                    .saturating_mul(128),
            )
            .saturating_add(cfg_nodes.saturating_mul(std::mem::size_of::<NodeInfo>() + 256))
            .saturating_add(rules_weight)
            .max(MIN_PREPARATION_WEIGHT);
        let mut remaining = self.remaining.load(Ordering::Relaxed);
        loop {
            let Some(updated) = remaining.checked_sub(weight) else {
                return;
            };
            match self.remaining.compare_exchange_weak(
                remaining,
                updated,
                Ordering::Relaxed,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => remaining = actual,
            }
        }
        let snapshot = Snapshot {
            digest: blake3::hash(source.bytes),
            tree: source.tree.clone(),
            language: source.ts_lang.clone(),
            slug: source.lang_slug,
            cfg: Arc::clone(&parsed.file_cfg),
            rules: parsed.lang_rules.clone(),
            has_rules: parsed.has_lang_rules,
        };
        self.files
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(source.path.to_path_buf(), snapshot);
    }
}

pub(crate) struct PreparedFiles {
    files: FxHashMap<PathBuf, Snapshot>,
    hits: AtomicUsize,
}

impl PreparedFiles {
    pub(crate) fn counts(&self) -> (usize, usize) {
        (self.files.len(), self.hits.load(Ordering::Relaxed))
    }
}

struct Snapshot {
    digest: blake3::Hash,
    tree: tree_sitter::Tree,
    language: tree_sitter::Language,
    slug: &'static str,
    cfg: Arc<FileCfg>,
    rules: crate::labels::LangAnalysisRules,
    has_rules: bool,
}

#[derive(Clone, Copy)]
pub(crate) enum Preparation<'a> {
    Fresh,
    Record(&'a Capture),
    Reuse(&'a PreparedFiles),
}

impl Preparation<'_> {
    pub(crate) fn reuse(files: Option<&PreparedFiles>) -> Preparation<'_> {
        files.map_or(Preparation::Fresh, Preparation::Reuse)
    }

    pub(super) fn load<'a>(
        self,
        bytes: &'a [u8],
        path: &'a Path,
        scan_root: Option<&Path>,
    ) -> Option<ParsedFile<'a>> {
        let Self::Reuse(cache) = self else {
            return None;
        };
        let snapshot = cache.files.get(path)?;
        if snapshot.digest != blake3::hash(bytes) {
            return None;
        }
        cache.hits.fetch_add(1, Ordering::Relaxed);
        let source = ParsedSource::from_tree(
            snapshot.tree.clone(),
            snapshot.language.clone(),
            snapshot.slug,
            bytes,
            path,
            scan_relative_path(path, scan_root),
        );
        Some(ParsedFile {
            source,
            file_cfg: Arc::clone(&snapshot.cfg),
            lang_rules: snapshot.rules.clone(),
            has_lang_rules: snapshot.has_rules,
            body_const_facts_cache: std::cell::OnceCell::new(),
        })
    }

    pub(super) fn record(self, parsed: &ParsedFile<'_>) {
        if let Self::Record(capture) = self {
            capture.record(parsed);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::Config;

    #[test]
    fn pass2_reuses_unchanged_preparations_and_rejects_same_size_edits() {
        let path = Path::new("Example.java");
        let code = b"class Example { int value() { return 1; } }";
        let edited = b"class Example { int value() { return 2; } }";
        let capture = Capture::with_budget(PREPARATION_BUDGET);
        let parsed = ParsedFile::from_source(
            ParsedSource::try_new(code, path, None).unwrap().unwrap(),
            &Config::default(),
        );
        capture.record(&parsed);
        let cfg = Arc::clone(&parsed.file_cfg);
        drop(parsed);

        let prepared = capture.finish();
        let load = Preparation::Reuse(&prepared);
        let reused = load.load(code, path, None).unwrap();
        assert!(Arc::ptr_eq(&reused.file_cfg, &cfg));
        drop(reused);
        assert!(load.load(edited, path, None).is_none());
        assert_eq!(prepared.counts(), (1, 1));
    }
}
