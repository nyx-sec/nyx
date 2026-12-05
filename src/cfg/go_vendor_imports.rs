//! Go module vendoring keeps separate physical copies of the same dependency
//! in different modules. Resolve an import to its owner's selected copy.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

pub(super) fn collect(
    root: &Path,
    selected: &BTreeSet<PathBuf>,
    module_roots: &BTreeSet<PathBuf>,
    import_paths: &BTreeMap<PathBuf, String>,
) -> BTreeMap<PathBuf, BTreeMap<String, String>> {
    let mut modules = BTreeMap::<&str, usize>::new();
    for owner in module_roots {
        if let Some(name) = import_paths.get(owner) {
            *modules.entry(name).or_default() += 1;
        }
    }
    let mut by_owner = BTreeMap::<PathBuf, BTreeMap<String, String>>::new();
    for dir in selected {
        let Some(owner) = dir.ancestors().find(|p| module_roots.contains(*p)) else {
            continue;
        };
        let (Some(module), Some(qualified)) = (import_paths.get(owner), import_paths.get(dir))
        else {
            continue;
        };
        if modules.get(module.as_str()) != Some(&1) {
            continue;
        }
        let Some(import) = qualified
            .strip_prefix(module.as_str())
            .and_then(|s| s.strip_prefix("/vendor/"))
        else {
            continue;
        };
        by_owner
            .entry(owner.to_owned())
            .or_default()
            .insert(import.to_owned(), qualified.clone());
    }
    by_owner.retain(|owner, packages| {
        if owner
            .ancestors()
            .take_while(|p| p.starts_with(root))
            .any(|p| p.join("go.work").symlink_metadata().is_ok())
        {
            return false;
        }
        let manifest = owner.join("vendor/modules.txt");
        let Some(meta) = manifest.symlink_metadata().ok().filter(|m| m.is_file()) else {
            return false;
        };
        let Some(text) = crate::utils::project::read_bounded(&manifest) else {
            return false;
        };
        if text.len() as u64 != meta.len() || text.lines().any(|s| s.trim() == "## workspace") {
            return false;
        }
        let mut listed = BTreeSet::new();
        let mut provider = None;
        for line in text.lines().map(str::trim) {
            if let Some(header) = line.strip_prefix("# ") {
                let mut fields = header.split_whitespace();
                provider = fields.next().filter(|_| {
                    fields
                        .next()
                        .is_some_and(|version| version.starts_with('v') || version == "=>")
                });
            } else if let Some(module) = provider
                && (line == module
                    || line
                        .strip_prefix(module)
                        .is_some_and(|s| s.starts_with('/')))
            {
                listed.insert(line);
            }
        }
        packages.retain(|import, _| listed.contains(import.as_str()));
        !packages.is_empty()
    });
    by_owner
}
