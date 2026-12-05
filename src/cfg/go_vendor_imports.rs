//! Go module vendoring keeps separate physical copies of the same dependency
//! in different modules. Resolve an import to its owner's selected copy.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

#[derive(Debug, serde::Serialize)]
pub(super) struct Package {
    pub(super) identity: String,
    pub(super) name: Option<String>,
}

pub(super) type Packages = BTreeMap<String, Package>;

// The go command defaults to vendor mode starting with the go 1.14 directive.
fn automatic_vendoring(owner: &Path) -> bool {
    static VERSION: LazyLock<regex::Regex> = LazyLock::new(|| {
        regex::Regex::new(r"(?m)^[ \t]*go[ \t]+([1-9][0-9]*)\.(0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*))?([a-z]+[0-9]+)?[ \t]*(?://[^\r\n]*)?\r?$").unwrap()
    });
    let Some(text) = crate::utils::project::read_bounded(&owner.join("go.mod")) else {
        return false;
    };
    let Some(version) = VERSION.captures(&text) else {
        return false;
    };
    let (Ok(major), Ok(minor)) = (version[1].parse::<u32>(), version[2].parse::<u32>()) else {
        return false;
    };
    (major, minor) > (1, 14) || ((major, minor) == (1, 14) && version.get(3).is_none())
}

// An unaliased import binds the package clause, even when the directory has a
// different name. Inspect one selected non-test source per listed package.
fn package_name(path: &Path, root: &Path) -> Option<String> {
    const LIMIT: usize = 8192;
    let mut header = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(LIMIT as u64)
        .read_to_end(&mut header)
        .ok()?;
    if header.len() == LIMIT {
        header.truncate(header.iter().rposition(|&c| c == b'\n')? + 1);
    }
    let tree = crate::ast::go_declaration_tree(&header, path, root)?;
    let name = super::pkg(tree.root_node(), &header)?;
    (!name.is_empty()).then(|| name.to_owned())
}

pub(super) fn collect(
    root: &Path,
    selected: &BTreeMap<PathBuf, Option<&Path>>,
    module_roots: &BTreeSet<PathBuf>,
    import_paths: &BTreeMap<PathBuf, String>,
) -> BTreeMap<PathBuf, Packages> {
    let mut modules = BTreeMap::<&str, usize>::new();
    for owner in module_roots {
        if let Some(name) = import_paths.get(owner) {
            *modules.entry(name).or_default() += 1;
        }
    }
    let mut by_owner = BTreeMap::<PathBuf, Packages>::new();
    for dir in selected.keys() {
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
        by_owner.entry(owner.to_owned()).or_default().insert(
            import.to_owned(),
            Package {
                identity: qualified.clone(),
                name: None,
            },
        );
    }
    by_owner.retain(|owner, packages| {
        if !automatic_vendoring(owner)
            || owner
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
        packages.retain(|import, package| {
            if !listed.contains(import.as_str()) {
                return false;
            }
            let dir = owner.join("vendor").join(import);
            package.name = selected
                .get(&dir)
                .copied()
                .flatten()
                .and_then(|path| package_name(path, root));
            true
        });
        !packages.is_empty()
    });
    by_owner
}
