//! Crate-root extern names and Cargo dependency aliases.
#[cfg(not(feature = "dynamic"))]
#[path = "rust_borrow_modules.rs"]
mod borrow_modules;
use crate::patterns::rust::{conditional_item, has_item_macro, name_field};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(Debug, Default, serde::Serialize)]
struct Prelude {
    opaque: bool,
    aliases: BTreeMap<String, bool>,
    children: BTreeSet<PathBuf>,
}

impl Prelude {
    fn standard(&self, name: &str, declared_child: bool) -> bool {
        let builtin = matches!(name, "core" | "std");
        self.aliases
            .get(name)
            .map_or(!self.opaque && builtin, |standard| {
                *standard && (builtin || declared_child)
            })
    }
}

#[derive(Debug, Default, serde::Serialize)]
pub struct RustCrateScopes {
    roots: BTreeMap<PathBuf, BTreeMap<PathBuf, Prelude>>,
    uncertain_vector_modules: BTreeSet<PathBuf>,
    #[cfg(not(feature = "dynamic"))]
    inherited_macro_packages: BTreeSet<PathBuf>,
    #[cfg(not(feature = "dynamic"))]
    partial_borrow_root: bool,
    #[cfg(not(feature = "dynamic"))]
    relocated_borrow_files: BTreeSet<PathBuf>,
    #[cfg(not(feature = "dynamic"))]
    #[serde(skip)]
    explicit_targets: BTreeSet<PathBuf>,
    dependencies: BTreeMap<PathBuf, BTreeSet<String>>,
    map_root_scopes: BTreeMap<PathBuf, bool>,
}

pub(super) fn partial_rust_tree(root: &Path) -> bool {
    root.ancestors().skip(1).any(|dir| {
        ["Cargo.toml", "lib.rs", "main.rs", "mod.rs"]
            .iter()
            .any(|name| {
                let path = dir.join(name);
                let found = path.is_file();
                crate::summary::deps::note_is_file(&path, found);
                found
            })
    })
}

impl RustCrateScopes {
    #[cfg(not(feature = "dynamic"))]
    pub(crate) fn check_borrow_root(
        &mut self,
        root: &Path,
        files: &[PathBuf],
        redirects: &[&PathBuf],
    ) {
        self.partial_borrow_root = partial_rust_tree(root);
        if !self.partial_borrow_root {
            match borrow_modules::relocated(self, root, files, redirects) {
                Some(relocated) => self.relocated_borrow_files = relocated,
                None => self.partial_borrow_root = true,
            }
        }
    }

    #[cfg(not(feature = "dynamic"))]
    pub(crate) fn standard_storage_scope(&self, file: &Path) -> bool {
        !self.partial_borrow_root
            && !self.relocated_borrow_files.contains(file)
            && self.standard_map_scope(file)
    }

    pub(crate) fn collect_vector_modules(&mut self, root: &Path, files: &[&PathBuf]) {
        // Scanning only a package's subtree can omit its macro imports and
        // declaring modules. This also applies to loose Rust module trees.
        if partial_rust_tree(root) {
            self.uncertain_vector_modules.insert(root.to_owned());
        }
        for file in files {
            if self.uncertain_vector_modules.contains(root) {
                break;
            }
            let checked = std::fs::read(file)
                .ok()
                .and_then(|bytes| self.record_vector_modules(root, file, &bytes));
            if checked.is_none() {
                self.uncertain_vector_modules.insert(root.to_owned());
                break;
            }
        }
    }

    fn record_vector_modules(&mut self, root: &Path, file: &Path, bytes: &[u8]) -> Option<()> {
        let dir = file.parent()?;
        let tree = crate::ast::rust_include_tree(bytes, file, root)?;
        let tree = tree.root_node();
        let mut external_module = false;
        let mut opaque = tree.has_error();
        let mut redirect = false;
        let mut pending = vec![tree];
        while let Some(node) = pending.pop() {
            match node.kind() {
                "mod_item" => external_module |= node.child_by_field_name("body").is_none(),
                "macro_definition" | "macro_invocation" => opaque = true,
                "source_file" | "declaration_list" if has_item_macro(node) => {
                    // An item macro can emit a module declaration with a path
                    // attribute. Its target may lie outside this directory.
                    self.uncertain_vector_modules.insert(root.to_owned());
                    return Some(());
                }
                "attribute_item" | "inner_attribute_item" => {
                    opaque = true;
                    redirect |= node
                        .utf8_text(bytes)
                        .is_ok_and(|attr| attr.contains("path"));
                }
                _ => {}
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
        if external_module && opaque {
            self.uncertain_vector_modules
                .insert(if redirect { root } else { dir }.to_owned());
        }
        Some(())
    }

    pub(crate) fn record(
        &mut self,
        scan_root: &Path,
        file: &Path,
        bytes: &[u8],
        checked: &mut BTreeSet<PathBuf>,
        parsed: Option<&tree_sitter::Tree>,
    ) {
        let Some(dir) = file.parent() else {
            return;
        };
        for parent in dir.ancestors().take_while(|p| p.starts_with(scan_root)) {
            if !checked.insert(parent.to_owned()) {
                break;
            }
            let manifest = parent.join("Cargo.toml");
            if let Ok(meta) = manifest.symlink_metadata() {
                let table = meta.is_file().then(|| cargo_manifest(&manifest)).flatten();
                #[cfg(not(feature = "dynamic"))]
                if let Some(table) = &table {
                    self.explicit_targets
                        .extend(declared_target_paths(table).map(|path| parent.join(path)));
                    if let Some(path) = table
                        .get("package")
                        .and_then(|pkg| pkg.get("build"))
                        .and_then(toml::Value::as_str)
                    {
                        self.explicit_targets.insert(parent.join(path));
                    }
                }
                let blocked = table
                    .as_ref()
                    .map(cargo_std_dependencies)
                    .unwrap_or_else(|| ["core".to_owned(), "std".to_owned()].into());
                self.dependencies.insert(parent.to_path_buf(), blocked);
            }
        }
        let entrypoint = matches!(
            file.file_name().and_then(|n| n.to_str()),
            Some("main.rs" | "lib.rs")
        );
        #[cfg(not(feature = "dynamic"))]
        let entrypoint = entrypoint
            || self.explicit_targets.contains(file)
            || dir
                .ancestors()
                .find(|ancestor| self.dependencies.contains_key(*ancestor))
                .is_some_and(|package| {
                    (dir == package && file.file_name().is_some_and(|name| name == "build.rs"))
                        || dir.strip_prefix(package).is_ok_and(|rel| {
                            ["src/bin", "tests", "benches", "examples"]
                                .iter()
                                .any(|path| rel == Path::new(path))
                        })
                });
        let Ok(text) = std::str::from_utf8(bytes) else {
            return;
        };
        // A child module can export a macro into its parent using an inner
        // macro_use attribute. The attribute need not appear in the parent.
        #[cfg(not(feature = "dynamic"))]
        if text.contains("#!")
            && text.contains("macro_use")
            && let Some(package) = file
                .ancestors()
                .find(|p| self.dependencies.contains_key(*p))
        {
            self.inherited_macro_packages.insert(package.to_owned());
        }
        if !(entrypoint || text.contains("extern") && text.contains("mod")) {
            return;
        }
        let owned;
        let tree = if let Some(tree) = parsed {
            Some(tree)
        } else {
            owned = crate::ast::rust_include_tree(bytes, file, scan_root);
            owned.as_ref()
        };
        let Some(tree) = tree.map(|tree| tree.root_node()) else {
            self.map_root_scopes.insert(dir.to_owned(), false);
            self.roots.entry(dir.to_owned()).or_default().insert(
                file.to_owned(),
                Prelude {
                    opaque: true,
                    ..Default::default()
                },
            );
            return;
        };
        let mut prelude = Prelude {
            opaque: tree.has_error() || has_item_macro(tree),
            ..Default::default()
        };
        // In Rust 2015, a child's use declaration starts in its crate root.
        // Record possible root-level rebinding once, outside the per-file CFG.
        let mut map_shadow = text.contains("prelude_import");
        for item in tree.named_children(&mut tree.walk()) {
            map_shadow = map_shadow
                || match item.kind() {
                    "use_declaration" => {
                        crate::rust_resolve::use_may_bind_standard_crate(item, bytes)
                    }
                    "mod_item" | "struct_item" | "enum_item" | "trait_item" | "type_item"
                    | "union_item" => {
                        matches!(name_field(item, "name", bytes), Some("std" | "core"))
                    }
                    _ => false,
                };
            if item.kind() == "extern_crate_declaration"
                && let Some(name) = name_field(item, "name", bytes)
            {
                let alias = name_field(item, "alias", bytes).unwrap_or(name);
                let standard = matches!(name, "std" | "core")
                    && !self.dependency(file, name)
                    && !conditional_item(item, bytes);
                prelude
                    .aliases
                    .entry(alias.to_owned())
                    .and_modify(|s| *s &= standard)
                    .or_insert(standard);
            }
            if item.kind() == "mod_item"
                && item.child_by_field_name("body").is_none()
                && !std::iter::successors(item.prev_named_sibling(), |n| n.prev_named_sibling())
                    .find(|n| !n.is_extra())
                    .is_some_and(|n| n.kind() == "attribute_item")
                && let Some(name) = name_field(item, "name", bytes)
            {
                prelude.children.insert(dir.join(format!("{name}.rs")));
                prelude.children.insert(dir.join(name).join("mod.rs"));
            }
        }
        if entrypoint || !prelude.children.is_empty() {
            let standard = !map_shadow
                && ["std", "core"]
                    .into_iter()
                    .all(|head| prelude.standard(head, true));
            self.map_root_scopes
                .entry(dir.to_owned())
                .and_modify(|ok| *ok &= standard)
                .or_insert(standard);
        }
        if entrypoint || (!prelude.aliases.is_empty() && !prelude.children.is_empty()) {
            self.roots
                .entry(dir.to_owned())
                .or_default()
                .insert(file.to_owned(), prelude);
        }
    }

    pub(crate) fn has_bindings(&self) -> bool {
        #[cfg(not(feature = "dynamic"))]
        if self.partial_borrow_root {
            return true;
        }
        !self.uncertain_vector_modules.is_empty()
            || !self.roots.is_empty()
            || self.dependencies.values().any(|deps| !deps.is_empty())
            || self.map_root_scopes.values().any(|standard| !standard)
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(self)
    }

    #[cfg(not(feature = "dynamic"))]
    pub(super) fn standard_format_scope(&self, file: &Path) -> bool {
        !file
            .ancestors()
            .any(|p| self.inherited_macro_packages.contains(p))
            && self.standard_map_scope(file)
    }

    pub(crate) fn standard_vector_scope(&self, file: &Path) -> bool {
        !file
            .ancestors()
            .any(|p| self.uncertain_vector_modules.contains(p))
            && self.standard_crate(file, "std") != Some(false)
    }

    pub(crate) fn dependency(&self, file: &Path, name: &str) -> bool {
        file.ancestors()
            .find_map(|dir| self.dependencies.get(dir))
            .is_some_and(|deps| deps.contains(name))
    }

    pub(crate) fn standard_map_scope(&self, file: &Path) -> bool {
        !self.dependency(file, "std")
            && !self.dependency(file, "core")
            && file
                .ancestors()
                .find_map(|dir| self.map_root_scopes.get(dir))
                .copied()
                .unwrap_or(true)
    }

    pub(crate) fn standard_crate(&self, file: &Path, head: &str) -> Option<bool> {
        if self.dependency(file, head) {
            return Some(false);
        }
        let roots = file.ancestors().find_map(|dir| self.roots.get(dir))?;
        if let Some(prelude) = roots.get(file) {
            return Some(prelude.standard(head, true));
        }
        Some(
            roots
                .values()
                .all(|prelude| prelude.standard(head, prelude.children.contains(file))),
        )
    }
}

fn read_bounded(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .ok()?
        .take(limit + 1)
        .read_to_end(&mut bytes)
        .ok()?;
    (bytes.len() as u64 <= limit).then_some(bytes)
}

// A dependency's local name is the name Cargo enters in the external prelude.
pub(super) fn cargo_manifest(path: &Path) -> Option<toml::Table> {
    let bytes = read_bounded(path, 1024 * 1024)?;
    std::str::from_utf8(&bytes).ok()?.parse().ok()
}

#[cfg(not(feature = "dynamic"))]
fn declared_target_paths(table: &toml::Table) -> impl Iterator<Item = &str> {
    ["bin", "example", "test", "bench"]
        .into_iter()
        .filter_map(|kind| table.get(kind).and_then(toml::Value::as_array))
        .flatten()
        .chain(table.get("lib"))
        .filter_map(|target| target.get("path")?.as_str())
}

#[cfg(not(feature = "dynamic"))]
pub(super) fn cargo_target_entrypoint(file: &Path, package: &Path) -> bool {
    crate::summary::deps::note_opaque();
    let Some(table) = cargo_manifest(&package.join("Cargo.toml")) else {
        return false;
    };
    if declared_target_paths(&table).any(|path| package.join(path) == file) {
        return true;
    }
    let Ok(relative) = file.strip_prefix(package.join("src/bin")) else {
        return false;
    };
    let name = match relative.components().count() {
        1 => relative.file_stem(),
        2 if relative.file_name().is_some_and(|n| n == "main.rs") => {
            relative.parent().and_then(Path::file_name)
        }
        _ => return false,
    }
    .and_then(|name| name.to_str());
    let Some(pkg) = table.get("package") else {
        return false;
    };
    if let Some(bins) = table.get("bin").and_then(toml::Value::as_array)
        && let Some(target) = bins
            .iter()
            .find(|bin| bin.get("name").and_then(toml::Value::as_str) == name)
    {
        return target.get("path").is_none();
    }
    pkg.get("autobins")
        .and_then(toml::Value::as_bool)
        .unwrap_or_else(|| {
            table.get("bin").is_none()
                || pkg
                    .get("edition")
                    .and_then(toml::Value::as_str)
                    .is_some_and(|edition| edition != "2015")
        })
}

fn cargo_std_dependencies(manifest: &toml::Table) -> BTreeSet<String> {
    let targets = manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|targets| targets.values().filter_map(toml::Value::as_table));
    let mut blocked = BTreeSet::new();
    for table in std::iter::once(manifest).chain(targets) {
        for kind in [
            "dependencies",
            "dev-dependencies",
            "build-dependencies",
            "dev_dependencies",
            "build_dependencies",
        ] {
            if let Some(deps) = table.get(kind).and_then(toml::Value::as_table) {
                blocked.extend(
                    deps.keys()
                        .filter(|name| matches!(name.as_str(), "std" | "core"))
                        .cloned(),
                );
            }
        }
    }
    blocked
}
