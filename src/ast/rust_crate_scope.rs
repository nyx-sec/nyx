//! Crate-root extern names and textually included Rust sources.
use super::source::ParsedSource;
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
    fragments: BTreeSet<PathBuf>,
    unknown_includes: BTreeSet<PathBuf>,
    dependencies: BTreeMap<PathBuf, BTreeSet<String>>,
}

impl RustCrateScopes {
    pub(crate) fn collect(scan_root: &Path, files: &[PathBuf]) -> Option<Self> {
        let mut scopes = Self::default();
        let mut directories = BTreeSet::new();
        let mut candidate = false;
        for file in files
            .iter()
            .filter(|p| p.extension().is_some_and(|s| s == "rs"))
        {
            let Some(dir) = file.parent() else { continue };
            for parent in dir.ancestors().take_while(|p| p.starts_with(scan_root)) {
                if !directories.insert(parent) {
                    break;
                }
                let manifest = parent.join("Cargo.toml");
                if let Ok(meta) = manifest.symlink_metadata() {
                    let blocked = if meta.is_file() {
                        cargo_std_dependencies(&manifest)
                    } else {
                        None
                    }
                    .unwrap_or_else(|| ["core".to_owned(), "std".to_owned()].into());
                    scopes.dependencies.insert(parent.to_path_buf(), blocked);
                }
            }
            let entrypoint = matches!(
                file.file_name().and_then(|n| n.to_str()),
                Some("main.rs" | "lib.rs")
            );
            let Some(bytes) = read_bounded(file, 16 * 1024 * 1024) else {
                scopes.unknown_includes.insert(dir.to_owned());
                continue;
            };
            let Ok(text) = std::str::from_utf8(&bytes) else {
                continue;
            };
            candidate |= text.contains("assume_init");
            let has_includes = text.contains("include");
            let potential_root = entrypoint || (text.contains("extern") && text.contains("mod"));
            if !potential_root && !has_includes {
                continue;
            }
            let Ok(Some(source)) = ParsedSource::try_new(&bytes, file, None) else {
                scopes.unknown_includes.insert(dir.to_owned());
                continue;
            };
            let tree = source.tree.root_node();
            if potential_root {
                let mut prelude = Prelude {
                    opaque: tree.has_error() || has_item_macro(tree),
                    ..Default::default()
                };
                for item in tree.named_children(&mut tree.walk()) {
                    if item.kind() == "extern_crate_declaration"
                        && let Some(name) = name_field(item, "name", &bytes)
                    {
                        let alias = name_field(item, "alias", &bytes).unwrap_or(name);
                        let standard = matches!(name, "std" | "core")
                            && !scopes.dependency(file, name)
                            && !conditional_item(item, &bytes);
                        prelude
                            .aliases
                            .entry(alias.to_owned())
                            .and_modify(|s| *s &= standard)
                            .or_insert(standard);
                    }
                    if item.kind() == "mod_item"
                        && item.child_by_field_name("body").is_none()
                        && !std::iter::successors(item.prev_named_sibling(), |n| {
                            n.prev_named_sibling()
                        })
                        .find(|n| !n.is_extra())
                        .is_some_and(|n| n.kind() == "attribute_item")
                        && let Some(name) = name_field(item, "name", &bytes)
                    {
                        prelude.children.insert(dir.join(format!("{name}.rs")));
                        prelude.children.insert(dir.join(name).join("mod.rs"));
                    }
                }
                if entrypoint || (!prelude.aliases.is_empty() && !prelude.children.is_empty()) {
                    scopes
                        .roots
                        .entry(dir.to_owned())
                        .or_default()
                        .insert(file.clone(), prelude);
                }
            }
            if has_includes {
                let mut nodes = vec![tree];
                while let Some(node) = nodes.pop() {
                    if node.kind() == "macro_invocation"
                        && name_field(node, "macro", &bytes)
                            .and_then(|name| name.rsplit("::").next())
                            .is_some_and(|name| name.trim_start_matches("r#") == "include")
                    {
                        let argument = node
                            .named_children(&mut node.walk())
                            .find(|n| n.kind() == "token_tree")
                            .and_then(|tokens| {
                                tokens
                                    .named_children(&mut tokens.walk())
                                    .find(|n| !n.is_extra())
                            })
                            .filter(|n| matches!(n.kind(), "string_literal" | "raw_string_literal"))
                            .and_then(|n| {
                                let text = n.utf8_text(&bytes).ok()?;
                                if n.kind() == "raw_string_literal" {
                                    return text
                                        .strip_prefix('r')?
                                        .trim_matches('#')
                                        .strip_prefix('"')?
                                        .strip_suffix('"');
                                }
                                text.strip_prefix('"')?
                                    .strip_suffix('"')
                                    .filter(|s| !s.contains('\\'))
                            });
                        if let Some(path) = argument.and_then(|s| dir.join(s).canonicalize().ok()) {
                            scopes.fragments.insert(path);
                        } else {
                            scopes.unknown_includes.insert(dir.to_owned());
                        }
                    } else {
                        nodes.extend(node.named_children(&mut node.walk()));
                    }
                }
            }
        }
        (candidate
            && (!scopes.roots.is_empty()
                || scopes.dependencies.values().any(|names| !names.is_empty())
                || !scopes.fragments.is_empty()
                || !scopes.unknown_includes.is_empty()))
        .then_some(scopes)
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(self)
    }

    pub(crate) fn is_fragment(&self, file: &Path) -> bool {
        file.ancestors()
            .any(|dir| self.unknown_includes.contains(dir))
            || (!self.fragments.is_empty()
                && file
                    .canonicalize()
                    .is_ok_and(|p| self.fragments.contains(&p)))
    }

    pub(crate) fn dependency(&self, file: &Path, name: &str) -> bool {
        file.ancestors()
            .find_map(|dir| self.dependencies.get(dir))
            .is_some_and(|deps| deps.contains(name))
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
fn cargo_std_dependencies(path: &Path) -> Option<BTreeSet<String>> {
    let bytes = read_bounded(path, 1024 * 1024)?;
    let manifest: toml::Table = std::str::from_utf8(&bytes).ok()?.parse().ok()?;
    let targets = manifest
        .get("target")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(|targets| targets.values().filter_map(toml::Value::as_table));
    let mut blocked = BTreeSet::new();
    for table in std::iter::once(&manifest).chain(targets) {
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
    Some(blocked)
}
