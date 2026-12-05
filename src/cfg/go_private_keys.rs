//! Package evidence for unexported Go signing keys whose only references are
//! in their declaring file. The local JWT proof checks every use in that file.

use rayon::prelude::*;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tree_sitter::Node;

#[derive(Debug, Default)]
pub struct GoPrivateKeys(BTreeMap<PathBuf, Arc<BTreeSet<String>>>);

impl GoPrivateKeys {
    pub(crate) fn collect(files: &[PathBuf]) -> Option<Self> {
        let mut packages: BTreeMap<&Path, Vec<&Path>> = BTreeMap::new();
        for file in files {
            if file.extension().is_some_and(|ext| ext == "go")
                && let Some(dir) = file.parent()
            {
                packages.entry(dir).or_default().push(file);
            }
        }
        let keys = packages
            .into_par_iter()
            .filter_map(|(dir, files)| package_keys(dir, &files))
            .flatten()
            .collect::<BTreeMap<_, _>>();
        (!keys.is_empty()).then_some(Self(keys))
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        let files: Vec<_> = self
            .0
            .iter()
            .map(|(path, keys)| (path, keys.as_ref()))
            .collect();
        crate::summary::deps::fp_value(&files)
    }
}

thread_local! {
    static CURRENT: RefCell<Option<Arc<BTreeSet<String>>>> = const { RefCell::new(None) };
}

pub(crate) struct Scope(Option<Arc<BTreeSet<String>>>);

impl Scope {
    pub(crate) fn enter(keys: Option<&GoPrivateKeys>, path: &Path) -> Self {
        let names = keys.and_then(|facts| facts.0.get(path)).cloned();
        Self(CURRENT.replace(names))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.replace(self.0.take());
    }
}

pub(crate) fn private_to_file(name: &str) -> bool {
    CURRENT.with_borrow(|names| names.as_ref().is_some_and(|set| set.contains(name)))
}

fn package_keys(dir: &Path, paths: &[&Path]) -> Option<BTreeMap<PathBuf, Arc<BTreeSet<String>>>> {
    // Decline incomplete, generated or unusually large packages. These limits
    // bound prepass work without affecting local and inline signing-key proofs.
    if paths.len() > 128 {
        return None;
    }
    let mut bytes = Vec::with_capacity(paths.len());
    let mut total = 0;
    for path in paths {
        let info = std::fs::symlink_metadata(path).ok()?;
        if !info.is_file() || info.len() > 256 * 1024 {
            return None;
        }
        let mut text = String::new();
        std::fs::File::open(path)
            .ok()?
            .take(256 * 1024 + 1)
            .read_to_string(&mut text)
            .ok()?;
        total += text.len();
        if text.len() > 256 * 1024 || total > 4 * 1024 * 1024 {
            return None;
        }
        bytes.push(text);
    }
    let mut candidates = Vec::new();
    for (i, text) in bytes.iter().enumerate() {
        if !text.contains("Getenv") || !text.contains("jwt") {
            continue;
        }
        let tree = crate::ast::go_package_tree(text.as_bytes(), paths[i])?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let package = package_name(root, text.as_bytes())?;
        for decl in root
            .named_children(&mut root.walk())
            .filter(|n| n.kind() == "var_declaration")
        {
            let mut nodes = vec![decl];
            while let Some(n) = nodes.pop() {
                if n.kind() == "var_spec" {
                    let val = n.child_by_field_name("value");
                    if val
                        .and_then(|v| v.utf8_text(text.as_bytes()).ok())
                        .is_some_and(|v| v.contains("Getenv"))
                        && let Some(name) = n
                            .child_by_field_name("name")
                            .and_then(|v| v.utf8_text(text.as_bytes()).ok())
                        && name.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
                    {
                        candidates.push((i, package.to_owned(), name.to_owned()));
                        if candidates.len() > 32 {
                            return None;
                        }
                    }
                } else {
                    nodes.extend(n.named_children(&mut n.walk()));
                }
            }
        }
    }
    if candidates.is_empty() {
        return None;
    }
    // The walker can exclude an individual sibling. Its absence from the
    // selected snapshot is not evidence that it cannot change a global.
    let selected: BTreeSet<_> = paths.iter().map(|p| p.file_name()).collect();
    for entry in std::fs::read_dir(dir).ok()? {
        let e = entry.ok()?;
        let path = e.path();
        match path.extension().and_then(|s| s.to_str()) {
            Some("go")
                if !selected.contains(&path.file_name()) || !e.file_type().ok()?.is_file() =>
            {
                return None;
            }
            Some(
                "s" | "S" | "c" | "cc" | "cpp" | "cxx" | "m" | "f" | "syso" | "swig" | "swigcxx",
            ) => return None,
            _ => {}
        }
    }
    for (other, text) in bytes.iter().enumerate() {
        if text.contains("//go:linkname") {
            return None;
        }
        let relevant: BTreeSet<&str> = candidates
            .iter()
            .filter(|(i, _, name)| *i != other && text.contains(name.as_str()))
            .map(|(_, _, name)| name.as_str())
            .collect();
        if relevant.is_empty() {
            continue;
        }
        let tree = crate::ast::go_package_tree(text.as_bytes(), paths[other])?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        let package = package_name(root, text.as_bytes())?;
        let used: BTreeSet<String> = relevant
            .into_iter()
            .filter(|n| mentions(root, text.as_bytes(), n))
            .map(str::to_owned)
            .collect();
        candidates
            .retain(|(i, owner, name)| *i == other || owner != package || !used.contains(name));
    }
    let mut result = BTreeMap::<PathBuf, BTreeSet<String>>::new();
    for (i, _, name) in candidates {
        result.entry(paths[i].to_owned()).or_default().insert(name);
    }
    Some(
        result
            .into_iter()
            .map(|(p, names)| (p, Arc::new(names)))
            .collect(),
    )
}

fn mentions(root: Node, bytes: &[u8], name: &str) -> bool {
    let mut nodes = vec![root];
    while let Some(n) = nodes.pop() {
        if n.kind() == "identifier"
            && n.utf8_text(bytes) == Ok(name)
            && !crate::labels::go_name_bound_locally(n, name, bytes)
        {
            return true;
        }
        nodes.extend(n.named_children(&mut n.walk()));
    }
    false
}

fn package_name<'a>(root: Node, code: &'a [u8]) -> Option<&'a str> {
    root.named_children(&mut root.walk())
        .find(|n| n.kind() == "package_clause")?
        .named_child(0)?
        .utf8_text(code)
        .ok()
}
