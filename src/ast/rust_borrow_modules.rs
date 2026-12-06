//! Follow out-of-line modules declared by a crate that may rebind std or core.
use super::{RustCrateScopes, name_field};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use tree_sitter::Node;

pub(super) fn relocated(
    scopes: &RustCrateScopes,
    root: &Path,
    files: &[PathBuf],
    candidates: &[&PathBuf],
) -> Option<BTreeSet<PathBuf>> {
    let mut pending: Vec<_> = candidates
        .iter()
        .copied()
        .filter(|file| !scopes.standard_map_scope(file))
        .collect();
    let mut relocated = BTreeSet::new();
    if pending.is_empty() {
        return Some(relocated);
    }
    let known: BTreeMap<_, _> = files
        .iter()
        .filter(|p| p.extension().is_some_and(|e| e == "rs"))
        .map(|p| Some((p.canonicalize().ok()?, p)))
        .collect::<Option<_>>()?;
    let mut visited = BTreeSet::new();
    while let Some(file) = pending.pop() {
        if !visited.insert(file) {
            continue;
        }
        let bytes = std::fs::read(file).ok()?;
        if !bytes.windows(3).any(|s| s == b"mod") {
            continue;
        }
        let tree = crate::ast::rust_include_tree(&bytes, file, root)?;
        let mut nodes = vec![tree.root_node()];
        while let Some(node) = nodes.pop() {
            if node.kind() == "mod_item" && node.child_by_field_name("body").is_none() {
                for candidate in module_paths(file, node, &bytes)? {
                    if let Some(child) = candidate.canonicalize().ok().and_then(|c| known.get(&c))
                        && scopes.standard_map_scope(child)
                        && relocated.insert((*child).clone())
                    {
                        pending.push(child);
                    }
                }
            } else {
                nodes.extend(node.named_children(&mut node.walk()));
            }
        }
    }
    Some(relocated)
}

// A normal module can resolve children under its stem. Crate roots and
// mod.rs resolve them next to the source. A path attribute on an inline
// module changes the base for declarations inside its body.
fn module_paths(file: &Path, module: Node, bytes: &[u8]) -> Option<Vec<PathBuf>> {
    let mut dirs = vec![file.parent()?.to_owned(), file.with_extension("")];
    let mut modules: Vec<_> = std::iter::successors(Some(module), |n| n.parent())
        .filter(|n| n.kind() == "mod_item")
        .collect();
    modules.reverse();
    for item in modules {
        let name = name_field(item, "name", bytes)?;
        let mut paths = Vec::new();
        let mut use_default = true;
        for attr in std::iter::successors(item.prev_named_sibling(), |n| n.prev_named_sibling())
            .take_while(|n| n.is_extra() || n.kind() == "attribute_item")
            .filter(|n| !n.is_extra())
            .filter_map(|n| n.named_child(0))
        {
            let kind = attr.named_child(0)?.utf8_text(bytes).ok()?;
            if !matches!(kind, "path" | "r#path" | "cfg_attr" | "r#cfg_attr") {
                continue;
            }
            use_default &= !matches!(kind, "path" | "r#path");
            let mut tokens = vec![attr];
            while let Some(token) = tokens.pop() {
                if token.kind() == "identifier"
                    && token.utf8_text(bytes).ok()?.trim_start_matches("r#") == "path"
                    && token.next_sibling().is_some_and(|n| n.kind() == "=")
                {
                    let literal = token.next_named_sibling()?;
                    if !matches!(literal.kind(), "string_literal" | "raw_string_literal")
                        || literal.named_child_count() != 1
                    {
                        return None;
                    }
                    let content = literal
                        .named_child(0)
                        .filter(|n| n.kind() == "string_content")?
                        .utf8_text(bytes)
                        .ok()?;
                    paths.push(PathBuf::from(content));
                } else if matches!(token.kind(), "attribute" | "token_tree") {
                    tokens.extend(token.named_children(&mut token.walk()));
                }
            }
        }
        if use_default {
            if item == module {
                paths.push(PathBuf::from(format!("{name}.rs")));
                paths.push(Path::new(name).join("mod.rs"));
            } else {
                paths.push(PathBuf::from(name));
            }
        }
        if paths.is_empty() || dirs.len().saturating_mul(paths.len()) > 128 {
            return None;
        }
        dirs = dirs
            .iter()
            .flat_map(|dir| paths.iter().map(move |path| dir.join(path)))
            .collect();
    }
    Some(dirs)
}
