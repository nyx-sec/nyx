//! Textual macro scope inherited by out-of-line Rust modules.
use super::source::ParsedSource;
use std::io::Read;
use std::path::Path;
use tree_sitter::Node;

/// Check possible declaring files once per file with a confirmed candidate.
/// A macro defined before a module declaration is visible within that module.
pub(super) fn inherits_format(file: &Path, root: Option<&Path>) -> bool {
    let Some(root) = root else { return true };
    let Some(mut dir) = file.parent() else {
        return true;
    };
    let Some(mut child) = file.file_stem() else {
        return true;
    };
    if child == "mod" {
        let Some(parent) = dir.parent() else {
            return true;
        };
        let Some(name) = dir.file_name() else {
            return true;
        };
        child = name;
        dir = parent;
    }
    let mut descendants = Vec::new();
    for _ in 0..32 {
        if !dir.starts_with(root) {
            return false;
        }
        descendants.push(child);
        let module_file = dir.with_extension("rs");
        for parent in [
            dir.join("lib.rs"),
            dir.join("main.rs"),
            dir.join("mod.rs"),
            module_file,
        ] {
            if parent != file && parent.starts_with(root) && ambiguous(&parent, &descendants) {
                return true;
            }
        }
        if dir == root {
            return false;
        }
        let Some(parent) = dir.parent() else {
            return false;
        };
        let Some(name) = dir.file_name() else {
            return false;
        };
        child = name;
        dir = parent;
    }
    true
}

fn ambiguous(path: &Path, descendants: &[&std::ffi::OsStr]) -> bool {
    check_source(
        path,
        |bytes| bytes.contains(&b'!') || bytes.contains(&b'#'),
        |root, bytes| declares_after_format(root, descendants, bytes),
    )
}

/// An inline module or a path override can select a different type from the
/// same-named sibling on disk. A partial source tree may omit its declaring file.
#[cfg(not(feature = "dynamic"))]
pub(crate) fn file_module_overridden(dir: &Path, name: &str, root: Option<&Path>) -> bool {
    [
        dir.join("lib.rs"),
        dir.join("main.rs"),
        dir.join("mod.rs"),
        dir.with_extension("rs"),
    ]
    .iter()
    .filter(|path| root.is_none_or(|root| path.starts_with(root)))
    .any(|path| {
        check_source(
            path,
            |_| true,
            |root, bytes| {
                if crate::rust_resolve::parse_scope_uses(bytes, root)
                    .aliases
                    .contains_key(name)
                {
                    return true;
                }
                root.named_children(&mut root.walk()).any(|item| {
                    item.kind() == "mod_item"
                        && item
                            .child_by_field_name("name")
                            .and_then(|n| n.utf8_text(bytes).ok())
                            .is_some_and(|s| s.trim_start_matches("r#") == name)
                        && (item.child_by_field_name("body").is_some()
                            || crate::rust_resolve::has_uncertain_attribute(item, bytes))
                })
            },
        )
    })
}

fn check_source(
    path: &Path,
    relevant: impl Fn(&[u8]) -> bool,
    check: impl Fn(Node, &[u8]) -> bool,
) -> bool {
    const MAX_BYTES: u64 = 256 * 1024;
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            crate::summary::deps::note_is_file(path, false);
            return false;
        }
        Err(_) => {
            crate::summary::deps::note_opaque();
            return true;
        }
    };
    // The lexical proof depends on the declaring file's contents.
    crate::summary::deps::note_opaque();
    if !metadata.is_file() || metadata.len() > MAX_BYTES {
        return true;
    }
    let mut bytes = Vec::new();
    if std::fs::File::open(path)
        .and_then(|file| file.take(MAX_BYTES + 1).read_to_end(&mut bytes))
        .is_err()
        || bytes.len() as u64 > MAX_BYTES
    {
        return true;
    }
    if !relevant(&bytes) {
        return false;
    }
    let Ok(Some(source)) = ParsedSource::try_new(&bytes, path, None) else {
        return true;
    };
    let root = source.tree.root_node();
    root.has_error() || check(root, &bytes)
}

fn declares_after_format(scope: Node, descendants: &[&std::ffi::OsStr], bytes: &[u8]) -> bool {
    let Some((child, rest)) = descendants.split_last() else {
        return false;
    };
    let mut rebound = false;
    let mut cursor = scope.walk();
    for item in scope.named_children(&mut cursor) {
        match item.kind() {
            "macro_definition" => {
                rebound |= item
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(bytes).ok())
                    .is_some_and(|name| name.trim_start_matches("r#") == "format");
            }
            "attribute_item" => {
                let attribute = item.named_child(0);
                let name = attribute
                    .and_then(|n| n.named_child(0))
                    .and_then(|n| n.utf8_text(bytes).ok());
                // A path override can also redirect the sibling holding the
                // getter or constructor whose summary confirmed this finding.
                let conditional = attribute.filter(|_| name == Some("cfg_attr"));
                if name == Some("path")
                    || conditional.is_some_and(|attr| has_attribute_token(attr, "path", bytes))
                {
                    return true;
                }
                rebound |= name == Some("macro_use")
                    || conditional
                        .is_some_and(|attr| has_attribute_token(attr, "macro_use", bytes));
            }
            "macro_invocation" => rebound = true,
            "expression_statement"
                if item
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "macro_invocation") =>
            {
                rebound = true;
            }
            "mod_item"
                if item
                    .child_by_field_name("name")
                    .and_then(|n| n.utf8_text(bytes).ok())
                    .is_some_and(|name| name.trim_start_matches("r#") == *child)
                    && (rebound
                        || item
                            .child_by_field_name("body")
                            .is_some_and(|body| declares_after_format(body, rest, bytes))) =>
            {
                return true;
            }
            _ => {}
        }
    }
    false
}

/// cfg_attr can nest attributes. Only identifier tokens introduce an attribute.
fn has_attribute_token(attribute: Node, name: &str, bytes: &[u8]) -> bool {
    let mut stack = vec![attribute];
    while let Some(node) = stack.pop() {
        if node.kind() == "identifier" && node.utf8_text(bytes) == Ok(name) {
            return true;
        }
        if matches!(node.kind(), "attribute" | "token_tree") {
            stack.extend(node.named_children(&mut node.walk()));
        }
    }
    false
}
