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
    matches!(file_module(dir, &[name], root), Declaration::Replaced)
}

#[cfg(not(feature = "dynamic"))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum Declaration {
    Missing,
    External,
    Replaced,
}

#[cfg(not(feature = "dynamic"))]
fn declaration(mut scope: Node, names: &[&str], bytes: &[u8]) -> Declaration {
    for (i, &name) in names.iter().enumerate().rev() {
        if crate::rust_resolve::uncertain_module_body(scope, bytes)
            || crate::rust_resolve::parse_scope_uses(bytes, scope)
                .aliases
                .keys()
                .any(|key| key.trim_start_matches("r#") == name)
        {
            return Declaration::Replaced;
        }
        let mut walk = scope.walk();
        let mut items = scope.named_children(&mut walk).filter(|item| {
            item.kind() == "mod_item"
                && crate::patterns::rust::name_field(*item, "name", bytes) == Some(name)
        });
        let Some(item) = items.next() else {
            return Declaration::Missing;
        };
        if items.next().is_some() || crate::rust_resolve::has_uncertain_attribute(item, bytes) {
            return Declaration::Replaced;
        }
        match (item.child_by_field_name("body"), i) {
            (None, 0) => return Declaration::External,
            (Some(_), 0) => return Declaration::Replaced,
            (Some(inline), _) => scope = inline,
            (None, _) => return Declaration::Missing,
        }
    }
    Declaration::Missing
}

#[cfg(not(feature = "dynamic"))]
fn file_module(dir: &Path, names: &[&str], root: Option<&Path>) -> Declaration {
    let mut found = Declaration::Missing;
    for path in [
        dir.join("lib.rs"),
        dir.join("main.rs"),
        dir.join("mod.rs"),
        dir.with_extension("rs"),
    ] {
        if root.is_some_and(|root| !path.starts_with(root)) {
            continue;
        }
        if check_source(
            &path,
            |_| true,
            |scope, bytes| {
                match declaration(scope, names, bytes) {
                    Declaration::Replaced => return true,
                    Declaration::External => found = Declaration::External,
                    Declaration::Missing => (),
                }
                false
            },
        ) {
            return Declaration::Replaced;
        }
    }
    found
}

/// Resolve the module containing a response decision or constructor. Loose files
/// use the sibling convention. Within a crate, every out-of-line declaration
/// must select the file that supplied the summary.
#[cfg(not(feature = "dynamic"))]
pub(crate) fn unambiguous_response_module(
    file: &Path,
    root: Option<&Path>,
    allow_entrypoint: bool,
) -> bool {
    let Some(root) = root else { return false };
    if super::rust_crate_scope::partial_rust_tree(root) {
        return false;
    }
    let package = crate::rust_resolve::find_crate_root(file, Some(root));
    let src = package.as_ref().map(|dir| dir.join("src"));
    let standalone = || {
        allow_entrypoint
            && package
                .as_ref()
                .is_some_and(|dir| super::rust_crate_scope::cargo_target_entrypoint(file, dir))
    };
    let (Some(mut dir), Some(mut child)) =
        (file.parent(), file.file_stem().and_then(|s| s.to_str()))
    else {
        return false;
    };
    if src.as_ref().is_some_and(|src| !file.starts_with(src)) {
        return standalone();
    }
    if matches!(child, "lib" | "main") && src.as_deref().is_none_or(|src| dir == src) {
        return true;
    }
    if child == "mod" {
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|s| s.to_str()))
        else {
            return false;
        };
        dir = parent;
        child = name;
    }
    let mut names = Vec::new();
    while dir.starts_with(root) {
        // An inline parent has no source file here. Retain its descendants to
        // check their declarations in the next enclosing source file.
        names.push(child);
        match file_module(dir, &names, Some(root)) {
            Declaration::Replaced => return standalone(),
            Declaration::External => names.clear(),
            Declaration::Missing => (),
        }
        if dir == root || src.as_deref() == Some(dir) {
            return src.is_none() || names.is_empty() || standalone();
        }
        let (Some(parent), Some(name)) = (dir.parent(), dir.file_name().and_then(|s| s.to_str()))
        else {
            return false;
        };
        dir = parent;
        child = name;
    }
    false
}

/// Both siblings must be declared by the same compiled library. A source
/// directory by itself cannot establish which macro its caller inherits.
#[cfg(not(feature = "dynamic"))]
pub(super) fn direct_library_siblings(file: &Path, getter: &Path, root: &Path) -> bool {
    crate::summary::deps::note_opaque();
    let Some(package) = crate::rust_resolve::find_crate_root(file, Some(root)) else {
        return false;
    };
    let src = package.join("src");
    let Some(parent) = file.parent().and_then(|p| p.strip_prefix(&src).ok()) else {
        return false;
    };
    let (Some(route), Some(owner)) = (
        file.file_stem().and_then(|s| s.to_str()),
        getter.file_stem().and_then(|s| s.to_str()),
    ) else {
        return false;
    };
    if !package.starts_with(root)
        || matches!(route, "lib" | "main" | "mod")
        || !getter.is_file()
        || getter.with_extension("").join("mod.rs").exists()
        || src.join("lib.rs") == getter
    {
        return false;
    }
    let Some(manifest) = super::rust_crate_scope::cargo_manifest(&package.join("Cargo.toml"))
    else {
        return false;
    };
    let Some(pkg) = manifest.get("package") else {
        return false;
    };
    let lib = manifest.get("lib");
    if lib.is_none() && pkg.get("autolib").and_then(toml::Value::as_bool) == Some(false)
        || lib
            .and_then(|lib| lib.get("path"))
            .and_then(toml::Value::as_str)
            .is_some_and(|path| package.join(path) != src.join("lib.rs"))
    {
        return false;
    }
    let mut names = vec![route];
    for part in parent.iter().rev() {
        let Some(name) = part.to_str() else {
            return false;
        };
        names.push(name);
    }
    let mut both = false;
    check_source(
        &src.join("lib.rs"),
        |_| true,
        |scope, bytes| {
            if !unknown_attribute(scope, bytes)
                && declaration(scope, &names, bytes) == Declaration::External
            {
                names[0] = owner;
                both = declaration(scope, &names, bytes) == Declaration::External;
            }
            false
        },
    );
    // The stored method summary describes source syntax. An attribute can
    // replace or remove that implementation before the compiler selects it.
    both && !check_source(getter, |bytes| bytes.contains(&b'#'), unknown_attribute)
}

#[cfg(not(feature = "dynamic"))]
fn unknown_attribute(root: Node, bytes: &[u8]) -> bool {
    let mut nodes = vec![root];
    while let Some(node) = nodes.pop() {
        if matches!(node.kind(), "attribute_item" | "inner_attribute_item")
            && crate::rust_resolve::uncertain_attribute(node, bytes)
        {
            return true;
        }
        nodes.extend(node.named_children(&mut node.walk()));
    }
    false
}

fn check_source(
    path: &Path,
    relevant: impl Fn(&[u8]) -> bool,
    check: impl FnOnce(Node, &[u8]) -> bool,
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
