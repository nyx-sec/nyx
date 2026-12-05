//! Predeclared names used in Go format proofs. Any package declaration, even
//! in another file, can bind these names instead of the predeclared value.
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::{Path, PathBuf};
use tree_sitter::Node;

const LEN: u8 = 1;
const STRING: u8 = 2;
const NEW: u8 = 4;
const SINGLE_FILE: u8 = 8;

#[derive(Debug, Default)]
pub struct GoBuiltins(BTreeMap<PathBuf, u8>);

impl GoBuiltins {
    pub(crate) fn collect(paths: &[PathBuf]) -> Option<Self> {
        let mut dirs = BTreeMap::<&Path, BTreeSet<&Path>>::new();
        for p in paths {
            if p.extension().is_some_and(|e| e == "go")
                && let Some(dir) = p.parent()
            {
                dirs.entry(dir).or_default().insert(p);
            }
        }
        let facts: BTreeMap<_, _> = dirs
            .into_par_iter()
            .filter_map(|(dir, files)| {
                let bits = unshadowed(dir, &files)?;
                (bits != 0).then(|| (dir.to_owned(), bits))
            })
            .collect();
        (!facts.is_empty()).then_some(Self(facts))
    }

    pub(crate) fn fingerprint(&self) -> u64 {
        crate::summary::deps::fp_value(&self.0)
    }
}

fn unshadowed(dir: &Path, selected: &BTreeSet<&Path>) -> Option<u8> {
    let mut bits = LEN | STRING | NEW;
    if selected.len() == 1 {
        bits |= SINGLE_FILE;
    }
    let mut remaining = 64 * 1024 * 1024usize;
    for entry in std::fs::read_dir(dir).ok()? {
        let entry = entry.ok()?;
        let path = entry.path();
        if path.extension().is_none_or(|e| e != "go") {
            if path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|ext| {
                    matches!(
                        ext.to_ascii_lowercase().as_str(),
                        "s" | "sx"
                            | "syso"
                            | "c"
                            | "cc"
                            | "cpp"
                            | "cxx"
                            | "m"
                            | "mm"
                            | "f"
                            | "for"
                            | "f90"
                            | "swig"
                            | "swigcxx"
                    )
                })
            {
                bits &= !SINGLE_FILE;
            }
            continue;
        }
        if !selected.contains(path.as_path()) || !entry.file_type().ok()?.is_file() {
            return None;
        }
        let mut bytes = Vec::new();
        std::fs::File::open(&path)
            .ok()?
            .take(4 * 1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() > 4 * 1024 * 1024 {
            return None;
        }
        remaining = remaining.checked_sub(bytes.len())?;
        if bits & SINGLE_FILE != 0
            && (bytes.windows(6).any(|w| w == b"unsafe")
                || bytes.windows(3).any(|w| w == br#""C""# || w == b"`C`"))
        {
            bits &= !SINGLE_FILE;
        }
        if !bytes.windows(3).any(|w| w == b"len" || w == b"new")
            && !bytes.windows(6).any(|w| w == b"string")
        {
            continue;
        }
        let tree = crate::ast::go_package_tree(&bytes, &path)?;
        let root = tree.root_node();
        if root.has_error() {
            return None;
        }
        for decl in root.named_children(&mut root.walk()) {
            let mut work = vec![decl];
            while let Some(n) = work.pop() {
                match n.kind() {
                    "var_declaration" | "const_declaration" | "type_declaration"
                    | "var_spec_list" => {
                        work.extend(n.named_children(&mut n.walk()));
                    }
                    "var_spec"
                    | "const_spec"
                    | "type_spec"
                    | "type_alias"
                    | "function_declaration" => {
                        for id in n.children_by_field_name("name", &mut n.walk()) {
                            match id.utf8_text(&bytes).ok()? {
                                "len" => bits &= !LEN,
                                "new" => bits &= !NEW,
                                "string" => bits &= !STRING,
                                _ => {}
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        if bits == 0 {
            break;
        }
    }
    Some(bits)
}

thread_local! { static CURRENT: std::cell::Cell<u8> = const { std::cell::Cell::new(0) }; }

pub(crate) struct Scope(u8);

impl Scope {
    pub(crate) fn enter(facts: Option<&GoBuiltins>, path: &Path) -> Self {
        Self(
            CURRENT.replace(
                facts
                    .and_then(|f| f.0.get(path.parent()?))
                    .copied()
                    .unwrap_or(0),
            ),
        )
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        CURRENT.set(self.0);
    }
}

pub(super) fn complete_single_file() -> bool {
    CURRENT.get() & SINGLE_FILE != 0
}

pub(super) fn resolves(id: Node<'_>, name: &str, code: &[u8]) -> bool {
    let bit = match name {
        "len" => LEN,
        "new" => NEW,
        "string" => STRING,
        _ => return false,
    };
    CURRENT.get() & bit != 0
        && id.utf8_text(code).ok() == Some(name)
        && crate::cfg::go_import_binding(name).is_none()
        && !crate::labels::go_name_bound_locally(id, name, code)
}
