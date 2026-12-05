//! Layering boundary test: ensures the dynamic module is only referenced from
//! the allowed crossing points in the static codebase.
//!
//! The dynamic module is feature-gated (`--features dynamic`).  Call sites
//! outside the allowed set create an implicit dependency on the feature flag
//! that the static-analysis path must never have.  This test fails fast when
//! new code accidentally reaches into `crate::dynamic` from a module that
//! should remain feature-agnostic.
//!
//! # Allowed crossings
//!
//! | File                         | Reason                                    |
//! |------------------------------|-------------------------------------------|
//! | `src/main.rs`                | binary entry point; wires --features dynamic|
//! | `src/lib.rs`                 | crate root; `#[cfg(feature="dynamic")]` mod|
//! | `src/commands/scan.rs`       | enrichment loop lives here                |
//! | `src/commands/mod.rs`        | `verify-feedback` subcommand              |
//! | `src/server/` (any file)     | server start_scan verify wiring           |
//! | `src/rank.rs`                | dynamic-verdict rank scoring              |
//! | `src/chain/reverify.rs`      | composite chain re-verification           |
//! | `src/commands/repro.rs`      | `nyx repro` subcommand; `#[cfg(feature="dynamic")]`|

use std::fs;
use std::path::{Path, PathBuf};
use tree_sitter::{Node, Parser};

/// Files/prefixes that are allowed to reference `crate::dynamic` (or
/// `dynamic::`) directly. Paths are relative to `src/` (no leading `src/`).
const ALLOWED: &[&str] = &[
    "main.rs",
    "lib.rs",
    "commands/scan.rs",
    "commands/mod.rs",
    "server/",
    "rank.rs",
    // Composite chain re-verification is the public bridge between the chain
    // composer and the dynamic verifier.
    "chain/reverify.rs",
    // The `nyx repro` subcommand replays dynamic verification bundles. The
    // whole module is `#[cfg(feature = "dynamic")]` in commands/mod.rs, so it
    // never compiles into the feature-agnostic static path.
    "commands/repro.rs",
    // The dynamic module itself is obviously allowed.
    "dynamic/",
];

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|err| panic!("read {}: {err}", dir.display())) {
        let path = entry.expect("read source directory entry").path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

fn is_allowed(path: &Path, src_root: &Path) -> bool {
    let rel = path.strip_prefix(src_root).expect("path under src");
    ALLOWED.iter().any(|allowed| {
        if let Some(dir) = allowed.strip_suffix('/') {
            rel.starts_with(dir)
        } else {
            rel == Path::new(allowed)
        }
    })
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ModulePath {
    Start,
    Root,
    Dynamic,
    Other,
}

impl ModulePath {
    fn extend(self, segment: &str) -> Self {
        match (self, segment.trim_start_matches("r#")) {
            (Self::Start | Self::Root, "dynamic") => Self::Dynamic,
            (Self::Start, "crate" | "nyx_scanner" | "self" | "super" | "$crate")
            | (Self::Root, "super") => Self::Root,
            (Self::Dynamic, _) => Self::Dynamic,
            _ => Self::Other,
        }
    }
}

fn syntax_path(node: Node<'_>, source: &str, base: ModulePath) -> ModulePath {
    if let Some(name) = node.child_by_field_name("name") {
        let base = node
            .child_by_field_name("path")
            .map_or(base, |prefix| syntax_path(prefix, source, base));
        return base.extend(&source[name.byte_range()]);
    }
    base.extend(&source[node.byte_range()])
}

fn import_reaches_dynamic(node: Node<'_>, source: &str, base: ModulePath) -> bool {
    match node.kind() {
        "use_as_clause" => node
            .child_by_field_name("path")
            .is_some_and(|path| import_reaches_dynamic(path, source, base)),
        "scoped_use_list" => {
            let prefix = node
                .child_by_field_name("path")
                .map_or(base, |path| syntax_path(path, source, base));
            prefix == ModulePath::Dynamic
                || node
                    .child_by_field_name("list")
                    .is_some_and(|list| import_reaches_dynamic(list, source, prefix))
        }
        "use_list" | "use_wildcard" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra())
                .any(|child| import_reaches_dynamic(child, source, base))
        }
        _ => syntax_path(node, source, base) == ModulePath::Dynamic,
    }
}

/// Tree-sitter keeps macro inputs and expansions as tokens, so check literal
/// paths within each token tree without interpreting strings as Rust.
fn macro_reaches_dynamic(node: Node<'_>, source: &str) -> bool {
    let mut cursor = node.walk();
    let mut tokens = node
        .children(&mut cursor)
        .filter(|token| !token.is_extra())
        .peekable();
    let mut path = ModulePath::Start;
    let mut previous = "";
    while let Some(token) = tokens.next() {
        let spelling = &source[token.byte_range()];
        match token.kind() {
            "identifier" | "crate" | "self" | "super" | "metavariable" => {
                let base = if previous == "::" {
                    path
                } else {
                    ModulePath::Start
                };
                path = base.extend(spelling);
                if path == ModulePath::Dynamic
                    && (base == ModulePath::Root
                        || previous == "use"
                        || tokens.peek().is_some_and(|next| next.kind() == "::"))
                {
                    return true;
                }
            }
            "::" => {}
            _ => path = ModulePath::Start,
        }
        previous = spelling;
    }
    false
}

fn dynamic_reference_lines(parser: &mut Parser, source: &str) -> Vec<usize> {
    if !source.contains("dynamic") {
        return Vec::new();
    }
    let tree = parser.parse(source, None).expect("parse Rust source");
    let mut pending = vec![tree.root_node()];
    let mut lines = Vec::new();
    while let Some(node) = pending.pop() {
        let reaches_dynamic = match node.kind() {
            "use_declaration" => {
                if node
                    .child_by_field_name("argument")
                    .is_some_and(|arg| import_reaches_dynamic(arg, source, ModulePath::Start))
                {
                    lines.push(node.start_position().row + 1);
                }
                // The import walker accounts for the prefix of each group.
                continue;
            }
            "scoped_identifier" | "scoped_type_identifier" => {
                syntax_path(node, source, ModulePath::Start) == ModulePath::Dynamic
            }
            "token_tree" => macro_reaches_dynamic(node, source),
            _ => false,
        };
        if reaches_dynamic {
            lines.push(node.start_position().row + 1);
        }
        if !reaches_dynamic || node.kind() == "token_tree" {
            let mut cursor = node.walk();
            pending.extend(
                node.named_children(&mut cursor)
                    .filter(|child| !child.is_extra()),
            );
        }
    }
    lines.sort_unstable();
    lines.dedup();
    lines
}

fn rust_parser() -> Parser {
    let mut parser = Parser::new();
    parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .expect("load Rust grammar");
    parser
}

#[test]
fn dynamic_module_only_referenced_from_allowed_files() {
    let src_root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("src");

    let mut files = Vec::new();
    collect_rs_files(&src_root, &mut files);

    let mut parser = rust_parser();
    let mut violations = Vec::new();
    files.sort_unstable();
    for path in files {
        if is_allowed(&path, &src_root) {
            continue;
        }

        let content = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("read {}: {err}", path.display()));
        let rel = path.strip_prefix(&src_root).expect("path under src");
        let source_lines: Vec<_> = content.lines().collect();
        for line in dynamic_reference_lines(&mut parser, &content) {
            violations.push(format!(
                "{}:{line}: {}",
                rel.display(),
                source_lines[line - 1].trim()
            ));
        }
    }

    if !violations.is_empty() {
        panic!(
            "Files outside allowed crossings reference `crate::dynamic`:\n{}\n\
             Add the file to ALLOWED in tests/dynamic_layering.rs if the \
             reference is intentional.",
            violations.join("\n")
        );
    }
}

#[test]
fn finds_dynamic_module_paths_and_imports() {
    let mut parser = rust_parser();
    for source in [
        "use crate::dynamic;",
        "use crate::{items, /* comment */ dynamic as backend};",
        "use crate::{\n    dynamic::*\n};",
        "use super::super::{dynamic as backend};",
        "use ::nyx_scanner::dynamic::runner as runner;",
        "fn f() { dynamic::runner::run(); }",
        "fn f(_: crate /* comment */ :: r#dynamic::Report) {}",
        "fn f() { emit!(crate :: dynamic :: runner); }",
        "macro_rules! emit { () => { use $crate::dynamic; } }",
    ] {
        assert!(
            !dynamic_reference_lines(&mut parser, source).is_empty(),
            "{source}"
        );
    }
}

#[test]
fn ignores_similar_names_and_non_code() {
    let mut parser = rust_parser();
    for source in [
        "use lower::with_dynamic::build_sub;",
        "use crate::utils::{dynamic::Metric};",
        "use crate::utils as dynamic;",
        "fn f() { emit!(lower::with_dynamic::build_sub); }",
        "fn f() { emit!(other::dynamic::Metric); }",
        "/* crate::dynamic::Report */ fn f() { let _ = \"crate::dynamic\"; }",
        "fn f() { let _ = r#\"use crate::dynamic;\"#; }",
    ] {
        assert!(
            dynamic_reference_lines(&mut parser, source).is_empty(),
            "{source}"
        );
    }
}
