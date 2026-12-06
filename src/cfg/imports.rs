use super::{
    ImportBinding, ImportBindings, PromisifyAlias, PromisifyAliases, member_expr_text, text_of,
};
use crate::cfg::fast_kind::FastKind;
use crate::labels::{Cap, DataLabel};
use std::collections::{HashMap, HashSet};
use tree_sitter::{Node, Tree};

/// File-local view of every JS/TS import binding: local-name → source-module
/// specifier (verbatim from the `import` / `require` site, without `node:`
/// stripping). Built once per CFG pass; consumed by the gated-label
/// post-pass via [`crate::labels::ClassificationContext::local_imports`].
///
/// Records every binding regardless of aliasing (the legacy
/// [`extract_import_bindings`] only preserves *renamed* bindings, which is
/// not enough for Phase 05's `import { readFile } from 'fs/promises'`
/// shape where `local_name == imported_name`).
///
/// Shares its top-level walk with [`crate::resolve::walk_js_top_level_imports`]
/// so the import-clause / require-declarator parsing logic only lives in one
/// place; this view simply discards the resolver verdict and side-effect-only
/// markers.
pub(super) fn extract_local_import_view(tree: &Tree, code: &[u8]) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    for raw in crate::resolve::walk_js_top_level_imports(tree, code) {
        if raw.local.is_empty() {
            continue;
        }
        out.insert(raw.local, raw.source_spec);
    }
    extend_with_promises_alias(tree, code, &mut out);
    out
}

/// File-local view of the Python names bound to a module-qualified path:
/// bound name → dotted path.
///
/// - `from subprocess import check_output` binds `check_output` to
///   `subprocess.check_output`; `from html import escape as esc` binds `esc`
///   to `html.escape`.
/// - `import numpy.linalg as la` binds `la` to `numpy.linalg`.
///
/// - A plain `import os` or `import os.path` binds `os` to itself, so the
///   taint engine can tell an imported module name from any other free name.
///   A `from` or aliased import of the same name takes precedence.
///
/// Relative imports and `*` imports are skipped: the first is project code
/// resolved through summaries, the second binds nothing nameable. Imports
/// inside functions, classes and conditional blocks are collected too; the
/// view is per file, not per scope.
///
/// Label rules are keyed on module-qualified callees (`os.system`,
/// `html.escape`, `pickle.loads`), so classification consults this view to
/// recognise the bare spelling a `from M import n` file uses.
pub(super) fn extract_python_import_paths(tree: &Tree, code: &[u8]) -> HashMap<String, String> {
    let mut out: HashMap<String, String> = HashMap::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        match node.fkind() {
            "import_statement" => {
                let mut cursor = node.walk();
                for item in node.children_by_field_name("name", &mut cursor) {
                    if item.fkind() == "dotted_name" {
                        if let Some(root) = item.named_child(0).and_then(|n| text_of(n, code)) {
                            out.entry(root.clone()).or_insert(root);
                        }
                        continue;
                    }
                    if item.fkind() != "aliased_import" {
                        continue;
                    }
                    if let (Some(path), Some(alias)) = (
                        item.child_by_field_name("name")
                            .and_then(|n| text_of(n, code)),
                        item.child_by_field_name("alias")
                            .and_then(|n| text_of(n, code)),
                    ) {
                        out.insert(alias, path);
                    }
                }
            }
            "import_from_statement" => {
                let Some(module) = node
                    .child_by_field_name("module_name")
                    .filter(|m| m.fkind() == "dotted_name")
                    .and_then(|m| text_of(m, code))
                else {
                    continue;
                };
                let mut cursor = node.walk();
                for item in node.children_by_field_name("name", &mut cursor) {
                    let (name, bound) = match item.fkind() {
                        "dotted_name" => {
                            let Some(n) = text_of(item, code) else {
                                continue;
                            };
                            (n.clone(), n)
                        }
                        "aliased_import" => {
                            let (Some(n), Some(a)) = (
                                item.child_by_field_name("name")
                                    .and_then(|n| text_of(n, code)),
                                item.child_by_field_name("alias")
                                    .and_then(|n| text_of(n, code)),
                            ) else {
                                continue;
                            };
                            (n, a)
                        }
                        _ => continue,
                    };
                    out.insert(bound, format!("{module}.{name}"));
                }
            }
            // Only statement containers can hold an import statement.
            "module"
            | "block"
            | "function_definition"
            | "class_definition"
            | "decorated_definition"
            | "if_statement"
            | "elif_clause"
            | "else_clause"
            | "try_statement"
            | "except_clause"
            | "except_group_clause"
            | "finally_clause"
            | "with_statement"
            | "for_statement"
            | "while_statement" => {
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            _ => {}
        }
    }
    out
}

/// Recognise top-level `const fsp = fs.promises;` /
/// `const fsp = require('fs').promises;` aliasing and add the new local
/// name to the import view as `fs/promises` (or `node:fs/promises`,
/// whichever the source binding spelt).
///
/// The Phase 05 `LabelGate::ImportedFromModule(&["fs/promises", ...])`
/// only consults `local_imports[leading_identifier(callee)]`. Without
/// this extension, `fsp.readFile(x)` evades the gate because `fsp`
/// itself is not an import binding — only the underlying `fs`
/// namespace is.
fn extend_with_promises_alias(tree: &Tree, code: &[u8], out: &mut HashMap<String, String>) {
    let root = tree.root_node();
    let mut top_cursor = root.walk();
    for child in root.children(&mut top_cursor) {
        if !matches!(
            child.fkind(),
            "lexical_declaration" | "variable_declaration"
        ) {
            continue;
        }
        let mut decl_cursor = child.walk();
        for decl in child.children(&mut decl_cursor) {
            if decl.fkind() != "variable_declarator" {
                continue;
            }
            let (Some(name_node), Some(value_node)) = (
                decl.child_by_field_name("name"),
                decl.child_by_field_name("value"),
            ) else {
                continue;
            };
            if name_node.fkind() != "identifier" {
                continue;
            }
            let Some(local_name) = text_of(name_node, code) else {
                continue;
            };
            if value_node.fkind() != "member_expression" {
                continue;
            }
            let property = value_node
                .child_by_field_name("property")
                .and_then(|p| text_of(p, code));
            if property.as_deref() != Some("promises") {
                continue;
            }
            let Some(obj) = value_node.child_by_field_name("object") else {
                continue;
            };
            let Some(source) = promises_alias_source(obj, code, out) else {
                continue;
            };
            // Don't override an existing import entry for the same name —
            // an explicit import of `fsp` from `fs/promises` already says
            // what we'd be inferring here.
            out.entry(local_name).or_insert(source);
        }
    }
}

/// Resolve the object side of a `<lhs> = <obj>.promises` member-expression
/// to a source-module string when `<obj>` is a known `fs` binding.
///
/// Recognised shapes:
/// - identifier `X` where `local_imports[X]` is `fs` or `node:fs`
/// - `require('fs')` / `require("node:fs")` call expression
fn promises_alias_source(
    obj: Node,
    code: &[u8],
    imports_so_far: &HashMap<String, String>,
) -> Option<String> {
    match obj.fkind() {
        "identifier" => {
            let id = text_of(obj, code)?;
            let module = imports_so_far.get(&id)?;
            map_fs_module_to_promises(module)
        }
        "call_expression" => {
            let func = obj.child_by_field_name("function")?;
            if text_of(func, code).as_deref() != Some("require") {
                return None;
            }
            let args = obj.child_by_field_name("arguments")?;
            let mut cursor = args.walk();
            for arg in args.children(&mut cursor) {
                if !matches!(arg.fkind(), "string" | "template_string") {
                    continue;
                }
                let raw = text_of(arg, code)?;
                let spec = raw.trim_matches(|c: char| c == '\'' || c == '"' || c == '`');
                return map_fs_module_to_promises(spec);
            }
            None
        }
        _ => None,
    }
}

fn map_fs_module_to_promises(module: &str) -> Option<String> {
    if module.eq_ignore_ascii_case("fs") {
        Some("fs/promises".to_string())
    } else if module.eq_ignore_ascii_case("node:fs") {
        Some("node:fs/promises".to_string())
    } else {
        None
    }
}

//  Import binding extraction

/// Walk the top-level AST nodes and collect import alias bindings:
///
/// - ES6: `import { A as B } from 'mod'` → B → ImportBinding { original: A, module: mod }
/// - CommonJS: `const { A: B } = require('mod')` → B → ImportBinding { original: A, module: mod }
///
/// Only aliased (renamed) bindings are recorded, same-name imports (e.g.
/// `import { exec }`) are already resolvable by their original name.
pub(super) fn extract_import_bindings(tree: &Tree, code: &[u8]) -> ImportBindings {
    let mut bindings = ImportBindings::new();
    let root = tree.root_node();
    let mut cursor = root.walk();

    for child in root.children(&mut cursor) {
        match child.fkind() {
            // ES6: import { A as B } from 'mod'
            "import_statement" => {
                let source_str = child
                    .child_by_field_name("source")
                    .and_then(|s| text_of(s, code))
                    .map(|s| s.trim_matches(|c| c == '\'' || c == '"').to_string());

                let mut c1 = child.walk();
                for clause_child in child.children(&mut c1) {
                    if clause_child.fkind() != "import_clause" {
                        continue;
                    }
                    let mut c2 = clause_child.walk();
                    for part in clause_child.children(&mut c2) {
                        if part.fkind() != "named_imports" {
                            continue;
                        }
                        let mut c3 = part.walk();
                        for spec in part.children(&mut c3) {
                            if spec.fkind() != "import_specifier" {
                                continue;
                            }
                            let original = spec
                                .child_by_field_name("name")
                                .and_then(|n| text_of(n, code));
                            let alias = spec
                                .child_by_field_name("alias")
                                .and_then(|a| text_of(a, code));
                            if let (Some(orig), Some(al)) = (original, alias) {
                                if orig != al {
                                    bindings.insert(
                                        al,
                                        ImportBinding {
                                            original: orig,
                                            module_path: source_str.clone(),
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
            }
            // CommonJS: const { A: B } = require('mod')
            "lexical_declaration" | "variable_declaration" => {
                let mut c1 = child.walk();
                for decl in child.children(&mut c1) {
                    if decl.fkind() != "variable_declarator" {
                        continue;
                    }
                    let (pattern, value) = match (
                        decl.child_by_field_name("name"),
                        decl.child_by_field_name("value"),
                    ) {
                        (Some(p), Some(v)) => (p, v),
                        _ => continue,
                    };
                    if pattern.fkind() != "object_pattern" {
                        continue;
                    }
                    let module_path = extract_require_module(value, code);
                    if module_path.is_none() {
                        continue;
                    }
                    let mut c2 = pattern.walk();
                    for pair in pattern.children(&mut c2) {
                        if pair.fkind() != "pair_pattern" {
                            continue;
                        }
                        let key = pair
                            .child_by_field_name("key")
                            .and_then(|n| text_of(n, code));
                        let val = pair
                            .child_by_field_name("value")
                            .and_then(|n| text_of(n, code));
                        if let (Some(orig), Some(al)) = (key, val) {
                            if orig != al {
                                bindings.insert(
                                    al,
                                    ImportBinding {
                                        original: orig,
                                        module_path: module_path.clone(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            // Python: from module import A as B
            "import_from_statement" => {
                // Extract module path from the module_name field.
                let module_path = child
                    .child_by_field_name("module_name")
                    .and_then(|m| text_of(m, code));

                let mut c1 = child.walk();
                for part in child.children(&mut c1) {
                    if part.fkind() != "aliased_import" {
                        continue;
                    }
                    let original = part
                        .child_by_field_name("name")
                        .and_then(|n| text_of(n, code));
                    let alias = part
                        .child_by_field_name("alias")
                        .and_then(|a| text_of(a, code));
                    if let (Some(orig), Some(al)) = (original, alias) {
                        if orig != al {
                            bindings.insert(
                                al,
                                ImportBinding {
                                    original: orig,
                                    module_path: module_path.clone(),
                                },
                            );
                        }
                    }
                }
            }
            // PHP: use Namespace\ClassName as Alias;
            "namespace_use_declaration" => {
                let mut c1 = child.walk();
                for clause in child.children(&mut c1) {
                    if clause.fkind() != "namespace_use_clause" {
                        continue;
                    }
                    // The alias is accessed via the "alias" field (a `name` node).
                    // The qualified name has no field, find it by kind.
                    let alias_node = clause.child_by_field_name("alias");
                    let mut c2 = clause.walk();
                    let qname_node = clause
                        .children(&mut c2)
                        .find(|n| n.fkind() == "qualified_name" || n.fkind() == "name");
                    if let (Some(qn), Some(alias_n)) = (qname_node, alias_node) {
                        let full_path = text_of(qn, code);
                        let alias = text_of(alias_n, code);
                        if let (Some(path_str), Some(al)) = (full_path, alias) {
                            // Extract the last segment as the original name.
                            let orig = path_str
                                .rsplit('\\')
                                .next()
                                .unwrap_or(&path_str)
                                .to_string();
                            if orig != al {
                                bindings.insert(
                                    al,
                                    ImportBinding {
                                        original: orig,
                                        module_path: Some(path_str),
                                    },
                                );
                            }
                        }
                    }
                }
            }
            // Rust: use crate::module::func as alias;
            "use_declaration" => {
                // Walk all descendants looking for use_as_clause nodes
                // (may be nested inside use_list / scoped_use_list).
                let mut stack = vec![child];
                while let Some(node) = stack.pop() {
                    if node.fkind() == "use_as_clause" {
                        let path_node = node.child_by_field_name("path");
                        let alias_node = node.child_by_field_name("alias");
                        if let (Some(p), Some(a)) = (path_node, alias_node) {
                            let path_text = text_of(p, code);
                            let alias_text = text_of(a, code);
                            if let (Some(path_str), Some(al)) = (path_text, alias_text) {
                                // Extract the last segment of the path as the original name.
                                let orig = path_str
                                    .rsplit("::")
                                    .next()
                                    .unwrap_or(&path_str)
                                    .to_string();
                                if orig != al {
                                    bindings.insert(
                                        al,
                                        ImportBinding {
                                            original: orig,
                                            module_path: Some(path_str),
                                        },
                                    );
                                }
                            }
                        }
                    } else {
                        let mut c1 = node.walk();
                        for ch in node.children(&mut c1) {
                            stack.push(ch);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    bindings
}

/// Walk the AST and collect promisify-alias bindings for JS/TS.
///
/// Recognises declarations of the forms:
///   - `const alias = util.promisify(wrapped)`
///   - `const alias = promisify(wrapped)`   (when `promisify` was destructured
///     from `util`, matched structurally without tracking the import)
///
/// The `wrapped` callee is stored as its canonical textual form (e.g.
/// `child_process.exec`).  Only single-argument calls are captured; wrappers
/// that rename more than the first argument are skipped conservatively.
///
/// The walk recurses through function bodies so aliases declared inside a
/// handler are still recorded (they are file-local bindings regardless).
pub(super) fn extract_promisify_aliases(tree: &Tree, code: &[u8]) -> PromisifyAliases {
    let mut aliases = PromisifyAliases::new();
    let mut stack = vec![tree.root_node()];
    while let Some(node) = stack.pop() {
        match node.fkind() {
            "lexical_declaration" | "variable_declaration" => {
                let mut c = node.walk();
                for decl in node.children(&mut c) {
                    if decl.fkind() != "variable_declarator" {
                        continue;
                    }
                    let (name_node, value_node) = match (
                        decl.child_by_field_name("name"),
                        decl.child_by_field_name("value"),
                    ) {
                        (Some(n), Some(v)) => (n, v),
                        _ => continue,
                    };
                    if name_node.fkind() != "identifier" {
                        continue;
                    }
                    let alias_name = match text_of(name_node, code) {
                        Some(s) => s,
                        None => continue,
                    };
                    if let Some(wrapped) = extract_promisify_wrapped(value_node, code) {
                        aliases.insert(alias_name, PromisifyAlias { wrapped });
                    }
                }
            }
            "assignment_expression" => {
                let (Some(lhs), Some(rhs)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    continue;
                };
                if lhs.fkind() != "identifier" {
                    continue;
                }
                let alias_name = match text_of(lhs, code) {
                    Some(s) => s,
                    None => continue,
                };
                if let Some(wrapped) = extract_promisify_wrapped(rhs, code) {
                    aliases.insert(alias_name, PromisifyAlias { wrapped });
                }
            }
            _ => {}
        }
        let mut c = node.walk();
        for child in node.children(&mut c) {
            stack.push(child);
        }
    }
    aliases
}

/// If `value` is a call expression of the shape `util.promisify(X)` or
/// `promisify(X)`, return the textual representation of `X` (`child_process.exec`,
/// `fs.readFile`, `foo`).  Otherwise `None`.
fn extract_promisify_wrapped(value: Node, code: &[u8]) -> Option<String> {
    if value.fkind() != "call_expression" {
        return None;
    }
    let func = value.child_by_field_name("function")?;
    let func_text = match func.fkind() {
        "identifier" => text_of(func, code)?,
        "member_expression" => member_expr_text(func, code)?,
        _ => return None,
    };
    let matches = matches!(func_text.as_str(), "util.promisify" | "promisify");
    if !matches {
        return None;
    }
    let args = value.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut wrapped: Option<String> = None;
    let mut arg_count = 0;
    for arg in args.children(&mut cursor) {
        if arg.is_extra() {
            continue;
        }
        match arg.fkind() {
            "," | "(" | ")" => continue,
            _ => {}
        }
        arg_count += 1;
        if arg_count == 1 {
            wrapped = match arg.fkind() {
                "identifier" => text_of(arg, code),
                "member_expression" => member_expr_text(arg, code),
                _ => None,
            };
        }
    }
    if arg_count != 1 {
        return None;
    }
    wrapped
}

/// Extract the module path from a `require('...')` call expression.
fn extract_require_module(node: Node, code: &[u8]) -> Option<String> {
    if node.fkind() != "call_expression" {
        return None;
    }
    let func = node.child_by_field_name("function")?;
    let func_text = text_of(func, code)?;
    if func_text != "require" {
        return None;
    }
    let args = node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for arg in args.children(&mut cursor) {
        if arg.fkind() == "string" || arg.fkind() == "template_string" {
            return text_of(arg, code).map(|s| {
                s.trim_matches(|c| c == '\'' || c == '"' || c == '`')
                    .to_string()
            });
        }
    }
    None
}

/// Per-file Rust scan: did the file `use` a join-style macro from `tokio` or
/// `futures`? Returns the crate prefix to use when the file calls a bare
/// `join!` / `try_join!` macro.
///
/// Rationale: tree-sitter records `tokio::join!(...)` with a fully qualified
/// `macro` field text, but `use tokio::join; ... join!(a, b)` records the
/// bare leaf. Without this lookup, the SSA-level promise-combinator
/// recogniser (`crate::labels::is_promise_combinator`) misses the bare form
/// and the macro's argument taint is dropped. Conservative: returns `None`
/// when both `tokio::<name>` and `futures::<name>` are imported (ambiguous)
/// or when neither is, leaving the bare `join` callee alone.
pub(super) fn rust_bare_join_crate_prefix(
    root: Node,
    code: &[u8],
    leaf: &str,
) -> Option<&'static str> {
    if !matches!(leaf, "join" | "try_join") {
        return None;
    }
    let mut cursor = root.walk();
    let mut tokio_seen = false;
    let mut futures_seen = false;
    for child in root.children(&mut cursor) {
        if child.fkind() != "use_declaration" {
            continue;
        }
        if rust_use_decl_imports_leaf(child, code, "tokio", leaf) {
            tokio_seen = true;
        }
        if rust_use_decl_imports_leaf(child, code, "futures", leaf) {
            futures_seen = true;
        }
    }
    match (tokio_seen, futures_seen) {
        (true, false) => Some("tokio"),
        (false, true) => Some("futures"),
        _ => None,
    }
}

/// True when `use_decl` brings `<crate_prefix>::<leaf>` into scope.
///
/// Recognises the common shapes:
/// * `use tokio::join;`                          → leaf at the path tail
/// * `use tokio::{join, select};`                → leaf inside a use_list
/// * `use tokio::join as my_join;`               → aliased; we detect the
///   original path even though the aliased name is unused (the macro is
///   typically invoked under its alias, but if the alias and the bare form
///   collide the rewrite is still safe).
/// * `use tokio::*;` is NOT recognised — wildcard imports are too permissive
///   for the bare-leaf rewrite to stay precise.
fn rust_use_decl_imports_leaf(use_decl: Node, code: &[u8], crate_prefix: &str, leaf: &str) -> bool {
    let mut stack = vec![use_decl];
    while let Some(node) = stack.pop() {
        match node.fkind() {
            // `use tokio::join;` — argument is a `scoped_identifier`.
            "scoped_identifier" => {
                if scoped_identifier_matches(node, code, crate_prefix, leaf) {
                    return true;
                }
            }
            // `use tokio::{join, select};` — the `path` field is `tokio`,
            // and a `use_list` enumerates leaves.
            "scoped_use_list" => {
                let path_ok = node
                    .child_by_field_name("path")
                    .and_then(|p| text_of(p, code))
                    .as_deref()
                    == Some(crate_prefix);
                if path_ok && let Some(list) = node.child_by_field_name("list") {
                    let mut lc = list.walk();
                    for entry in list.named_children(&mut lc) {
                        match entry.fkind() {
                            "identifier" if text_of(entry, code).as_deref() == Some(leaf) => {
                                return true;
                            }
                            "use_as_clause"
                                if entry
                                    .child_by_field_name("path")
                                    .and_then(|p| text_of(p, code))
                                    .as_deref()
                                    == Some(leaf) =>
                            {
                                return true;
                            }
                            _ => {}
                        }
                    }
                }
            }
            // `use tokio::join as my_join;` — aliased clause sits directly
            // under the use_declaration; check the path side.
            "use_as_clause" => {
                if let Some(p) = node.child_by_field_name("path")
                    && p.fkind() == "scoped_identifier"
                    && scoped_identifier_matches(p, code, crate_prefix, leaf)
                {
                    return true;
                }
            }
            _ => {
                // Walk children for nested groups (`use a::{b::{c, d}}`).
                let mut c = node.walk();
                for ch in node.children(&mut c) {
                    stack.push(ch);
                }
            }
        }
    }
    false
}

fn scoped_identifier_matches(node: Node, code: &[u8], crate_prefix: &str, leaf: &str) -> bool {
    let path_text = node
        .child_by_field_name("path")
        .and_then(|p| text_of(p, code));
    let leaf_text = node
        .child_by_field_name("name")
        .and_then(|n| text_of(n, code));
    matches!((path_text.as_deref(), leaf_text.as_deref()),
        (Some(p), Some(l)) if p == crate_prefix && l == leaf)
}

//  === PUBLIC ENTRY POINT =================================================

/// Python modules whose `abort` helper always raises an `HTTPException`.
const PYTHON_ABORT_MODULES: &[&str] = &[
    "flask",
    "quart",
    "werkzeug",
    "werkzeug.exceptions",
    "bottle",
    "flask_restful",
    "flask_restx",
];

/// Local names bound to a never-returning Python framework `abort` helper:
/// `from flask import abort` binds `abort`, `from werkzeug.exceptions import
/// abort as deny` binds `deny`.  Function-level imports count too, since the
/// binding is what the call site resolves against.  Wildcard and relative
/// imports are ignored.
pub(super) fn collect_python_noreturn_imports(root: Node, code: &[u8]) -> HashSet<String> {
    let mut out = HashSet::new();
    if !code.windows(5).any(|w| w == b"abort") {
        return out;
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.fkind() == "import_from_statement" {
            let from_abort_module = node
                .child_by_field_name("module_name")
                .filter(|m| m.fkind() == "dotted_name")
                .and_then(|m| text_of(m, code))
                .is_some_and(|m| PYTHON_ABORT_MODULES.contains(&m.as_str()));
            if from_abort_module {
                let mut c = node.walk();
                for name in node.children_by_field_name("name", &mut c) {
                    match name.fkind() {
                        "dotted_name" if text_of(name, code).as_deref() == Some("abort") => {
                            out.insert("abort".to_string());
                        }
                        "aliased_import" => {
                            let original = name
                                .child_by_field_name("name")
                                .and_then(|n| text_of(n, code));
                            let alias = name
                                .child_by_field_name("alias")
                                .and_then(|a| text_of(a, code));
                            if original.as_deref() == Some("abort")
                                && let Some(alias) = alias
                            {
                                out.insert(alias);
                            }
                        }
                        _ => {}
                    }
                }
            }
            continue;
        }
        // Imports are statements; expressions never contain one.
        if node.fkind().ends_with("expression") || node.fkind() == "call" {
            continue;
        }
        let mut c = node.walk();
        for ch in node.named_children(&mut c) {
            stack.push(ch);
        }
    }
    out
}

// ── Go import view ──────────────────────────────────────────────────────────
//
// Go label rules, gates and pattern rules are keyed on the name a package
// gets by default (`template.New.Parse`, `exec.Command`), so a file that
// imports `text_template "text/template"` spells every call differently and
// matched nothing.  The view maps each name a file's imports bind to the
// import path, so callers can resolve a qualifier by path and rewrite an
// alias to the default name.
//
// Blank imports (`_ "image/png"`) bind no name.  Dot imports (`. "pkg"`) put
// the package's exported names into file scope unqualified; telling them from
// the file's own functions needs the package's export list, so they are not
// resolved and their calls keep only the labels of the bare name.

/// One name a Go file's imports bind: `name` is how the file spells the
/// package, `path` the import path, `aliased` whether the import names it
/// explicitly (`text_template "text/template"`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct GoImport {
    pub name: String,
    pub path: String,
    pub aliased: bool,
}

/// Every name the import declarations of a Go file bind.  An import without
/// an alias binds each of [`go_package_names`] of its path, since the package
/// clause that really names it is not in the file.
pub(crate) fn go_imports(root: Node, code: &[u8]) -> Vec<GoImport> {
    let mut out = Vec::new();
    let mut cursor = root.walk();
    for decl in root.named_children(&mut cursor) {
        match decl.fkind() {
            "import_declaration" => {}
            "package_clause" | "comment" => continue,
            // Go requires imports before every other declaration.
            _ => break,
        }
        let mut specs = Vec::new();
        let mut dw = decl.walk();
        for child in decl.named_children(&mut dw) {
            match child.fkind() {
                "import_spec" => specs.push(child),
                "import_spec_list" => {
                    let mut lw = child.walk();
                    specs.extend(
                        child
                            .named_children(&mut lw)
                            .filter(|s| s.fkind() == "import_spec"),
                    );
                }
                _ => {}
            }
        }
        for spec in specs {
            let Some(path) = spec
                .child_by_field_name("path")
                .and_then(|p| text_of(p, code))
            else {
                continue;
            };
            let path = path.trim_matches(|c| c == '"' || c == '`').to_string();
            match spec.child_by_field_name("name") {
                Some(n) if n.fkind() == "package_identifier" => {
                    if let Some(name) = text_of(n, code) {
                        out.push(GoImport {
                            name,
                            path,
                            aliased: true,
                        });
                    }
                }
                // `_` and `.` imports.
                Some(_) => {}
                None => {
                    for name in go_package_names(&path) {
                        out.push(GoImport {
                            name,
                            path: path.clone(),
                            aliased: false,
                        });
                    }
                }
            }
        }
    }
    out
}

/// Candidate package names for a Go import path.  The package clause is not
/// in the path, so this takes the last element, drops a `/vN` major suffix
/// and a `gopkg.in` style `.vN`, and also yields the usual `go-foo` /
/// `foo-go` spellings without the `go` part.  The first entry is the name the
/// label rules use for the package.
pub(crate) fn go_package_names(path: &str) -> Vec<String> {
    let mut elems: Vec<&str> = path.split('/').collect();
    if let Some(last) = elems.last().copied()
        && elems.len() > 1
        && last.len() > 1
        && last.starts_with('v')
        && last[1..].bytes().all(|b| b.is_ascii_digit())
    {
        elems.pop();
    }
    let Some(last) = elems.last().copied() else {
        return Vec::new();
    };
    let mut names = Vec::new();
    let base = last.split(".v").next().unwrap_or(last);
    let mut push = |name: String| {
        if !name.is_empty() && !names.contains(&name) {
            names.push(name);
        }
    };
    push(base.replace(['-', '.'], "_"));
    if let Some(rest) = base
        .strip_prefix("go-")
        .or_else(|| base.strip_prefix("go_"))
    {
        push(rest.replace(['-', '.'], "_"));
    }
    if let Some(rest) = base
        .strip_suffix("-go")
        .or_else(|| base.strip_suffix("_go"))
    {
        push(rest.replace(['-', '.'], "_"));
    }
    names
}

/// The import the Go identifier `ident` names when it qualifies a selector
/// (`ident.F`): the file imports a package under that name and no declaration
/// in scope at `ident` rebinds it (a local, parameter, receiver or result
/// named like the package is not the package).  For AST rules that hold the
/// node; label classification uses the published view instead.
pub(crate) fn go_import_at(ident: Node, code: &[u8]) -> Option<GoImport> {
    if ident.fkind() != "identifier" && ident.fkind() != "package_identifier" {
        return None;
    }
    let name = text_of(ident, code)?;
    let mut root = ident;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let import = go_imports(root, code)
        .into_iter()
        .find(|i| i.name == name)?;
    (!crate::labels::go_name_bound_locally(ident, &name, code)).then_some(import)
}

#[derive(Clone, Copy)]
struct GoDeclaration {
    visible: usize,
    start: usize,
    end: usize,
}

/// First declaration in each Go statement list, cached by name.
#[derive(Default)]
pub(super) struct GoLocalDeclarations(HashMap<usize, HashMap<String, Option<GoDeclaration>>>);

/// Per-thread state of the Go view while a file's CFG is built: the file's
/// imports, and the byte span of the top-level function being built with the
/// import names it rebinds somewhere.
#[derive(Default)]
struct GoImportState {
    package: String,
    imports: Vec<GoImport>,
    has_database_driver: bool,
    append_logs: super::go_append_log::Sites,
    response_bodies: std::collections::HashSet<usize>,
    websocket_destinations: HashMap<usize, &'static [usize]>,
    declarations: GoLocalDeclarations,
    function: Option<(usize, usize, Vec<String>)>,
}

thread_local! {
    static GO_IMPORT_VIEW: std::cell::RefCell<GoImportState> =
        std::cell::RefCell::new(GoImportState::default());
}

/// A path prefix may name the body even when the full selector reads a method.
pub(super) fn go_response_body(selector: Node, candidate: &str) -> bool {
    candidate
        .split_once('.')
        .is_some_and(|(_, field)| field == "Body")
        && GO_IMPORT_VIEW.with_borrow(|s| {
            !s.response_bodies.is_empty()
                && std::iter::successors(Some(selector), |n| n.child_by_field_name("operand"))
                    .any(|n| s.response_bodies.contains(&n.id()))
        })
}

pub(super) fn go_log_payload(call: Node) -> Option<Vec<usize>> {
    GO_IMPORT_VIEW.with_borrow(|s| s.append_logs.sinks.get(&call.id()).cloned())
}

pub(super) fn go_log_source(call: Node, pos: usize) -> Option<(usize, usize)> {
    GO_IMPORT_VIEW.with_borrow(|s| {
        s.append_logs
            .aliased_sources
            .get(&(call.id(), pos))
            .copied()
    })
}

pub(super) fn go_websocket_gate(call: Node) -> Option<crate::labels::GateMatch> {
    GO_IMPORT_VIEW.with_borrow(|state| {
        Some(crate::labels::GateMatch {
            label: DataLabel::Sink(Cap::SSRF),
            payload_args: state.websocket_destinations.get(&call.id())?,
            object_destination_fields: &[],
        })
    })
}

pub(super) fn nested_websocket_calls<'t>(ast: Node<'t>, calls: &mut Vec<Node<'t>>) {
    GO_IMPORT_VIEW.with_borrow(|state| {
        if state.websocket_destinations.is_empty() {
            return;
        }
        let anchor = super::find_call_node(ast, "go");
        let mut pending = vec![ast];
        while let Some(node) = pending.pop() {
            if matches!(node.kind(), "func_literal" | "block") {
                continue;
            }
            if Some(node) != anchor && state.websocket_destinations.contains_key(&node.id()) {
                calls.push(node);
            }
            pending.extend(node.named_children(&mut node.walk()));
        }
    });
}

/// The Go package and named type together identify a method receiver.
pub(super) fn go_method_container(name: &str) -> String {
    GO_IMPORT_VIEW.with(|v| format!("{}::{name}", v.borrow().package))
}

pub(super) fn go_imports_database_driver() -> bool {
    GO_IMPORT_VIEW.with_borrow(|view| view.has_database_driver)
}

pub(super) fn go_database_type(
    qualifier: &str,
    name: &str,
) -> Option<super::params::GoDatabaseHandle> {
    GO_IMPORT_VIEW.with_borrow(|view| {
        // The driver's default name is known. Candidate names guessed from a
        // different import path do not override it. Conflicting owners do.
        let mut owners = view.imports.iter().filter(|i| {
            i.name == qualifier
                && (i.aliased || super::params::database_handle_kind(&i.path, "DB").is_some())
        });
        let owner = owners.next()?;
        if owners.any(|i| i.path != owner.path) {
            return None;
        }
        super::params::database_handle_kind(&owner.path, name)
    })
}

pub(super) fn go_database_local_binding<'t>(
    at: Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<Node<'t>> {
    GO_IMPORT_VIEW.with_borrow_mut(|view| view.declarations.binding(at, name, code))
}

impl GoLocalDeclarations {
    pub(super) fn binding<'t>(
        &mut self,
        at: Node<'t>,
        name: &str,
        code: &[u8],
    ) -> Option<Node<'t>> {
        crate::labels::go_local_binding_with(at, name, code, |list, before| {
            let scope = self.0.entry(list.id()).or_default();
            let decl = if let Some(decl) = scope.get(name) {
                *decl
            } else {
                let found = list.named_children(&mut list.walk()).find_map(|stmt| {
                    let ident = crate::labels::go_declaration_binding(stmt, name, code)?;
                    Some(GoDeclaration {
                        visible: stmt.end_byte(),
                        start: ident.start_byte(),
                        end: ident.end_byte(),
                    })
                });
                scope.insert(name.to_owned(), found);
                found
            }?;
            (decl.visible <= before)
                .then(|| list.descendant_for_byte_range(decl.start, decl.end))
                .flatten()
        })
    }
}

/// Run `f` with the Go file's imports published to label classification.
/// The previous state comes back on drop, so a nested build composes.
pub(crate) fn with_go_imports<R>(imports: Vec<GoImport>, f: impl FnOnce() -> R) -> R {
    with_go_file_imports(
        imports,
        "",
        HashMap::new(),
        Default::default(),
        Default::default(),
        f,
    )
}

/// Publish the file's imports and package identity for the duration of a CFG build.
pub(super) fn with_go_file_imports<R>(
    imports: Vec<GoImport>,
    package: &str,
    websocket_destinations: HashMap<usize, &'static [usize]>,
    append_logs: super::go_append_log::Sites,
    response_bodies: std::collections::HashSet<usize>,
    f: impl FnOnce() -> R,
) -> R {
    struct Restore(Option<GoImportState>);
    impl Drop for Restore {
        fn drop(&mut self) {
            if let Some(prev) = self.0.take() {
                GO_IMPORT_VIEW.with(|v| *v.borrow_mut() = prev);
            }
        }
    }
    let prev = GO_IMPORT_VIEW.with(|v| {
        std::mem::replace(
            &mut *v.borrow_mut(),
            GoImportState {
                has_database_driver: imports
                    .iter()
                    .any(|i| super::params::database_handle_kind(&i.path, "DB").is_some()),
                imports,
                package: package.to_owned(),
                websocket_destinations,
                append_logs,
                response_bodies,
                ..GoImportState::default()
            },
        )
    });
    let _restore = Restore(Some(prev));
    f()
}

/// Enter the Go function or function literal `func` while its CFG is built.
/// The record covers the outermost function around `func`, whose locals its
/// closures see.  Every selector operand in it named like an import that the
/// function also declares somewhere is checked with the scope rules of
/// [`crate::labels::go_name_bound_locally`]; a name some use binds locally is
/// shadowed for the whole function, so `tpl := load(); tpl.Parse(s)` never
/// reads as the package.  A package name is never an operand of anything
/// but a selector, so a name the function never spells outside one cannot
/// be rebound in it and needs no scope walk.  A nested function is already
/// covered.  No guard: functions are built one after the other, so the next
/// one replaces the record, which keeps the recursive builder free of a new
/// local.
#[inline(never)]
pub(crate) fn enter_go_function(func: Node, code: &[u8]) {
    GO_IMPORT_VIEW.with(|v| {
        let mut state = v.borrow_mut();
        if state.imports.is_empty() {
            return;
        }
        let mut outer = func;
        let mut up = func.parent();
        while let Some(p) = up {
            if matches!(
                p.fkind(),
                "function_declaration" | "method_declaration" | "func_literal"
            ) {
                outer = p;
            }
            up = p.parent();
        }
        if state
            .function
            .as_ref()
            .is_some_and(|(start, end, _)| *start <= outer.start_byte() && outer.end_byte() <= *end)
        {
            return;
        }
        let is_import = |name: &str| state.imports.iter().any(|i| i.name == name);
        let mut operands: Vec<(Node, &str)> = Vec::new();
        let mut declared: Vec<&str> = Vec::new();
        let mut stack = vec![outer];
        while let Some(node) = stack.pop() {
            let mut cursor = node.walk();
            let operand = (node.fkind() == "selector_expression")
                .then(|| node.child_by_field_name("operand"))
                .flatten()
                .filter(|o| o.fkind() == "identifier");
            if let Some(op) = operand
                && let Ok(name) = op.utf8_text(code)
                && is_import(name)
            {
                operands.push((op, name));
            }
            if matches!(node.fkind(), "identifier" | "type_identifier")
                && let Ok(name) = node.utf8_text(code)
                && is_import(name)
                && !declared.contains(&name)
            {
                declared.push(name);
            }
            stack.extend(
                node.named_children(&mut cursor)
                    .filter(|c| operand.is_none_or(|o| o.id() != c.id())),
            );
        }
        let mut shadowed: Vec<String> = Vec::new();
        for (op, name) in operands {
            if declared.contains(&name)
                && !shadowed.iter().any(|s| s == name)
                && crate::labels::go_name_bound_locally(op, name, code)
            {
                shadowed.push(name.to_string());
            }
        }
        state.function = Some((outer.start_byte(), outer.end_byte(), shadowed));
    })
}

/// The import the published Go view binds `name` to, unless the function
/// being built rebinds `name` ([`enter_go_function`]).  `None` outside a Go
/// CFG build.
pub(crate) fn go_import_binding(name: &str) -> Option<GoImport> {
    GO_IMPORT_VIEW.with(|v| {
        let state = v.borrow();
        if state
            .function
            .as_ref()
            .is_some_and(|(_, _, shadowed)| shadowed.iter().any(|n| n == name))
        {
            return None;
        }
        state.imports.iter().find(|i| i.name == name).cloned()
    })
}

#[cfg(test)]
mod go_import_view_tests {
    use super::*;

    fn parse(src: &str) -> Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_go::LANGUAGE))
            .unwrap();
        parser.parse(src, None).unwrap()
    }

    fn top_functions(tree: &Tree) -> Vec<Node<'_>> {
        let root = tree.root_node();
        let mut c = root.walk();
        root.named_children(&mut c)
            .filter(|n| n.kind() == "function_declaration")
            .collect()
    }

    #[test]
    fn binds_aliases_default_names_and_skips_blank_and_dot() {
        let src = "package p\n\nimport (\n\ttext_template \"text/template\"\n\t\"os/exec\"\n\t_ \"image/png\"\n\t. \"strings\"\n\t\"gopkg.in/yaml.v3\"\n\t\"github.com/labstack/echo/v4\"\n)\n\nfunc f() {}\n";
        let tree = parse(src);
        let imports = go_imports(tree.root_node(), src.as_bytes());
        let named: Vec<(&str, &str, bool)> = imports
            .iter()
            .map(|i| (i.name.as_str(), i.path.as_str(), i.aliased))
            .collect();
        assert_eq!(
            named,
            vec![
                ("text_template", "text/template", true),
                ("exec", "os/exec", false),
                ("yaml", "gopkg.in/yaml.v3", false),
                ("echo", "github.com/labstack/echo/v4", false),
            ]
        );
    }

    #[test]
    fn package_names_drop_version_and_go_affixes() {
        assert_eq!(go_package_names("text/template"), vec!["template"]);
        assert_eq!(go_package_names("github.com/go-chi/chi/v5"), vec!["chi"]);
        assert_eq!(
            go_package_names("github.com/mattn/go-sqlite3"),
            vec!["go_sqlite3", "sqlite3"]
        );
    }

    #[test]
    fn identifier_resolves_unless_a_local_rebinds_it() {
        let src = "package p\n\nimport tpl \"text/template\"\n\nfunc a(s string) { tpl.New(\"a\").Parse(s) }\n\nfunc b(tpl fake, s string) { tpl.Parse(s) }\n";
        let tree = parse(src);
        let mut operands = Vec::new();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "selector_expression"
                && let Some(o) = n.child_by_field_name("operand")
                && o.kind() == "identifier"
            {
                operands.push(o);
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        operands.sort_by_key(|o| o.start_byte());
        let resolved: Vec<Option<String>> = operands
            .iter()
            .map(|o| go_import_at(*o, src.as_bytes()).map(|i| i.path))
            .collect();
        assert_eq!(resolved, vec![Some("text/template".to_string()), None]);
    }

    #[test]
    fn function_that_rebinds_an_import_name_shadows_it() {
        let src = "package p\n\nimport tpl \"text/template\"\n\nfunc a(s string) { tpl.New(\"a\").Parse(s) }\n\nfunc b(s string) { tpl := load(); tpl.Parse(s) }\n";
        let tree = parse(src);
        let code = src.as_bytes();
        let funcs = top_functions(&tree);
        with_go_imports(go_imports(tree.root_node(), code), || {
            enter_go_function(funcs[0], code);
            assert_eq!(
                go_import_binding("tpl").map(|i| i.path),
                Some("text/template".to_string())
            );
            enter_go_function(funcs[1], code);
            assert_eq!(go_import_binding("tpl"), None);
            enter_go_function(funcs[0], code);
            assert!(go_import_binding("tpl").is_some());
        });
        assert_eq!(go_import_binding("tpl"), None);
    }

    #[test]
    fn closure_entered_alone_sees_the_locals_of_its_function() {
        let src = "package p\n\nimport osexec \"os/exec\"\n\nfunc a(c string) {\n\tosexec := runner{}\n\tgo func() { osexec.Command(c) }()\n}\n\nfunc b(c string) { osexec.Command(c) }\n";
        let tree = parse(src);
        let code = src.as_bytes();
        let funcs = top_functions(&tree);
        let mut closure = None;
        let mut stack = vec![funcs[0]];
        while let Some(n) = stack.pop() {
            if n.kind() == "func_literal" {
                closure = Some(n);
            }
            let mut c = n.walk();
            stack.extend(n.named_children(&mut c));
        }
        with_go_imports(go_imports(tree.root_node(), code), || {
            enter_go_function(funcs[1], code);
            assert!(go_import_binding("osexec").is_some());
            enter_go_function(closure.unwrap(), code);
            assert_eq!(go_import_binding("osexec"), None);
        });
    }
}

#[cfg(test)]
mod python_import_path_tests {
    use super::*;

    fn paths(src: &str) -> HashMap<String, String> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        extract_python_import_paths(&tree, src.as_bytes())
    }

    #[test]
    fn from_imports_bind_the_qualified_path() {
        let p =
            paths("from subprocess import check_output, Popen as P\nfrom os.path import abspath\n");
        assert_eq!(p["check_output"], "subprocess.check_output");
        assert_eq!(p["P"], "subprocess.Popen");
        assert_eq!(p["abspath"], "os.path.abspath");
        assert!(!p.contains_key("Popen"));
    }

    #[test]
    fn plain_module_imports_bind_their_root_name_to_itself() {
        let p = paths(
            "import os\nimport os.path\nimport posixpath\nimport numpy.linalg as la\nimport yaml as y\n",
        );
        assert_eq!(p.len(), 4);
        assert_eq!(p["os"], "os");
        assert_eq!(p["posixpath"], "posixpath");
        assert_eq!(p["la"], "numpy.linalg");
        assert_eq!(p["y"], "yaml");
    }

    #[test]
    fn a_from_import_keeps_its_path_next_to_a_plain_import() {
        for src in [
            "import path\nfrom os import path\n",
            "from os import path\nimport path\n",
        ] {
            assert_eq!(paths(src)["path"], "os.path", "{src}");
        }
    }

    #[test]
    fn relative_and_star_imports_are_skipped() {
        let p = paths("from . import helper\nfrom .db import get\nfrom os import *\n");
        assert!(p.is_empty());
    }

    #[test]
    fn imports_inside_functions_and_try_blocks_are_collected() {
        let p = paths(
            "try:\n    from json import loads\nexcept ImportError:\n    pass\n\
             def f():\n    from pickle import loads as pl\n    if True:\n        from html import escape\n",
        );
        assert_eq!(p["loads"], "json.loads");
        assert_eq!(p["pl"], "pickle.loads");
        assert_eq!(p["escape"], "html.escape");
    }
}
