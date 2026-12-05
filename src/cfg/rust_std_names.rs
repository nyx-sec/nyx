//! File-level names used to recognize Rust standard library operations.
use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::literals::rust_paths::{StdPathNames, is_std_path, std_path_names, use_bindings};
use std::cell::Cell;
use tree_sitter::Node;

#[derive(Clone, Copy, Default)]
struct Names {
    paths: StdPathNames,
    command_import: bool,
    command_methods_ambiguous: bool,
    vector_scope: bool,
    fs_import: bool,
    hash_map_import: bool,
    tree_map_import: bool,
    map_scope_available: bool,
    collection_method_ambiguous: bool,
    format_rebound: bool,
    quote_names_ambiguous: bool,
    scalar_rebound: bool,
    match_methods_ambiguous: bool,
    match_glob_import: bool,
    opaque_item_scope: bool,
    opaque_mutation_scope: bool,
    has_string_mutation: bool,
}

thread_local! {
    static NAMES: Cell<Names> = Cell::new(Names::default());
}

pub(super) fn with_file_scope<R>(
    root: Node,
    code: &[u8],
    project: super::RustProjectScope,
    build: impl FnOnce() -> R,
) -> R {
    struct Restore(Names);
    impl Drop for Restore {
        fn drop(&mut self) {
            NAMES.set(self.0);
        }
    }
    let mut names = Names {
        paths: std_path_names(root, code),
        vector_scope: project.standard_vectors && !root.has_error(),
        map_scope_available: project.standard_maps && !root.has_error(),
        match_methods_ambiguous: code.windows(9).any(|w| w == b"macro_use"),
        ..Names::default()
    };
    let mut command_rebound = false;
    let mut fs_rebound = false;
    let mut pending = vec![root];
    while let Some(n) = pending.pop() {
        if matches!(
            n.fkind(),
            "attribute_item"
                | "inner_attribute_item"
                | "trait_item"
                | "macro_definition"
                | "extern_crate_declaration"
        ) || n.fkind() == "macro_invocation"
            && n.parent().is_some_and(|p| {
                p.fkind() == "source_file"
                    || p.fkind() == "expression_statement"
                        && p.parent()
                            .is_some_and(|scope| scope.fkind() == "source_file")
            })
        {
            names.map_scope_available = false;
        }
        match n.fkind() {
            "field_identifier" if !names.has_string_mutation => {
                names.has_string_mutation = node_str(n, code).is_some_and(|s| {
                    matches!(s.trim_start_matches("r#"), "clear" | "push" | "push_str")
                });
            }
            "use_declaration" => {
                let mut bindings = Vec::new();
                if let Some(arg) = n.child_by_field_name("argument") {
                    use_bindings(arg, "", code, &mut bindings);
                }
                for (name, path) in bindings {
                    let path = path.trim_start_matches("::");
                    // A trait brought into scope can supply an array's own
                    // contains method ahead of the slice method reached by deref.
                    names.collection_method_ambiguous |=
                        !path.starts_with("std::") && !path.starts_with("core::");
                    let name = name.strip_prefix("r#").unwrap_or(&name);
                    names.vector_scope &= !matches!(name, "vec" | "std" | "*")
                        && (name != "Command" || path == "std::process::Command");
                    let top_level = n.parent().is_some_and(|p| p.fkind() == "source_file");
                    match (name, path) {
                        ("HashMap", "std::collections::HashMap") if top_level => {
                            names.hash_map_import = true
                        }
                        ("BTreeMap", "std::collections::BTreeMap") if top_level => {
                            names.tree_map_import = true
                        }
                        ("HashMap" | "BTreeMap" | "std" | "core" | "*", _) => {
                            names.map_scope_available = false
                        }
                        _ if !path.starts_with("std::") && !path.starts_with("core::") => {
                            names.map_scope_available = false
                        }
                        _ => {}
                    }
                    names.quote_names_ambiguous |= matches!(name, "str" | "std" | "alloc")
                        || (name == "*" && !path.starts_with("std::"));
                    // An imported trait can supply a by-value builder method before
                    // the inherent method that borrows a standard Command.
                    names.command_methods_ambiguous |=
                        matches!(name, "std" | "tokio" | "async_process" | "*")
                            || !(path.starts_with("std::")
                                || path.starts_with("core::")
                                || matches!(
                                    path,
                                    "tokio::process::Command" | "async_process::Command"
                                )
                                || super::rust_request::known_match_import(path));
                    names.match_glob_import |= name == "*";
                    names.match_methods_ambiguous |= !super::rust_request::known_match_import(path)
                        || matches!(name, "str" | "char" | "std" | "alloc")
                        || (name == "String"
                            && !matches!(path, "std::string::String" | "alloc::string::String"));
                    match name {
                        "Command"
                            if matches!(
                                path,
                                "std::process::Command"
                                    | "tokio::process::Command"
                                    | "async_process::Command"
                            ) =>
                        {
                            names.command_import = true
                        }
                        "Command" => command_rebound = true,
                        "fs" if matches!(path, "std::fs" | "tokio::fs") => names.fs_import = true,
                        "fs" => fs_rebound = true,
                        "format" if !matches!(path, "std::format" | "alloc::format") => {
                            names.format_rebound = true
                        }
                        n if primitive(n) => names.scalar_rebound = true,
                        _ => {}
                    }
                }
                continue;
            }
            // Item and statement macros can introduce traits or rebind a name.
            // An attribute can rewrite the checked code or remove the guard.
            "attribute_item" | "inner_attribute_item" => {
                names.opaque_item_scope = true;
                names.opaque_mutation_scope |= !builtin_derive(n, code);
                names.vector_scope = false;
            }
            "macro_invocation" => {
                let opaque = n.parent().is_some_and(|parent| {
                    matches!(
                        parent.fkind(),
                        "source_file" | "declaration_list" | "block" | "expression_statement"
                    )
                });
                // A standard vec! that is the final value of a branch cannot
                // introduce a binding for a later statement.
                let vector_tail = n
                    .child_by_field_name("macro")
                    .and_then(|m| node_str(m, code))
                    == Some("vec")
                    && n.parent().is_some_and(|p| {
                        p.fkind() == "block"
                            && p.parent().is_some_and(|p| {
                                matches!(p.fkind(), "if_expression" | "else_clause")
                            })
                    });
                names.vector_scope &= !opaque || vector_tail;
                names.opaque_item_scope |= opaque;
                names.opaque_mutation_scope |= opaque;
            }
            "extern_crate_declaration" => {
                names.match_methods_ambiguous = true;
                names.command_methods_ambiguous = true;
            }
            "struct_item" | "enum_item" | "type_item" | "mod_item" | "trait_item"
            | "union_item" | "type_parameter" | "associated_type" | "macro_definition" => {
                names.collection_method_ambiguous |= n.fkind() == "trait_item";
                if let Some(name) = n
                    .child_by_field_name("name")
                    .and_then(|n| node_str(n, code))
                {
                    let name = name.strip_prefix("r#").unwrap_or(name);
                    // A trait method taking self can win over an inherent method
                    // taking &self, even on a standard String.
                    names.match_methods_ambiguous |=
                        matches!(n.fkind(), "trait_item" | "macro_definition")
                            || matches!(name, "String" | "str" | "char" | "std" | "alloc");
                    names.map_scope_available &=
                        !matches!(name, "std" | "core" | "HashMap" | "BTreeMap");
                    names.command_methods_ambiguous |= n.fkind() == "trait_item"
                        || matches!(name, "std" | "tokio" | "async_process");
                    command_rebound |= name == "Command";
                    fs_rebound |= name == "fs";
                    names.quote_names_ambiguous |= matches!(name, "str" | "std" | "alloc");
                    names.format_rebound |= name == "format";
                    names.vector_scope &= n.fkind() != "macro_definition"
                        && !matches!(name, "std" | "Command" | "vec");
                    names.scalar_rebound |= primitive(name);
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        pending.extend(n.named_children(&mut cursor));
    }
    names.command_import &= !command_rebound;
    names.fs_import &= !fs_rebound;
    let _restore = Restore(NAMES.replace(names));
    super::rust_string_mutation::with_scope(root, code, || {
        super::rust_shell_words::with_helpers(root, code, build)
    })
}

fn primitive(s: &str) -> bool {
    matches!(
        super::params::rust_primitive_to_kind(s),
        Some(crate::ssa::type_facts::TypeKind::Int | crate::ssa::type_facts::TypeKind::Bool)
    )
}

pub(super) fn match_methods_available() -> bool {
    !NAMES.get().match_methods_ambiguous
}

fn builtin_derive(attr: Node, code: &[u8]) -> bool {
    let Some(attribute) = attr.named_child(0) else {
        return false;
    };
    let Some(name) = attribute.named_child(0) else {
        return false;
    };
    let Some(args) = attribute.child_by_field_name("arguments") else {
        return false;
    };
    name.fkind() == "identifier" && node_str(name, code) == Some("derive") && {
        let mut c = args.walk();
        args.children(&mut c).all(|n| {
            n.is_extra()
                || matches!(n.fkind(), "(" | ")" | ",")
                || n.fkind() == "identifier"
                    && matches!(
                        node_str(n, code),
                        Some(
                            "Clone"
                                | "Copy"
                                | "Debug"
                                | "Default"
                                | "PartialEq"
                                | "Eq"
                                | "PartialOrd"
                                | "Ord"
                                | "Hash"
                        )
                    )
        })
    }
}

pub(super) fn string_methods_available() -> bool {
    let names = NAMES.get();
    names.has_string_mutation && !names.match_methods_ambiguous && !names.opaque_mutation_scope
}

pub(super) fn redirect_methods_available() -> bool {
    let names = NAMES.get();
    !names.match_methods_ambiguous && !names.opaque_item_scope
}

pub(super) fn match_format_available() -> bool {
    !NAMES.get().match_glob_import && format_macro("format")
}

pub(super) fn quote_names_ambiguous() -> bool {
    NAMES.get().quote_names_ambiguous
}

pub(super) fn map_scope_available() -> bool {
    NAMES.get().map_scope_available
}

pub(super) fn map_block_macros() -> bool {
    NAMES.get().opaque_item_scope
}

pub(super) fn map_constructor(name: &str) -> bool {
    let names = NAMES.get();
    match name {
        "HashMap::new" => names.hash_map_import,
        "BTreeMap::new" => names.tree_map_import,
        "std::collections::HashMap::new"
        | "::std::collections::HashMap::new"
        | "std::collections::BTreeMap::new"
        | "::std::collections::BTreeMap::new" => true,
        _ => false,
    }
}

pub(super) fn collection_method_ambiguous() -> bool {
    let names = NAMES.get();
    names.collection_method_ambiguous || names.quote_names_ambiguous
}

pub(super) fn scalar_names_rebound() -> bool {
    NAMES.get().scalar_rebound
}

pub(super) fn format_macro(name: &str) -> bool {
    match name.trim_start_matches("::") {
        "format" => !NAMES.get().format_rebound,
        "std::format" | "alloc::format" => true,
        _ => false,
    }
}

pub(super) fn standard_vector_arguments() -> bool {
    let names = NAMES.get();
    names.vector_scope && !names.command_methods_ambiguous
}

pub(super) fn fixed_command_methods_available() -> bool {
    let names = NAMES.get();
    !names.command_methods_ambiguous && !names.opaque_mutation_scope
}

pub(super) fn command_type(name: &str) -> bool {
    match name.trim_start_matches("::") {
        "Command" => NAMES.get().command_import,
        "std::process::Command" | "tokio::process::Command" | "async_process::Command" => true,
        _ => false,
    }
}

pub(super) fn canonical_path_call(call: Node, code: &[u8]) -> bool {
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(name) = node_str(func, code) else {
        return false;
    };
    match name.trim_start_matches("::") {
        "std::fs::canonicalize" | "tokio::fs::canonicalize" => return true,
        "fs::canonicalize" => return NAMES.get().fs_import,
        _ => {}
    }
    let Some(receiver) = func.child_by_field_name("value") else {
        return false;
    };
    if func
        .child_by_field_name("field")
        .and_then(|n| node_str(n, code))
        != Some("canonicalize")
    {
        return false;
    }
    let paths = NAMES.get().paths;
    if is_std_path(receiver, code, paths, 0) {
        return true;
    }
    // A previous local in the same block can give the receiver its type.
    // Stop at scope boundaries and at any intervening binding of that name.
    let Some(name) = node_str(receiver, code).filter(|_| receiver.fkind() == "identifier") else {
        return false;
    };
    let mut node = call;
    for _ in 0..16 {
        let Some(parent) = node.parent() else {
            return false;
        };
        match parent.fkind() {
            "try_expression"
            | "await_expression"
            | "parenthesized_expression"
            | "let_declaration" => {}
            "match_expression" if parent.child_by_field_name("value") == Some(node) => {}
            "block" => return local_is_std_path(node, name, code, paths),
            _ => return false,
        }
        node = parent;
    }
    false
}

fn local_is_std_path(stmt: Node, name: &str, code: &[u8], paths: StdPathNames) -> bool {
    let mut prev = stmt.prev_named_sibling();
    for _ in 0..32 {
        let Some(node) = prev else { break };
        if node.fkind() == "let_declaration"
            && let Some(pattern) = node.child_by_field_name("pattern")
        {
            if pattern.fkind() == "identifier" {
                if node_str(pattern, code) == Some(name) {
                    return node
                        .child_by_field_name("value")
                        .is_some_and(|v| is_std_path(v, code, paths, 0));
                }
            } else {
                // Patterns may bind the name through destructuring. A token
                // match suffices to withhold this proof.
                let text = node_str(pattern, code).unwrap_or("");
                if text
                    .split(|c: char| c != '_' && !c.is_alphanumeric())
                    .any(|t| t == name)
                {
                    return false;
                }
            }
        }
        prev = node.prev_named_sibling();
    }
    false
}
