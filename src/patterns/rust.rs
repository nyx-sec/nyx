use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};

/// Rust AST patterns.
///
/// Rust taint rules already cover `Command::new`/`arg`/`status`/`output` sinks
/// and `env::var` / `fs::read_to_string` sources, so we do NOT duplicate those.
/// Patterns here focus on **unsafe memory**, **panicking APIs**, and structural
/// code-quality signals specific to Rust.
pub const PATTERNS: &[Pattern] = &[
    // ── Tier A: Memory Safety (unsafe) ─────────────────────────────────
    Pattern {
        id: "rs.memory.transmute",
        description: "Rust memory transmutation requires a valid destination representation",
        // Keep transmute's established qualified spellings. Resolve the module
        // of a transmute_copy call before reporting it, including renamed imports.
        query: r#"(call_expression
                     function: (_) @fn
                     (#match? @fn "(?s)^((::)?(std|core)::)?mem::transmute(::\\s*<.*>)?$"))
                   @vuln
                   (call_expression
                     function: (scoped_identifier name: (identifier) @leaf) @fn
                     (#any-of? @leaf "transmute_copy" "r#transmute_copy")) @vuln
                   (call_expression
                     function: (generic_function
                       function: (scoped_identifier name: (identifier) @leaf)) @fn
                     (#any-of? @leaf "transmute_copy" "r#transmute_copy")) @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.uninit",
        description: "An uninitialized Rust value is assumed initialized",
        query: r#"(call_expression
                     function: (field_expression
                       value: (call_expression)
                       field: (field_identifier) @method)
                     (#any-of? @method "assume_init" "r#assume_init")) @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.copy_nonoverlapping",
        description: "ptr::copy_nonoverlapping is a raw pointer memcpy",
        query: r#"(call_expression
                     function: (_) @fn
                     (#match? @fn "(?s)^((::)?(std|core)::)?ptr::copy_nonoverlapping(::\\s*<.*>)?$"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.get_unchecked",
        description: "get_unchecked / get_unchecked_mut performs unchecked indexing",
        query: r#"(call_expression
                     function: (field_expression
                       field: (field_identifier) @m
                       (#match? @m "^get_unchecked(_mut)?$")))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.mem_zeroed",
        description: "std::mem::zeroed is UB for non-POD types since the zero pattern may not be a valid value",
        query: r#"(call_expression
                     function: (_) @fn
                     (#match? @fn "(?s)^((::)?(std|core)::)?mem::zeroed(::\\s*<.*>)?$"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.ptr_read",
        description: "ptr::read / ptr::read_volatile dereferences a raw pointer",
        query: r#"(call_expression
                     function: (_) @fn
                     (#match? @fn "(?s)^((::)?(std|core)::)?ptr::read(_volatile)?(::\\s*<.*>)?$"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    // ── Tier A: Code quality / robustness ──────────────────────────────
    Pattern {
        id: "rs.quality.unsafe_block",
        description: "unsafe block carries a manual memory safety obligation",
        query: "(unsafe_block) @vuln",
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.quality.unsafe_fn",
        description: "unsafe fn declaration",
        query: r#"(function_item
                     (function_modifiers) @mods
                     (#match? @mods "^unsafe"))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.quality.unwrap",
        description: ".unwrap() panics on None/Err",
        query: r#"(call_expression
                     function: (field_expression
                       field: (field_identifier) @name (#eq? @name "unwrap")))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::CodeQuality,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.quality.expect",
        description: ".expect() panics on None/Err",
        query: r#"(call_expression
                     function: (field_expression
                       field: (field_identifier) @name (#eq? @name "expect")))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::CodeQuality,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.quality.panic_macro",
        description: "panic! macro invocation",
        query: r#"(macro_invocation (identifier) @id (#eq? @id "panic")) @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::CodeQuality,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.quality.todo",
        description: "todo!() / unimplemented!() placeholder left in code",
        query: r#"(macro_invocation
                     (identifier) @id
                     (#match? @id "^(todo|unimplemented)$"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::CodeQuality,
        confidence: Confidence::High,
    },
    // ── Tier A: Narrowing cast ─────────────────────────────────────────
    Pattern {
        id: "rs.memory.narrow_cast",
        description: "`as` cast to 8/16-bit integer can truncate",
        query: r#"(type_cast_expression
                     type: (primitive_type) @to
                     (#match? @to "^(u8|i8|u16|i16)$"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::Medium,
    },
    Pattern {
        id: "rs.memory.mem_forget",
        description: "std::mem::forget can leak resources",
        query: r#"(call_expression
                     function: (_) @fn
                     (#match? @fn "(?s)^((::)?(std|core)::)?mem::forget(::\\s*<.*>)?$"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
];

/// Check the namespace of the qualified copy primitive at its call site.
pub(crate) fn standard_transmute_path(call: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let function = function.child_by_field_name("function").unwrap_or(function);
    if name_field(function, "name", bytes) == Some("transmute") {
        return true;
    }
    let Some(module) = function
        .child_by_field_name("path")
        .and_then(|node| crate::rust_resolve::lexical_module_path(node, bytes))
    else {
        return false;
    };
    resolves_to_std_path(call, bytes, module, "mem")
}

fn name_field<'a>(node: tree_sitter::Node<'_>, field: &str, bytes: &'a [u8]) -> Option<&'a str> {
    node.child_by_field_name(field)?
        .utf8_text(bytes)
        .ok()
        .map(|name| name.trim_start_matches("r#"))
}

fn resolves_to_std_path(
    mut node: tree_sitter::Node<'_>,
    bytes: &[u8],
    mut path: String,
    target: &str,
) -> bool {
    // Follow each alias from its declaration scope. A name shadowing std at
    // the call site cannot change the origin of an outer import.
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let absolute = path.starts_with("::");
        let relative = path.trim_start_matches("::");
        let (head, tail) = relative.split_once("::").unwrap_or((relative, ""));
        let head = head.trim_start_matches("r#");
        if absolute {
            return external_std_path(node, bytes, head, tail, target);
        }
        if node
            .child_by_field_name("type_parameters")
            .and_then(|params| namespace_item(params, bytes, head))
            .is_some()
        {
            return false;
        }
        if matches!(node.kind(), "source_file" | "declaration_list" | "block") {
            if let Some(item) = namespace_item(node, bytes, head) {
                return item.kind() == "extern_crate_declaration"
                    && standard_extern(item, bytes, tail, target);
            }
            let mut conditional = std::collections::BTreeSet::new();
            let imports = crate::rust_resolve::lexical_scope_uses(bytes, node, &mut conditional);
            if conditional
                .iter()
                .any(|n| n.trim_start_matches("r#") == head)
            {
                return false;
            }
            if let Some((_, import)) = imports
                .aliases
                .iter()
                .find(|(n, _)| n.trim_start_matches("r#") == head)
            {
                if !seen.insert((node.id(), head.to_owned())) {
                    return false;
                }
                path = if tail.is_empty() {
                    import.clone()
                } else {
                    format!("{import}::{tail}")
                };
                continue;
            }
            if !imports.wildcards.is_empty() {
                return false;
            }
            if node.kind() == "declaration_list"
                && node.parent().is_some_and(|p| p.kind() == "mod_item")
            {
                return external_std_path(node, bytes, head, tail, target);
            }
        }
        let Some(parent) = node.parent() else {
            return external_std_path(node, bytes, head, tail, target);
        };
        node = parent;
    }
}

fn namespace_item<'tree>(
    scope: tree_sitter::Node<'tree>,
    bytes: &[u8],
    name: &str,
) -> Option<tree_sitter::Node<'tree>> {
    let mut cursor = scope.walk();
    scope.named_children(&mut cursor).find(|item| {
        matches!(
            item.kind(),
            "mod_item"
                | "struct_item"
                | "enum_item"
                | "union_item"
                | "trait_item"
                | "type_item"
                | "type_parameter"
                | "extern_crate_declaration"
        ) && name_field(*item, "alias", bytes).or_else(|| name_field(*item, "name", bytes))
            == Some(name)
    })
}

fn standard_extern(item: tree_sitter::Node<'_>, bytes: &[u8], tail: &str, target: &str) -> bool {
    if !tail
        .split("::")
        .map(|p| p.trim_start_matches("r#"))
        .eq(target.split("::"))
        || !matches!(name_field(item, "name", bytes), Some("std" | "core"))
    {
        return false;
    }
    // A different crate may provide the same alias in another configuration.
    let mut preceding = item.prev_named_sibling();
    while let Some(node) = preceding {
        if !node.is_extra() && node.kind() != "attribute_item" {
            break;
        }
        if node.kind() == "attribute_item" && crate::rust_resolve::is_cfg_attribute(node, bytes) {
            return false;
        }
        preceding = node.prev_named_sibling();
    }
    true
}

/// Crate-root extern declarations also enter the external prelude.
fn external_std_path(
    mut site: tree_sitter::Node<'_>,
    bytes: &[u8],
    head: &str,
    tail: &str,
    target: &str,
) -> bool {
    while let Some(parent) = site.parent() {
        site = parent;
    }
    let mut cursor = site.walk();
    for item in site
        .named_children(&mut cursor)
        .filter(|item| item.kind() == "extern_crate_declaration")
    {
        if name_field(item, "alias", bytes).or_else(|| name_field(item, "name", bytes))
            == Some(head)
        {
            return standard_extern(item, bytes, tail, target);
        }
    }
    matches!(head, "std" | "core")
        && tail
            .split("::")
            .map(|p| p.trim_start_matches("r#"))
            .eq(target.split("::"))
}

/// Check the type argument of the standard constructor. Zero-sized and
/// uninitialized-storage types can represent the initial state.
fn requires_initialized_bytes(mut ty: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    for _ in 0..8 {
        match ty.kind() {
            "array_type" => {
                let Some(len) = ty.child_by_field_name("length") else {
                    return false;
                };
                if len.kind() != "integer_literal"
                    || !len
                        .utf8_text(bytes)
                        .ok()
                        .and_then(|s| s.parse::<usize>().ok())
                        .is_some_and(|n| n > 0)
                {
                    return false;
                }
                let Some(element) = ty.child_by_field_name("element") else {
                    return false;
                };
                ty = element;
            }
            "primitive_type" => {
                let Some(name) = ty.utf8_text(bytes).ok() else {
                    return false;
                };
                if !matches!(
                    name,
                    "bool"
                        | "char"
                        | "i8"
                        | "i16"
                        | "i32"
                        | "i64"
                        | "i128"
                        | "isize"
                        | "u8"
                        | "u16"
                        | "u32"
                        | "u64"
                        | "u128"
                        | "usize"
                        | "f32"
                        | "f64"
                ) {
                    return false;
                }
                return std::iter::successors(Some(ty), |n| n.parent()).all(|scope| {
                    if scope
                        .child_by_field_name("type_parameters")
                        .is_some_and(|params| namespace_item(params, bytes, name).is_some())
                    {
                        return false;
                    }
                    if !matches!(scope.kind(), "source_file" | "block" | "declaration_list") {
                        return true;
                    }
                    if scope.named_children(&mut scope.walk()).any(|child| {
                        child.kind() == "macro_invocation"
                            || (child.kind() == "expression_statement"
                                && child
                                    .named_child(0)
                                    .is_some_and(|n| n.kind() == "macro_invocation"))
                    }) || namespace_item(scope, bytes, name).is_some()
                    {
                        return false;
                    }
                    let mut conditional = std::collections::BTreeSet::new();
                    let imports =
                        crate::rust_resolve::lexical_scope_uses(bytes, scope, &mut conditional);
                    imports.wildcards.is_empty()
                        && imports
                            .aliases
                            .keys()
                            .chain(conditional.iter())
                            .all(|n| n.trim_start_matches("r#") != name)
                });
            }
            _ => return false,
        }
    }
    false
}

/// The receiver must be a freshly constructed standard MaybeUninit<T>.
pub(crate) fn assumes_fresh_uninit(call: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let Some(receiver) = call
        .child_by_field_name("function")
        .and_then(|f| f.child_by_field_name("value"))
    else {
        return false;
    };
    if ![call, receiver].iter().all(|n| {
        n.child_by_field_name("arguments")
            .is_some_and(|args| args.named_child_count() == 0)
    }) {
        return false;
    }
    let Some(constructor) = receiver.child_by_field_name("function") else {
        return false;
    };
    if name_field(constructor, "name", bytes) != Some("uninit") {
        return false;
    }
    let Some(generic) = constructor.child_by_field_name("path") else {
        return false;
    };
    let Some(ty) = generic.child_by_field_name("type") else {
        return false;
    };
    let path = match ty.kind() {
        "identifier" | "type_identifier" => ty.utf8_text(bytes).ok().map(str::to_owned),
        "scoped_identifier" | "scoped_type_identifier" => ty
            .child_by_field_name("path")
            .and_then(|p| crate::rust_resolve::lexical_module_path(p, bytes))
            .zip(name_field(ty, "name", bytes))
            .map(|(module, name)| format!("{module}::{name}")),
        _ => None,
    };
    let Some(args) = generic.child_by_field_name("type_arguments") else {
        return false;
    };
    args.named_child_count() == 1
        && args
            .named_child(0)
            .is_some_and(|n| requires_initialized_bytes(n, bytes))
        && path.is_some_and(|p| resolves_to_std_path(call, bytes, p, "mem::MaybeUninit"))
}
