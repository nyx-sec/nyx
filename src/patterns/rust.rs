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
    resolves_to_mem(call, bytes, module)
}

fn name_field<'a>(node: tree_sitter::Node<'_>, field: &str, bytes: &'a [u8]) -> Option<&'a str> {
    node.child_by_field_name(field)?
        .utf8_text(bytes)
        .ok()
        .map(|name| name.trim_start_matches("r#"))
}

fn resolves_to_mem(mut node: tree_sitter::Node<'_>, bytes: &[u8], mut path: String) -> bool {
    // Follow each alias from its declaration scope. A name shadowing std at
    // the call site cannot change the origin of an outer import.
    let mut seen = std::collections::BTreeSet::new();
    loop {
        let absolute = path.starts_with("::");
        let relative = path.trim_start_matches("::");
        let (head, tail) = relative.split_once("::").unwrap_or((relative, ""));
        let head = head.trim_start_matches("r#");
        if !tail.is_empty() && tail.trim_start_matches("r#") != "mem" {
            return false;
        }
        if absolute {
            return external_mem(node, bytes, head, tail);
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
                    && standard_extern(item, bytes, tail);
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
                return external_mem(node, bytes, head, tail);
            }
        }
        let Some(parent) = node.parent() else {
            return external_mem(node, bytes, head, tail);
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

fn standard_extern(item: tree_sitter::Node<'_>, bytes: &[u8], tail: &str) -> bool {
    if tail.trim_start_matches("r#") != "mem"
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
fn external_mem(mut site: tree_sitter::Node<'_>, bytes: &[u8], head: &str, tail: &str) -> bool {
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
            return standard_extern(item, bytes, tail);
        }
    }
    matches!(head, "std" | "core") && tail.trim_start_matches("r#") == "mem"
}
