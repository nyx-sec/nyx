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
        // `mem::`, `std::mem::`, `core::mem::` and the turbofish form.  A bare
        // `transmute(..)` is not matched: without import resolution it cannot
        // be told apart from a user-defined helper of the same name.
        query: r#"(call_expression
                     function: (_) @fn
                     (#match? @fn "(?s)^((::)?(std|core)::)?mem::transmute(_copy)?(::\\s*<.*>)?$"))
                   @vuln"#,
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

/// A relative `mem` path may name an application module. Resolve the copy
/// primitive in its lexical scope before treating it as standard-library code.
pub(crate) fn standard_transmute_path(call: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let Some(mut function) = call.child_by_field_name("function") else {
        return false;
    };
    if function.kind() == "generic_function" {
        let Some(inner) = function.child_by_field_name("function") else {
            return false;
        };
        function = inner;
    }
    if function
        .child_by_field_name("name")
        .and_then(|n| n.utf8_text(bytes).ok())
        != Some("transmute_copy")
    {
        return true;
    }
    let Some(path) = function
        .child_by_field_name("path")
        .and_then(|p| p.utf8_text(bytes).ok())
    else {
        return false;
    };
    if path.starts_with("::") {
        return true;
    }
    let mut name = path.split("::").next().unwrap_or(path);
    let mut scope = call.parent();
    while let Some(node) = scope {
        if node
            .child_by_field_name("type_parameters")
            .is_some_and(|parameters| declares_path_root(parameters, bytes, name))
        {
            return false;
        }
        if matches!(node.kind(), "source_file" | "declaration_list" | "block") {
            let mut conditional = std::collections::BTreeSet::new();
            let imports = crate::rust_resolve::parse_scope_uses_tracking_conditions(
                bytes,
                node,
                Some(&mut conditional),
            );
            if declares_path_root(node, bytes, name) || conditional.contains(name) {
                return false;
            }
            if let Some(import) = imports.aliases.get(name) {
                match (name, import.as_str()) {
                    ("mem", "std::mem") => name = "std",
                    ("mem", "core::mem") => name = "core",
                    _ => return false,
                }
                if imports.aliases.contains_key(name)
                    || conditional.contains(name)
                    || declares_path_root(node, bytes, name)
                {
                    return false;
                }
            } else if !imports.wildcards.is_empty() {
                return false;
            }
            if node.kind() == "declaration_list"
                && node.parent().is_some_and(|n| n.kind() == "mod_item")
            {
                break;
            }
        }
        scope = node.parent();
    }
    matches!(name, "std" | "core")
}

fn declares_path_root(scope: tree_sitter::Node<'_>, bytes: &[u8], name: &str) -> bool {
    let mut cursor = scope.walk();
    scope.named_children(&mut cursor).any(|item| {
        matches!(
            item.kind(),
            "mod_item"
                | "struct_item"
                | "enum_item"
                | "union_item"
                | "type_item"
                | "type_parameter"
                | "extern_crate_declaration"
        ) && item
            .child_by_field_name("alias")
            .or_else(|| item.child_by_field_name("name"))
            .and_then(|n| n.utf8_text(bytes).ok())
            .is_some_and(|s| s.trim_start_matches("r#") == name)
    })
}
