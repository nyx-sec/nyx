#[cfg(not(feature = "dynamic"))]
#[path = "rust_box_borrow.rs"]
pub(crate) mod box_borrow;
#[path = "rust_parsed_addresses.rs"]
pub(crate) mod parsed_addresses;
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
    #[cfg(not(feature = "dynamic"))]
    Pattern {
        id: "rs.memory.dropped_box_borrow",
        description: "A raw pointer accesses a Box allocation after its owner was dropped",
        query: r#"(call_expression
                     function: (scoped_identifier name: (identifier) @op)
                     arguments: (arguments . (identifier))
                     (#any-of? @op "write" "read" "write_unaligned" "read_unaligned"
                                   "write_volatile" "read_volatile" "r#write" "r#read"
                                   "r#write_unaligned" "r#read_unaligned"
                                   "r#write_volatile" "r#read_volatile")) @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.int_to_ptr",
        description: "A parsed integer supplies an address used for a raw memory operation",
        query: "(type_cast_expression type: (pointer_type)) @vuln",
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::Medium,
    },
    Pattern {
        id: "rs.memory.uninit",
        description: "An uninitialized Rust value is assumed initialized",
        query: r#"(call_expression
                     function: (field_expression
                       value: [(call_expression) (parenthesized_expression)]
                       field: (field_identifier) @method)
                     (#any-of? @method "assume_init" "r#assume_init")) @vuln
                   (call_expression
                     function: (field_expression value: (identifier) field: (field_identifier) @method)
                     (#any-of? @method "set_len" "r#set_len")) @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::MemorySafety,
        confidence: Confidence::High,
    },
    Pattern {
        id: "rs.memory.raw_extent",
        description: if cfg!(feature = "dynamic") {
            "Raw slice length exceeds its backing array"
        } else {
            "Raw slice length exceeds its initialized storage"
        },
        query: r#"(call_expression
                     function: [(scoped_identifier name: (identifier) @method)
                                (generic_function function: (scoped_identifier name: (identifier) @method))]
                     arguments: (arguments (call_expression) [(integer_literal) (binary_expression) (parenthesized_expression)])
                     (#any-of? @method "from_raw_parts" "from_raw_parts_mut" "r#from_raw_parts" "r#from_raw_parts_mut")) @vuln"#,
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
    resolves_to_std_path(call, bytes, module, StandardPath::Mem, None)
}

pub(crate) fn name_field<'a>(
    node: tree_sitter::Node<'_>,
    field: &str,
    bytes: &'a [u8],
) -> Option<&'a str> {
    node.child_by_field_name(field)?
        .utf8_text(bytes)
        .ok()
        .map(|name| name.trim_start_matches("r#"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum StandardPath {
    Library,
    Str,
    String,
    Pointer,
    Slice,
    Box,
    Vector,
    Mem,
    MaybeUninit,
    Module,
    Primitive,
}

impl StandardPath {
    fn matches(self, tail: &str) -> bool {
        let mut parts = tail.split("::").map(|part| part.trim_start_matches("r#"));
        let first = parts.next();
        let second = parts.next();
        match self {
            Self::Library => true,
            _ if parts.next().is_some() => false,
            Self::Str => first == Some("primitive") && second == Some("str"),
            Self::String => first == Some("string") && second == Some("String"),
            Self::Pointer => first == Some("ptr") && second.is_none(),
            Self::Slice => first == Some("slice") && second.is_none(),
            Self::Vector => first == Some("vec") && second == Some("Vec"),
            Self::Box => first == Some("boxed") && second == Some("Box"),
            Self::Module => {
                second.is_none()
                    && matches!(
                        first,
                        Some(
                            "slice"
                                | "ptr"
                                | "mem"
                                | "fmt"
                                | "cmp"
                                | "iter"
                                | "ops"
                                | "str"
                                | "array"
                                | "num"
                                | "option"
                                | "result"
                                | "marker"
                        )
                    )
            }
            Self::Mem => first == Some("mem") && second.is_none(),
            Self::MaybeUninit => first == Some("mem") && second == Some("MaybeUninit"),
            Self::Primitive => first == Some("primitive") && second.is_some_and(is_scalar),
        }
    }
}

fn is_scalar(name: &str) -> bool {
    matches!(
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
    )
}

fn module_scope(node: tree_sitter::Node<'_>) -> bool {
    node.kind() == "source_file"
        || (node.kind() == "declaration_list"
            && node.parent().is_some_and(|p| p.kind() == "mod_item"))
}

pub(crate) fn has_item_macro(scope: tree_sitter::Node<'_>) -> bool {
    scope.named_children(&mut scope.walk()).any(|item| {
        item.kind() == "macro_invocation"
            || (item.kind() == "expression_statement"
                && item
                    .named_child(0)
                    .is_some_and(|n| n.kind() == "macro_invocation"))
    })
}

type CrateScope<'a> = Option<(&'a crate::ast::RustCrateScopes, &'a std::path::Path)>;

fn resolves_to_std_path(
    mut node: tree_sitter::Node<'_>,
    bytes: &[u8],
    mut path: String,
    target: StandardPath,
    scope: CrateScope,
) -> bool {
    // Reexports resolve at the declaration. A qualified member must be
    // declared by its module and cannot fall back to an enclosing scope.
    let mut seen = std::collections::BTreeSet::new();
    let mut member = false;
    loop {
        let absolute = path.starts_with("::");
        let relative = path.trim_start_matches("::");
        let (head, tail) = relative.split_once("::").unwrap_or((relative, ""));
        let head = head.trim_start_matches("r#");
        if absolute {
            return external_std_path(node, bytes, head, tail, target, scope);
        }
        if target != StandardPath::Mem && matches!(head, "self" | "super") && !tail.is_empty() {
            let mut modules =
                std::iter::successors(Some(node), |n| n.parent()).filter(|n| module_scope(*n));
            let Some(scope) = modules.nth(usize::from(head == "super")) else {
                return false;
            };
            node = scope;
            path = tail.to_owned();
            member = true;
            continue;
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
                if target != StandardPath::Mem
                    && item.kind() == "mod_item"
                    && !tail.is_empty()
                    && !conditional_item(item, bytes)
                    && let Some(body) = item.child_by_field_name("body")
                {
                    path = tail.to_owned();
                    node = body;
                    member = true;
                    continue;
                }
                return item.kind() == "extern_crate_declaration"
                    && standard_extern(item, bytes, tail, target, scope);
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
                member = false;
                continue;
            }
            if member
                || !imports.wildcards.is_empty()
                || (target != StandardPath::Mem && has_item_macro(node))
            {
                return false;
            }
            if module_scope(node) {
                return (target == StandardPath::Primitive && tail.is_empty() && is_scalar(head))
                    || (target == StandardPath::Str && tail.is_empty() && head == "str")
                    || (matches!(
                        (target, head),
                        (StandardPath::Box, "Box")
                            | (StandardPath::String, "String")
                            | (StandardPath::Vector, "Vec")
                    ) && tail.is_empty()
                        && !prelude_disabled(node, bytes))
                    || external_std_path(node, bytes, head, tail, target, scope);
            }
        }
        let Some(parent) = node.parent() else {
            return false;
        };
        node = parent;
    }
}

// A mention in a comment or string does not change identifier lookup.
fn prelude_disabled(site: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    const ATTR: &[u8] = b"no_implicit_prelude";
    if !bytes.windows(ATTR.len()).any(|s| s == ATTR) {
        return false;
    }
    let disables = |item: tree_sitter::Node<'_>| {
        let attr = item.named_child(0)?;
        let name = attr
            .named_child(0)?
            .utf8_text(bytes)
            .ok()?
            .trim_start_matches("r#");
        Some(
            name == "no_implicit_prelude"
                || (name == "cfg_attr"
                    && attr.utf8_text(bytes).ok()?.contains("no_implicit_prelude")),
        )
    };
    for node in std::iter::successors(Some(site), |n| n.parent()) {
        if module_scope(node)
            && node
                .named_children(&mut node.walk())
                .any(|item| item.kind() == "inner_attribute_item" && disables(item) == Some(true))
        {
            return true;
        }
        if node.kind() == "mod_item"
            && std::iter::successors(node.prev_named_sibling(), |n| n.prev_named_sibling())
                .take_while(|n| n.is_extra() || n.kind() == "attribute_item")
                .any(|item| !item.is_extra() && disables(item) == Some(true))
        {
            return true;
        }
    }
    false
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

pub(crate) fn conditional_item(item: tree_sitter::Node<'_>, bytes: &[u8]) -> bool {
    let mut preceding = item.prev_named_sibling();
    while let Some(node) = preceding {
        if !node.is_extra() && node.kind() != "attribute_item" {
            break;
        }
        if node.kind() == "attribute_item" && crate::rust_resolve::is_cfg_attribute(node, bytes) {
            return true;
        }
        preceding = node.prev_named_sibling();
    }
    false
}

fn standard_extern(
    item: tree_sitter::Node<'_>,
    bytes: &[u8],
    tail: &str,
    target: StandardPath,
    scope: CrateScope,
) -> bool {
    target.matches(tail)
        && matches!(name_field(item, "name", bytes), Some("std" | "core"))
        && !scope.is_some_and(|(scopes, file)| {
            name_field(item, "name", bytes).is_some_and(|name| scopes.dependency(file, name))
        })
        && !conditional_item(item, bytes)
}

/// Crate-root extern declarations also enter the external prelude.
fn external_std_path(
    mut site: tree_sitter::Node<'_>,
    bytes: &[u8],
    head: &str,
    tail: &str,
    target: StandardPath,
    scope: CrateScope,
) -> bool {
    if let Some(is_standard) = scope.and_then(|(scopes, file)| scopes.standard_crate(file, head)) {
        return is_standard && target.matches(tail);
    }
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
            return standard_extern(item, bytes, tail, target, scope);
        }
    }
    matches!(head, "std" | "core")
        && target.matches(tail)
        && (target == StandardPath::Mem || !has_item_macro(site))
}

fn type_path(ty: tree_sitter::Node<'_>, bytes: &[u8]) -> Option<String> {
    match ty.kind() {
        "primitive_type" | "identifier" | "type_identifier" => {
            ty.utf8_text(bytes).ok().map(str::to_owned)
        }
        "scoped_identifier" | "scoped_type_identifier" => {
            let module =
                crate::rust_resolve::lexical_module_path(ty.child_by_field_name("path")?, bytes)?;
            Some(format!("{module}::{}", name_field(ty, "name", bytes)?))
        }
        _ => None,
    }
}

#[path = "rust_vector_init.rs"]
mod vector_init;

fn usize_literal(n: tree_sitter::Node, bytes: &[u8]) -> Option<u128> {
    if n.kind() != "integer_literal" {
        return None;
    }
    let text = n.utf8_text(bytes).ok()?;
    let value = text.strip_suffix("usize").unwrap_or(text);
    if value.contains(['i', 'u']) {
        return None;
    }
    crate::patterns::rust_cast::parse_int_literal(value)
}

/// Only scalars and nonempty arrays of them require initialized bytes here.
fn requires_initialized_bytes(
    mut ty: tree_sitter::Node<'_>,
    bytes: &[u8],
    scope: CrateScope,
) -> bool {
    while ty.kind() == "array_type" {
        let Some(len) = ty.child_by_field_name("length") else {
            return false;
        };
        // With overflowing literals enabled a large array bound can truncate to zero.
        if !usize_literal(len, bytes).is_some_and(|n| n as u16 != 0) {
            return false;
        }
        let Some(element) = ty.child_by_field_name("element") else {
            return false;
        };
        ty = element;
    }
    type_path(ty, bytes)
        .is_some_and(|path| resolves_to_std_path(ty, bytes, path, StandardPath::Primitive, scope))
}

/// The receiver must be a freshly constructed standard MaybeUninit<T>.
pub(crate) fn assumes_fresh_uninit(
    call: tree_sitter::Node<'_>,
    bytes: &[u8],
    scope: CrateScope,
) -> bool {
    if call
        .child_by_field_name("function")
        .and_then(|field| name_field(field, "field", bytes))
        == Some("set_len")
    {
        return vector_init::exposes_fresh_storage(call, bytes, scope).is_some();
    }
    let Some(mut receiver) = call
        .child_by_field_name("function")
        .and_then(|f| f.child_by_field_name("value"))
    else {
        return false;
    };
    while receiver.kind() == "parenthesized_expression" {
        let Some(inner) = receiver
            .named_children(&mut receiver.walk())
            .find(|n| !n.is_extra())
        else {
            return false;
        };
        receiver = inner;
    }
    if ![call, receiver].iter().all(|n| {
        n.child_by_field_name("arguments")
            .is_some_and(|args| args.named_children(&mut args.walk()).all(|n| n.is_extra()))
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
    let Some(args) = generic.child_by_field_name("type_arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut inputs = args.named_children(&mut cursor).filter(|n| !n.is_extra());
    inputs
        .next()
        .is_some_and(|arg| requires_initialized_bytes(arg, bytes, scope))
        && inputs.next().is_none()
        && type_path(ty, bytes)
            .is_some_and(|p| resolves_to_std_path(call, bytes, p, StandardPath::MaybeUninit, scope))
}

#[path = "rust_array_extent.rs"]
mod array_extent;
pub(crate) use array_extent::{bounded_array_copy, oversized_raw_slice};
