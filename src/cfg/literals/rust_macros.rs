use super::constant_values::strip_literal_quotes;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::{collect_idents_with_paths, text_of};
use tree_sitter::Node;

/// Extract identifiers captured by Rust format-string named-argument syntax
/// (`format!("…{name}…")`, stable since 1.58) from a `macro_invocation`
/// node.  Returns the identifier names referenced by `{name}` /
/// `{name:fmt-spec}` patterns inside the first `string_literal` child of
/// the macro's `token_tree`.
///
/// Without this lifting, `let q = format!("...{x}...")` carries no `x` in
/// its `uses` because `x` lives in the format string's bytes rather than
/// as a separate AST argument node, so taint stops at the macro
/// boundary.  Mirrors the Python f-string interpolation lifting in
/// `patterns/python.rs`.
///
/// Conservative recognition: only fires for known format-style macros
/// (`format`, `print`/`println`, `eprint`/`eprintln`, `write`/`writeln`,
/// `panic`, `format_args`, `assert`/`debug_assert`, the common `log`
/// crate severity macros).  Empty for any non-Rust call node, any other
/// macro, or a token_tree whose first string is not present.
pub(in crate::cfg) fn extract_rust_format_macro_named_idents(
    call_node: Node,
    code: &[u8],
) -> Vec<String> {
    if call_node.fkind() != "macro_invocation" {
        return Vec::new();
    }
    let Some(macro_node) = call_node.child_by_field_name("macro") else {
        return Vec::new();
    };
    let Some(macro_text) = text_of(macro_node, code) else {
        return Vec::new();
    };
    let leaf = macro_text
        .rsplit("::")
        .next()
        .unwrap_or(macro_text.as_str());
    if !is_rust_format_style_macro(leaf) {
        return Vec::new();
    }
    let tt = match call_node.child_by_field_name("token_tree") {
        Some(t) => t,
        None => {
            let mut cursor = call_node.walk();
            match call_node
                .children(&mut cursor)
                .find(|c| c.fkind() == "token_tree")
            {
                Some(t) => t,
                None => return Vec::new(),
            }
        }
    };
    let mut cursor = tt.walk();
    let fmt_lit = match tt
        .children(&mut cursor)
        .find(|c| matches!(c.fkind(), "string_literal" | "raw_string_literal"))
    {
        Some(n) => n,
        None => return Vec::new(),
    };
    let raw = match text_of(fmt_lit, code) {
        Some(s) => s,
        None => return Vec::new(),
    };
    let content = strip_literal_quotes(&raw, fmt_lit, code).unwrap_or_else(|| raw.clone());
    parse_rust_format_named_idents(&content)
}

/// Walk `n` and any descendants, accumulating named-format-arg idents from
/// every Rust `macro_invocation` reachable through structural expression
/// children (calls, fields, await, references, blocks, ...).  Lets the
/// def-use collectors lift `format!("...{x}...")` named args through one
/// or two levels of expression wrapping (e.g.
/// `let q = format!("{x}").to_owned();` or RHS chained method calls).
pub(in crate::cfg) fn extract_rust_format_macro_named_idents_in(
    n: Node,
    code: &[u8],
) -> Vec<String> {
    let mut out = Vec::new();
    collect_format_macro_idents_recursive(n, code, &mut out, 0);
    out
}

fn collect_format_macro_idents_recursive(n: Node, code: &[u8], out: &mut Vec<String>, depth: u32) {
    if depth > 6 {
        return;
    }
    if n.fkind() == "macro_invocation" {
        for ident in extract_rust_format_macro_named_idents(n, code) {
            out.push(ident);
        }
    }
    let mut cursor = n.walk();
    for child in n.children(&mut cursor) {
        collect_format_macro_idents_recursive(child, code, out, depth + 1);
    }
}

pub(in crate::cfg) fn is_rust_format_style_macro(name: &str) -> bool {
    matches!(
        name,
        "format"
            | "print"
            | "println"
            | "eprint"
            | "eprintln"
            | "write"
            | "writeln"
            | "panic"
            | "format_args"
            | "assert"
            | "debug_assert"
            | "todo"
            | "unimplemented"
            | "unreachable"
            | "info"
            | "warn"
            | "error"
            | "debug"
            | "trace"
    )
}

fn parse_rust_format_named_idents(s: &str) -> Vec<String> {
    let bytes = s.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'{' {
            if i + 1 < bytes.len() && bytes[i + 1] == b'{' {
                i += 2;
                continue;
            }
            let start = i + 1;
            let mut j = start;
            while j < bytes.len() && bytes[j] != b'}' && bytes[j] != b':' {
                j += 1;
            }
            let ident_bytes = &bytes[start..j];
            if is_valid_rust_format_ident(ident_bytes) {
                if let Ok(name) = std::str::from_utf8(ident_bytes) {
                    out.push(name.to_string());
                }
            }
            while j < bytes.len() && bytes[j] != b'}' {
                j += 1;
            }
            i = j + 1;
        } else if b == b'}' && i + 1 < bytes.len() && bytes[i + 1] == b'}' {
            i += 2;
        } else {
            i += 1;
        }
    }
    out
}

fn is_valid_rust_format_ident(b: &[u8]) -> bool {
    if b.is_empty() {
        return false;
    }
    let first = b[0];
    if !(first.is_ascii_alphabetic() || first == b'_') {
        return false;
    }
    if b.iter().all(|c| c.is_ascii_digit()) {
        return false;
    }
    b.iter().all(|c| c.is_ascii_alphanumeric() || *c == b'_')
}

/// `tokio::join!` / `futures::join!` (and their `try_*` variants) bundle
/// concurrently-awaited futures into a tuple result.  tree-sitter-rust
/// represents the args as a `token_tree` whose children alternate between
/// expressions and `,` separators (`token_tree` itself nests on every
/// parenthesised group, e.g. the `(x)` inside `fetch(x)`).  Walk the
/// top-level token_tree, segment by `,` leaves, and lift identifiers out
/// of each chunk so the SSA Call op carries one positional arg per future.
///
/// Returns `Some(arg_uses)` only when the macro is one of the recognised
/// join macros, so `extract_arg_uses` can fall through to its normal
/// `arguments`-field path for every other macro shape (`format!`,
/// `println!`, custom DSL macros) where arg lifting could disturb existing
/// label / SSA flow.
pub(in crate::cfg) fn extract_rust_macro_join_arg_uses(
    call_node: Node,
    code: &[u8],
) -> Option<Vec<Vec<String>>> {
    let macro_node = call_node.child_by_field_name("macro")?;
    let macro_text = text_of(macro_node, code)?;
    if !is_rust_join_macro(&macro_text) {
        return None;
    }
    let tt = match call_node.child_by_field_name("token_tree") {
        Some(t) => t,
        None => {
            let mut cursor = call_node.walk();
            call_node
                .children(&mut cursor)
                .find(|c| c.fkind() == "token_tree")?
        }
    };
    let mut chunks: Vec<Vec<Node>> = vec![Vec::new()];
    let mut cursor = tt.walk();
    for child in tt.children(&mut cursor) {
        // Skip the surrounding `(`/`)` punctuation.
        if !child.is_named() {
            let kind = child.fkind();
            if kind == "," {
                chunks.push(Vec::new());
                continue;
            }
            if kind == "(" || kind == ")" {
                continue;
            }
        }
        chunks.last_mut().unwrap().push(child);
    }
    let mut result = Vec::new();
    for chunk in chunks {
        if chunk.is_empty() {
            continue;
        }
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        for n in chunk {
            collect_idents_with_paths(n, code, &mut idents, &mut paths);
        }
        let mut combined = paths;
        combined.extend(idents);
        result.push(combined);
    }
    Some(result)
}

fn is_rust_join_macro(macro_text: &str) -> bool {
    matches!(
        macro_text,
        "tokio::join"
            | "tokio::try_join"
            | "futures::join"
            | "futures::try_join"
            | "join"
            | "try_join"
    )
}

/// Whether the statement `stmt` binds a value composed only of the names it
/// reads and literals (see [`crate::cfg::CallMeta::rust_composes_uses`]):
/// its call is a `format!` with a literal template that is the whole value
/// of a `let` or an assignment, or it has no call and is a `let` whose value
/// is arithmetic or comparisons over names and number literals.
pub(in crate::cfg) fn rust_binding_composes_uses(
    stmt: Node,
    call: Option<Node>,
    code: &[u8],
) -> bool {
    match call {
        Some(mac) => is_bound_literal_format_macro(mac, code),
        None => {
            let decl = if stmt.fkind() == "let_declaration" {
                Some(stmt)
            } else {
                let mut cursor = stmt.walk();
                stmt.named_children(&mut cursor)
                    .find(|c| c.fkind() == "let_declaration")
            };
            decl.and_then(|d| d.child_by_field_name("value"))
                .is_some_and(|v| is_scalar_arithmetic(v, 0))
        }
    }
}

/// Names and number or `bool` literals combined by unary and binary
/// operators.  No call, cast, index, field, string or block.
fn is_scalar_arithmetic(e: Node, depth: u32) -> bool {
    if depth > 16 {
        return false;
    }
    match e.fkind() {
        "identifier" | "integer_literal" | "float_literal" | "boolean_literal" => true,
        "parenthesized_expression" | "unary_expression" => {
            let mut cursor = e.walk();
            let named: Vec<Node> = e.named_children(&mut cursor).collect();
            matches!(named.as_slice(), [inner] if is_scalar_arithmetic(*inner, depth + 1))
        }
        "binary_expression" => {
            e.child_by_field_name("left")
                .is_some_and(|l| is_scalar_arithmetic(l, depth + 1))
                && e.child_by_field_name("right")
                    .is_some_and(|r| is_scalar_arithmetic(r, depth + 1))
        }
        _ => false,
    }
}

/// A `format!` invocation whose template is a string literal and which is
/// the whole value of a `let` or an assignment (`let sql = format!(..)`),
/// so the node built for that statement defines the formatted string
/// itself and nothing else.
fn is_bound_literal_format_macro(mac: Node, code: &[u8]) -> bool {
    if mac.fkind() != "macro_invocation" {
        return false;
    }
    let named_format = mac
        .child_by_field_name("macro")
        .and_then(|m| crate::cfg::helpers::node_str(m, code))
        .is_some_and(|name| name.rsplit("::").next() == Some("format"));
    if !named_format {
        return false;
    }
    let mut cursor = mac.walk();
    let template_is_literal = mac
        .named_children(&mut cursor)
        .find(|c| c.fkind() == "token_tree")
        .and_then(|tt| tt.named_child(0))
        .is_some_and(|t| matches!(t.fkind(), "string_literal" | "raw_string_literal"));
    let Some(parent) = mac.parent() else {
        return false;
    };
    let value = match parent.fkind() {
        "let_declaration" => parent.child_by_field_name("value"),
        "assignment_expression" => parent.child_by_field_name("right"),
        _ => None,
    };
    template_is_literal && value.is_some_and(|v| v.id() == mac.id())
}
