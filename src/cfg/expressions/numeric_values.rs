use crate::cfg::lower::calls::nearest_enclosing_call;
use crate::cfg::*;

/// Collect value-use identifiers in the sink `ast` whose **every** occurrence
/// is consumed by a numeric- or safe-string-producing call
/// (`x.parse::<u16>()`, `parseInt(x)`, `Atoi(x)`, `Integer.toString(x)`, …).
///
/// Populates [`NodeInfo::numeric_confined_uses`].  Motivated by inline
/// numeric chains flowing into type-suppressible sinks —
/// `Command::arg(s.parse::<u16>().unwrap().to_string())`,
/// `fs::read(format!("/d/{}", s.parse::<u32>()))` — where the inner chain
/// never lowers to its own SSA value, so the value-level
/// [`crate::ssa::type_facts::TypeKind::Int`] suppression cannot reach it; the
/// tainted source leaf is flattened directly into the sink's use set.
///
/// Soundness: an identifier whose count of numeric-confined occurrences is
/// less than its total value-use count (i.e. it also appears raw somewhere in
/// the node) is **not** returned, so a real injection through the same
/// variable still fires.  Bare-callee-name identifiers (`parseInt` in
/// `parseInt(x)`) are excluded from the value-use count.  Gated to Sink nodes;
/// returns empty otherwise.
pub(in crate::cfg) fn collect_numeric_confined_value_idents(
    ast: Node,
    lang: &str,
    code: &[u8],
    labels: &[DataLabel],
) -> Vec<String> {
    if !labels.iter().any(|l| matches!(l, DataLabel::Sink(_))) {
        return Vec::new();
    }
    // text -> (total value-use occurrences, numeric-confined occurrences)
    let mut counts: std::collections::HashMap<String, (u32, u32)> =
        std::collections::HashMap::new();
    count_confined_idents_into(ast, lang, code, &mut counts);
    let mut idents: Vec<String> = counts
        .into_iter()
        .filter(|(_, (total, conf))| *total > 0 && total == conf)
        .map(|(k, _)| k)
        .collect();
    // Consumers only test membership; sorting keeps the CFG (and the
    // cross-file bodies built from it) the same in every process.
    idents.sort_unstable();
    idents
}

/// Per-identifier numeric-confinement tally for the confinement walk:
/// `text -> (total value-use occurrences, numeric-confined occurrences)`.
type ConfinedCounts = std::collections::HashMap<String, (u32, u32)>;

/// Walk `root` accumulating, per value-use identifier, how many of its
/// occurrences are numeric-confined (consumed by a numeric / safe-string
/// producer) versus its total occurrences.  Factored out of
/// [`collect_numeric_confined_value_idents`] so the Rust `format!`-family
/// handler can re-run the same structured tally on a re-parsed argument
/// subtree and merge into the shared `counts` (preserving the
/// single-raw-occurrence-blocks soundness across the whole sink node).
///
/// Each stack entry carries the node's parent and its nearest enclosing call,
/// so no identifier walks `parent()` (itself O(depth) in tree-sitter), and the
/// confinement verdict of each enclosing call is computed once and shared by
/// every identifier under it.  Callee texts of chained calls can hold whole
/// callback bodies, so recomputing the verdict per identifier made large
/// bundled JS files quadratic.
fn count_confined_idents_into(root: Node, lang: &str, code: &[u8], counts: &mut ConfinedCounts) {
    use crate::ssa::type_facts::{is_int_producing_callee, is_safe_string_producing_callee};
    let lang_enum = crate::symbol::Lang::from_slug(lang);
    let is_call = |n: Node| matches!(lookup_node(lang, n), Kind::CallFn | Kind::CallMethod);
    // Verdict per enclosing call, keyed by `Node::id`.  Ids are unique within
    // one tree; the Rust format-macro path re-parses into a separate tree and
    // recurses with its own map.
    let mut call_confines: HashMap<usize, bool> = HashMap::new();
    let mut stack = vec![(root, root.parent(), nearest_enclosing_call(root, lang))];
    while let Some((n, parent, enclosing_call)) = stack.pop() {
        // Rust `format!`/`write!`/… macros model their arguments as a flat
        // `token_tree` of raw tokens, so the inner `g.parse::<u32>()` chain is
        // NOT a `call_expression` subtree and the enclosing-call tracking
        // below can't see it (the leaf `g` would be counted raw).  Re-parse
        // each interpolated argument expression and tally it structurally,
        // then skip descending into the flat tokens so the phantom
        // method-name tokens (`parse`, `unwrap`) are not miscounted as raw
        // value-uses.
        if lang == "rust"
            && n.fkind() == "macro_invocation"
            && count_rust_format_macro_confined(n, lang, code, counts)
        {
            continue;
        }
        let child_enclosing_call = if is_call(n) { Some(n) } else { enclosing_call };
        let mut cursor = n.walk();
        for child in n.children(&mut cursor) {
            stack.push((child, Some(n), child_enclosing_call));
        }
        // Variable references across the supported grammars: `identifier`
        // (Rust/Go/Python/JS/TS/Java/Ruby/C/C++) plus PHP `variable_name`.
        if !matches!(n.fkind(), "identifier" | "variable_name") {
            continue;
        }
        // Skip bare callee-name identifiers (`parseInt` in `parseInt(x)`):
        // they are the `function`/`name` field of a call, not a consumed
        // value.  Method-name identifiers (`.parse`, `.unwrap`) already carry
        // distinct node kinds (`field_identifier` / `property_identifier`) and
        // are excluded by the kind filter above.
        if let Some(p) = parent
            && is_call(p)
        {
            let callee_field = p
                .child_by_field_name("function")
                .or_else(|| p.child_by_field_name("name"));
            if callee_field == Some(n) {
                continue;
            }
        }
        let Some(text) = text_of(n, code) else {
            continue;
        };
        let confined = enclosing_call.is_some_and(|c| {
            *call_confines.entry(c.id()).or_insert_with(|| {
                call_ident_of(c, lang, code).is_some_and(|ci| {
                    is_int_producing_callee(lang_enum, &ci) || is_safe_string_producing_callee(&ci)
                })
            })
        });
        let entry = counts.entry(text).or_insert((0, 0));
        entry.0 += 1;
        if confined {
            entry.1 += 1;
        }
    }
}

/// When `macro_node` is a Rust format-style `macro_invocation`
/// (`format!` / `write!` / `println!` / `panic!` / a `log` severity macro,
/// …), tally numeric-confinement for the value-use identifiers in each of its
/// interpolated argument expressions and merge into `counts`; returns `true`
/// so the caller skips descending into the flat `token_tree`.
///
/// tree-sitter-rust parses a macro's body as an unstructured `token_tree`, so
/// `g.parse::<u32>().unwrap()` inside `fs::read(format!("/d/{}", g.parse::<u32>()
/// .unwrap()))` is a flat token run rather than a `call_expression`.  We split
/// the token_tree into top-level (`,`-separated) argument segments, drop the
/// format-template string literal, and re-parse the remaining segments as Rust
/// expressions so the shared structured tally
/// ([`count_confined_idents_into`]) recovers the receiver→`parse::<u32>()`
/// relationship.  Multi-identifier arguments stay sound: `format!("{}", a +
/// b.parse::<u32>())` confines only `b` (its nearest enclosing call is the
/// numeric `parse`), leaving `a` un-confined.
///
/// Returns `false` for any non-format macro so the caller descends normally
/// (an unrecognised macro's tokens are then counted raw → never confined,
/// the conservative default).  The format-string literal's own constant
/// content is intentionally not vetted: a digits-only interpolation cannot
/// inject `..` / quotes / shell metacharacters, and any constant traversal in
/// the template is developer-authored, not an attacker-controlled taint
/// vector.
fn count_rust_format_macro_confined(
    macro_node: Node,
    lang: &str,
    code: &[u8],
    counts: &mut ConfinedCounts,
) -> bool {
    let Some(name_node) = macro_node.child_by_field_name("macro") else {
        return false;
    };
    let Some(macro_text) = text_of(name_node, code) else {
        return false;
    };
    let leaf = macro_text
        .rsplit("::")
        .next()
        .unwrap_or(macro_text.as_str());
    if !is_rust_format_style_macro(leaf) {
        return false;
    }
    let tt = match macro_node.child_by_field_name("token_tree") {
        Some(t) => t,
        None => {
            let mut cursor = macro_node.walk();
            match macro_node
                .children(&mut cursor)
                .find(|c| c.fkind() == "token_tree")
            {
                Some(t) => t,
                None => return false,
            }
        }
    };
    let segments = split_format_macro_segments(tt);
    if segments.is_empty() {
        // Recognised format macro with no parseable arguments — still claim
        // it so the caller does not re-descend (nothing to confine).
        return true;
    }
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .is_err()
    {
        return true;
    }
    for seg in segments {
        // Drop the format-template literal segment (`"/data/{}"`): it carries
        // no interpolated value-use and named captures (`{n}`) live in its
        // bytes, not as tokens, so they are deliberately left un-confined.
        if seg.len() == 1 && matches!(seg[0].fkind(), "string_literal" | "raw_string_literal") {
            continue;
        }
        let (Some(first), Some(last)) = (seg.first(), seg.last()) else {
            continue;
        };
        let (start, end) = (first.start_byte(), last.end_byte());
        if start >= end || end > code.len() {
            continue;
        }
        // Re-parse the argument expression in a minimal function/`let` context
        // so tree-sitter-rust yields a structured expression tree, then tally
        // only that expression's value (the synthetic `_nyx_fmt_arg` /
        // wrapper names are never numeric-confined, so they cannot leak into
        // the result).
        let mut wrapped = Vec::with_capacity(end - start + 24);
        wrapped.extend_from_slice(b"fn _nyx_fmt_arg(){let _=");
        wrapped.extend_from_slice(&code[start..end]);
        wrapped.extend_from_slice(b";}");
        let Some(tree) = parser.parse(&wrapped, None) else {
            continue;
        };
        if let Some(value) = format_arg_value_node(tree.root_node()) {
            count_confined_idents_into(value, lang, &wrapped, counts);
        }
    }
    true
}

/// Split a Rust macro `token_tree` into top-level argument segments.  Children
/// alternate between expression tokens and `,` separators; nested
/// parenthesised groups are their own `token_tree` children (so their inner
/// commas are invisible here), while turbofish `::<…>` angle brackets are flat
/// tokens — track angle-bracket depth so a generic `parse::<HashMap<K, V>>`
/// comma does not split an argument.  The surrounding `(`/`)` are dropped.
pub(in crate::cfg) fn split_format_macro_segments(tt: Node) -> Vec<Vec<Node>> {
    let mut segments: Vec<Vec<Node>> = vec![Vec::new()];
    let mut angle_depth: i32 = 0;
    let mut cursor = tt.walk();
    for child in tt.children(&mut cursor) {
        if !child.is_named() {
            match child.fkind() {
                "(" | ")" => continue,
                "<" => angle_depth += 1,
                ">" => angle_depth = (angle_depth - 1).max(0),
                "," if angle_depth == 0 => {
                    segments.push(Vec::new());
                    continue;
                }
                _ => {}
            }
        }
        segments.last_mut().unwrap().push(child);
    }
    segments.retain(|s| !s.is_empty());
    segments
}

/// Locate the wrapped argument expression inside a re-parsed
/// `fn _nyx_fmt_arg(){let _=<expr>;}` tree: the `value` field of the first
/// `let_declaration`.  Falls back to the whole root (harmless — the synthetic
/// wrapper identifiers are never numeric-confined).
pub(in crate::cfg) fn format_arg_value_node(root: Node) -> Option<Node> {
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.fkind() == "let_declaration"
            && let Some(v) = n.child_by_field_name("value")
        {
            return Some(v);
        }
        let mut cursor = n.walk();
        for child in n.children(&mut cursor) {
            stack.push(child);
        }
    }
    None
}

/// Collect the syntactic phantom identifiers a Rust `format!`-family macro
/// flattens into a sink's use set — the macro name plus every method-name
/// token (an `identifier` whose immediately-preceding sibling is `.`) inside
/// its `token_tree`.  These lower to bare-identifier SSA `Param` operands that
/// are not real arguments, so the structural confinement check skips them.
/// See [`NodeInfo::format_macro_method_idents`].
pub(in crate::cfg) fn collect_format_macro_method_idents(ast: Node, code: &[u8]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let mut stack = vec![ast];
    while let Some(n) = stack.pop() {
        let mut cursor = n.walk();
        for child in n.children(&mut cursor) {
            stack.push(child);
        }
        if n.fkind() != "macro_invocation" {
            continue;
        }
        let Some(name_node) = n.child_by_field_name("macro") else {
            continue;
        };
        let Some(macro_text) = text_of(name_node, code) else {
            continue;
        };
        let leaf = macro_text
            .rsplit("::")
            .next()
            .unwrap_or(macro_text.as_str());
        if !is_rust_format_style_macro(leaf) {
            continue;
        }
        // Macro name token (`format` / `write` / …).
        if let Some(t) = text_of(name_node, code) {
            out.push(t);
        }
        // Method-name tokens: `identifier` preceded by a `.` separator, at any
        // nesting depth within the macro's token_tree.
        let mut inner = vec![n];
        while let Some(m) = inner.pop() {
            let mut c = m.walk();
            let children: Vec<Node> = m.children(&mut c).collect();
            for (i, ch) in children.iter().enumerate() {
                inner.push(*ch);
                if ch.fkind() == "identifier"
                    && i > 0
                    && children[i - 1].fkind() == "."
                    && let Some(t) = text_of(*ch, code)
                {
                    out.push(t);
                }
            }
        }
    }
    out.sort();
    out.dedup();
    out
}
