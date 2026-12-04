use super::constant_values::extract_const_string_arg;
use super::js_string_values::js_known_string_receiver;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use crate::labels::Cap;
use tree_sitter::Node;

/// Caps a literal `search -> replacement` replace is known to strip.
///
/// Policy is deliberately narrow: an arbitrary `.replace("foo", "bar")` is
/// never promoted to a sanitizer, and neither is removing a single injection
/// metacharacter.
///   * `..`, `/`, `\\` in the search: path traversal (`Cap::FILE_IO`)
///   * HTML and SQL: only complete escapes, per
///     [`crate::symex::strings::replace_neutralises`]
///   * shell: never, no single literal covers the metacharacter class
pub(in crate::cfg) fn caps_stripped_by_literal_replace(search: &str, replacement: &str) -> Cap {
    let mut caps = crate::symex::strings::replace_neutralises(search, replacement);
    if search.contains("..") || search.contains('/') || search.contains('\\') {
        caps |= Cap::FILE_IO;
    }
    caps
}

/// True when a replacement literal carries a character that some injection
/// class cares about.  A hop whose replacement does is able to reintroduce
/// what a later hop strips, so the chain detectors abandon all credit.
fn literal_carries_metachars(lit: &str) -> bool {
    lit.contains("..")
        || lit.contains(['/', '\\', '<', '>', ';', '|', '&', '$', '`', '\'', '"'])
        || lit.contains("--")
}

/// Maximum number of `.replace(LIT, LIT)` hops we'll walk on a single chain.
const MAX_REPLACE_CHAIN_HOPS: usize = 16;

/// Recognise a Rust `param.replace(LIT, LIT)[.replace(LIT, LIT)]*` chain whose
/// receiver bottoms out at a plain identifier, and infer which caps the chain
/// provably strips.
///
/// In tree-sitter-rust a method call is encoded as a `call_expression` whose
/// `function` field is a `field_expression` (`receiver.method`). Chained method
/// calls therefore nest `call_expression` nodes recursively through the
/// `field_expression.value` slot.  The detector walks that nest, requiring
/// every hop to be a pure literal-to-literal `replace` / `replacen` call and
/// the innermost receiver to be a bare identifier.  Returns the union of caps
/// stripped across the chain when at least one literal contains a recognised
/// dangerous pattern, or `None` when the pattern doesn't apply (so the caller
/// falls back to normal unresolved-call propagation).
pub(in crate::cfg) fn detect_rust_replace_chain_sanitizer(
    call_ast: Node,
    code: &[u8],
) -> Option<Cap> {
    fn is_rust_str_literal(k: &str) -> bool {
        matches!(k, "string_literal" | "raw_string_literal")
    }

    fn extract_rust_str_content<'a>(n: Node<'a>, code: &'a [u8]) -> Option<String> {
        // A `string_literal` node in tree-sitter-rust has a `string_content`
        // child that holds the unquoted bytes.  Fall back to whole-node text
        // with outer-character trimming only as a last resort.
        let mut cur = n.walk();
        for c in n.named_children(&mut cur) {
            if c.fkind() == "string_content" {
                return text_of(c, code);
            }
        }
        let raw = text_of(n, code)?;
        if raw.len() >= 2 {
            Some(
                raw.trim_start_matches('r')
                    .trim_start_matches('#')
                    .trim_end_matches('#')
                    .trim_matches('"')
                    .to_string(),
            )
        } else {
            None
        }
    }

    let mut current = call_ast;
    let mut earned = Cap::empty();

    for _ in 0..MAX_REPLACE_CHAIN_HOPS {
        if current.fkind() != "call_expression" {
            // Chain base: must be a plain identifier (parameter / local) to
            // qualify.  A base that's another expression (field access,
            // nested non-method call, …) breaks the sanitizer invariant.
            if current.fkind() == "identifier" && !earned.is_empty() {
                return Some(earned);
            }
            return None;
        }

        // Must be a method-style call: function is a field_expression whose
        // `field` names a `replace`-like method.
        let func = current.child_by_field_name("function")?;
        if func.fkind() != "field_expression" {
            return None;
        }
        let method_ident = func.child_by_field_name("field")?;
        let method_name = text_of(method_ident, code)?;
        if method_name != "replace" && method_name != "replacen" {
            return None;
        }
        // `replacen` stops after n matches, so it strips nothing for sure.
        // It still counts as a hop: its replacement can put a metacharacter
        // back, and the walk has to reach the receiver beneath it.
        let is_global = method_name == "replace";

        let args_node = current.child_by_field_name("arguments")?;
        let mut cursor = args_node.walk();
        let positional: Vec<Node<'_>> = args_node
            .named_children(&mut cursor)
            .filter(|c| {
                !matches!(
                    c.fkind(),
                    "keyword_argument"
                        | "named_argument"
                        | "spread_element"
                        | "list_splat"
                        | "dictionary_splat"
                        | "splat_argument"
                        | "hash_splat_argument"
                )
            })
            .collect();
        let (arg0, arg1) = match positional.as_slice() {
            [a, b, ..] => (*a, *b),
            _ => return None,
        };
        if !is_rust_str_literal(arg0.fkind()) || !is_rust_str_literal(arg1.fkind()) {
            return None;
        }
        let search = extract_rust_str_content(arg0, code)?;
        let replacement = extract_rust_str_content(arg1, code)?;

        // If the replacement itself contains a dangerous sequence, this hop
        // can reintroduce the pattern that a later hop tries to strip.  Be
        // conservative: abandon all credit.
        if literal_carries_metachars(&replacement) {
            return None;
        }
        if is_global {
            earned |= caps_stripped_by_literal_replace(&search, &replacement);
        }

        // Walk to receiver via field_expression.value.
        current = func.child_by_field_name("value")?;
    }

    None
}

/// Recognise a Go `strings.Replace(s, OLD, NEW, n)` /
/// `strings.ReplaceAll(s, OLD, NEW)` call that provably strips one of the
/// known-dangerous metacharacter classes from its first argument.
///
/// Returns the union of caps stripped, or `None` when the pattern doesn't
/// apply (so the caller falls back to normal unresolved-call propagation).
///
/// Mirrors [`detect_rust_replace_chain_sanitizer`] but for the single-call
/// (non-method-chain) Go shape.  The caller wires the resulting cap into
/// the call's [`crate::labels::DataLabel::Sanitizer`] label, which the
/// taint engine consumes via the standard sanitizer pathway, taint flows
/// in on `s`, the matching cap is stripped from the result.
pub(in crate::cfg) fn detect_go_replace_call_sanitizer(call_ast: Node, code: &[u8]) -> Option<Cap> {
    if call_ast.fkind() != "call_expression" {
        return None;
    }
    // The call's `function` field is a `selector_expression`, `operand`
    // is the package ident (`strings`), `field` is the method ident.
    let func = call_ast.child_by_field_name("function")?;
    if func.fkind() != "selector_expression" {
        return None;
    }
    let operand = func.child_by_field_name("operand")?;
    if text_of(operand, code).as_deref() != Some("strings") {
        return None;
    }
    let field = func.child_by_field_name("field")?;
    let method_name = text_of(field, code)?;
    if method_name != "Replace" && method_name != "ReplaceAll" {
        return None;
    }
    // `strings.Replace(s, old, new, n)` only replaces the first n matches.
    // Only n == -1 is a full replace.
    if method_name == "Replace" {
        let args = call_ast.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let n_arg = args.named_children(&mut cursor).nth(3)?;
        if text_of(n_arg, code)?.trim() != "-1" {
            return None;
        }
    }
    // Args layout: (s, old, new[, n]).  Need positional args 1 (old) and
    // 2 (new) to be string literals.
    let old_lit = extract_const_string_arg(call_ast, 1, code)?;
    let new_lit = extract_const_string_arg(call_ast, 2, code)?;

    // If the replacement itself reintroduces a dangerous sequence, don't
    // credit the strip, matches the Rust chain detector's policy.
    if literal_carries_metachars(&new_lit) {
        return None;
    }
    let caps = caps_stripped_by_literal_replace(&old_lit, &new_lit);
    if caps.is_empty() { None } else { Some(caps) }
}

/// Recognize complete HTML entity encoding on a known string. Replacing a
/// subset of the metacharacters, or replacing only the first occurrence,
/// does not clear the HTML capability.
pub(in crate::cfg) fn js_html_entity_encoding(mut call: Node, code: &[u8]) -> bool {
    fn replacement_bit(search: &str, replacement: &str) -> Option<u8> {
        match (search, replacement) {
            ("&", "&amp;") => Some(1),
            ("<", "&lt;") => Some(2),
            (">", "&gt;") => Some(4),
            ("\"", "&quot;") => Some(8),
            ("'", "&#x27;" | "&#39;") => Some(16),
            _ => None,
        }
    }

    fn encoding_step<'t>(call: Node<'t>, code: &[u8]) -> Option<(u8, Node<'t>)> {
        let function = call.child_by_field_name("function")?;
        if function.fkind() != "member_expression" {
            return None;
        }
        let method = function
            .child_by_field_name("property")?
            .utf8_text(code)
            .ok()?;
        let args = call.child_by_field_name("arguments")?;
        let mut cursor = args.walk();
        let mut nodes = args
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra());
        let search = nodes.next()?;
        let replacement = nodes.next()?;
        if nodes.next().is_some() || replacement.fkind() != "string" {
            return None;
        }
        let search = match (method, search.fkind()) {
            ("replace" | "replaceAll", "regex") => search
                .utf8_text(code)
                .ok()?
                .strip_prefix('/')?
                .strip_suffix("/g")?
                .to_owned(),
            ("replaceAll", "string") => extract_const_string_arg(call, 0, code)?,
            _ => return None,
        };
        let replacement = extract_const_string_arg(call, 1, code)?;
        Some((
            replacement_bit(&search, &replacement)?,
            function.child_by_field_name("object")?,
        ))
    }

    let mut escaped = 0;
    while call.fkind() == "call_expression" {
        let Some((bit, receiver)) = encoding_step(call, code) else {
            return false;
        };
        // Each canonical replacement must occur once. The innermost one
        // encodes original ampersands before writing further entities.
        if escaped & bit != 0 || (bit == 1 && escaped != 30) {
            return false;
        }
        escaped |= bit;
        call = receiver;
    }
    escaped == 31 && js_known_string_receiver(call, code)
}

/// One piece of a `format!` template: a literal character or a `{}` hole.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TemplatePiece {
    Char(char),
    Hole,
}

/// Recognise the POSIX single-quote escape in its complete form: a Rust
/// `format!` whose every hole is a single-quoted shell word holding
/// `x.replace('\'', "'\\''")` (or the `'"'"'` replacement), as in
/// `format!("'{}'", s.replace('\'', "'\\''"))`.  Inside single quotes the
/// shell reads every character literally, and the replacement closes the
/// quote, adds an escaped quote and reopens it, so no character of `x` can
/// end the word.  The template must put each hole right between an opening
/// and a closing quote at the top level of the shell text, never inside
/// double quotes, where `'` is an ordinary character.
///
/// A partial escape (another replacement, `replacen`, a hole outside the
/// quotes, a hole with a format spec, a hole fed by any other expression)
/// is not recognised.
pub(in crate::cfg) fn rust_single_quote_shell_word(mac: Node, code: &[u8]) -> bool {
    if mac.fkind() != "macro_invocation"
        || mac
            .child_by_field_name("macro")
            .and_then(|m| text_of(m, code))
            .is_none_or(|m| m.rsplit("::").next() != Some("format"))
    {
        return false;
    }
    let mut cursor = mac.walk();
    let Some(tt) = mac
        .named_children(&mut cursor)
        .find(|c| c.fkind() == "token_tree")
    else {
        return false;
    };
    let segments = crate::cfg::expressions::numeric_values::split_format_macro_segments(tt);
    let Some((template, args)) = segments.split_first() else {
        return false;
    };
    let [template] = template.as_slice() else {
        return false;
    };
    let Some(pieces) = rust_literal_value(*template, code).and_then(|t| template_pieces(&t)) else {
        return false;
    };
    let holes = pieces.iter().filter(|p| **p == TemplatePiece::Hole).count();
    if holes == 0 || holes != args.len() || !holes_are_single_quoted_words(&pieces) {
        return false;
    }
    let mut parser = tree_sitter::Parser::new();
    if parser
        .set_language(&tree_sitter_rust::LANGUAGE.into())
        .is_err()
    {
        return false;
    }
    args.iter().all(|seg| {
        let (Some(first), Some(last)) = (seg.first(), seg.last()) else {
            return false;
        };
        let (start, end) = (first.start_byte(), last.end_byte());
        let Some(arg) = code.get(start..end) else {
            return false;
        };
        let mut wrapped = Vec::with_capacity(arg.len() + 24);
        wrapped.extend_from_slice(b"fn _nyx_fmt_arg(){let _=");
        wrapped.extend_from_slice(arg);
        wrapped.extend_from_slice(b";}");
        parser.parse(&wrapped, None).is_some_and(|tree| {
            crate::cfg::expressions::numeric_values::format_arg_value_node(tree.root_node())
                .is_some_and(|v| is_single_quote_escape_call(v, &wrapped))
        })
    })
}

/// `x.replace('\'', "'\\''")`, `x.replace("'", "'\"'\"'")` and the same
/// behind `&`.
fn is_single_quote_escape_call(mut e: Node, code: &[u8]) -> bool {
    while e.fkind() == "reference_expression" {
        let Some(inner) = e.child_by_field_name("value").or_else(|| e.named_child(0)) else {
            return false;
        };
        e = inner;
    }
    if e.fkind() != "call_expression" {
        return false;
    }
    let Some(func) = e.child_by_field_name("function") else {
        return false;
    };
    if func.fkind() != "field_expression"
        || func
            .child_by_field_name("field")
            .and_then(|f| text_of(f, code))
            .as_deref()
            != Some("replace")
    {
        return false;
    }
    let Some(args) = e.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let named: Vec<Node> = args.named_children(&mut cursor).collect();
    let [search, replacement] = named.as_slice() else {
        return false;
    };
    rust_literal_value(*search, code).as_deref() == Some("'")
        && matches!(
            rust_literal_value(*replacement, code).as_deref(),
            Some("'\\''" | "'\"'\"'")
        )
}

/// Value of a Rust string, raw string or char literal, escapes decoded.
/// `None` for anything else or an escape this does not decode.
fn rust_literal_value(lit: Node, code: &[u8]) -> Option<String> {
    let raw = text_of(lit, code)?;
    match lit.fkind() {
        "raw_string_literal" => {
            let body = raw.strip_prefix('r')?.trim_matches('#');
            Some(body.strip_prefix('"')?.strip_suffix('"')?.to_string())
        }
        "string_literal" => unescape_rust(raw.strip_prefix('"')?.strip_suffix('"')?),
        "char_literal" => unescape_rust(raw.strip_prefix('\'')?.strip_suffix('\'')?),
        _ => None,
    }
}

fn unescape_rust(body: &str) -> Option<String> {
    let mut out = String::with_capacity(body.len());
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        out.push(match chars.next()? {
            '\\' => '\\',
            '\'' => '\'',
            '"' => '"',
            'n' => '\n',
            't' => '\t',
            'r' => '\r',
            '0' => '\0',
            _ => return None,
        });
    }
    Some(out)
}

/// Split a `format!` template into characters and `{}` holes.  `None` when
/// a hole names an argument, has a format spec or is unbalanced.
fn template_pieces(template: &str) -> Option<Vec<TemplatePiece>> {
    let mut out = Vec::with_capacity(template.len());
    let mut chars = template.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '{' if chars.peek() == Some(&'{') => {
                chars.next();
                out.push(TemplatePiece::Char('{'));
            }
            '}' if chars.peek() == Some(&'}') => {
                chars.next();
                out.push(TemplatePiece::Char('}'));
            }
            '{' if chars.next() == Some('}') => out.push(TemplatePiece::Hole),
            '{' | '}' => return None,
            _ => out.push(TemplatePiece::Char(c)),
        }
    }
    Some(out)
}

/// Every hole sits right after a `'` that opens a single-quoted region at
/// the top level of the shell text and right before the `'` that closes it.
fn holes_are_single_quoted_words(pieces: &[TemplatePiece]) -> bool {
    #[derive(PartialEq)]
    enum Quote {
        None,
        Single,
        Double,
    }
    let mut state = Quote::None;
    let mut i = 0;
    while i < pieces.len() {
        match (&state, pieces[i]) {
            (Quote::Single, TemplatePiece::Hole) => {
                let opened = i > 0 && pieces[i - 1] == TemplatePiece::Char('\'');
                let closed = pieces.get(i + 1) == Some(&TemplatePiece::Char('\''));
                if !(opened && closed) {
                    return false;
                }
            }
            (_, TemplatePiece::Hole) => return false,
            (Quote::None, TemplatePiece::Char('\'')) => state = Quote::Single,
            (Quote::None, TemplatePiece::Char('"')) => state = Quote::Double,
            (Quote::Single, TemplatePiece::Char('\''))
            | (Quote::Double, TemplatePiece::Char('"')) => state = Quote::None,
            (Quote::None | Quote::Double, TemplatePiece::Char('\\')) => {
                if pieces.get(i + 1) == Some(&TemplatePiece::Hole) {
                    return false;
                }
                i += 1;
            }
            _ => {}
        }
        i += 1;
    }
    true
}
