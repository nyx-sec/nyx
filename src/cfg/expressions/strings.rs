use crate::cfg::expressions::assignments::assignment_rhs;
use crate::cfg::*;

/// Extract a binary operator from an AST node.
///
/// Covers arithmetic, bitwise, and comparison operators. Conservative
/// policy: only returns `Some(BinOp)` when the AST node directly IS a
/// binary expression or is an assignment/expression wrapper containing
/// a single binary expression as its immediate RHS. Returns `None` for
/// nested binary expressions, compound assignments (`+=`), boolean
/// operators (`&&`, `||`), and any ambiguous cases.
/// Phase 12 deferred fix: when the file imports `tokio::join` / `futures::join`
/// (or `_::try_join`) via `use`, rewrite a bare `join` / `try_join` macro
/// callee to its qualified form so the SSA-level promise-combinator
/// recogniser fires. Returns `None` for every non-Rust input and for
/// macro callees that already carry a `::` prefix.
pub(in crate::cfg) fn rewrite_rust_bare_join_macro(
    raw: &str,
    ast: Node,
    lang: &str,
    code: &[u8],
) -> Option<String> {
    if lang != "rust" || raw.contains("::") {
        return None;
    }
    if !matches!(raw, "join" | "try_join") {
        return None;
    }
    let mut root = ast;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let prefix = rust_bare_join_crate_prefix(root, code, raw)?;
    Some(format!("{prefix}::{raw}"))
}

/// Extract a constant leading string prefix from an assignment-like node's
/// RHS, or from the URL argument of a call, when it is a template literal,
/// f-string or interpolated string with a literal head, a `"lit" + x + y`
/// concatenation chain, or a format call (see [`prefix_of_expression`]).
/// Returns `None` if the grammar does not expose such a shape.
///
/// The recovered prefix is used by the abstract string domain to seed a
/// `StringFact::from_prefix` on the result SSA value. For SSRF detection,
/// when the prefix contains `scheme://host/`, the sink is suppressed because
/// the attacker cannot reach a different host.
///
/// `ops` are the node's [`url_operand_nodes`].
pub(in crate::cfg) fn template_prefix_of(
    ops: &[(Node, bool)],
    lang: &str,
    code: &[u8],
) -> Option<String> {
    ops.iter()
        .find_map(|&(n, _)| prefix_of_expression(n, lang, code))
}

/// The string-building operand a node's prefix is read from: an assignment's
/// RHS, then the URL argument of a call.  `url_arg` is the positional index of
/// the URL-bearing argument (the sink's single payload position, else `0`).
/// Empty for languages the prefix extractor does not cover.
pub(in crate::cfg) fn url_operand_nodes<'t>(
    ast: Node<'t>,
    lang: &str,
    url_arg: usize,
) -> smallvec::SmallVec<[(Node<'t>, bool); 2]> {
    // Phase 14 — extended beyond JS/TS so the SSRF prefix-lock fires
    // across every supported language whose origin-locked URL shape
    // is a literal+tainted string concatenation.  The grammar
    // dispatch lives in [`prefix_of_expression`]; this function only
    // walks the assignment-RHS / URL call-arg slots that consume
    // the prefix.
    let supported = matches!(
        lang,
        "javascript" | "typescript" | "java" | "go" | "php" | "ruby" | "python" | "rust"
    );
    let mut out = smallvec::SmallVec::new();
    if !supported {
        return out;
    }

    // Assignment-like node: inspect the RHS directly.
    if let Some(rhs) = assignment_rhs(ast) {
        out.push((rhs, false));
    }

    // Call expression (including sink call nodes): inspect the URL argument.
    // Covers `axios.get(\`https://host/…${x}\`)` shape where the template
    // literal is inline at the sink.
    if matches!(
        ast.fkind(),
        "call_expression"
            | "call"
            | "new_expression"
            | "object_creation_expression"
            | "method_invocation"
            | "macro_invocation"
            | "function_call_expression"
            | "member_call_expression"
            | "scoped_call_expression"
            | "nullsafe_member_call_expression"
    ) {
        let args = ast
            .child_by_field_name("arguments")
            .or_else(|| ast.child_by_field_name("argument_list"));
        if let Some(args_node) = args {
            // Express `res.redirect(301, url)`: skip a leading numeric
            // status so the URL argument's prefix is read.
            let status_first = url_arg == 0
                && args_node.named_child_count() == 2
                && args_node
                    .named_child(0)
                    .is_some_and(|status| is_numeric_literal_kind(status.fkind()));
            let url_node = args_node.named_child(if status_first { 1 } else { url_arg as u32 });
            out.extend(url_node.map(|n| (n, true)));
        }
    }
    out
}

/// Like [`template_prefix_of`] for a string that starts with a bare
/// identifier instead of a literal: `(name, literal tail)` for `API + p`,
/// `` `${API}/users/${id}` `` or `f"{API}/users/{id}"`.  The identifier is a
/// module-level constant candidate, resolved once every body of the file is
/// built (see `module_consts`).  When `url_sink` is set the URL argument may
/// also be the bare identifier itself (`requests.get(API, params=p)`).
pub(in crate::cfg) fn lead_ident_of(
    ops: &[(Node, bool)],
    lang: &str,
    code: &[u8],
    url_sink: bool,
) -> Option<(String, String)> {
    ops.iter().find_map(|&(n, is_call_arg)| {
        lead_ident_of_operand(n, lang, code, is_call_arg && url_sink, !is_call_arg, 0)
    })
}

/// True for the node kinds that name a module-level constant visible inside
/// a function.  A lowercase Ruby name at file level is a local of the
/// top-level scope, which a `def` body does not see (there it is a method
/// call), so Ruby only resolves `constant` names.
fn is_identifier_kind(kind: &str, lang: &str) -> bool {
    match lang {
        "ruby" => kind == "constant",
        _ => kind == "identifier",
    }
}

/// The leading identifier of a string being built, with the literal text that
/// follows it directly.  Mirrors the shapes [`prefix_of_operand`] reads a
/// literal head from.  `concat_operand` accepts a bare identifier as the
/// whole operand (left-hand side of a concatenation, or a URL argument).
/// `descend_calls` follows a call into its first argument, as
/// [`prefix_of_operand`] does for a statement's own call; an operand of a
/// concatenation is never followed into a call, whose result is not its
/// argument.
fn lead_ident_of_operand(
    node: Node,
    lang: &str,
    code: &[u8],
    concat_operand: bool,
    descend_calls: bool,
    depth: usize,
) -> Option<(String, String)> {
    if depth > PREFIX_WALK_DEPTH {
        return None;
    }
    let mut cur = node;
    for _ in 0..8 {
        match cur.fkind() {
            "parenthesized_expression" | "argument" => cur = cur.named_child(0)?,
            "expression_list" if cur.named_child_count() == 1 => cur = cur.named_child(0)?,
            "as_expression" | "type_assertion" | "satisfies_expression" | "non_null_expression" => {
                cur = cur
                    .child_by_field_name("expression")
                    .or_else(|| cur.named_child(0))?;
            }
            "await_expression" | "yield_expression" => cur = cur.named_child(0)?,
            "call_expression" | "call" | "new_expression" if descend_calls => {
                let args = cur
                    .child_by_field_name("arguments")
                    .or_else(|| cur.child_by_field_name("argument_list"))?;
                let mut w = args.walk();
                cur = args.named_children(&mut w).next()?;
            }
            _ => break,
        }
    }
    let kind = cur.fkind();
    if matches!(kind, "binary_expression" | "binary_operator" | "binary") {
        let left = cur.named_child(0)?;
        let mut w = cur.walk();
        let op = cur.children(&mut w).find(|c| !c.is_named())?;
        return match op.fkind() {
            "+" | "." => lead_ident_of_operand(left, lang, code, true, false, depth + 1),
            _ => None,
        };
    }
    if concat_operand && is_identifier_kind(kind, lang) {
        return Some((text_of(cur, code)?, String::new()));
    }
    if is_string_like_kind(kind) {
        return string_leading_ident(cur, lang, code);
    }
    None
}

/// `(identifier, following literal text)` when a string node opens with an
/// interpolation of a bare identifier (`${API}…`, `{API}…`, `#{API}…`).
fn string_leading_ident(node: Node, lang: &str, code: &[u8]) -> Option<(String, String)> {
    let mut w = node.walk();
    let mut children = node
        .named_children(&mut w)
        .filter(|c| c.fkind() != "string_start");
    let first = children.next()?;
    if !matches!(first.fkind(), "template_substitution" | "interpolation") {
        return None;
    }
    if first.named_child_count() != 1 {
        return None;
    }
    let inner = first.named_child(0)?;
    if !is_identifier_kind(inner.fkind(), lang) {
        return None;
    }
    let tail = children
        .next()
        .filter(|c| is_string_content_kind(c.fkind()) && c.fkind() != "escape_sequence")
        .and_then(|c| text_of(c, code))
        .unwrap_or_default();
    Some((text_of(inner, code)?, tail))
}

fn is_numeric_literal_kind(kind: &str) -> bool {
    matches!(kind, "number" | "integer")
}

/// Deepest AST nesting [`prefix_of_operand`] follows through wrappers and down
/// the left spine of a concatenation chain.
const PREFIX_WALK_DEPTH: usize = 32;

/// Return the leading constant string of `node`: the literal head of a
/// template literal, f-string or interpolated string, the left-most literal of
/// a `"lit" + x + y` / PHP `"lit" . $x` chain, the literal text before the
/// first directive of a format call (`fmt.Sprintf`, `String.format`,
/// `sprintf`, `"..." % x`, `"...".format(x)`), or a Rust `format!` head.  Used
/// by `template_prefix_of` for both assignment RHS and call arguments.
///
/// Also descends through `await` / `yield` wrappers and into the first
/// argument of a call expression, this covers the common sink shape
/// `await axios.get(\`https://host/…${x}\`)` where the template literal lives
/// inside a call inside an `await` wrapper.
fn prefix_of_expression(node: Node, lang: &str, code: &[u8]) -> Option<String> {
    prefix_of_operand(node, lang, code, false, true, 0)
}

/// [`prefix_of_expression`] for one argument of a call: the argument's own
/// value, so a call in it is read only when it is a format call.  The result
/// of any other call is not its first argument (`wrap("https://h/" + x)` can
/// return anything).
pub(in crate::cfg) fn arg_prefix_of_expression(
    node: Node,
    lang: &str,
    code: &[u8],
) -> Option<String> {
    prefix_of_operand(node, lang, code, false, false, 0)
}

/// `plain_literal_ok` is set for the operand of a concatenation: a bare
/// literal is a prefix there (`"https://h/" + x`) but not on its own, where
/// it is just a constant and not a string being built.  `descend_calls`
/// follows a non-format call into its first argument, which only the
/// statement-level reading wants (see [`prefix_of_expression`]).
fn prefix_of_operand(
    node: Node,
    lang: &str,
    code: &[u8],
    plain_literal_ok: bool,
    descend_calls: bool,
    depth: usize,
) -> Option<String> {
    if depth > PREFIX_WALK_DEPTH {
        return None;
    }
    // Unwrap trivial wrappers (parentheses, TS `as` / type assertions,
    // await/yield, PHP `argument`, a single-element Go expression list).
    let mut cur = node;
    for _ in 0..8 {
        match cur.fkind() {
            "parenthesized_expression" | "argument" => {
                cur = cur.named_child(0)?;
            }
            "expression_list" if cur.named_child_count() == 1 => {
                cur = cur.named_child(0)?;
            }
            "as_expression" | "type_assertion" | "satisfies_expression" | "non_null_expression" => {
                cur = cur
                    .child_by_field_name("expression")
                    .or_else(|| cur.named_child(0))?;
            }
            "await_expression" | "yield_expression" => {
                cur = cur.named_child(0)?;
            }
            "call_expression" | "call" | "new_expression" => {
                if let Some(p) = format_call_prefix(cur, lang, code) {
                    return Some(p);
                }
                if !descend_calls {
                    return None;
                }
                // Descend into the first positional argument (e.g.
                // `axios.get(\`https://…${x}\`)`, the URL we want to lock
                // is the template-literal first argument of the call).
                let args = cur
                    .child_by_field_name("arguments")
                    .or_else(|| cur.child_by_field_name("argument_list"))?;
                let mut w = args.walk();
                cur = args.named_children(&mut w).next()?;
            }
            "function_call_expression" | "method_invocation" => {
                return format_call_prefix(cur, lang, code);
            }
            _ => break,
        }
    }

    let kind = cur.fkind();

    // `"scheme://host/" + x + "/y"` / PHP `"scheme://host/" . $x` /
    // `"scheme://host/%s" % x`.  The prefix is whatever the left-most operand
    // starts with, so a left-nested chain recurses down its left spine.
    if matches!(kind, "binary_expression" | "binary_operator" | "binary") {
        let left = cur.named_child(0)?;
        let mut w = cur.walk();
        let op = cur.children(&mut w).find(|c| !c.is_named())?;
        return match op.fkind() {
            "+" | "." => prefix_of_operand(left, lang, code, true, false, depth + 1),
            "%" if matches!(lang, "python" | "ruby") => {
                literal_format_prefix(left, code, '%', depth + 1)
            }
            _ => None,
        };
    }

    // Case 3: Rust `format!("scheme://host/{}", x)` macro invocation.
    // The first positional arg is the format string literal whose
    // leading literal text (up to the first `{`) is the locked prefix.
    if cur.fkind() == "macro_invocation" {
        let macro_name = cur
            .child_by_field_name("macro")
            .and_then(|n| text_of(n, code))
            .unwrap_or_default();
        if matches!(
            macro_name.as_str(),
            "format" | "write" | "writeln" | "println" | "eprintln" | "print" | "eprint"
        ) {
            // tree-sitter-rust models macro args under a named
            // `token_tree` child rather than via the `arguments` field.
            // Walk every direct child looking for the first string
            // literal — that's the format-string positional arg.
            let mut iw = cur.walk();
            let mut first_string: Option<Node> = None;
            for child in cur.named_children(&mut iw) {
                if matches!(child.fkind(), "string_literal" | "raw_string_literal") {
                    first_string = Some(child);
                    break;
                }
                if child.fkind() == "token_tree" {
                    let mut ttw = child.walk();
                    for inner in child.named_children(&mut ttw) {
                        if matches!(inner.fkind(), "string_literal" | "raw_string_literal") {
                            first_string = Some(inner);
                            break;
                        }
                    }
                    if first_string.is_some() {
                        break;
                    }
                }
            }
            if let Some(first) = first_string {
                let mut iw = first.walk();
                let frag_text = first
                    .named_children(&mut iw)
                    .find(|c| c.fkind() == "string_content" || c.fkind() == "string_fragment")
                    .and_then(|n| text_of(n, code));
                let raw = match frag_text {
                    Some(t) => t,
                    None => text_of(first, code)?,
                };
                let trimmed = strip_string_quotes_loose(&raw);
                if let Some(idx) = trimmed.find('{') {
                    let head = trimmed[..idx].to_string();
                    if !head.is_empty() {
                        return Some(head);
                    }
                } else if !trimmed.is_empty() {
                    return Some(trimmed);
                }
            } else if let Some(prefix) = rust_macro_const_first_arg_prefix(cur, code) {
                // No literal first arg, but the first non-literal token is an
                // identifier that resolves to a top-level `const NAME: &str = "lit";`
                // declaration in the same file. Treat the const value as if it
                // had been written inline so `format!(URL_FMT, x)` locks the
                // host the same way `format!("https://api/{}", x)` does.
                return Some(prefix);
            }
        }
    }

    // String-like nodes: the literal text before the first interpolation.
    // JS/TS template literals, Python f-strings (`string` with an
    // `interpolation` child), Ruby `"#{x}"`, PHP `encapsed_string` and, as
    // the operand of a concatenation, plain literals.  A plain literal on
    // its own is just a constant, so it is not read as a prefix.
    if is_string_like_kind(kind) {
        if kind == "template_string" || plain_literal_ok || string_is_interpolated(cur) {
            return string_leading_content(cur, code);
        }
        return None;
    }

    None
}

fn is_string_like_kind(kind: &str) -> bool {
    matches!(
        kind,
        "template_string"
            | "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            | "encapsed_string"
    )
}

/// True for content-bearing children of a string node: literal text and
/// escape sequences, as opposed to an interpolation or a delimiter.
fn is_string_content_kind(kind: &str) -> bool {
    kind.ends_with("_content") || kind.ends_with("_fragment") || kind == "escape_sequence"
}

/// True when a string node holds an interpolation (`#{x}`, `{x}`, `${x}`,
/// PHP `$x` / `{$x}`) rather than only text.
fn string_is_interpolated(node: Node) -> bool {
    let mut w = node.walk();
    node.named_children(&mut w).any(|c| {
        let k = c.fkind();
        !is_string_content_kind(k) && k != "string_start" && k != "string_end"
    })
}

/// The literal text a string node starts with, up to its first interpolation
/// or escape sequence.  Delimiters (`"`, quote tokens, Python `string_start`)
/// are skipped; `None` when the string starts with an interpolation or is
/// empty.
fn string_leading_content(node: Node, code: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut w = node.walk();
    for child in node.named_children(&mut w) {
        let k = child.fkind();
        if k == "string_start" {
            continue;
        }
        if k == "string_end" || k == "escape_sequence" || !is_string_content_kind(k) {
            break;
        }
        out.push_str(&text_of(child, code)?);
    }
    if out.is_empty() { None } else { Some(out) }
}

/// Literal head of the format string `node` up to its first `directive`
/// (`%` for printf-style formats, `{` for Python `str.format`).  A directive
/// at the very start leaves no prefix.
fn literal_format_prefix(node: Node, code: &[u8], directive: char, depth: usize) -> Option<String> {
    let mut cur = node;
    for _ in 0..4 {
        if matches!(cur.fkind(), "parenthesized_expression" | "argument") {
            cur = cur.named_child(0)?;
        }
    }
    if depth > PREFIX_WALK_DEPTH
        || !is_string_like_kind(cur.fkind())
        || cur.fkind() == "template_string"
    {
        return None;
    }
    let head = string_leading_content(cur, code)?;
    let head = match head.find(directive) {
        Some(i) => head[..i].to_string(),
        None => head,
    };
    if head.is_empty() { None } else { Some(head) }
}

/// Prefix of a call that builds a string from a literal format:
/// `fmt.Sprintf("https://h/%s", id)`, `String.format(...)`,
/// `"https://h/%s".formatted(id)`, PHP `sprintf`, Ruby `format` / `sprintf`
/// and Python `"https://h/{}".format(id)`.
fn format_call_prefix(call: Node, lang: &str, code: &[u8]) -> Option<String> {
    let args = call
        .child_by_field_name("arguments")
        .or_else(|| call.child_by_field_name("argument_list"))?;
    let head = std::str::from_utf8(code.get(call.start_byte()..args.start_byte())?)
        .ok()?
        .trim();
    let format_fn = match lang {
        "go" => head == "fmt.Sprintf",
        "java" => head == "String.format",
        "php" => head == "sprintf",
        "ruby" => matches!(
            head,
            "format" | "sprintf" | "Kernel.format" | "Kernel.sprintf"
        ),
        _ => false,
    };
    if format_fn {
        let first = args.named_child(0)?;
        return literal_format_prefix(first, code, '%', 0);
    }
    // `"literal".format(...)` (Python) / `"literal".formatted(...)` (Java):
    // the format string is the call's receiver.
    let receiver = call.child_by_field_name("object").or_else(|| {
        call.child_by_field_name("function")
            .filter(|f| f.fkind() == "attribute")
            .and_then(|f| f.child_by_field_name("object"))
    })?;
    match (lang, head.rsplit('.').next()) {
        ("python", Some("format")) => literal_format_prefix(receiver, code, '{', 0),
        ("java", Some("formatted")) => literal_format_prefix(receiver, code, '%', 0),
        _ => None,
    }
}

/// Resolve the leading prefix of a Rust `format!(IDENT, ...)`-style macro
/// when the first arg is a bare identifier bound to a top-level
/// `const NAME: &str = "literal";` or `static NAME: &str = "literal";`
/// declaration in the same file. Returns the leading literal text up to
/// the first `{` placeholder, or the whole literal when no placeholder is
/// present.
///
/// Walks the macro's `token_tree` for the first identifier (skipping the
/// `(` `)` `,` punctuation), then ascends to the file root and scans direct
/// `const_item` / `static_item` children for a name match. Bypasses inner
/// functions / impl blocks: only file-level declarations participate, which
/// keeps the lookup deterministic and avoids shadowing surprises.
fn rust_macro_const_first_arg_prefix(macro_node: Node, code: &[u8]) -> Option<String> {
    let token_tree = {
        let mut w = macro_node.walk();
        macro_node
            .named_children(&mut w)
            .find(|c| c.fkind() == "token_tree")?
    };
    let first_ident_name = {
        let mut w = token_tree.walk();
        let mut found: Option<String> = None;
        for child in token_tree.named_children(&mut w) {
            match child.fkind() {
                "string_literal" | "raw_string_literal" => return None,
                "identifier" => {
                    found = text_of(child, code);
                    break;
                }
                _ => continue,
            }
        }
        found?
    };
    let mut root = macro_node;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut rw = root.walk();
    for child in root.named_children(&mut rw) {
        if !matches!(child.fkind(), "const_item" | "static_item") {
            continue;
        }
        let name = child
            .child_by_field_name("name")
            .and_then(|n| text_of(n, code));
        if name.as_deref() != Some(first_ident_name.as_str()) {
            continue;
        }
        let value = child.child_by_field_name("value")?;
        let lit = if matches!(value.fkind(), "string_literal" | "raw_string_literal") {
            value
        } else {
            continue;
        };
        let mut iw = lit.walk();
        let frag_text = lit
            .named_children(&mut iw)
            .find(|c| c.fkind() == "string_content" || c.fkind() == "string_fragment")
            .and_then(|n| text_of(n, code));
        let raw = match frag_text {
            Some(t) => t,
            None => text_of(lit, code)?,
        };
        let trimmed = strip_string_quotes_loose(&raw);
        if let Some(idx) = trimmed.find('{') {
            let head = trimmed[..idx].to_string();
            if !head.is_empty() {
                return Some(head);
            }
        } else if !trimmed.is_empty() {
            return Some(trimmed);
        }
    }
    None
}

/// Strip surrounding `"`/`'`/`` ` `` quotes if present.
fn strip_string_quotes_loose(raw: &str) -> String {
    if raw.len() >= 2
        && ((raw.starts_with('"') && raw.ends_with('"'))
            || (raw.starts_with('\'') && raw.ends_with('\''))
            || (raw.starts_with('`') && raw.ends_with('`')))
    {
        raw[1..raw.len() - 1].to_string()
    } else {
        raw.to_string()
    }
}

/// Classification text for a for-each loop's iterable expression.
///
/// Subscript / index / slice iterables (`$_GET['x']`, `params[:list]`,
/// `arr[i]`, Go `xs[1:]`) classify on their **base object**: taint sources
/// are keyed on the base name (`$_GET`, `params`), and the trailing index
/// would otherwise break the word-boundary suffix match in `classify`.
/// Non-subscript iterables (method calls, member chains, bare identifiers)
/// use their full text.
pub(in crate::cfg) fn iterable_label_text(iter: Node, code: &[u8]) -> Option<String> {
    if matches!(
        iter.fkind(),
        "subscript_expression"
            | "subscript"
            | "index_expression"
            | "element_reference"
            | "slice_expression"
    ) {
        let base = iter
            .child_by_field_name("object")
            .or_else(|| iter.child_by_field_name("operand"))
            .or_else(|| iter.child_by_field_name("value"))
            .or_else(|| iter.child(0));
        if let Some(b) = base
            && let Some(t) = text_of(b, code)
        {
            return Some(t);
        }
    }
    text_of(iter, code)
}
