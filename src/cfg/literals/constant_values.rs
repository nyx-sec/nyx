use crate::cfg::conditions::{ternary_parts, unwrap_parens};
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::helpers::text_of;
use crate::labels::Kind;
use tree_sitter::Node;

pub(in crate::cfg) fn extract_const_string_arg(
    call_node: Node,
    index: usize,
    code: &[u8],
) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut arg = args.named_children(&mut cursor).nth(index)?;
    // PHP / Go wrap each positional argument in an `argument` node; unwrap so
    // the kind-match below sees the inner literal.
    if arg.fkind() == "argument" && arg.named_child_count() == 1 {
        if let Some(inner) = arg.named_child(0) {
            arg = inner;
        }
    }
    match arg.fkind() {
        // `string` / `string_literal` cover JS/TS, Python, Java, PHP, C/C++, Ruby, Rust;
        // `interpreted_string_literal` / `raw_string_literal` cover Go's
        // tree-sitter grammar (double-quoted vs. backtick-quoted forms).
        "string" | "string_literal" | "interpreted_string_literal" | "raw_string_literal" => {
            let raw = text_of(arg, code)?;
            if raw.len() >= 2 {
                Some(raw[1..raw.len() - 1].to_string())
            } else {
                None
            }
        }
        // Boolean literals — JS/TS `true`/`false` are their own node kinds; some
        // grammars wrap them as identifiers carrying the keyword text.  Returned
        // verbatim so `dangerous_values` matching can detect deep-flag forms
        // like `extend(true, target, src)`.
        "true" | "false" => Some(arg.fkind().to_string()),
        // PHP double-quoted strings parse as `encapsed_string` whose body is
        // a sequence of `string_content` / `escape_sequence` / interpolation
        // nodes.  Treat the string as constant only when every child is a
        // pure-literal segment (no `variable_name` / `subscript_expression`
        // interpolations); the returned value is the concatenation of the
        // literal segments verbatim.
        "encapsed_string" => {
            let mut c = arg.walk();
            let mut buf = String::new();
            for ch in arg.named_children(&mut c) {
                match ch.fkind() {
                    "string_content" => {
                        if let Some(s) = text_of(ch, code) {
                            buf.push_str(&s);
                        }
                    }
                    "escape_sequence" => {
                        if let Some(s) = text_of(ch, code) {
                            buf.push_str(&s);
                        }
                    }
                    _ => return None,
                }
            }
            Some(buf)
        }
        "template_string" => {
            // Only treat as constant if no interpolation (no template_substitution children)
            let mut c = arg.walk();
            if arg
                .named_children(&mut c)
                .any(|ch| ch.fkind() == "template_substitution")
            {
                return None; // dynamic
            }
            let raw = text_of(arg, code)?;
            if raw.len() >= 2 {
                Some(raw[1..raw.len() - 1].to_string())
            } else {
                None
            }
        }
        // Concat-style binary expression with a leading string literal, e.g.
        // PHP `"Location: " . $url`, JS/TS `"Location: " + url`.  Returns the
        // left-most literal so prefix-driven gates (`dangerous_prefixes`) can
        // activate on partially-dynamic concatenations; falls through to
        // `None` when the leading segment is not a string literal so
        // exact-`dangerous_values` matching keeps its strict semantics.
        "binary_expression" => {
            let left = arg.child_by_field_name("left")?;
            match left.fkind() {
                "string"
                | "string_literal"
                | "interpreted_string_literal"
                | "raw_string_literal" => {
                    let raw = text_of(left, code)?;
                    if raw.len() >= 2 {
                        Some(raw[1..raw.len() - 1].to_string())
                    } else {
                        None
                    }
                }
                "encapsed_string" => {
                    let mut c = left.walk();
                    let mut buf = String::new();
                    for ch in left.named_children(&mut c) {
                        match ch.fkind() {
                            "string_content" | "escape_sequence" => {
                                if let Some(s) = text_of(ch, code) {
                                    buf.push_str(&s);
                                }
                            }
                            _ => return None,
                        }
                    }
                    Some(buf)
                }
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extract a macro-constant or `define`d identifier name at argument position
/// `index` (0-based).  Used for languages where activation values are
/// preprocessor symbols rather than string literals — currently C, C++, and
/// PHP define-constants like `CURLOPT_POSTFIELDS` whose syntactic form is an
/// `identifier` / `name` node, not a `string`.
///
/// Returns `None` for any non-identifier shape so dynamic-activation
/// semantics still apply when the activation arg is a runtime value
/// (variable, expression, function call).
pub(in crate::cfg) fn extract_const_macro_arg(
    call_node: Node,
    index: usize,
    code: &[u8],
) -> Option<String> {
    let args = call_node.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut arg = args.named_children(&mut cursor).nth(index)?;
    if arg.fkind() == "argument" && arg.named_child_count() == 1 {
        if let Some(inner) = arg.named_child(0) {
            arg = inner;
        }
    }
    match arg.fkind() {
        // C/C++ identifier / PHP `name` node for define-style constants.
        // Scoped C++ identifiers (`Curl::OPT_POSTFIELDS`) and PHP namespaced
        // names also surface here so the dangerous_values match catches them.
        "identifier" | "name" | "qualified_name" | "scoped_identifier" => text_of(arg, code),
        // Ruby bare constant (`NOENT`) — leaf form.
        "constant" => text_of(arg, code),
        // Ruby scope-qualified constant (`Nokogiri::XML::ParseOptions::NOENT`).
        // Return only the rightmost `name` segment so the gate's
        // `dangerous_values` list can stay identifier-bare instead of
        // enumerating every possible namespacing.  Falls back to the full
        // text if the `name` field is missing for any reason.
        "scope_resolution" => arg
            .child_by_field_name("name")
            .and_then(|n| text_of(n, code))
            .or_else(|| text_of(arg, code)),
        // Integer literals at the activation arg position.  PHP / C / C++
        // commonly use plain `0` to opt into the safe-default option set
        // (e.g. `simplexml_load_string($xml, "SimpleXMLElement", 0)`).  The
        // gate's `dangerous_values` list is identifier-only, so returning
        // the literal text lets the comparison fail against `LIBXML_NOENT`
        // and suppresses the conservative-fire branch.
        "integer" | "integer_literal" | "number_literal" | "decimal_integer_literal" => {
            text_of(arg, code)
        }
        _ => None,
    }
}

/// Returns true when a tree-sitter node is a syntactic literal value.
///
/// Intentionally conservative: if in doubt, returns false. It is better
/// to miss a suppression opportunity than to suppress a real tainted flow.
///
/// NOTE: Literal-kind classification also exists in `ast.rs::is_literal_node`.
/// The two must stay aligned across languages. TODO: consider extracting a
/// shared literal-kind helper if a third call site appears.
#[allow(clippy::only_used_in_recursion)]
pub(in crate::cfg) fn is_syntactic_literal(node: Node, code: &[u8]) -> bool {
    match node.fkind() {
        // Scalar strings, but reject if they contain interpolation
        // (e.g. Ruby `"hello #{name}"`, Python f-strings).
        "string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "string_content"
        | "string_fragment" => !has_string_interpolation(node),

        // Numbers.  Java's grammar uses radix-tagged kinds
        // (`decimal_integer_literal`, `hex_integer_literal`, …) rather than a
        // bare `integer`, so `int num = 86;` would otherwise miss this arm and
        // lower to `Const(None)` (Varying) instead of `Const("86")`.
        "integer"
        | "integer_literal"
        | "int_literal"
        | "float"
        | "float_literal"
        | "number"
        | "decimal_integer_literal"
        | "hex_integer_literal"
        | "octal_integer_literal"
        | "binary_integer_literal"
        | "decimal_floating_point_literal"
        | "hex_floating_point_literal" => true,

        // Booleans / null / nil / none
        "true" | "false" | "null" | "nil" | "none" | "null_literal" | "boolean"
        | "boolean_literal" => true,

        // PHP encapsed_string: safe only if no variable interpolation
        "encapsed_string" => !has_interpolation_cfg(node),

        // Wrapper: PHP/Go wrap each arg in an `argument` node, unwrap
        "argument" => {
            node.named_child_count() == 1
                && node
                    .named_child(0)
                    .is_some_and(|c| is_syntactic_literal(c, code))
        }

        // Unary minus on a number literal: `-42`
        "unary_expression" | "unary_op" => {
            node.named_child_count() == 1
                && node
                    .named_child(0)
                    .is_some_and(|c| is_syntactic_literal(c, code))
        }

        // String concatenation of literals: `"a" + "b"` or `"a" . "b"`
        "binary_expression" | "concatenated_string" => {
            let count = node.named_child_count();
            count >= 2
                && (0..count).all(|i| {
                    node.named_child(i as u32)
                        .is_some_and(|c| is_syntactic_literal(c, code))
                })
        }

        // JS/TS template string: only if no interpolation substitution
        "template_string" => {
            let mut c = node.walk();
            !node
                .named_children(&mut c)
                .any(|ch| ch.fkind() == "template_substitution")
        }

        // Containers: all elements must be syntactic literals
        "list"
        | "array"
        | "array_expression"
        | "array_creation_expression"
        | "tuple"
        | "tuple_expression" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_syntactic_literal(ch, code))
        }

        // Container entries: `{"key": "value"}` style pairs
        "pair" => {
            let mut c = node.walk();
            node.named_children(&mut c)
                .all(|ch| is_syntactic_literal(ch, code))
        }

        _ => false,
    }
}

/// Check if a string node contains interpolation children
/// (e.g. Ruby `"hello #{name}"` has `interpolation` children,
/// Python f-strings may have `interpolation` children).
pub(in crate::cfg) fn has_string_interpolation(node: Node) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        if child.fkind().contains("interpolation") {
            return true;
        }
    }
    false
}

/// Check if an encapsed_string node contains interpolation (PHP).
pub(in crate::cfg) fn has_interpolation_cfg(node: Node) -> bool {
    for i in 0..node.child_count() as u32 {
        if let Some(child) = node.child(i) {
            let kind = child.fkind();
            if kind == "variable_name"
                || kind == "simple_variable"
                || kind.contains("interpolation")
            {
                return true;
            }
        }
    }
    false
}

/// Extract the raw literal text from the RHS of a declaration/assignment AST node.
///
/// Walks the same value/right child paths as `def_use` and returns the text
/// if the RHS is a syntactic literal. Used to populate `NodeInfo::const_text`.
pub(in crate::cfg) fn extract_literal_rhs(ast: Node, lang: &str, code: &[u8]) -> Option<String> {
    // Direct value/right field (Rust let, Go short_var, etc.)
    let val_node = ast
        .child_by_field_name("value")
        .or_else(|| ast.child_by_field_name("right"));

    if let Some(val) = val_node {
        if is_syntactic_literal(val, code) {
            return text_of(val, code);
        }
    }

    // Nested declarator pattern (JS let/const → variable_declarator, etc.)
    if matches!(lookup_node(lang, ast), Kind::CallWrapper | Kind::Assignment) {
        let mut cursor = ast.walk();
        for child in ast.children(&mut cursor) {
            if c_mutable_array_init(ast, child, lang, code) {
                continue;
            }
            let child_val = child.child_by_field_name("value").or_else(|| {
                if matches!(lookup_node(lang, child), Kind::Assignment) {
                    child.child_by_field_name("right")
                } else {
                    None
                }
            });
            // Go `const x = "lit"`: the value is a one-element expression
            // list.  Only `const` is unwrapped; `x := "lit"` and `var x =
            // "lit"` keep their existing, non-constant lowering.
            let child_val = child_val.map(|v| {
                if child.fkind() == "const_spec" && v.fkind() == "expression_list" {
                    v.named_child(0)
                        .filter(|_| v.named_child_count() == 1)
                        .unwrap_or(v)
                } else {
                    v
                }
            });
            if let Some(val) = child_val {
                if is_syntactic_literal(val, code) {
                    return text_of(val, code);
                }
            }
        }
    }

    // Return statement with a literal argument (`return []`, `return {}`).
    // Lets SSA's const-return path ([`crate::ssa::lower`] line ~1066) emit
    // `SsaOp::Const(Some(text))` instead of `Const(None)` so downstream
    // container-literal detection (heap points-to, fresh-alloc summary)
    // can recognise the fresh allocation.
    if matches!(lookup_node(lang, ast), Kind::Return) {
        let mut cursor = ast.walk();
        for child in ast.named_children(&mut cursor) {
            // Go wraps the returned values in an `expression_list`; a single
            // literal in it (`return ""`) is the whole return value, a tuple
            // (`return "", err`) is not.
            let value = if child.fkind() == "expression_list" && child.named_child_count() == 1 {
                child.named_child(0).unwrap_or(child)
            } else {
                child
            };
            if is_syntactic_literal(value, code) {
                return text_of(value, code);
            }
        }
    }

    None
}

/// True when the return statement `ret` returns a conditional expression whose
/// arms, nested conditionals included, are all syntactic literals
/// (`return params.has('debug') ? 'on' : 'off'`).  The returned value is one
/// of the literals; the condition only picks which one.
#[inline(never)]
pub(in crate::cfg) fn returns_literal_choice(ret: Node, code: &[u8]) -> bool {
    let mut cursor = ret.walk();
    let mut values = ret.named_children(&mut cursor).filter(|c| !c.is_extra());
    let (Some(mut value), None) = (values.next(), values.next()) else {
        return false;
    };
    // Ruby wraps the returned value in an `argument_list`.
    if value.fkind() == "argument_list" && value.named_child_count() == 1 {
        value = value.named_child(0).unwrap_or(value);
    }
    literal_choice(unwrap_parens(value), code, 0)
}

fn literal_choice(node: Node, code: &[u8], depth: u32) -> bool {
    if depth > 32 {
        return false;
    }
    let Some((_, cons, alt)) = ternary_parts(node) else {
        return false;
    };
    [cons, alt].into_iter().all(|arm| {
        let arm = unwrap_parens(arm);
        if ternary_parts(arm).is_some() {
            literal_choice(arm, code, depth + 1)
        } else {
            is_syntactic_literal(arm, code)
        }
    })
}

/// C / C++ `char buf[N] = "..."` in a function: the literal only seeds a
/// writable buffer that `fgets`, `recv` or `strcat` may fill later, so it is
/// not the value of `buf`.  A `const` or `constexpr` array cannot be written
/// and keeps its literal, as does a pointer (`char *p = "lit"`).  A file-scope
/// array keeps it too: function bodies never read top-level constants, and
/// the file-scope constant checks lose it once a call in the file writes the
/// array (`drop_written_file_scope_literals` in `cfg::file`).
fn c_mutable_array_init(decl: Node, init: Node, lang: &str, code: &[u8]) -> bool {
    if !matches!(lang, "c" | "cpp") || init.fkind() != "init_declarator" {
        return false;
    }
    if init
        .child_by_field_name("declarator")
        .is_none_or(|d| d.fkind() != "array_declarator")
    {
        return false;
    }
    let mut scope = decl.parent();
    while let Some(n) = scope {
        if matches!(n.fkind(), "function_definition" | "lambda_expression") {
            break;
        }
        scope = n.parent();
    }
    if scope.is_none() {
        return false;
    }
    let mut cursor = decl.walk();
    let immutable = decl.children(&mut cursor).any(|c| {
        c.fkind() == "type_qualifier"
            && text_of(c, code).is_some_and(|t| t == "const" || t == "constexpr")
    });
    !immutable
}

/// Returns true when every argument in the call's argument list is a
/// syntactic literal (per `is_syntactic_literal`).  Returns false for a call
/// with no arguments, or when the argument list cannot be found.
///
/// For method chains like `a("x").b(y).c("z")`, the outermost call node
/// represents the entire chain. This function walks nested call expressions
/// to verify ALL argument lists in the chain contain only literals.  Inner
/// chain calls may take no arguments (`Runtime.getRuntime().exec("ls")`).
pub(in crate::cfg) fn has_only_literal_args(call_node: Node, code: &[u8]) -> bool {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut any_arg = false;
    for ch in args.named_children(&mut cursor) {
        any_arg = true;
        if !is_syntactic_literal(ch, code) {
            return false;
        }
    }
    // Zero-arg calls are not "all literal", taint can still flow via a
    // non-literal receiver (e.g. `tainted.readObject()`), and the sink-
    // suppression gate (`info.all_args_literal`) must not skip these.
    if !any_arg {
        return false;
    }
    // Walk nested call expressions in the callee chain.
    check_inner_call_args(call_node, code)
}

/// Recursively check nested call expressions in a method chain for
/// non-literal arguments.
pub(in crate::cfg) fn check_inner_call_args(node: Node, code: &[u8]) -> bool {
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        let kind = child.fkind();
        // Skip argument lists, those are checked by the caller.
        if kind == "arguments" || kind == "argument_list" || kind == "actual_parameters" {
            continue;
        }
        // If this child is itself a call expression, check its arguments.
        if child.child_by_field_name("arguments").is_some() {
            if !inner_call_args_literal(child, code) {
                return false;
            }
        } else {
            // Recurse through non-call structural nodes (field_expression, etc.)
            if !check_inner_call_args(child, code) {
                return false;
            }
        }
    }
    true
}

/// An inner call of a method chain whose arguments, if any, are all
/// syntactic literals, as are those of the calls further down its chain.
/// Unlike the outermost call, a zero-argument inner call qualifies: the
/// receiver-sink guard in [`has_only_literal_args`] is about the call that
/// is the sink, not the calls that build its receiver.
fn inner_call_args_literal(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    if !args
        .named_children(&mut cursor)
        .all(|ch| is_syntactic_literal(ch, code))
    {
        return false;
    }
    check_inner_call_args(call, code)
}

/// Strip surrounding quotes from a syntactic string literal, resolving the
/// `string_content` child for Rust-style two-level string nodes.  Returns the
/// raw inner text (no escape-sequence processing), sufficient for whitelist
/// matching against shell-metachar sets.
pub(in crate::cfg) fn strip_literal_quotes(raw: &str, node: Node, code: &[u8]) -> Option<String> {
    // Rust/tree-sitter-rust: `string_literal` wraps a `string_content` child.
    // Prefer the content text so the caller doesn't have to deal with quote
    // pairing for raw strings (`r"..."`, `r#"..."#`, etc.).
    let mut cursor = node.walk();
    for child in node.named_children(&mut cursor) {
        if child.fkind() == "string_content" {
            return text_of(child, code);
        }
    }
    if raw.len() >= 2 {
        let bytes = raw.as_bytes();
        let first = bytes[0];
        let last = bytes[raw.len() - 1];
        if (first == b'"' && last == b'"') || (first == b'\'' && last == b'\'') {
            return Some(raw[1..raw.len() - 1].to_string());
        }
        // Go raw string: the text between the backticks is the value, with
        // no escapes.  See `extract_arg_raw_string_mask`.
        if first == b'`' && last == b'`' && node.fkind() == "raw_string_literal" {
            return Some(raw[1..raw.len() - 1].to_string());
        }
    }
    None
}

/// Extract a constant string value from `node`, handling JS/TS `string` /
/// `template_string` (no interpolation) forms.  Returns `None` for dynamic
/// values, identifiers, or expressions.
pub(super) fn const_string_value(node: Node, code: &[u8]) -> Option<String> {
    let node = unwrap_parens(node);
    match node.fkind() {
        "string" | "string_literal" | "interpreted_string_literal" | "raw_string_literal" => {
            let raw = text_of(node, code)?;
            // A Python string may carry a prefix (`r"x"`, `b'x'`) and an
            // f-string holds `{...}` fields; only a fixed literal has a
            // constant value.
            let mut c = node.walk();
            if node
                .named_children(&mut c)
                .any(|ch| ch.fkind() == "interpolation")
            {
                return None;
            }
            let body = raw.trim_start_matches(|ch: char| ch.is_ascii_alphabetic());
            if body.len() >= 2 {
                Some(body[1..body.len() - 1].to_string())
            } else {
                None
            }
        }
        "template_string" => {
            let mut c = node.walk();
            if node
                .named_children(&mut c)
                .any(|ch| ch.fkind() == "template_substitution")
            {
                return None;
            }
            let raw = text_of(node, code)?;
            if raw.len() >= 2 {
                Some(raw[1..raw.len() - 1].to_string())
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Whether the right-hand side bound by `ast` is an array / list / tuple
/// literal made only of string (without interpolation) and number literals.
pub(in crate::cfg) fn literal_scalar_collection_rhs(ast: Node, lang: &str, code: &[u8]) -> bool {
    fn collection_of_scalars(val: Node, code: &[u8]) -> bool {
        if !matches!(val.fkind(), "array" | "list" | "tuple") {
            return false;
        }
        let mut c = val.walk();
        val.named_children(&mut c).all(|e| {
            matches!(e.fkind(), "comment")
                || (is_syntactic_literal(e, code)
                    && !matches!(
                        e.fkind(),
                        "true"
                            | "false"
                            | "null"
                            | "nil"
                            | "none"
                            | "null_literal"
                            | "boolean"
                            | "boolean_literal"
                    ))
        })
    }
    let direct = ast
        .child_by_field_name("value")
        .or_else(|| ast.child_by_field_name("right"));
    if let Some(v) = direct {
        return collection_of_scalars(v, code);
    }
    if !matches!(lookup_node(lang, ast), Kind::CallWrapper | Kind::Assignment) {
        return false;
    }
    let mut cursor = ast.walk();
    ast.children(&mut cursor).any(|child| {
        child
            .child_by_field_name("value")
            .or_else(|| {
                matches!(lookup_node(lang, child), Kind::Assignment)
                    .then(|| child.child_by_field_name("right"))
                    .flatten()
            })
            .is_some_and(|v| collection_of_scalars(v, code))
    })
}

/// A C or C++ string literal folded to the lengths a buffer check needs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CStringLiteral {
    /// Spelled with the `L` prefix: the elements are `wchar_t`.
    pub wide: bool,
    /// Elements before the first NUL, what `strlen` or `wcslen` returns.
    pub len: i64,
    /// Whether the string before its first NUL contains a printf conversion marker.
    pub has_percent: bool,
    /// Elements of the array the literal fills, terminator included.
    pub size: i64,
}

/// Element values of the body of a C string or character literal, escapes
/// decoded.  `None` for anything not folded exactly: a non-ASCII character
/// (its encoding depends on the execution character set), a universal
/// character name, a line continuation or an unknown escape.
fn c_literal_elements(body: &str) -> Option<Vec<u32>> {
    let b = body.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let c = b[i];
        if c >= 0x80 || c == b'"' || c == b'\n' {
            return None;
        }
        i += 1;
        if c != b'\\' {
            out.push(u32::from(c));
            continue;
        }
        let e = *b.get(i)?;
        i += 1;
        let v = match e {
            b'n' => 10,
            b't' => 9,
            b'r' => 13,
            b'a' => 7,
            b'b' => 8,
            b'f' => 12,
            b'v' => 11,
            b'e' => 27,
            b'\\' | b'\'' | b'"' | b'?' => u32::from(e),
            b'0'..=b'7' => {
                let mut v = u32::from(e - b'0');
                for _ in 0..2 {
                    match b.get(i) {
                        Some(d @ b'0'..=b'7') => {
                            v = v * 8 + u32::from(d - b'0');
                            i += 1;
                        }
                        _ => break,
                    }
                }
                v
            }
            b'x' => {
                let start = i;
                let mut v: u32 = 0;
                while let Some(d) = b.get(i).and_then(|d| (*d as char).to_digit(16)) {
                    v = v.checked_mul(16)?.checked_add(d)?;
                    i += 1;
                }
                if i == start {
                    return None;
                }
                v
            }
            _ => return None,
        };
        out.push(v);
    }
    Some(out)
}

/// Prefix and quoted body of a literal token: `L` is wide, no prefix and
/// `u8` are narrow.  `u`, `U` and raw strings are left alone.
fn c_literal_parts(text: &str, quote: char) -> Option<(bool, &str)> {
    let q = text.find(quote)?;
    let wide = match &text[..q] {
        "" | "u8" => false,
        "L" => true,
        _ => return None,
    };
    let body = text[q..].strip_prefix(quote)?.strip_suffix(quote)?;
    Some((wide, body))
}

/// One C string literal token, such as `"abc"`, `L"x\0y"` or the value of
/// an object-like `#define`.
pub(crate) fn c_string_literal_token(text: &str) -> Option<CStringLiteral> {
    let (wide, body) = c_literal_parts(text.trim(), '"')?;
    let elems = c_literal_elements(body)?;
    let count = i64::try_from(elems.len()).ok()?;
    let len = elems
        .iter()
        .position(|v| *v == 0)
        .map_or(count, |p| p as i64);
    Some(CStringLiteral {
        wide,
        len,
        has_percent: elems
            .iter()
            .take_while(|&&c| c != 0)
            .any(|&c| c == u32::from(b'%')),
        size: count + 1,
    })
}

/// A string literal expression, adjacent literals concatenated.  All parts
/// must have the same prefix; a macro between them is not expanded.
pub(crate) fn c_string_literal(node: Node, code: &[u8]) -> Option<CStringLiteral> {
    let node = unwrap_parens(node);
    match node.kind() {
        "string_literal" => c_string_literal_token(node.utf8_text(code).ok()?),
        "concatenated_string" => {
            let mut cursor = node.walk();
            let mut acc: Option<CStringLiteral> = None;
            for part in node.named_children(&mut cursor) {
                if part.kind() != "string_literal" {
                    return None;
                }
                let p = c_string_literal_token(part.utf8_text(code).ok()?)?;
                acc = Some(match acc {
                    None => p,
                    Some(a) if a.wide == p.wide => {
                        // The first NUL of the joined string is in the first
                        // part that has one.
                        let len = if a.len < a.size - 1 {
                            a.len
                        } else {
                            a.len.checked_add(p.len)?
                        };
                        CStringLiteral {
                            wide: a.wide,
                            len,
                            has_percent: a.has_percent || (a.len == a.size - 1 && p.has_percent),
                            size: a.size.checked_add(p.size)? - 1,
                        }
                    }
                    Some(_) => return None,
                });
            }
            acc
        }
        _ => None,
    }
}

/// Width and value of a C character literal holding one character.
pub(crate) fn c_char_literal(node: Node, code: &[u8]) -> Option<(bool, u32)> {
    if node.kind() != "char_literal" {
        return None;
    }
    let (wide, body) = c_literal_parts(node.utf8_text(code).ok()?, '\'')?;
    match c_literal_elements(body)?.as_slice() {
        [v] => Some((wide, *v)),
        _ => None,
    }
}

/// The string literal an object-like macro `name` stands for, when the file
/// defines it before byte `before`, every definition in the file spells the
/// same literal, and the file never undefines it.  Definitions in included
/// headers are not seen; one in the file itself is the one the compiler
/// uses after it.
pub(crate) fn c_define_string_literal(
    root: Node,
    name: &str,
    before: usize,
    code: &[u8],
) -> Option<CStringLiteral> {
    let named = |n: Node, field: &str| {
        n.child_by_field_name(field)
            .and_then(|f| f.utf8_text(code).ok())
            .map(str::trim)
    };
    let mut found: Option<CStringLiteral> = None;
    let mut visible = false;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "preproc_def" if named(n, "name") == Some(name) => {
                let lit = c_string_literal_token(named(n, "value")?)?;
                if found.is_some_and(|f| f != lit) {
                    return None;
                }
                found = Some(lit);
                // A definition in another preprocessor arm does not bind the
                // identifier here. Outside that arm it may be absent entirely.
                let mut active = n.end_byte() <= before;
                let mut parent = n.parent();
                while active && let Some(scope) = parent {
                    if matches!(
                        scope.kind(),
                        "preproc_if" | "preproc_ifdef" | "preproc_elif" | "preproc_else"
                    ) {
                        active = scope.start_byte() <= before && before < scope.end_byte();
                        if let Some(other) = scope.child_by_field_name("alternative") {
                            active &= (n.start_byte() >= other.start_byte())
                                == (before >= other.start_byte());
                        }
                    }
                    parent = scope.parent();
                }
                visible |= active;
            }
            "preproc_function_def" if named(n, "name") == Some(name) => return None,
            "preproc_call"
                if named(n, "directive") == Some("#undef")
                    && named(n, "argument") == Some(name) =>
            {
                return None;
            }
            _ => {
                let mut cursor = n.walk();
                stack.extend(n.named_children(&mut cursor));
            }
        }
    }
    found.filter(|_| visible)
}

#[cfg(test)]
mod c_literal_tests {
    use super::*;

    fn lit(text: &str) -> Option<(bool, i64, i64)> {
        c_string_literal_token(text).map(|l| (l.wide, l.len, l.size))
    }

    #[test]
    fn c_string_literals_fold_escapes_and_embedded_nul() {
        assert_eq!(lit(r#""AAAAAAAAAA""#), Some((false, 10, 11)));
        assert_eq!(lit(r#"  L"AAAA" "#), Some((true, 4, 5)));
        assert_eq!(lit(r#""""#), Some((false, 0, 1)));
        // `\x41` is one element, `\0` ends the string.
        assert_eq!(lit(r#""a\x41\0b""#), Some((false, 2, 5)));
        assert_eq!(lit(r#""\101\0123""#), Some((false, 3, 4)));
        assert_eq!(lit(r#""tab\there""#), Some((false, 8, 9)));
        assert_eq!(lit(r#"u8"ok""#), Some((false, 2, 3)));
    }

    #[test]
    fn c_string_literals_not_folded() {
        assert_eq!(lit(r#""café""#), None);
        assert_eq!(lit("\"café\""), None);
        assert_eq!(lit(r#"u"wide16""#), None);
        assert_eq!(lit(r#"R"(raw)""#), None);
        assert_eq!(lit(r#""a" "b""#), None);
        assert_eq!(lit(r#""bad\q""#), None);
        assert_eq!(lit(r#""no end"#), None);
        assert_eq!(lit("SRC_STRING"), None);
    }
}
