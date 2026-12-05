use super::call_nodes::call_ident_of;
use super::constant_values::strip_literal_quotes;
use super::ruby_bindings::ruby_implicit_call_arg;
use super::rust_macros::extract_rust_macro_join_arg_uses;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::{collect_idents_with_paths, text_of};
use tree_sitter::Node;

/// Visit arguments in the order used by CFG positional metadata. A splat
/// invalidates the positions, so callers discard any metadata collected so far.
fn visit_positional_args<'a>(args: Node<'a>, mut visit: impl FnMut(usize, Node<'a>)) -> bool {
    let mut cursor = args.walk();
    let mut index = 0;
    for arg in args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra())
    {
        match arg.fkind() {
            "spread_element" | "list_splat" | "splat_argument" | "hash_splat_argument" => {
                return false;
            }
            "keyword_argument" | "dictionary_splat" | "named_argument" | "block_argument" => {
                continue;
            }
            _ => {
                visit(index, arg);
                index += 1;
            }
        }
    }
    true
}

/// Extract per-argument identifiers from a call node's argument list.
/// Returns one `Vec<String>` per argument (in parameter-position order).
/// Returns empty if the argument list is absent or contains a positional splat.
pub(in crate::cfg) fn extract_arg_uses(call_node: Node, code: &[u8]) -> Vec<Vec<String>> {
    // Ruby `subshell` (backticks) has no `arguments` field, its children are
    // string fragments and `interpolation` nodes. Lift each interpolation's
    // identifiers into a positional arg so taint flows from `#{var}` into the
    // synthetic "subshell" sink.
    if call_node.fkind() == "subshell" {
        let mut result = Vec::new();
        let mut cursor = call_node.walk();
        for child in call_node.named_children(&mut cursor) {
            if child.fkind() == "interpolation" {
                let mut idents = Vec::new();
                let mut paths = Vec::new();
                collect_idents_with_paths(child, code, &mut idents, &mut paths);
                let mut combined = paths;
                combined.extend(idents);
                if !combined.is_empty() {
                    result.push(combined);
                }
            }
        }
        return result;
    }

    // Rust `tokio::join!` / `futures::join!` (and their `try_*` variants).
    // tree-sitter-rust models macro args as a `token_tree` rather than an
    // `arguments` field, so a vanilla extraction returns nothing.  Walk the
    // top-level token_tree splitting on `,` separators, lifting identifiers
    // out of each chunk so the existing PromiseCombinator transfer can union
    // arg-side taint into the resulting tuple value.
    if call_node.fkind() == "macro_invocation"
        && let Some(arg_uses) = extract_rust_macro_join_arg_uses(call_node, code)
    {
        return arg_uses;
    }

    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    if !visit_positional_args(args_node, |_, child| {
        let mut idents = Vec::new();
        let mut paths = Vec::new();
        collect_idents_with_paths(child, code, &mut idents, &mut paths);
        // Dotted paths first, then individual idents as fallback
        let mut combined = paths;
        combined.extend(idents);
        result.push(combined);
    }) {
        return Vec::new();
    }
    result
}

/// For each argument of `call_node`, return `Some(s)` when the argument is a
/// syntactic string literal (unquoted contents) and `None` otherwise.  The
/// returned vector is parallel to [`extract_arg_uses`] / [`extract_arg_callees`].
///
/// Bails on splats so that a variadic call (`f(*args)`, `f(...xs)`) produces
/// an empty vector, positional indices past the splat are meaningless and
/// downstream passes already treat an empty vector as "no info".
pub(in crate::cfg) fn extract_arg_string_literals(
    call_node: Node,
    code: &[u8],
) -> Vec<Option<String>> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    if !visit_positional_args(args_node, |_, child| {
        let kind = child.fkind();
        // PHP wraps each call argument in an `argument` node whose first
        // named child is the actual expression.  Unwrap one level so the
        // string-literal arm below sees the literal directly rather than
        // the wrapper kind, otherwise PHP `f("https://…")` records
        // `None` for arg 0 and downstream prefix-aware suppressions miss.
        let target = if kind == "argument" {
            child.named_child(0).unwrap_or(child)
        } else {
            child
        };
        let target_kind = target.fkind();
        let literal = match target_kind {
            "string"
            | "string_literal"
            | "interpreted_string_literal"
            | "raw_string_literal"
            // PHP's double-quoted form (single-quoted maps to `string`).
            // Only safe to lift when there is no `encapsed_string` /
            // `embedded_expression` interpolation child, checked below.
            | "encapsed_string" => {
                let raw = text_of(target, code);
                raw.and_then(|s| strip_literal_quotes(&s, target, code))
            }
            // JS/TS backtick template literal.  A constant string only when it
            // has no `${…}` interpolation (no `template_substitution` child) —
            // an interpolation-free template is byte-for-byte a string literal
            // (`\`SELECT * FROM t\``).  Capturing it lets positional-arg-aware
            // suppressions (SQL-string const check, URL prefix lock) treat the
            // extremely common `sequelize.query(\`…const DDL…\`, { transaction })`
            // migration idiom as the constant it is.  A template WITH
            // interpolation stays `None` (its dynamic parts may carry taint).
            "template_string" => {
                let mut tw = target.walk();
                let has_interp = target
                    .named_children(&mut tw)
                    .any(|c| c.fkind() == "template_substitution");
                if has_interp {
                    None
                } else {
                    text_of(target, code).map(|s| s.trim_matches('`').to_string())
                }
            }
            // Boolean / null / numeric literal tokens — capture verbatim so
            // downstream pattern-aware analysis (e.g. the XXE config-fact
            // pass that needs to read the boolean polarity arg of
            // `setFeature(NAME, true)`) can recover the literal text without
            // re-walking the AST.  Existing string-only consumers (URL
            // prefix matching, etc.) are unaffected: a "true" / "false"
            // token never satisfies their matching predicates.
            "true"
            | "false"
            | "null"
            | "null_literal"
            | "nil"
            | "nil_literal"
            | "none"
            | "boolean_literal"
            | "true_literal"
            | "false_literal"
            | "decimal_integer_literal"
            | "integer_literal"
            | "integer"
            | "number"
            | "number_literal"
            | "decimal_literal" => text_of(target, code),
            _ => None,
        };
        result.push(literal);
    }) {
        return Vec::new();
    }
    result
}

#[cfg(not(feature = "dynamic"))]
/// For each positional argument of the PHP call `call_node`, `Some(name)` when
/// the argument is a bare named constant (`PHP_URL_HOST`, `\PHP_URL_HOST`), a
/// boolean literal (recorded in lower case, `false`) or an integer literal
/// (its source text, `0`), and `None` otherwise.  Parallel to
/// [`extract_arg_string_literals`].  Empty when no argument is such a
/// constant, and when a named argument (PHP 8) or an unpacked `...$args`
/// leaves the positions unknown.
pub(in crate::cfg) fn extract_php_arg_const_names(
    call_node: Node,
    code: &[u8],
) -> Vec<Option<String>> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut any = false;
    let mut cursor = args_node.walk();
    for arg in args_node.named_children(&mut cursor) {
        match arg.fkind() {
            "argument" => {}
            "variadic_unpacking" => return Vec::new(),
            _ => continue,
        }
        let Some(value) = (arg.named_child_count() as u32)
            .checked_sub(1)
            .and_then(|i| arg.named_child(i))
        else {
            return Vec::new();
        };
        if value.fkind() == "variadic_unpacking"
            || arg
                .child_by_field_name("name")
                .is_some_and(|label| label.id() != value.id())
        {
            return Vec::new();
        }
        let name = match value.fkind() {
            "name" => text_of(value, code),
            // Only the fully qualified global form: `Ns\PHP_URL_HOST` names
            // another constant.
            "qualified_name" => text_of(value, code).and_then(|t| {
                let rest = t.trim().strip_prefix('\\')?;
                (!rest.contains('\\')).then(|| rest.to_string())
            }),
            "boolean" => text_of(value, code).map(|t| t.trim().to_ascii_lowercase()),
            "integer" => text_of(value, code).map(|t| t.trim().to_string()),
            _ => None,
        };
        any |= name.is_some();
        result.push(name);
    }
    if any { result } else { Vec::new() }
}

/// Constant leading text of each positional argument of `call_node`, parallel
/// to [`extract_arg_string_literals`] and `arg_uses`.  `Some(prefix)` when the
/// argument is a string being built from a literal head (`"https://h/" + id`,
/// a template literal, an f-string, a format call) and `None` for plain
/// literals (those are in `arg_string_literals`) and everything else.
pub(in crate::cfg) fn extract_arg_string_prefixes(
    call_node: Node,
    lang: &str,
    code: &[u8],
) -> Vec<Option<String>> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    // Every prefix starts at a string literal: a quote, a PHP heredoc (`<<<`),
    // a Ruby `%q()` literal, or a Rust macro whose format string is a `const`.
    // Most calls have none of these bytes in their arguments, so they skip the
    // per-argument walk.
    if !code[args_node.byte_range()]
        .iter()
        .any(|b| matches!(b, b'"' | b'\'' | b'`' | b'%' | b'<' | b'!'))
    {
        return Vec::new();
    }
    let mut result = Vec::new();
    if !visit_positional_args(args_node, |_, child| {
        result.push(crate::cfg::arg_prefix_of_expression(child, lang, code));
    }) {
        return Vec::new();
    }
    if result.iter().all(Option::is_none) {
        return Vec::new();
    }
    result
}

/// Positional arguments of `call_node` that are exactly a name, as the bit
/// mask stored in `CallMeta::arg_bare_names`.  Indexed like
/// [`extract_arg_uses`]: keyword arguments are skipped and a splat clears the
/// whole mask, since positions after it are unknown.
pub(in crate::cfg) fn extract_arg_bare_name_mask(call_node: Node) -> u64 {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return 0;
    };
    let mut mask = 0u64;
    if !visit_positional_args(args_node, |index, arg| {
        if index < u64::BITS as usize && is_bare_name(arg) {
            mask |= 1 << index;
        }
    }) {
        return 0;
    }
    mask
}

/// The operand of a C / C++ pointer cast `(T *)x`: a pointer cast keeps the
/// value, so `free((char *)p)` still passes `p` whole.
fn c_pointer_cast_operand(node: Node) -> Option<Node> {
    if node.fkind() != "cast_expression" {
        return None;
    }
    let ty = node.child_by_field_name("type")?;
    if ty.fkind() != "type_descriptor" {
        return None;
    }
    let mut w = ty.walk();
    let is_ptr = ty
        .children(&mut w)
        .any(|c| c.fkind() == "abstract_pointer_declarator");
    if is_ptr {
        node.child_by_field_name("value")
    } else {
        None
    }
}

/// True when `node` is an identifier or a member path made only of
/// identifiers, after peeling parentheses and PHP's `argument` wrapper.
fn is_bare_name(node: Node) -> bool {
    let mut cur = node;
    loop {
        if matches!(cur.fkind(), "argument" | "parenthesized_expression") {
            match cur.named_child(0) {
                Some(inner) if cur.named_child_count() == 1 => cur = inner,
                _ => return false,
            }
        } else if let Some(inner) = c_pointer_cast_operand(cur) {
            cur = inner;
        } else {
            break;
        }
    }
    match cur.fkind() {
        "identifier" | "variable_name" | "constant" => true,
        "member_expression"
        | "selector_expression"
        | "attribute"
        | "field_access"
        | "field_expression"
        | "member_access_expression" => {
            let mut w = cur.walk();
            cur.named_children(&mut w).all(|c| {
                matches!(
                    c.fkind(),
                    "property_identifier" | "field_identifier" | "identifier" | "name"
                ) || is_bare_name(c)
            })
        }
        _ => false,
    }
}

/// C / C++ argument shapes of `call_node`: the projection bit mask for
/// `CallMeta::arg_projection_mask` (indexed like [`extract_arg_uses`]) and
/// the names for `CallMeta::out_param_names`.
pub(in crate::cfg) fn extract_c_arg_shapes(call_node: Node, code: &[u8]) -> (u64, Vec<String>) {
    let mut projection = 0u64;
    let mut out_params = Vec::new();
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return (projection, out_params);
    };
    let mut cursor = args_node.walk();
    for (pos, child) in args_node.named_children(&mut cursor).enumerate() {
        let arg = peel_c_value_wrappers(child);
        let projected = match arg.fkind() {
            "field_expression" | "subscript_expression" => true,
            "pointer_expression"
                if arg
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.fkind() == "&") =>
            {
                arg.child_by_field_name("argument")
                    .map(peel_c_value_wrappers)
                    .is_some_and(|part| addressed_subobject(part, code))
            }
            _ => false,
        };
        if pos < 64 && projected {
            projection |= 1 << pos;
        }
        collect_c_out_params(arg, code, 0, &mut out_params);
    }
    (projection, out_params)
}

/// Whether `node` is a C / C++ operator whose operand is never evaluated:
/// `sizeof`, `alignof`, `offsetof`, `decltype` and GNU `typeof`, including
/// the spellings the grammar parses as calls (`__alignof__(*p)`).
pub(in crate::cfg) fn is_c_unevaluated_operand(node: Node, code: &[u8]) -> bool {
    match node.fkind() {
        "sizeof_expression" | "alignof_expression" | "offsetof_expression" | "decltype" => true,
        "call_expression" | "macro_type_specifier" => node
            .child_by_field_name("function")
            .or_else(|| node.child_by_field_name("name"))
            .and_then(|f| text_of(f, code))
            .is_some_and(|name| {
                matches!(
                    name.as_str(),
                    "alignof"
                        | "_Alignof"
                        | "__alignof"
                        | "__alignof__"
                        | "offsetof"
                        | "__builtin_offsetof"
                        | "typeof"
                        | "__typeof"
                        | "__typeof__"
                )
            }),
        _ => false,
    }
}

/// C / C++ names the arguments of `call_node` mention only inside an operand
/// that is never evaluated (`sizeof(*p)`, `sizeof p`, `decltype(p)`), for
/// `CallMeta::unevaluated_names`.  The call reads no value or memory through
/// them.
pub(in crate::cfg) fn extract_c_unevaluated_names(call_node: Node, code: &[u8]) -> Vec<String> {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let has_operator = code
        .get(args_node.start_byte()..args_node.end_byte())
        .and_then(|b| std::str::from_utf8(b).ok())
        .is_some_and(|t| {
            ["sizeof", "decltype", "lignof", "offsetof", "typeof"]
                .iter()
                .any(|op| t.contains(op))
        });
    if !has_operator {
        return Vec::new();
    }
    let mut evaluated: Vec<String> = Vec::new();
    let mut unevaluated: Vec<String> = Vec::new();
    let mut stack = vec![(args_node, false)];
    while let Some((n, inside)) = stack.pop() {
        let inside = inside || is_c_unevaluated_operand(n, code);
        if n.fkind() == "identifier" {
            if let Some(name) = text_of(n, code) {
                let seen = if inside {
                    &mut unevaluated
                } else {
                    &mut evaluated
                };
                if !seen.contains(&name) {
                    seen.push(name);
                }
            }
            continue;
        }
        let mut cursor = n.walk();
        for child in n.named_children(&mut cursor) {
            stack.push((child, inside));
        }
    }
    unevaluated.retain(|name| !evaluated.contains(name));
    unevaluated
}

/// A nonzero element of an array has a different address from its base.
/// An initial struct member or a union member can share the owner's address,
/// including when a custom cleanup wrapper receives that member.
fn addressed_subobject(part: Node, code: &[u8]) -> bool {
    match part.fkind() {
        "subscript_expression" => part
            .child_by_field_name("index")
            .or_else(|| {
                let indices = part.child_by_field_name("indices")?;
                (indices.named_child_count() == 1)
                    .then(|| indices.named_child(0))
                    .flatten()
            })
            .map(peel_c_value_wrappers)
            .and_then(|n| crate::cfg::parse_int_literal(n, code))
            .is_some_and(|i| i > 0),
        _ => false,
    }
}

/// `node` without surrounding parentheses and pointer casts.
pub(super) fn peel_c_value_wrappers(node: Node) -> Node {
    let mut cur = node;
    loop {
        if cur.fkind() == "parenthesized_expression" && cur.named_child_count() == 1 {
            match cur.named_child(0) {
                Some(inner) => cur = inner,
                None => return cur,
            }
        } else if let Some(inner) = c_pointer_cast_operand(cur) {
            cur = inner;
        } else {
            return cur;
        }
    }
}

/// Collect `p` when the argument `arg` is `&p`, and the same for the
/// arguments of a call passed as `arg`, a few levels deep.
fn collect_c_out_params(arg: Node, code: &[u8], depth: usize, out: &mut Vec<String>) {
    match arg.fkind() {
        "pointer_expression"
            if arg
                .child_by_field_name("operator")
                .is_some_and(|op| op.fkind() == "&") =>
        {
            if let Some(name) = arg
                .child_by_field_name("argument")
                .filter(|a| a.fkind() == "identifier")
                .and_then(|a| text_of(a, code))
                && !out.contains(&name)
            {
                out.push(name);
            }
        }
        "call_expression" if depth < 3 => {
            if let Some(args) = arg.child_by_field_name("arguments") {
                let mut cursor = args.walk();
                for inner in args.named_children(&mut cursor) {
                    collect_c_out_params(peel_c_value_wrappers(inner), code, depth + 1, out);
                }
            }
        }
        _ => {}
    }
}

/// Positional arguments of `call_node` that are Go raw string literals, as the
/// bit mask stored in `CallMeta::arg_raw_string_mask`.  A raw literal's
/// recorded text is its value, while an interpreted literal's is the source
/// text with its escapes unread, so a reader of
/// [`extract_arg_string_literals`] needs the mask to tell a raw pair of
/// backslashes from an interpreted escaped backslash (one character).
/// Indexed like [`extract_arg_uses`].
pub(in crate::cfg) fn extract_arg_raw_string_mask(call_node: Node) -> u64 {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return 0;
    };
    let mut mask = 0u64;
    let mut cursor = args_node.walk();
    for (pos, child) in args_node.named_children(&mut cursor).enumerate() {
        if child.fkind() == "variadic_argument" {
            return 0;
        }
        if pos < 64 && child.fkind() == "raw_string_literal" {
            mask |= 1 << pos;
        }
    }
    mask
}

#[cfg(not(feature = "dynamic"))]
/// Positional arguments of a C / C++ `call_node` that are the integer literal
/// zero (`0`, `0u`, `0UL`), as the bit mask stored in
/// `CallMeta::arg_zero_literal_mask`.  Indexed like [`extract_arg_uses`].
pub(in crate::cfg) fn extract_arg_zero_literal_mask(call_node: Node, code: &[u8]) -> u64 {
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return 0;
    };
    let mut mask = 0u64;
    let mut cursor = args_node.walk();
    for (pos, child) in args_node.named_children(&mut cursor).enumerate() {
        if pos >= 64 {
            break;
        }
        if child.fkind() == "number_literal"
            && child
                .utf8_text(code)
                .is_ok_and(|t| t.trim_end_matches(['u', 'U', 'l', 'L']) == "0")
        {
            mask |= 1 << pos;
        }
    }
    mask
}

/// For each argument of `call_node`, find the callee name if that argument
/// is itself a call expression (e.g. `sanitize(x)` in `os.system(sanitize(x))`).
/// Returns a `Vec<Option<String>>` parallel to `extract_arg_uses` output.
pub(in crate::cfg) fn extract_arg_callees(
    call_node: Node,
    lang: &str,
    code: &[u8],
) -> Vec<Option<String>> {
    // Ruby backticks: one entry per interpolation, parallel to the
    // `subshell` branch of `extract_arg_uses`, so a `#{x.shellescape}`
    // interpolation resolves to its sanitizer callee.
    if call_node.fkind() == "subshell" {
        let mut result = Vec::new();
        let mut cursor = call_node.walk();
        for child in call_node.named_children(&mut cursor) {
            if child.fkind() != "interpolation" {
                continue;
            }
            let mut idents = Vec::new();
            let mut paths = Vec::new();
            collect_idents_with_paths(child, code, &mut idents, &mut paths);
            if idents.is_empty() && paths.is_empty() {
                continue;
            }
            let mut inner = child.walk();
            let callee = child
                .named_children(&mut inner)
                .next()
                .and_then(|e| call_ident_of(e, lang, code));
            result.push(callee);
        }
        return result;
    }
    let Some(args_node) = call_node.child_by_field_name("arguments") else {
        return Vec::new();
    };
    let mut result = Vec::new();
    let mut cursor = args_node.walk();
    for child in args_node.named_children(&mut cursor) {
        // Bail on spread/splat like extract_arg_uses does
        let kind = child.fkind();
        if kind == "block_argument" {
            continue;
        }
        if kind == "spread_element"
            || kind == "dictionary_splat"
            || kind == "list_splat"
            || kind == "keyword_argument"
            || kind == "splat_argument"
            || kind == "hash_splat_argument"
            || kind == "named_argument"
        {
            return Vec::new();
        }
        result.push(
            call_ident_of(child, lang, code).or_else(|| ruby_implicit_call_arg(child, lang, code)),
        );
    }
    result
}

/// Number of positional arguments a JS/TS call passes, counted the way
/// [`extract_arg_uses`] indexes them, or `None` when a spread argument
/// (`f(...args)`) hides the real arity.
pub(in crate::cfg) fn js_positional_arity(call_node: Node) -> Option<usize> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Some(0);
    };
    let mut cursor = args.walk();
    let mut arity = 0;
    for arg in args.named_children(&mut cursor) {
        if arg.fkind() == "spread_element" {
            return None;
        }
        arity += 1;
    }
    Some(arity)
}

/// Positional argument count of a Python call, or `None` when a `*args`
/// splat can supply positions the call text does not show. Keyword
/// arguments and `**kwargs` do not change the positional count.
pub(in crate::cfg) fn python_positional_arity(call_node: Node) -> Option<usize> {
    let Some(args) = call_node.child_by_field_name("arguments") else {
        return Some(0);
    };
    if args.fkind() != "argument_list" {
        return None;
    }
    let mut cursor = args.walk();
    let mut arity = 0;
    for arg in args.named_children(&mut cursor) {
        match arg.fkind() {
            "list_splat" => return None,
            "keyword_argument" | "dictionary_splat" | "comment" => {}
            _ => arity += 1,
        }
    }
    Some(arity)
}
