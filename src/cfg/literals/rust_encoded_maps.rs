//! HTML output alphabets of Rust string iterator maps.

use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use crate::labels::Cap;
use tree_sitter::Node;

/// ASCII characters as a bitmask, bit `c` for character `c`.
type AsciiBits = u128;

fn ascii_bits(chars: impl IntoIterator<Item = char>) -> AsciiBits {
    chars
        .into_iter()
        .filter(char::is_ascii)
        .fold(0, |bits, c| bits | (1u128 << (c as u32)))
}

/// The characters of a Rust string or char literal, escapes resolved.
fn rust_literal_chars(n: Node, code: &[u8]) -> Option<Vec<char>> {
    let text = text_of(n, code)?;
    match n.fkind() {
        "string_literal" | "raw_string_literal" => {
            crate::taint::charset_allowlist::parse_str_lit(&text)
        }
        "char_literal" => crate::taint::charset_allowlist::parse_char_lit(&text).map(|c| vec![c]),
        _ => None,
    }
}

/// Collecting into a user-defined type can run its FromIterator implementation.
fn collects_string(call: Node, code: &[u8]) -> bool {
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let ty = if func.fkind() == "generic_function" {
        func.child_by_field_name("type_arguments").and_then(|args| {
            (args.named_child_count() == 1)
                .then(|| args.named_child(0))
                .flatten()
        })
    } else {
        call.parent()
            .filter(|p| p.fkind() == "let_declaration")
            .and_then(|p| p.child_by_field_name("type"))
    };
    ty.and_then(|ty| text_of(ty, code)).is_some_and(|name| {
        matches!(
            name.as_str(),
            "String" | "std::string::String" | "::std::string::String"
        )
    })
}

/// The receiver of `call` when it is a `receiver.name(..)` method call (a
/// turbofish on the method is allowed).
pub(super) fn rust_method_receiver<'t>(
    call: Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<Node<'t>> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let mut func = call.child_by_field_name("function")?;
    if func.fkind() == "generic_function" {
        func = func.child_by_field_name("function")?;
    }
    if func.fkind() != "field_expression"
        || text_of(func.child_by_field_name("field")?, code)? != name
    {
        return None;
    }
    func.child_by_field_name("value")
}

/// Upper bound on the match arms a per-character map may have.
const MAX_MAP_ARMS: usize = 64;

/// What one arm of a per-character map writes: the input character itself
/// (`pass`), and the ASCII characters its literal text adds.
#[derive(Default)]
struct ArmOutput {
    pass: bool,
    ascii: AsciiBits,
}

impl ArmOutput {
    fn literal(chars: Vec<char>) -> Option<Self> {
        chars.iter().all(char::is_ascii).then(|| ArmOutput {
            pass: false,
            ascii: ascii_bits(chars),
        })
    }
}

/// A map may use the standard names for String, its conversion methods, and
/// formatting only when no local item or import replaces those names.
fn check_standard_names(root: Node, code: &[u8]) -> Option<()> {
    let mut stack = vec![root];
    for _ in 0..2048 {
        let Some(n) = stack.pop() else {
            return Some(());
        };
        match n.fkind() {
            "use_declaration" => {
                let mut bindings = Vec::new();
                super::rust_paths::use_bindings(
                    n.child_by_field_name("argument")?,
                    "",
                    code,
                    &mut bindings,
                );
                for (name, path) in bindings {
                    match (name.as_str(), path.trim_start_matches("::")) {
                        ("String", "std::string::String") | ("format", "std::format") => {}
                        ("*" | "std" | "String" | "format", _) => return None,
                        _ => {}
                    }
                }
                continue;
            }
            "attribute_item" | "inner_attribute_item"
                if text_of(n, code)?.contains("macro_use") =>
            {
                return None;
            }
            "struct_item"
            | "enum_item"
            | "union_item"
            | "type_item"
            | "trait_item"
            | "type_parameter"
            | "mod_item"
            | "macro_definition"
            | "extern_crate_declaration"
                if n.child_by_field_name("name")
                    .and_then(|id| id.utf8_text(code).ok())
                    .is_some_and(|id| {
                        matches!(id, "std" | "String" | "format" | "str" | "u8" | "char")
                    }) =>
            {
                return None;
            }
            _ => {}
        }
        let mut cur = n.walk();
        stack.extend(n.named_children(&mut cur));
        if stack.len() > 2048 {
            return None;
        }
    }
    None
}

fn string_input(recv: Node, code: &[u8]) -> bool {
    fn check(recv: Node, code: &[u8]) -> Option<bool> {
        let name = recv.utf8_text(code).ok()?;
        let mut stmt = recv;
        while stmt.parent()?.fkind() != "block" {
            stmt = stmt.parent()?;
        }
        let block = stmt.parent()?;
        let function = block.parent()?;
        if function.fkind() != "function_item" {
            return None;
        }
        let mut root = function;
        while let Some(parent) = root.parent() {
            root = parent;
        }
        check_standard_names(root, code)?;
        let simple_type = |n: Node| {
            n.utf8_text(code).ok().is_some_and(|ty| {
                matches!(
                    ty,
                    "String" | "&str" | "&String" | "std::string::String" | "::std::string::String"
                )
            })
        };
        let mut prev = stmt.prev_named_sibling();
        while let Some(decl) = prev {
            prev = decl.prev_named_sibling();
            if decl.fkind() != "let_declaration" {
                continue;
            }
            let pattern = decl.child_by_field_name("pattern")?;
            if pattern.fkind() != "identifier" {
                return None;
            }
            if pattern.utf8_text(code).ok()? == name {
                return Some(simple_type(decl.child_by_field_name("type")?));
            }
        }
        let params = function.child_by_field_name("parameters")?;
        let mut cur = params.walk();
        for param in params.named_children(&mut cur) {
            if param.fkind() != "parameter" {
                continue;
            }
            let pattern = param.child_by_field_name("pattern")?;
            let ty = param.child_by_field_name("type")?;
            if pattern.fkind() == "identifier" && pattern.utf8_text(code).ok()? == name {
                return Some(simple_type(ty));
            }
            if pattern.fkind() == "tuple_struct_pattern"
                && pattern.named_child_count() == 2
                && pattern.named_child(1)?.utf8_text(code).ok()? == name
                && let Some((container, "String>")) = ty.utf8_text(code).ok()?.split_once('<')
                && pattern.child_by_field_name("type")?.utf8_text(code).ok()? == container
                && crate::cfg::rust_request::request_extractor_caps(ty.utf8_text(code).ok()?)
                    .is_some()
            {
                return Some(true);
            }
        }
        None
    }
    check(recv, code) == Some(true)
}

/// A bounded ASCII map of string input cannot introduce delimiters into a
/// text node or attribute when every output character is unreserved or '%'.
/// A catch-all that passes its input through leaves the alphabet unbounded.
pub(super) fn bounded_map_html_cap(call: Node, iter: Node, args: Node, code: &[u8]) -> Option<Cap> {
    if args.named_child_count() != 1 || !collects_string(call, code) {
        return None;
    }
    let closure = args.named_child(0)?;
    let (recv, bytes) = match rust_method_receiver(iter, "chars", code) {
        Some(recv) => (recv, false),
        None => (rust_method_receiver(iter, "bytes", code)?, true),
    };
    if recv.fkind() != "identifier" || closure.fkind() != "closure_expression" {
        return None;
    }
    let params = closure.child_by_field_name("parameters")?;
    if params.named_child_count() != 1 {
        return None;
    }
    let mut param = params.named_child(0)?;
    if param.fkind() == "parameter" {
        param = param.child_by_field_name("pattern")?;
    }
    if param.fkind() != "identifier" {
        return None;
    }
    let param = text_of(param, code)?;
    let mut body = closure.child_by_field_name("body")?;
    if body.fkind() == "block" {
        if body.named_child_count() != 1 {
            return None;
        }
        body = body.named_child(0)?;
    }
    if body.fkind() != "match_expression"
        || text_of(body.child_by_field_name("value")?, code)?.trim() != param
    {
        return None;
    }
    let block = body.child_by_field_name("body")?;

    let mut complete = false;
    let mut written: AsciiBits = 0;
    let mut cursor = block.walk();
    for (i, arm) in block.named_children(&mut cursor).enumerate() {
        if i >= MAX_MAP_ARMS {
            return None;
        }
        match arm.fkind() {
            "match_arm" => {}
            "line_comment" | "block_comment" => continue,
            _ => return None,
        }
        let pattern = arm.child_by_field_name("pattern")?;
        // Attributes can remove an arm before type checking.
        if arm.named_child(0) != Some(pattern) || pattern.child_by_field_name("condition").is_some()
        {
            return None;
        }
        let (set, binding) = match pattern.named_child(0) {
            None if text_of(pattern, code)?.trim() == "_" => (None, None),
            None => return None,
            Some(p) if p.fkind() == "identifier" => {
                let name = text_of(p, code)?;
                // A name may also resolve to a lowercase constant. If a
                // later arm is reachable, it must be included in the proof.
                if arm.next_named_sibling().is_some()
                    || !name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
                {
                    return None;
                }
                (None, Some(name))
            }
            Some(p) => (Some(char_pattern_bits(p, code)?), None),
        };
        let names = [Some(param.as_str()), binding.as_deref()];
        let out = rust_map_arm_output(arm.child_by_field_name("value")?, &names, bytes, code)?;
        written |= out.ascii;
        match set {
            None if out.pass => return None,
            None => {
                complete = true;
                break;
            }
            Some(set) if out.pass => written |= set,
            Some(_) => {}
        }
    }

    let allowed = ascii_bits(
        ('a'..='z')
            .chain('A'..='Z')
            .chain('0'..='9')
            .chain("-._~%".chars()),
    );
    (complete && written & !allowed == 0 && string_input(recv, code)).then_some(Cap::HTML_ESCAPE)
}

/// The ASCII characters a literal pattern matches: a char or byte literal,
/// a range of them, or an or-pattern of those.  `None` for anything else,
/// and for a pattern that matches a non-ASCII character.
fn char_pattern_bits(p: Node, code: &[u8]) -> Option<AsciiBits> {
    let ascii = |n: Node| -> Option<u32> {
        if n.fkind() != "char_literal" {
            return None;
        }
        let c = crate::taint::charset_allowlist::parse_char_lit(&text_of(n, code)?)?;
        c.is_ascii().then_some(c as u32)
    };
    match p.fkind() {
        "char_literal" => Some(1u128 << ascii(p)?),
        "range_pattern" => {
            let lo = ascii(p.child_by_field_name("left")?)?;
            let right = p.child_by_field_name("right")?;
            let hi = ascii(right)?;
            // `..=` and `...` include the upper bound, `..` does not.
            let mut cursor = p.walk();
            let op = p.children(&mut cursor).find(|n| !n.is_named())?;
            let hi = match op.kind() {
                "..=" | "..." => hi,
                ".." => hi.checked_sub(1)?,
                _ => return None,
            };
            Some((lo..=hi).fold(0, |bits, c| bits | (1u128 << c)))
        }
        "or_pattern" => {
            let mut bits = 0;
            let mut cursor = p.walk();
            for alt in p.named_children(&mut cursor) {
                bits |= char_pattern_bits(alt, code)?;
            }
            Some(bits)
        }
        _ => None,
    }
}

/// What a map arm's value writes.  `names` are the closure parameter and
/// the arm's binding, both the input character; `bytes` says the input is a
/// `u8`, which `{}` formats as decimal digits.
fn rust_map_arm_output(
    v: Node,
    names: &[Option<&str>; 2],
    bytes: bool,
    code: &[u8],
) -> Option<ArmOutput> {
    let is_input = |n: Node| -> bool {
        n.fkind() == "identifier"
            && text_of(n, code).is_some_and(|t| names.iter().flatten().any(|name| *name == t))
    };
    let mut v = v;
    // Peel conversions that keep the text: `.to_string()`, `String::from(..)`,
    // `(b as char)`, parentheses.
    for _ in 0..8 {
        match v.fkind() {
            "parenthesized_expression" => v = v.named_child(0)?,
            "block" if v.named_child_count() == 1 => v = v.named_child(0)?,
            "type_cast_expression" if text_of(v.child_by_field_name("type")?, code)? == "char" => {
                v = v.child_by_field_name("value")?;
            }
            "call_expression" => {
                let func = v.child_by_field_name("function")?;
                let args = v.child_by_field_name("arguments")?;
                match func.fkind() {
                    "field_expression"
                        if args.named_child_count() == 0
                            && matches!(
                                text_of(func.child_by_field_name("field")?, code)?.as_str(),
                                "to_string" | "to_owned"
                            ) =>
                    {
                        v = func.child_by_field_name("value")?;
                    }
                    "scoped_identifier" if args.named_child_count() == 1 => {
                        match text_of(func, code)?.as_str() {
                            "String::from" | "char::from" => v = args.named_child(0)?,
                            _ => return None,
                        }
                    }
                    "scoped_identifier"
                        if args.named_child_count() == 0
                            && text_of(func, code)?.as_str() == "String::new" =>
                    {
                        return Some(ArmOutput::default());
                    }
                    _ => return None,
                }
            }
            _ => break,
        }
    }
    if is_input(v) {
        return Some(ArmOutput {
            pass: true,
            ..ArmOutput::default()
        });
    }
    match v.fkind() {
        "string_literal" | "raw_string_literal" | "char_literal" => {
            ArmOutput::literal(rust_literal_chars(v, code)?)
        }
        "macro_invocation" => rust_format_output(v, names, bytes, code),
        _ => None,
    }
}

/// Formatting a byte as decimal or hexadecimal writes ASCII digits. Accept
/// one primitive argument and a single numeric hole with a literal prefix
/// and suffix. User-defined formatters can write arbitrary text.
fn rust_format_output(
    mac: Node,
    names: &[Option<&str>; 2],
    bytes: bool,
    code: &[u8],
) -> Option<ArmOutput> {
    if !bytes
        || !matches!(
            text_of(mac.child_by_field_name("macro")?, code)?.as_str(),
            "format" | "std::format" | "::std::format"
        )
    {
        return None;
    }
    let tokens = mac.named_child(1).filter(|t| t.fkind() == "token_tree")?;
    if tokens.named_child_count() != 2 {
        return None;
    }
    let arg = tokens.named_child(1)?;
    if arg.fkind() != "identifier"
        || !names
            .iter()
            .flatten()
            .any(|name| Some(*name) == arg.utf8_text(code).ok())
    {
        return None;
    }
    let fmt: String = rust_literal_chars(tokens.named_child(0)?, code)?
        .into_iter()
        .collect();
    let (prefix, rest) = fmt.split_once('{')?;
    let (spec, suffix) = rest.split_once('}')?;
    if prefix.contains('}') || suffix.contains(['{', '}']) {
        return None;
    }
    let digits = match spec {
        "" => "0123456789",
        ":x" | ":02x" => "0123456789abcdef",
        ":X" | ":02X" => "0123456789ABCDEF",
        _ => return None,
    };
    ArmOutput::literal(
        prefix
            .chars()
            .chain(digits.chars())
            .chain(suffix.chars())
            .collect(),
    )
}
