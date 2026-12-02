//! C and C++ AST match filtering.

use super::literals::{find_arg_list, find_enclosing_call};

/// C/C++-only Layer D: structural suppression of buffer-overflow pattern
/// rules when the source / format-string argument is a literal whose
/// contributed length is statically bounded.
///
/// **Policy (vulnerability detection, not style):** Nyx flags
/// `c.memory.strcpy` / `c.memory.strcat` / `c.memory.sprintf` (and the
/// `cpp.memory.*` mirrors) when the source argument can carry
/// attacker-controlled length.  Calls whose source is a string literal
/// have a compile-time bound and cannot overflow due to attacker input
///, a too-small destination is a fixed developer bug (caught by
/// compiler warnings / `-fstack-protector` / clang-tidy / ASan), not an
/// exploitable channel.  Suppressing these literal-source calls is a
/// deliberate noise / false-positive reduction aligned with Nyx's scope
/// (vulnerability detection over style enforcement).
///
/// **Test coverage convention:**
/// - Negative cases (suppression correct) live alongside other state /
///   lifecycle fixtures and are recorded as soft expectations
///   (`must_match: false`) in `*.expect.json`.  The notes there
///   reference this function so future authors can trace why the AST
///   pattern doesn't fire.  Examples:
///     - `tests/fixtures/real_world/c/state/malloc_lifecycle.expect.json`
///     - `tests/fixtures/real_world/cpp/state/new_delete.expect.json`
///     - `tests/fixtures/real_world/cpp/state/malloc_branches.expect.json`
/// - Positive cases (suppression must NOT fire, source is a parameter
///   or other attacker-reachable value) live as hard expectations
///   (`must_match: true`) in the taint fixtures:
///     - `tests/fixtures/real_world/c/taint/buffer_overflow.c`
///     - `tests/fixtures/real_world/cpp/taint/gets_strcpy.cpp`
///
/// Removing this function or weakening its predicate would be caught by
/// neither, it would be caught by the unit tests below.
///
/// Pattern rules `c.memory.strcpy` / `c.memory.strcat` / `c.memory.sprintf`
/// (and the `cpp.memory.*` mirrors) flag the call syntactically; their
/// stated danger is "no bounds checking on destination buffer" / "no length
/// limit on output buffer".  That danger is realised only when the source
/// argument can carry attacker-controlled length.  When the source is a
/// string literal the bound is fixed at compile time, so the call cannot
/// overflow due to attacker input (a too-small destination is a fixed
/// developer bug, not an exploitable channel).
///
/// Shapes recognised:
///   - `strcpy(dst, "literal")`            → suppress
///   - `strcpy(dst, COND ? "a" : "b")`     → suppress (ternary of two
///     string-literal branches; the postgres `formatting.c` shape)
///   - `strcat(dst, "literal")`            → same
///   - `sprintf(dst, "format")` where the format string is a literal
///     containing no bare `%s` (only width/precision-bounded specifiers
///     like `%d`, `%lld`, `%c`, `%.*s`, `%.5s`)
///     → suppress
///
/// Conservative refusals:
///   - source / format is an identifier (could be tainted, e.g.
///     `sprintf(buf, fmt, …)`) → keep firing
///   - format is `concatenated_string` containing identifier macros (e.g.
///     `"%" PRId64`), we cannot statically expand the macro, so refuse
///   - bare `%s` in format → keep firing (could read unbounded length)
pub(super) fn is_c_buffer_call_literal_safe(
    rule_id: &str,
    cap_node: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    let kind = match rule_id {
        "c.memory.strcpy" | "cpp.memory.strcpy" => CBufferRule::StrcpyOrCat,
        "c.memory.strcat" | "cpp.memory.strcat" => CBufferRule::StrcpyOrCat,
        "c.memory.sprintf" | "cpp.memory.sprintf" => CBufferRule::Sprintf,
        _ => return false,
    };
    let call = find_enclosing_call(cap_node);
    let Some(call) = call else { return false };
    let arg_list = find_arg_list(call);
    let Some(arg_list) = arg_list else {
        return false;
    };
    let mut args = Vec::new();
    for i in 0..arg_list.named_child_count() as u32 {
        if let Some(c) = arg_list.named_child(i) {
            args.push(c);
        }
    }
    if args.len() < 2 {
        return false;
    }
    let src = args[1];
    match kind {
        CBufferRule::StrcpyOrCat => is_c_string_literal_or_lit_ternary(src, bytes),
        CBufferRule::Sprintf => {
            // Format must be a single string literal with safe specifiers.
            // Refuse identifiers and concatenated_string (PRI* macros).
            if !matches!(
                src.kind(),
                "string_literal" | "raw_string_literal" | "string"
            ) {
                return false;
            }
            let Some(text) = c_string_literal_payload(src, bytes) else {
                return false;
            };
            sprintf_format_is_safe(&text)
        }
    }
}

#[derive(Copy, Clone)]
enum CBufferRule {
    StrcpyOrCat,
    Sprintf,
}

/// True for: a C/C++ string literal, OR a `conditional_expression` whose
/// consequence + alternative are both either string literals or ALL_CAPS
/// identifiers (the canonical preprocessor-macro naming convention for
/// string-constant `#define`s, `P_M_STR`, `A_M_STR`, `BG_NAME`, etc., used
/// pervasively in postgres' `formatting.c::DCH_a_m`).  Parenthesised forms
/// are unwrapped.
///
/// The ALL_CAPS heuristic recognises identifiers whose every character is
/// in `[A-Z0-9_]` and which contain at least one alphabetic letter.
/// Variables in C/C++ are conventionally lower / camelCase; macros are
/// SHOUTING_SNAKE.  False acceptance of an actual variable is possible but
/// extraordinarily rare in real codebases.
fn is_c_string_literal_or_lit_ternary(node: tree_sitter::Node, bytes: &[u8]) -> bool {
    let n = unwrap_c_paren(node);
    match n.kind() {
        "string_literal" | "raw_string_literal" | "string" => true,
        "conditional_expression" => {
            // tree-sitter-c shape: condition, consequence, alternative as
            // named children.  Accept when BOTH branches are string
            // literals or ALL_CAPS identifiers.
            let mut branches: Vec<tree_sitter::Node> = Vec::new();
            for i in 0..n.named_child_count() as u32 {
                if let Some(c) = n.named_child(i) {
                    branches.push(c);
                }
            }
            if branches.len() < 3 {
                return false;
            }
            // first child is the condition; the next two are the branches.
            let conseq = unwrap_c_paren(branches[1]);
            let alt = unwrap_c_paren(branches[2]);
            is_c_lit_or_macro_branch(conseq, bytes) && is_c_lit_or_macro_branch(alt, bytes)
        }
        _ => false,
    }
}

fn is_c_lit_or_macro_branch(node: tree_sitter::Node, bytes: &[u8]) -> bool {
    match node.kind() {
        "string_literal" | "raw_string_literal" | "string" => true,
        "identifier" => {
            let Some(name) = crate::cfg::node_str(node, bytes) else {
                return false;
            };
            is_all_caps_macro_name(name)
        }
        _ => false,
    }
}

fn is_all_caps_macro_name(s: &str) -> bool {
    if s.is_empty() {
        return false;
    }
    let mut has_alpha = false;
    for ch in s.chars() {
        if ch.is_ascii_uppercase() {
            has_alpha = true;
        } else if ch == '_' || ch.is_ascii_digit() {
            // ok
        } else {
            return false;
        }
    }
    has_alpha
}

fn unwrap_c_paren(mut node: tree_sitter::Node) -> tree_sitter::Node {
    for _ in 0..4 {
        if node.kind() == "parenthesized_expression"
            && let Some(inner) = node.named_child(0)
        {
            node = inner;
            continue;
        }
        break;
    }
    node
}

/// Extract the textual payload of a C/C++ string literal node, stripping
/// the surrounding double-quotes and the optional encoding prefix
/// (`L"..."`, `u8"..."`, `R"(...)"`).  Returns `None` if the bytes are not
/// valid UTF-8 or the literal cannot be decoded.
fn c_string_literal_payload(node: tree_sitter::Node, bytes: &[u8]) -> Option<String> {
    // Prefer a `string_content` child if tree-sitter exposes one.
    for i in 0..node.named_child_count() as u32 {
        if let Some(c) = node.named_child(i)
            && c.kind() == "string_content"
            && let Some(s) = crate::cfg::node_str(c, bytes)
        {
            return Some(s.to_string());
        }
    }
    // Fall back: strip the surrounding quotes from the full literal text.
    let raw = crate::cfg::node_str(node, bytes)?;
    let trimmed = raw.trim();
    // Drop optional encoding prefix.
    let after_prefix = trimmed
        .trim_start_matches('L')
        .trim_start_matches("u8")
        .trim_start_matches('u')
        .trim_start_matches('U');
    let s = after_prefix
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'));
    s.map(|s| s.to_string())
}

/// Returns `true` when a `printf`-family format string can never overflow a
/// destination buffer due to attacker-controlled length.  Walks every `%`
/// specifier in the format and refuses if any bare `%s` is present.
/// Width-bounded `%5s` is unbounded (width is a *minimum*), but
/// precision-bounded `%.5s` / `%.*s` is safe (precision caps the maximum).
fn sprintf_format_is_safe(fmt: &str) -> bool {
    let bytes = fmt.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'%' {
            i += 1;
            continue;
        }
        i += 1;
        if i >= bytes.len() {
            // trailing `%`, malformed, refuse to suppress
            return false;
        }
        if bytes[i] == b'%' {
            i += 1;
            continue;
        }
        // Skip flags
        while i < bytes.len() && matches!(bytes[i], b'-' | b'+' | b'#' | b' ' | b'0' | b'\'') {
            i += 1;
        }
        // Skip width (digits or `*`)
        if i < bytes.len() && bytes[i] == b'*' {
            i += 1;
        } else {
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        // Optional precision
        let mut has_precision = false;
        if i < bytes.len() && bytes[i] == b'.' {
            has_precision = true;
            i += 1;
            if i < bytes.len() && bytes[i] == b'*' {
                i += 1;
            } else {
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
        }
        // Length modifiers: h hh l ll L q z j t
        while i < bytes.len() && matches!(bytes[i], b'h' | b'l' | b'L' | b'q' | b'z' | b'j' | b't')
        {
            i += 1;
        }
        if i >= bytes.len() {
            return false;
        }
        let conv = bytes[i];
        i += 1;
        match conv {
            // Numeric / char / pointer specifiers, bounded output for any input
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' | b'c' | b'e' | b'E' | b'f' | b'F' | b'g'
            | b'G' | b'a' | b'A' | b'p' | b'n' => continue,
            // String specifier: only safe when precision-bounded
            b's' => {
                if !has_precision {
                    return false;
                }
            }
            // Unknown conversion (e.g. `%S` wide-char on Windows is
            // unbounded) → conservative refuse.
            _ => return false,
        }
    }
    true
}

/// C++-only Layer E: structural suppression of `cpp.memory.reinterpret_cast`
/// when the cast's target type is explicitly defined as safe by the C++
/// aliasing rules.
///
/// `reinterpret_cast<T>(x)` is *not* always undefined behaviour — the C++
/// standard ([basic.lval]/11) explicitly permits accessing any object
/// representation through a pointer to `char`, `unsigned char`, or
/// `std::byte` (and, by long-standing convention, `int8_t` / `uint8_t`).
/// `void*` is similarly safe because reads / writes are illegal through it
/// (the program must always cast back before dereferencing).  The integer
/// round-trip `uintptr_t` / `intptr_t` is guaranteed lossless by the
/// standard.  POSIX additionally type-puns the `sockaddr` family — the
/// BSD-socket API takes `struct sockaddr *` and the program must cast from
/// `sockaddr_in*` / `sockaddr_in6*` / `sockaddr_un*` / `sockaddr_storage*`,
/// which is the API's intended use.
///
/// The pattern rule `cpp.memory.reinterpret_cast` cannot distinguish these
/// well-defined casts from genuinely dangerous strict-aliasing UB casts
/// (`reinterpret_cast<MyStruct*>(buf)`), so it over-fires by ~70% on
/// real-repo serialization, hashing, IPC, and socket-API code where the
/// cast is the canonical (and standard-blessed) idiom.  Suppressing the
/// well-defined target-type set is a layer-2 structural fix (per the
/// bughunt depth hierarchy): the engine recognises the property
/// (well-defined target type) that makes the cast safe in C++ and
/// suppresses based on it.  Genuine strict-aliasing risk casts (target is
/// a user struct / class type) keep firing.
///
/// Shapes recognised (any pointer depth `>= 1` unless noted):
///   - `char*`, `signed char*`, `unsigned char*`, `wchar_t*`
///   - `uint8_t*`, `int8_t*`, `std::byte*`, `byte*`
///   - `void*`
///   - `uintptr_t`, `std::uintptr_t`, `intptr_t`, `std::intptr_t` (no
///     pointer depth required — the standard guarantees the lossless
///     round-trip even for the integer form)
///   - `sockaddr*`, `struct sockaddr*`, `sockaddr_in*`, `sockaddr_in6*`,
///     `sockaddr_un*`, `sockaddr_storage*` (any of the BSD-socket
///     address-structure family)
///
/// Conservative refusals (kept firing): user-defined struct / class
/// pointer targets, template type parameters (`T*`), and any target the
/// normaliser cannot identify.
pub(super) fn is_cpp_cast_target_type_safe(
    rule_id: &str,
    cap_node: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    if rule_id != "cpp.memory.reinterpret_cast" {
        return false;
    }
    // `cap_node` is the `(identifier) @n` "reinterpret_cast" capture (the
    // pattern's index-0 capture, by query-string order — see Layer A's
    // `c.index == 0` selection in `run_ast_queries`).  Walk up via
    // `find_enclosing_call` to reach the outer `call_expression`.  Its
    // `function` field is a `template_function` whose `arguments` field is
    // the `template_argument_list` carrying the target type.
    let call = find_enclosing_call(cap_node);
    let Some(call) = call else { return false };
    let func = call.child_by_field_name("function");
    let Some(func) = func else { return false };
    if func.kind() != "template_function" {
        return false;
    }
    let targs = func.child_by_field_name("arguments");
    let Some(targs) = targs else { return false };
    if targs.kind() != "template_argument_list" {
        return false;
    }
    let Some(text) = crate::cfg::node_str(targs, bytes) else {
        return false;
    };
    let inner = text
        .trim()
        .trim_start_matches('<')
        .trim_end_matches('>')
        .trim();
    cpp_cast_target_type_is_safe(inner)
}

/// Normalise a C++ cast target type string and report whether it names a
/// well-defined-by-aliasing-rules type per the policy in
/// [`is_cpp_cast_target_type_safe`].  Public to the module so the unit
/// tests can pin the canonical and adversarial shapes.
fn cpp_cast_target_type_is_safe(s: &str) -> bool {
    // Collapse all internal whitespace (tabs, newlines, multiple spaces)
    // to single spaces so the normalised form is `const char *` with one
    // space between every token.
    let normalised: String = {
        let mut out = String::with_capacity(s.len());
        let mut prev_ws = true;
        for ch in s.chars() {
            if ch.is_whitespace() {
                if !prev_ws {
                    out.push(' ');
                    prev_ws = true;
                }
            } else {
                out.push(ch);
                prev_ws = false;
            }
        }
        out.trim().to_string()
    };
    let Some(base) = strip_pointer_and_cv(&normalised) else {
        return false;
    };
    // Pointer-indirection depth = count of `*` tokens in the normalised
    // form (whitespace already collapsed; compound forms with parens /
    // brackets / templates are filtered by `strip_pointer_and_cv`).
    let depth = normalised.chars().filter(|c| *c == '*').count();

    // Depth 0 (value cast): only the pointer<->integer round-trip types
    // are well-defined.  Aliasing *through* a `uintptr_t*` / `intptr_t*`
    // is **not** covered by the standard exemption — only converting a
    // pointer value to/from the integer type is defined behaviour
    // ([basic.compound]/3).  Therefore we accept these names only at
    // depth 0.
    if depth == 0 {
        return matches!(
            base.as_str(),
            "uintptr_t" | "intptr_t" | "std::uintptr_t" | "std::intptr_t"
        );
    }

    // Depth >= 2 (pointer-to-pointer and beyond) is never safe: the
    // [basic.lval]/11 aliasing exemption is for accessing an object's
    // representation as bytes through a single pointer indirection.
    // Reading a `char*` object through a `char**` is a strict-aliasing
    // violation, and the same logic applies to `void**`, `uint8_t**`,
    // etc.
    if depth != 1 {
        return false;
    }

    // Depth 1: standard aliasing exemption for byte-view access plus
    // POSIX socket type-punning and the opaque `void*` target.
    matches!(
        base.as_str(),
        "char"
            | "signed char"
            | "unsigned char"
            | "wchar_t"
            | "uint8_t"
            | "int8_t"
            | "std::byte"
            | "byte"
            | "void"
            | "sockaddr"
            | "struct sockaddr"
            | "sockaddr_in"
            | "sockaddr_in6"
            | "sockaddr_un"
            | "sockaddr_storage"
            | "struct sockaddr_in"
            | "struct sockaddr_in6"
            | "struct sockaddr_un"
            | "struct sockaddr_storage"
    )
}

/// Strip a single C++ cast target's leading/trailing `const`/`volatile`
/// qualifiers and trailing `*` characters (any depth).  Returns the bare
/// base type identifier on success.  Returns `None` if anything left over
/// after pointer/cv stripping is not a plain identifier or scoped name
/// (e.g. function-pointer `void(*)(int)` or template `vector<int>`).
fn strip_pointer_and_cv(s: &str) -> Option<String> {
    let mut t: &str = s.trim();
    // Strip leading `const` / `volatile`, possibly multiple.
    loop {
        let after = t
            .strip_prefix("const ")
            .or_else(|| t.strip_prefix("volatile "));
        match after {
            Some(rest) => t = rest.trim_start(),
            None => break,
        }
    }
    // Repeatedly strip trailing `*` and trailing cv-qualifiers in either
    // order — `T*`, `T* const`, `T*const`, `T const*`, `T**`, `const T*`
    // are all reachable.  The loop terminates when neither suffix
    // matches.
    loop {
        let mut progressed = false;
        // Strip trailing const/volatile that appears AFTER any `*` or
        // before the first `*` (e.g. `T const`).  Forms: ` const`, ` volatile`.
        loop {
            let after = t
                .trim_end()
                .strip_suffix(" const")
                .or_else(|| t.trim_end().strip_suffix(" volatile"));
            match after {
                Some(rest) => {
                    t = rest;
                    progressed = true;
                }
                None => break,
            }
        }
        // Strip trailing `*`s.
        let trimmed = t.trim_end();
        if let Some(stripped) = trimmed.strip_suffix('*') {
            t = stripped;
            progressed = true;
        }
        if !progressed {
            break;
        }
    }
    let base = t.trim();
    if base.is_empty() {
        return None;
    }
    // Refuse anything that contains characters typical of compound
    // type forms we don't want to reason about: parens (function
    // pointer), angle brackets (template instantiation), brackets
    // (array), commas (multiple arguments).  Accept identifier
    // characters, `_`, `:` (for `std::byte`), spaces (for `unsigned
    // char` / `struct sockaddr`).
    for ch in base.chars() {
        if !(ch.is_ascii_alphanumeric() || ch == '_' || ch == ':' || ch == ' ') {
            return None;
        }
    }
    Some(base.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sprintf_format_safety_classifier() {
        // Numeric / char / pointer specifiers, bounded by definition.
        assert!(sprintf_format_is_safe(""));
        assert!(sprintf_format_is_safe("hello world"));
        assert!(sprintf_format_is_safe("%d"));
        assert!(sprintf_format_is_safe("%lld%c"));
        assert!(sprintf_format_is_safe("fixed=%d/%c"));
        assert!(sprintf_format_is_safe("%5d %x %llo"));
        assert!(sprintf_format_is_safe("%%literal-percent"));
        assert!(sprintf_format_is_safe("%p"));
        // Precision-bounded `%s` / `%.*s`, output capped at precision.
        assert!(sprintf_format_is_safe(" %.*s"));
        assert!(sprintf_format_is_safe("%.5s"));
        assert!(sprintf_format_is_safe("[%-.10s]"));
        // Bare `%s` / width-only `%5s`, width is a *minimum*, length is
        // unbounded.  Must NOT be suppressed.
        assert!(!sprintf_format_is_safe("%s"));
        assert!(!sprintf_format_is_safe("hello %s world"));
        assert!(!sprintf_format_is_safe("%5s"));
        assert!(!sprintf_format_is_safe("[%-20s]"));
        // Unknown / non-standard conversions → conservative refuse.
        assert!(!sprintf_format_is_safe("%S"));
        assert!(!sprintf_format_is_safe("%"));
        assert!(!sprintf_format_is_safe("%lZ"));
    }

    #[cfg(test)]
    fn first_c_capture<'tree>(
        tree: &'tree tree_sitter::Tree,
        code: &[u8],
        query_str: &str,
    ) -> tree_sitter::Node<'tree> {
        use tree_sitter::StreamingIterator;
        let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
        let query = tree_sitter::Query::new(&lang, query_str).expect("query compiles");
        let mut cursor = tree_sitter::QueryCursor::new();
        let mut matches = cursor.matches(&query, tree.root_node(), code);
        let m = matches.next().expect("query should match");
        m.captures
            .iter()
            .find(|c| c.index == 0)
            .expect("capture index 0")
            .node
    }

    #[cfg(test)]
    fn first_cpp_capture<'tree>(
        tree: &'tree tree_sitter::Tree,
        code: &[u8],
        query_str: &str,
    ) -> tree_sitter::Node<'tree> {
        use tree_sitter::StreamingIterator;
        let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
        let query = tree_sitter::Query::new(&lang, query_str).expect("query compiles");
        let mut cursor = tree_sitter::QueryCursor::new();
        let mut matches = cursor.matches(&query, tree.root_node(), code);
        let m = matches.next().expect("query should match");
        m.captures
            .iter()
            .find(|c| c.index == 0)
            .expect("capture index 0")
            .node
    }

    #[test]
    fn cpp_cast_target_type_is_safe_recognises_canonical_shapes() {
        use super::cpp_cast_target_type_is_safe as f;
        // Byte-pointer family — C++ explicitly permits byte-level access.
        assert!(f("char*"));
        assert!(f("char *"));
        assert!(f("const char*"));
        assert!(f("const char *"));
        assert!(f("unsigned char*"));
        assert!(f("const unsigned char*"));
        assert!(f("signed char*"));
        assert!(f("uint8_t*"));
        assert!(f("const uint8_t*"));
        assert!(f("int8_t*"));
        assert!(f("std::byte*"));
        assert!(f("const std::byte*"));
        assert!(f("byte*"));
        assert!(f("wchar_t*"));
        // void* — well-defined target.
        assert!(f("void*"));
        assert!(f("const void*"));
        // Integer round-trip — value cast only (depth 0).  Aliasing
        // *through* a `uintptr_t*` / `intptr_t*` is NOT covered by the
        // standard exemption — only the pointer<->integer value
        // conversion is well-defined.
        assert!(f("uintptr_t"));
        assert!(f("std::uintptr_t"));
        assert!(f("intptr_t"));
        assert!(f("std::intptr_t"));
        // BSD socket family — POSIX intentionally type-puns these.
        assert!(f("sockaddr*"));
        assert!(f("struct sockaddr*"));
        assert!(f("sockaddr_in*"));
        assert!(f("sockaddr_in6*"));
        assert!(f("sockaddr_un*"));
        assert!(f("sockaddr_storage*"));

        // Multi-token / extra whitespace — normaliser should collapse it.
        assert!(f("const   uint8_t *"));
        assert!(f("uint8_t  * const"));
        assert!(f("const  unsigned   char *"));

        // Pointer-to-pointer is NOT covered by the [basic.lval]/11
        // aliasing exemption — accessing a `char*` object through a
        // `char**` is a strict-aliasing violation.  Same for `void**`,
        // `uint8_t**`, etc.
        assert!(!f("char**"));
        assert!(!f("uint8_t**"));
        assert!(!f("void**"));
        assert!(!f("void **"));
        // Pointer-to-integer-roundtrip-type (`uintptr_t*`, `intptr_t*`)
        // is also not safe: only the pointer<->integer **value** cast is
        // well-defined, not aliasing through a pointer-to-uintptr_t.
        assert!(!f("uintptr_t*"));
        assert!(!f("intptr_t*"));
        assert!(!f("std::uintptr_t*"));

        // Non-safe shapes — must NOT be suppressed.
        assert!(!f("MyStruct*"));
        assert!(!f("InstanceType*"));
        assert!(!f("DBImpl*"));
        assert!(!f("C*"));
        assert!(!f("CPP*"));
        assert!(!f("T*"));
        assert!(!f("secp256k1_keypair*"));
        assert!(!f("PIP_ADAPTER_ADDRESSES"));
        assert!(!f("std::vector<int>*"));
        assert!(!f("void(*)(int)"));
        assert!(!f("char[10]"));
        // Bare integer (no pointer) is only safe for the round-trip
        // types — `int`, `size_t`, `uint64_t` should NOT match.
        assert!(!f("int"));
        assert!(!f("size_t"));
        assert!(!f("uint64_t"));
        assert!(!f("char")); // bare char without pointer
        assert!(!f("uint8_t")); // bare uint8_t without pointer
    }

    #[test]
    fn cpp_reinterpret_cast_layer_e_recognises_byte_pointer_targets() {
        let mut parser = tree_sitter::Parser::new();
        let lang = tree_sitter::Language::from(tree_sitter_cpp::LANGUAGE);
        parser.set_language(&lang).unwrap();
        let q = r#"(call_expression
                 function: (template_function
                   name: (identifier) @n (#eq? @n "reinterpret_cast")))
               @vuln"#;

        // reinterpret_cast<uint8_t*>(p) — the leveldb / serialization shape.
        let code = b"void f(int* p) { auto q = reinterpret_cast<uint8_t*>(p); (void)q; }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_cpp_capture(&tree, code, q);
        assert!(
            is_cpp_cast_target_type_safe("cpp.memory.reinterpret_cast", cap, code),
            "reinterpret_cast<uint8_t*> must be suppressed (byte-pointer target)"
        );

        // reinterpret_cast<const std::byte*>(p) — qualified scoped name.
        let code = b"#include <cstddef>\nvoid f(int* p) { auto q = reinterpret_cast<const std::byte*>(p); (void)q; }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_cpp_capture(&tree, code, q);
        assert!(
            is_cpp_cast_target_type_safe("cpp.memory.reinterpret_cast", cap, code),
            "reinterpret_cast<const std::byte*> must be suppressed"
        );

        // reinterpret_cast<void*>(0x08000000) — synthetic-address shape.
        let code = b"void* f() { return reinterpret_cast<void*>(0x08000000); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_cpp_capture(&tree, code, q);
        assert!(
            is_cpp_cast_target_type_safe("cpp.memory.reinterpret_cast", cap, code),
            "reinterpret_cast<void*> must be suppressed (synthetic address)"
        );

        // reinterpret_cast<uintptr_t>(p) — integer round-trip.
        let code =
            b"#include <cstdint>\nuintptr_t f(int* p) { return reinterpret_cast<uintptr_t>(p); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_cpp_capture(&tree, code, q);
        assert!(
            is_cpp_cast_target_type_safe("cpp.memory.reinterpret_cast", cap, code),
            "reinterpret_cast<uintptr_t> must be suppressed (integer round-trip)"
        );

        // reinterpret_cast<sockaddr*>(&addr) — POSIX socket-API shape.
        let code = b"struct sockaddr_in { int x; };\nstruct sockaddr;\nvoid f(struct sockaddr_in* a) { auto* s = reinterpret_cast<sockaddr*>(a); (void)s; }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_cpp_capture(&tree, code, q);
        assert!(
            is_cpp_cast_target_type_safe("cpp.memory.reinterpret_cast", cap, code),
            "reinterpret_cast<sockaddr*> must be suppressed (BSD socket pun)"
        );

        // reinterpret_cast<MyStruct*>(buf) — strict-aliasing UB risk, must NOT
        // be suppressed.
        let code = b"struct MyStruct { int a; };\nMyStruct* f(char* buf) { return reinterpret_cast<MyStruct*>(buf); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_cpp_capture(&tree, code, q);
        assert!(
            !is_cpp_cast_target_type_safe("cpp.memory.reinterpret_cast", cap, code),
            "reinterpret_cast<MyStruct*> must NOT be suppressed (genuine strict-aliasing risk)"
        );

        // Other rule ids are unaffected.
        assert!(
            !is_cpp_cast_target_type_safe("cpp.memory.const_cast", cap, code),
            "Layer E must only fire for cpp.memory.reinterpret_cast"
        );
    }

    #[test]
    fn c_buffer_call_literal_safe_recognises_canonical_shapes() {
        let mut parser = tree_sitter::Parser::new();
        let lang = tree_sitter::Language::from(tree_sitter_c::LANGUAGE);
        parser.set_language(&lang).unwrap();

        let q_strcpy = r#"(call_expression function: (identifier) @id (#eq? @id "strcpy")) @vuln"#;
        let q_strcat = r#"(call_expression function: (identifier) @id (#eq? @id "strcat")) @vuln"#;
        let q_sprintf =
            r#"(call_expression function: (identifier) @id (#eq? @id "sprintf")) @vuln"#;

        // strcpy(dst, "literal"), postgres autoprewarm shape.
        let code = b"void f(char *d) { strcpy(d, \"pg_prewarm\"); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcpy);
        assert!(
            is_c_buffer_call_literal_safe("c.memory.strcpy", cap, code),
            "strcpy with string-literal source must be suppressed"
        );

        // strcpy(dst, cond ? "a" : "b"), string-literal ternary.
        let code = b"void f(char *s, int h) { strcpy(s, (h >= 12) ? \"p.m.\" : \"a.m.\"); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcpy);
        assert!(
            is_c_buffer_call_literal_safe("c.memory.strcpy", cap, code),
            "strcpy with ternary-of-literals source must be suppressed"
        );

        // strcpy(dst, cond ? P_M_STR : A_M_STR), postgres formatting.c
        // shape with #define'd ALL_CAPS string-constant macros.
        let code = b"#define P_M_STR \"p.m.\"\n#define A_M_STR \"a.m.\"\nvoid f(char *s, int h) { strcpy(s, (h >= 12) ? P_M_STR : A_M_STR); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcpy);
        assert!(
            is_c_buffer_call_literal_safe("c.memory.strcpy", cap, code),
            "strcpy with ternary-of-ALL_CAPS-macros must be suppressed"
        );

        // strcpy(dst, cond ? var_a : var_b), lowercase variables, NOT a
        // recognisable preprocessor macro shape.  Must NOT suppress.
        let code = b"void f(char *s, int h, char *a, char *b) { strcpy(s, (h >= 12) ? a : b); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcpy);
        assert!(
            !is_c_buffer_call_literal_safe("c.memory.strcpy", cap, code),
            "strcpy with ternary-of-lowercase-vars must NOT be suppressed"
        );

        // strcat(dst, "literal"), same principle as strcpy.
        let code = b"void f(char *d) { strcat(d, \" (done)\"); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcat);
        assert!(
            is_c_buffer_call_literal_safe("c.memory.strcat", cap, code),
            "strcat with string-literal source must be suppressed"
        );

        // sprintf(dst, "%lld%c", ...), numeric format string.
        let code = b"void f(char *cp, long long v, char u) { sprintf(cp, \"%lld%c\", v, u); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_sprintf);
        assert!(
            is_c_buffer_call_literal_safe("c.memory.sprintf", cap, code),
            "sprintf with numeric-only format must be suppressed"
        );

        // sprintf(str, " %.*s", N, x), precision-bounded `%s`.
        let code = b"void f(char *str, int n, const char *x) { sprintf(str, \" %.*s\", n, x); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_sprintf);
        assert!(
            is_c_buffer_call_literal_safe("c.memory.sprintf", cap, code),
            "sprintf with precision-bounded `%.*s` must be suppressed"
        );

        // strcpy(dst, src) where src is a non-literal, must NOT suppress.
        let code = b"void f(char *d, char **a) { strcpy(d, a[1]); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcpy);
        assert!(
            !is_c_buffer_call_literal_safe("c.memory.strcpy", cap, code),
            "strcpy with non-literal source must NOT be suppressed"
        );

        // sprintf with bare `%s`, must NOT suppress.
        let code = b"void f(char *b, const char *u) { sprintf(b, \"%s\", u); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_sprintf);
        assert!(
            !is_c_buffer_call_literal_safe("c.memory.sprintf", cap, code),
            "sprintf with bare `%%s` must NOT be suppressed"
        );

        // sprintf with non-literal format (concatenated_string with PRI* macro)
        //, must NOT suppress (engine cannot statically expand the macro).
        let code = b"void f(char *b, long long v) { sprintf(b, \"%\" PRId64, v); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_sprintf);
        assert!(
            !is_c_buffer_call_literal_safe("c.memory.sprintf", cap, code),
            "sprintf with concatenated_string format must NOT be suppressed"
        );

        // Other rule ids should not be affected.
        let code = b"void f(char *d) { strcpy(d, \"x\"); }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_c_capture(&tree, code, q_strcpy);
        assert!(
            !is_c_buffer_call_literal_safe("c.memory.gets", cap, code),
            "Layer D should only fire for buffer-overflow rule ids"
        );
    }
}
