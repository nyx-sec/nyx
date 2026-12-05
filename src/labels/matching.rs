//! Call-text normalization and matcher primitives.

use super::{Cap, DataLabel};
use smallvec::SmallVec;

/// Suffix check with configurable case sensitivity.
#[inline]
fn ends_with_cs(haystack: &[u8], needle: &[u8], case_sensitive: bool) -> bool {
    if needle.len() > haystack.len() {
        return false;
    }
    let start = haystack.len() - needle.len();
    if case_sensitive {
        haystack[start..] == *needle
    } else {
        haystack[start..]
            .iter()
            .zip(needle)
            .all(|(h, n)| h.eq_ignore_ascii_case(n))
    }
}

/// Allocation-free ASCII-case-insensitive prefix check on `&str` inputs.
/// Used by the gated-sink dispatch hot path where the previous
/// `value.to_ascii_lowercase().starts_with(&p.to_ascii_lowercase())` pair
/// allocated two `String` values per check.
#[inline]
pub(super) fn starts_with_ignore_ascii_case(haystack: &str, needle: &str) -> bool {
    let h = haystack.as_bytes();
    let n = needle.as_bytes();
    h.len() >= n.len() && h[..n.len()].eq_ignore_ascii_case(n)
}

/// Prefix check with configurable case sensitivity.  The `=` exact-match
/// sigil is meaningless for prefix matchers (which by definition match many
/// suffixes); it is stripped if present so a malformed matcher like
/// `=foo_` still behaves predictably.
#[inline]
pub(super) fn starts_with_cs(haystack: &[u8], needle: &[u8], case_sensitive: bool) -> bool {
    let (needle, _) = unpack_matcher(needle);
    if needle.len() > haystack.len() {
        return false;
    }
    if case_sensitive {
        haystack[..needle.len()] == *needle
    } else {
        haystack[..needle.len()]
            .iter()
            .zip(needle)
            .all(|(h, n)| h.eq_ignore_ascii_case(n))
    }
}

/// `~_path` name-suffix matcher: fires on a bare callee (no receiver or
/// namespace) whose name ends with `tail` (`things_path`), with no word
/// boundary and a non-empty stem.  It keys on its last byte in the index like
/// every other suffix matcher.  Only a bare call (`things_path(..)`) is a
/// route helper: a callee with a receiver (`obj.relative_path`,
/// `Mod::unescape_path`) is an ordinary method that can return attacker data.
#[cold]
fn match_name_suffix(text: &[u8], tail: &[u8], case_sensitive: bool) -> bool {
    text.len() > tail.len()
        && ends_with_cs(text, tail, case_sensitive)
        && !text.contains(&b'.')
        && !text.contains(&b':')
}

#[cfg(not(feature = "dynamic"))]
/// Whether two views are the same bytes in memory.  A callee text with no
/// call group and no padding is its own head and its own normalized form,
/// and then the second suffix check of each candidate would only repeat the
/// first: skipping it keeps a miss at one check per candidate.
#[inline(always)]
pub(super) fn same_bytes(a: &[u8], b: &[u8]) -> bool {
    std::ptr::eq(a, b)
}

/// Word-boundary suffix match with configurable case sensitivity.
// Always inline: this runs once per candidate matcher of every
// classification, and an out-of-line call here cost ~15% of the Go sweep
// bench on x86 once the sigil handling grew the body.
#[inline(always)]
pub(super) fn match_suffix_cs(text: &[u8], matcher: &[u8], case_sensitive: bool) -> bool {
    // One first-byte branch decodes both sigils: this is the innermost loop
    // of every classification.  `=name` is exact-only; `~_path` is a
    // name-suffix matcher (see [`match_name_suffix`]).
    let (m, exact_only) = match matcher.first() {
        Some(b'=') => (&matcher[1..], true),
        Some(b'~') => return match_name_suffix(text, &matcher[1..], case_sensitive),
        _ => (matcher, false),
    };
    if ends_with_cs(text, m, case_sensitive) {
        let start = text.len() - m.len();
        if exact_only {
            // `=foo` matchers fire only when `text` IS `foo` (no `Mod.foo`,
            // `Class::foo`, or any preceding namespace).  Lets a label rule
            // distinguish bare `Kernel#open` from `File.open`, the former
            // shells out on `|cmd`, the latter never does (CVE-2020-8130).
            start == 0
        } else {
            start == 0 || matches!(text[start - 1], b'.' | b':')
        }
    } else {
        false
    }
}

/// Strip an optional `=` "exact-match" sigil from the start of a matcher.
/// Matchers prefixed with `=` (e.g. `"=open"`) only fire when the candidate
/// text equals the matcher exactly, the boundary-`.`-or-`:` allowance is
/// suppressed.  Used to distinguish bare-callee Ruby/Python builtins from
/// methods of the same name on a typed receiver.
#[inline]
pub(super) fn unpack_matcher(matcher: &[u8]) -> (&[u8], bool) {
    if matcher.first() == Some(&b'=') {
        (&matcher[1..], true)
    } else {
        (matcher, false)
    }
}

/// Drop Rust generic-argument groups (`::<..>`) from a callee text.
///
/// `sqlx::query_as::<_, User>(&q)` is the same call as `sqlx::query_as(&q)` for
/// classification, but the head split at `<` leaves `sqlx::query_as::`, whose
/// trailing `::` defeats every suffix matcher.  A following path segment stays,
/// so `Foo::<T>::new` becomes `Foo::new`.  An unterminated group truncates the
/// text, which matches what the `<` split did before.  Borrows when the text
/// has no `::<`.
pub(super) fn strip_turbofish(text: &str) -> std::borrow::Cow<'_, str> {
    let Some(first) = text.find("::<") else {
        return std::borrow::Cow::Borrowed(text);
    };
    let bytes = text.as_bytes();
    let mut out = String::with_capacity(text.len());
    let mut copied = 0usize;
    let mut at = first;
    loop {
        out.push_str(&text[copied..at]);
        // A turbofish on a method (`res.json::<T>()`, `row.get::<_, T>(0)`)
        // selects a return type; the callee is still the plain method and its
        // text must keep truncating at the `<`, as before.  `Response::json<T>`
        // is a decoder, not the actix response builder `.json(value)` that a
        // bare `json` sink rule models.  Only path calls such as
        // `sqlx::query_as::<_, User>` are normalised.
        if segment_is_method(&text[..at]) {
            out.push_str(&text[at..]);
            return std::borrow::Cow::Owned(out);
        }
        let mut depth = 1u32;
        let mut j = at + 3;
        while j < bytes.len() && depth > 0 {
            match bytes[j] {
                b'<' => depth += 1,
                // `->` inside a `fn(..) -> T` argument is not a closer.
                b'>' if bytes[j - 1] != b'-' => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        if depth > 0 {
            return std::borrow::Cow::Owned(out);
        }
        copied = j;
        match text[copied..].find("::<") {
            Some(off) => at = copied + off,
            None => {
                out.push_str(&text[copied..]);
                return std::borrow::Cow::Owned(out);
            }
        }
    }
}

/// `toml::from_str::<Box<dyn Plugin>>` selects the concrete type from the
/// document (typetag style), unlike the same call into a concrete struct, so
/// it is a deserialisation sink while the typed-config form is not.
/// `stripped` is `text` with its turbofish removed.
fn is_polymorphic_decode(text: &str, stripped: &str) -> bool {
    let head = stripped.split('(').next().unwrap_or("").trim();
    if !is_polymorphic_decode_head(head) {
        return false;
    }
    let Some(at) = text.find("::<") else {
        return false;
    };
    let generic = &text[at..];
    let generic = generic.split('(').next().unwrap_or(generic);
    rust_decode_target_is_dyn(generic)
}

/// Whether `head` (a callee path with no turbofish or arguments) is a
/// `toml` / `ron` decode whose target type picks the concrete type.
pub(crate) fn is_polymorphic_decode_head(head: &str) -> bool {
    matches!(
        head,
        "toml::from_str" | "toml::from_slice" | "ron::from_str" | "ron::from_bytes"
    ) || head.ends_with("::toml::from_str")
        || head.ends_with("::ron::from_str")
}

/// Whether the value a decode produces is a trait object, given the type
/// text of an annotation or turbofish (`Box<dyn P>`, `Result<Box<dyn P>, E>`,
/// `::<Box<dyn P>>`).  `Result` and `Option` are unwrapped to their first
/// generic argument, so a `dyn` in the error type (`Box<dyn Error>`) does not
/// count.
pub(crate) fn rust_decode_target_is_dyn(type_text: &str) -> bool {
    let mut t = type_text.trim();
    t = t.strip_prefix("::").unwrap_or(t).trim_start();
    // A turbofish group: keep only the text up to its closing `>`.
    let mut ty = t;
    if let Some(inner) = t.strip_prefix('<') {
        ty = inner;
    }
    loop {
        let ty_trim = ty.trim_start();
        let Some(lt) = ty_trim.find('<') else {
            return super::rust_target_is_dyn(ty_trim);
        };
        let head = ty_trim[..lt].trim();
        let name = head.rsplit("::").next().unwrap_or(head).trim();
        if name != "Result" && name != "Option" {
            return super::rust_target_is_dyn(ty_trim);
        }
        // First generic argument, up to a top-level comma or the closing `>`.
        let rest = &ty_trim[lt + 1..];
        let mut depth = 0i32;
        let mut end = rest.len();
        for (i, c) in rest.char_indices() {
            match c {
                '<' | '(' | '[' => depth += 1,
                '>' | ')' | ']' => {
                    if depth == 0 {
                        end = i;
                        break;
                    }
                    depth -= 1;
                }
                ',' if depth == 0 => {
                    end = i;
                    break;
                }
                _ => {}
            }
        }
        ty = &rest[..end];
    }
}

/// Whether a Rust type text names a trait object (`Box<dyn Plugin>`), as a
/// whole `dyn` word.
pub(crate) fn rust_target_is_dyn(type_text: &str) -> bool {
    type_text
        .split(|c: char| !(c.is_alphanumeric() || c == '_'))
        .any(|w| w == "dyn")
}

/// The label of a polymorphic decode ([`is_polymorphic_decode`]).
pub(crate) const POLYMORPHIC_DECODE: DataLabel = DataLabel::Sink(Cap::DESERIALIZE);

/// Whether the path segment ending `before` is reached through a `.`, i.e. is
/// a method call rather than a `::` path segment.
fn segment_is_method(before: &str) -> bool {
    let seg_start = before
        .rfind(|c: char| !(c.is_alphanumeric() || c == '_'))
        .map_or(0, |i| i + 1);
    before[..seg_start].ends_with('.')
}

/// Byte offset of the first `(` or `<` in `text`, where the callee head ends.
#[inline]
pub(super) fn head_end(text: &str) -> usize {
    text.bytes()
        .position(|b| b == b'(' || b == b'<')
        .unwrap_or(text.len())
}

/// A callee text as the classifier reads it: the text with Rust generic
/// groups removed ([`strip_turbofish`]), where its head ends, and whether it
/// is a polymorphic decode.
///
/// Every classification builds one, and almost no callee has a generic group,
/// so the head scan the classifier needs anyway decides it: the text is
/// rewritten only when that head ends at a `<`.  A path turbofish can only
/// follow the callee path (a `::<` after a `(` is inside an argument, which no
/// suffix matcher reads, or on a method, which keeps its text).
pub(super) struct CalleeView<'a> {
    pub(super) text: std::borrow::Cow<'a, str>,
    head_end: usize,
    pub(super) polymorphic_decode: bool,
}

impl<'a> CalleeView<'a> {
    #[inline]
    pub(super) fn of(lang: &str, text: &'a str) -> Self {
        let end = head_end(text);
        if text.as_bytes().get(end) == Some(&b'<') && (lang == "rust" || lang == "rs") {
            let stripped = strip_turbofish(text);
            let polymorphic_decode = is_polymorphic_decode(text, &stripped);
            let head_end = head_end(&stripped);
            return CalleeView {
                text: stripped,
                head_end,
                polymorphic_decode,
            };
        }
        CalleeView {
            text: std::borrow::Cow::Borrowed(text),
            head_end: end,
            polymorphic_decode: false,
        }
    }

    #[inline]
    pub(super) fn head(&self) -> &str {
        &self.text[..self.head_end]
    }

    #[cfg(not(feature = "dynamic"))]
    /// False only when the source text holds no `(`: the head scan stops at
    /// the first `(` or `<`, so a head that spans the whole, unrewritten text
    /// rules one out.
    #[inline]
    pub(super) fn may_hold_paren(&self) -> bool {
        matches!(self.text, std::borrow::Cow::Owned(_)) || self.head_end < self.text.len()
    }
}

/// Public wrapper for `normalize_chained_call` so callers outside the module
/// can share the same normalization used by the label classifier.
pub fn normalize_chained_call_for_classify(text: &str) -> String {
    normalize_chained_call(text).into_owned()
}

/// Return the bare method-name segment of a callee text. Returns the
/// input unchanged for bare callees. When you have an `SsaOp::Call`,
/// prefer reading `callee` directly and walking `receiver` through
/// `FieldProj` ops, this helper is the textual fallback for callsites
/// that only see a `&str`.
pub fn bare_method_name(callee: &str) -> &str {
    callee.rsplit('.').next().unwrap_or(callee)
}

/// Normalize a chained method call: strip `()` between `.` segments.
/// e.g. `r.URL.Query().Get` → `r.URL.Query.Get`
/// e.g. `r.URL.Query().Get("host")` → `r.URL.Query.Get`
///
/// Returns a borrow when no transformation is required (no `()` between
/// `.` segments and no leading `<`), avoiding the heap allocation. Only
/// pays for a `String` when the input actually needs rewriting; the hot
/// classify path runs on every CFG node so the borrow case dominates.
///
/// The rewrite starts at the first offset where a left-to-right scan has
/// to act: a `(` whose matching `)` ends the text or is followed by `.` (or
/// that never closes), or a `<`.  One pass with a stack of open parens
/// finds it, so callee texts that carry whole callback bodies
/// (`wrap(function(){...}).then`) cost O(len) rather than O(len * nesting).
pub(super) fn normalize_chained_call(text: &str) -> std::borrow::Cow<'_, str> {
    let bytes = text.as_bytes();
    let mut open: SmallVec<[usize; 8]> = SmallVec::new();
    let mut first_collapse = usize::MAX;
    let mut first_angle = usize::MAX;
    for (k, &b) in bytes.iter().enumerate() {
        match b {
            b'(' => open.push(k),
            b')' => {
                if let Some(i) = open.pop()
                    && (k + 1 >= bytes.len() || chain_dot_at(bytes, k + 1).is_some())
                {
                    first_collapse = first_collapse.min(i);
                }
            }
            b'<' if first_angle == usize::MAX => {
                first_angle = k;
                // Nothing past this `<` can matter unless an open `(` before
                // it may still close into a collapsing group.
                if open.is_empty() {
                    break;
                }
            }
            _ => {}
        }
    }
    // A `(` that never closes collapses like one closing at end of text.
    if let Some(&i) = open.first() {
        first_collapse = first_collapse.min(i);
    }
    if first_collapse < first_angle {
        std::borrow::Cow::Owned(normalize_chained_call_owned(text, first_collapse))
    } else if first_angle != usize::MAX {
        std::borrow::Cow::Borrowed(&text[..first_angle])
    } else {
        std::borrow::Cow::Borrowed(text)
    }
}

/// Offset of the `.` that continues a call chain at `at`, allowing the
/// whitespace a formatter leaves when it breaks a chain before `.method`.
#[inline]
fn chain_dot_at(bytes: &[u8], at: usize) -> Option<usize> {
    let mut k = at;
    while k < bytes.len() && bytes[k].is_ascii_whitespace() {
        k += 1;
    }
    (k < bytes.len() && bytes[k] == b'.').then_some(k)
}

/// Every `(` at or after `from` with the offset just past its matching `)`
/// (`bytes.len()` when it never closes).  Returns the `(` offsets in
/// ascending order and the parallel group ends, so a lookup is a binary
/// search and memory is per paren, not per byte.
fn paren_group_ends(bytes: &[u8], from: usize) -> (Vec<usize>, Vec<usize>) {
    let mut opens: Vec<usize> = Vec::new();
    let mut ends: Vec<usize> = Vec::new();
    let mut stack: SmallVec<[usize; 8]> = SmallVec::new();
    for (k, &b) in bytes.iter().enumerate().skip(from) {
        match b {
            b'(' => {
                stack.push(opens.len());
                opens.push(k);
                ends.push(bytes.len());
            }
            b')' => {
                if let Some(o) = stack.pop() {
                    ends[o] = k + 1;
                }
            }
            _ => {}
        }
    }
    (opens, ends)
}

/// Slow path for `normalize_chained_call`: runs only when the input
/// actually contains a `(...)` group followed by `.` (the case that
/// requires removing characters). `prefix_end` is the byte offset of the
/// first transformation point so the prefix can be copied wholesale.
///
/// `(`, `)`, `<`, and `.` are all ASCII, so byte-level scanning is safe
/// for control characters. Non-ASCII identifier bytes are copied as
/// contiguous slices to keep multi-byte UTF-8 sequences intact.
fn normalize_chained_call_owned(text: &str, prefix_end: usize) -> String {
    let bytes = text.as_bytes();
    let (paren_opens, paren_ends) = paren_group_ends(bytes, prefix_end);
    let mut result = String::with_capacity(text.len());
    result.push_str(&text[..prefix_end]);
    let mut i = prefix_end;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let j = paren_opens
                    .binary_search(&i)
                    .map_or(bytes.len(), |o| paren_ends[o]);
                if j >= bytes.len() {
                    i = j;
                } else if let Some(dot) = chain_dot_at(bytes, j) {
                    i = dot;
                } else {
                    result.push('(');
                    i += 1;
                }
            }
            b'<' => break,
            _ => {
                let start = i;
                while i < bytes.len() && !matches!(bytes[i], b'(' | b'<') {
                    i += 1;
                }
                result.push_str(&text[start..i]);
            }
        }
    }
    result
}
