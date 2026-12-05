//! Rust per-character allow-lists read as the set of characters they admit.
//!
//! `name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')` and
//! `name.chars().filter(|c| ...).collect::<String>()` bound a value to an
//! alphabet.  Whether that makes the value safe depends on the sink: a set
//! that admits `.` still allows `..` in a path, one that admits a space or a
//! quote still breaks out of SQL text, one that admits `<` or `&` still
//! writes markup.  This module reads the closure body, works out which
//! characters it admits besides letters and digits, and returns the caps
//! whose dangerous characters are all excluded.  A predicate it cannot read
//! (an unknown call, a set held in a variable, a negation) admits nothing
//! provable, so it earns no cap.
//!
//! Letters and digits (Unicode or ASCII) are safe for every cap listed
//! here.  Redirect and SSRF are never cleared: a later `https://` prefix
//! turns any alphanumeric value into a host name, digits included.

use crate::labels::Cap;

/// Characters besides letters and digits that a value may hold and still be
/// one plain path component: no separator, no `.` (so no `..`), no drive
/// colon, no `%` that a later decode could turn into a separator.
const FILE_IO_SAFE: &str = "_- +@=,";
/// Characters that need no quoting in a POSIX shell word and that `cmd.exe`
/// does not expand (`%` is left out for that reason).  `-` and `+` are left
/// out because a word that starts with one is an option to many programs
/// (`curl -o`, `tar --to-command`, `vim +cmd`), and `@` because compilers
/// and other tools read `@file` as a file of options.
const SHELL_SAFE: &str = "_.,/=:";
/// Option prefixes: not shell metacharacters, so a set that admits them
/// beside [`SHELL_SAFE`] still counts as a guard against shell injection for
/// the structural `cfg-unguarded-sink` rule, as any scan did before.  Taint
/// does not clear SHELL_ESCAPE for such a set, because whether a leading
/// `-` reaches a program that takes dangerous options is for the argv rules
/// to decide.
const ARGV_OPTION_PREFIX: &str = "-+@";
/// SQL: only the identifier underscore.  A space, quote, `-` or `.` can
/// change the statement in a quoted or an unquoted position.
const SQL_SAFE: &str = "_";
/// HTML: no markup, quote, entity, `=`, `:` or `/`, so the value is inert in
/// a text node, a quoted or unquoted attribute and a URL attribute.
const HTML_SAFE: &str = "_-.,@+";

/// Upper bound on the characters a literal range may add before the set is
/// treated as unbounded.
const MAX_RANGE_CHARS: u32 = 512;

/// Upper bound on the distinct extra characters a set may admit before it is
/// treated as unbounded.  No safe set above holds more than seven, so a
/// larger set earns no cap either way; the bound keeps the set arithmetic
/// linear on long literal ranges.
const MAX_EXTRAS: usize = 16;

/// A `subject.chars().all(PRED)` test: the value it constrains, the caps
/// the admitted set makes safe (empty when the set is unreadable or lets a
/// dangerous character through for every cap), and whether the condition
/// text holds when the scan FAILS (`!x.chars().all(..)`,
/// `x.chars().all(..) == false`), so the passing edge is the false one.
/// `guard_caps` is what the structural guard credits: `caps` plus
/// SHELL_ESCAPE when only option prefixes keep it out.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CharsetCheck {
    pub subject: String,
    pub caps: Cap,
    pub guard_caps: Cap,
    pub negated: bool,
}

/// Recognise a whole condition of the form `subject.chars().all(PRED)` (also
/// `.bytes().all`, `.as_str().chars().all`, `.as_bytes().iter().all`),
/// optionally under `!`, parentheses and a comparison with a `bool`
/// literal.  A conjunction counts when exactly one conjunct is such a scan
/// (`!(name.len() < 64 && name.chars().all(..))`): wherever the conjunction
/// holds, the scan holds.  `subject` must be a plain identifier, so the
/// check is on the same value a later read of that name sees.  Returns
/// `None` for any other shape.
pub fn rust_chars_all_check(text: &str) -> Option<CharsetCheck> {
    if !text.contains(".all") {
        return None;
    }
    let (t, negated) = strip_bool_wrappers(text.trim())?;
    let conjuncts = split_top(t, "&&");
    let (subject, (caps, guard_caps)) = if conjuncts.len() > 1 {
        if split_top(t, "||").len() > 1 {
            return None;
        }
        let mut found = None;
        for part in conjuncts {
            let part = part.trim();
            let part = strip_wrapping_parens(part).map_or(part, str::trim);
            if let Some(scan) = single_scan(part) {
                if found.is_some() {
                    return None;
                }
                found = Some(scan);
            }
        }
        found?
    } else {
        single_scan(t)?
    };
    Some(CharsetCheck {
        subject,
        caps,
        guard_caps,
        negated,
    })
}

/// `subject.chars().all(PRED)` with nothing around it: the subject and the
/// taint and structural guard caps of `PRED`.
fn single_scan(t: &str) -> Option<(String, (Cap, Cap))> {
    let (receiver, pred) = split_trailing_call(t, "all")?;
    let receiver: String = receiver.chars().filter(|c| !c.is_whitespace()).collect();
    let subject = [
        ".as_str().chars()",
        ".chars()",
        ".as_bytes().iter()",
        ".bytes()",
    ]
    .iter()
    .find_map(|suffix| receiver.strip_suffix(suffix))?;
    if !is_ident(subject) {
        return None;
    }
    let caps = admitted_extras(pred.trim()).map_or((Cap::empty(), Cap::empty()), |extras| {
        (caps_for_extras(&extras), guard_caps_for_extras(&extras))
    });
    Some((subject.to_string(), caps))
}

/// Whether a branch condition is the boolean `var` itself, under `!`,
/// parentheses and `bool` literal comparisons: `Some(true)` when the
/// condition holds where `var` is false (`!ok`, `ok == false`).
pub fn bool_var_test_negated(text: &str, var: &str) -> Option<bool> {
    let (t, negated) = strip_bool_wrappers(text.trim())?;
    (t == var).then_some(negated)
}

/// Whether `text` holds a `.chars().all(` / `.bytes().all(` scan anywhere,
/// read or not.  A condition that does but is not a single readable check
/// (a compound left unsplit, a receiver that is not a plain name) proves
/// nothing about any one value.
pub fn mentions_char_scan(text: &str) -> bool {
    if !text.contains(".all") {
        return false;
    }
    let compact: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    compact.contains(".chars().all(") || compact.contains(".bytes().all(")
}

/// Caps made safe by a per-character predicate (a closure such as
/// `|c| c.is_alphanumeric() || c == '-'`, or a path such as
/// `char::is_alphanumeric`) used as an allow-list.
pub fn predicate_safe_caps(pred: &str) -> Cap {
    admitted_extras(pred.trim()).map_or(Cap::empty(), |extras| caps_for_extras(&extras))
}

fn caps_for_extras(extras: &[char]) -> Cap {
    let mut caps = Cap::empty();
    for (cap, safe) in [
        (Cap::FILE_IO, FILE_IO_SAFE),
        (Cap::SHELL_ESCAPE, SHELL_SAFE),
        (Cap::SQL_QUERY, SQL_SAFE),
        (Cap::HTML_ESCAPE, HTML_SAFE),
    ] {
        if extras.iter().all(|c| safe.contains(*c)) {
            caps |= cap;
        }
    }
    caps
}

/// [`caps_for_extras`] for the structural guard, which also credits
/// SHELL_ESCAPE when the only extras outside [`SHELL_SAFE`] are option
/// prefixes (see [`ARGV_OPTION_PREFIX`]).
fn guard_caps_for_extras(extras: &[char]) -> Cap {
    let mut caps = caps_for_extras(extras);
    if extras
        .iter()
        .all(|c| SHELL_SAFE.contains(*c) || ARGV_OPTION_PREFIX.contains(*c))
    {
        caps |= Cap::SHELL_ESCAPE;
    }
    caps
}

/// The characters other than letters and digits that `pred` admits, or
/// `None` when the admitted set cannot be bounded.
fn admitted_extras(pred: &str) -> Option<Vec<char>> {
    if let Some(method) = pred
        .strip_prefix("char::")
        .or_else(|| pred.strip_prefix("u8::"))
    {
        return class_extras(method.trim());
    }
    let rest = pred.strip_prefix("move").map_or(pred, str::trim_start);
    let rest = rest.strip_prefix('|')?;
    let end = rest.find('|')?;
    let param = rest[..end].split(':').next()?.trim();
    let param = param.strip_prefix('&').unwrap_or(param).trim();
    if !is_ident(param) {
        return None;
    }
    let mut body = rest[end + 1..].trim();
    if let Some(inner) = body.strip_prefix('{').and_then(|b| b.strip_suffix('}')) {
        body = inner.trim();
        // A block with statements is not read.
        if split_top(body, ";").len() > 1 || body.starts_with("let ") {
            return None;
        }
    }
    disjunction(body, param)
}

fn disjunction(text: &str, p: &str) -> Option<Vec<char>> {
    let mut out = Vec::new();
    for part in split_top(text, "||") {
        merge_extras(&mut out, conjunction(part.trim(), p)?)?;
    }
    Some(out)
}

/// Add `extras` to `out` without duplicates; `None` past [`MAX_EXTRAS`].
fn merge_extras(out: &mut Vec<char>, extras: Vec<char>) -> Option<()> {
    for c in extras {
        if !out.contains(&c) {
            if out.len() == MAX_EXTRAS {
                return None;
            }
            out.push(c);
        }
    }
    Some(())
}

/// A conjunction admits at most what its most restrictive readable conjunct
/// admits, so conjuncts that bound nothing (`c != '/'`, `!c.is_control()`)
/// can be ignored as long as one conjunct is bounded.  A lower and an upper
/// bound on the parameter (`c >= 'a' && c <= 'f'`) form a range.
fn conjunction(text: &str, p: &str) -> Option<Vec<char>> {
    let parts = split_top(text, "&&");
    let mut best: Option<Vec<char>> = None;
    let (mut lo, mut hi) = (None, None);
    for part in &parts {
        let part = part.trim();
        if let Some(extras) = atom(part, p) {
            best = Some(match best {
                None => extras,
                Some(prev) => prev.into_iter().filter(|c| extras.contains(c)).collect(),
            });
        } else if parts.len() > 1 {
            match bound(part, p) {
                Some((true, c)) => lo = Some(c),
                Some((false, c)) => hi = Some(c),
                None => {}
            }
        }
    }
    if best.is_none()
        && let (Some(a), Some(b)) = (lo, hi)
    {
        best = range_extras(a, b);
    }
    best
}

/// `p >= 'a'` / `'a' <= p` gives `(true, 'a')`, an upper bound `(false, _)`.
fn bound(text: &str, p: &str) -> Option<(bool, char)> {
    for (op, lower_when_param_left, strict) in [
        (">=", true, false),
        ("<=", false, false),
        (">", true, true),
        ("<", false, true),
    ] {
        let sides = split_top(text, op);
        if sides.len() != 2 {
            continue;
        }
        let (l, r) = (sides[0].trim(), sides[1].trim());
        let (is_lower, lit) = if is_param(l, p) {
            (lower_when_param_left, r)
        } else if is_param(r, p) {
            (!lower_when_param_left, l)
        } else {
            return None;
        };
        let c = parse_char_lit(lit)?;
        let c = if strict {
            let n = c as u32;
            char::from_u32(if is_lower {
                n.checked_add(1)?
            } else {
                n.checked_sub(1)?
            })?
        } else {
            c
        };
        return Some((is_lower, c));
    }
    None
}

fn atom(text: &str, p: &str) -> Option<Vec<char>> {
    if let Some(inner) = strip_wrapping_parens(text) {
        return disjunction(inner.trim(), p);
    }
    if text.starts_with('!') {
        return None;
    }
    if let Some(args) = text
        .strip_prefix("matches!(")
        .and_then(|a| a.strip_suffix(')'))
    {
        return matches_extras(args, p);
    }
    // `"abc".contains(c)`, `['a', 'b'].contains(&c)`, `('a'..='z').contains(&c)`
    if let Some((recv, arg)) = split_trailing_call(text, "contains") {
        if !is_param(arg.trim(), p) {
            return None;
        }
        let recv = recv.trim();
        if let Some(chars) = parse_str_lit(recv) {
            return non_alnum(chars);
        }
        if let Some(items) = recv.strip_prefix('[').and_then(|r| r.strip_suffix(']')) {
            let mut out = Vec::new();
            for item in split_top(items, ",") {
                let item = item.trim();
                if item.is_empty() {
                    continue;
                }
                out.push(parse_char_lit(item)?);
            }
            return non_alnum(out);
        }
        if let Some(range) = strip_wrapping_parens(recv) {
            return pattern_extras(range.trim());
        }
        return None;
    }
    // `char::is_alphanumeric(c)` / `u8::is_ascii_digit(&b)`
    for prefix in ["char::", "u8::"] {
        if let Some(call) = text.strip_prefix(prefix) {
            let (method, arg) = split_trailing_call(call, "")?;
            if !is_param(arg.trim(), p) {
                return None;
            }
            return class_extras(method.trim());
        }
    }
    // `c == 'x'`, `'x' == *c`
    let sides = split_top(text, "==");
    if sides.len() == 2 {
        let (l, r) = (sides[0].trim(), sides[1].trim());
        let lit = if is_param(l, p) {
            r
        } else if is_param(r, p) {
            l
        } else {
            return None;
        };
        return non_alnum(vec![parse_char_lit(lit)?]);
    }
    // `c.is_ascii_alphanumeric()`, `(*c).is_digit(10)`
    let dot = text.find('.')?;
    if !is_param(&text[..dot], p) {
        return None;
    }
    class_extras(&text[dot + 1..])
}

/// `matches!(c, 'a'..='z' | '_' | '-')`
fn matches_extras(args: &str, p: &str) -> Option<Vec<char>> {
    let parts = split_top(args, ",");
    let (scrutinee, pats) = match parts.as_slice() {
        [s, pats] => (s.trim(), pats.trim()),
        [s, pats, last] if last.trim().is_empty() => (s.trim(), pats.trim()),
        _ => return None,
    };
    if !is_param(scrutinee, p) || split_top(pats, " if ").len() > 1 {
        return None;
    }
    pattern_extras(pats)
}

/// Or-pattern of char literals and literal ranges.
fn pattern_extras(pats: &str) -> Option<Vec<char>> {
    let mut out = Vec::new();
    for pat in split_top(pats, "|") {
        let pat = pat.trim();
        if pat.is_empty() {
            continue;
        }
        let extras = if let Some((a, b)) = split_range(pat) {
            range_extras(a, b)?
        } else {
            non_alnum(vec![parse_char_lit(pat)?])?
        };
        merge_extras(&mut out, extras)?;
    }
    Some(out)
}

fn split_range(pat: &str) -> Option<(char, char)> {
    if let Some((a, b)) = pat.split_once("..=") {
        return Some((parse_char_lit(a.trim())?, parse_char_lit(b.trim())?));
    }
    let (a, b) = pat.split_once("..")?;
    let b = parse_char_lit(b.trim())?;
    Some((
        parse_char_lit(a.trim())?,
        char::from_u32((b as u32).checked_sub(1)?)?,
    ))
}

fn range_extras(a: char, b: char) -> Option<Vec<char>> {
    let (a, b) = (a as u32, b as u32);
    if b < a {
        return Some(Vec::new());
    }
    if b - a > MAX_RANGE_CHARS {
        return None;
    }
    non_alnum((a..=b).filter_map(char::from_u32).collect())
}

/// Character-class methods.  Letter and digit classes add nothing; the
/// whitespace classes add the ASCII whitespace characters; every other
/// class (`is_ascii`, `is_ascii_punctuation`, `is_ascii_graphic`, ...) is
/// unbounded for this purpose.
fn class_extras(call: &str) -> Option<Vec<char>> {
    let name = call.split('(').next().unwrap_or(call).trim();
    match name {
        "is_alphanumeric"
        | "is_alphabetic"
        | "is_numeric"
        | "is_lowercase"
        | "is_uppercase"
        | "is_ascii_alphanumeric"
        | "is_ascii_alphabetic"
        | "is_ascii_digit"
        | "is_ascii_hexdigit"
        | "is_ascii_lowercase"
        | "is_ascii_uppercase"
        | "is_digit" => Some(Vec::new()),
        "is_whitespace" | "is_ascii_whitespace" => {
            Some(vec![' ', '\t', '\n', '\r', '\u{b}', '\u{c}'])
        }
        _ => None,
    }
}

/// The distinct characters of `chars` that are not letters or digits, or
/// `None` past [`MAX_EXTRAS`].
fn non_alnum(chars: Vec<char>) -> Option<Vec<char>> {
    let mut out: Vec<char> = Vec::new();
    for c in chars {
        if !c.is_alphanumeric() && !out.contains(&c) {
            if out.len() == MAX_EXTRAS {
                return None;
            }
            out.push(c);
        }
    }
    Some(out)
}

/// `c`, `*c`, `&c`, `(*c)` for parameter `c`.
fn is_param(text: &str, p: &str) -> bool {
    let t = text.trim();
    let t = strip_wrapping_parens(t).map_or(t, str::trim);
    let t = t.trim_start_matches(['*', '&']).trim();
    t == p
}

fn is_ident(s: &str) -> bool {
    let mut chars = s.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// Peel `!`, parentheses and a comparison with a `bool` literal off a
/// condition, counting how often they invert it.  `None` when the condition
/// is a comparison with anything else.
fn strip_bool_wrappers(mut t: &str) -> Option<(&str, bool)> {
    let mut negated = false;
    // `!` and `==` bind tighter than `&&` and `||`, so a top-level chain
    // ends the peeling and goes back to the caller whole.
    let chained = |s: &str| split_top(s, "&&").len() > 1 || split_top(s, "||").len() > 1;
    loop {
        if let Some(rest) = t.strip_prefix('!') {
            let rest = rest.trim();
            if chained(rest) {
                return Some((t, negated));
            }
            negated = !negated;
            t = rest;
            continue;
        }
        if let Some(inner) = strip_wrapping_parens(t) {
            t = inner.trim();
            continue;
        }
        if chained(t) {
            return Some((t, negated));
        }
        let mut compared = false;
        for (op, flips_on_true) in [("==", false), ("!=", true)] {
            let sides = split_top(t, op);
            if sides.len() == 1 {
                continue;
            }
            let [l, r] = sides.as_slice() else {
                return None;
            };
            let (l, r) = (l.trim(), r.trim());
            let (expr, lit) = match (l, r) {
                (_, "true" | "false") => (l, r),
                ("true" | "false", _) => (r, l),
                _ => return None,
            };
            // `== true` and `!= false` keep the sense, the other two flip it.
            if (lit == "true") == flips_on_true {
                negated = !negated;
            }
            t = expr;
            compared = true;
            break;
        }
        if !compared {
            return Some((t, negated));
        }
    }
}

/// The inside of `( ... )` when the opening parenthesis closes at the end.
fn strip_wrapping_parens(t: &str) -> Option<&str> {
    if !t.starts_with('(') {
        return None;
    }
    (matching_close(t, 0)? == t.len() - 1).then(|| &t[1..t.len() - 1])
}

/// Split `text` ending in `<name>(args)` into the part before `.name` and
/// the argument text.  With an empty `name`, `text` must be `callee(args)`
/// and the callee is returned in place of the receiver.
fn split_trailing_call<'a>(text: &'a str, name: &str) -> Option<(&'a str, &'a str)> {
    if !text.ends_with(')') {
        return None;
    }
    let open = top_level_opens(text).into_iter().last()?;
    if matching_close(text, open)? != text.len() - 1 {
        return None;
    }
    let args = &text[open + 1..text.len() - 1];
    let before = text[..open].trim_end();
    if name.is_empty() {
        return Some((before, args));
    }
    let recv = before.strip_suffix(name)?.trim_end().strip_suffix('.')?;
    Some((recv, args))
}

/// Byte offsets of every depth-0 `(` in `text`, skipping literals.
fn top_level_opens(text: &str) -> Vec<usize> {
    let mut out = Vec::new();
    let mut depth = 0i32;
    scan(text, |i, b| {
        match b {
            b'(' | b'[' | b'{' => {
                if depth == 0 && b == b'(' {
                    out.push(i);
                }
                depth += 1;
            }
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        true
    });
    out
}

fn matching_close(text: &str, open: usize) -> Option<usize> {
    let mut depth = 0i32;
    let mut found = None;
    scan(text, |i, b| {
        if i < open {
            return true;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => {
                depth -= 1;
                if depth == 0 {
                    found = Some(i);
                    return false;
                }
            }
            _ => {}
        }
        true
    });
    found
}

/// Split on `sep` outside brackets and literals.
fn split_top<'a>(text: &'a str, sep: &str) -> Vec<&'a str> {
    let bytes = text.as_bytes();
    let sep_b = sep.as_bytes();
    let mut parts = Vec::new();
    let mut depth = 0i32;
    let mut start = 0;
    let mut skip_until = 0;
    scan(text, |i, b| {
        if i < skip_until {
            return true;
        }
        match b {
            b'(' | b'[' | b'{' => depth += 1,
            b')' | b']' | b'}' => depth -= 1,
            _ => {}
        }
        if depth == 0 && bytes[i..].starts_with(sep_b) {
            // `|` must not match half of `||`, and `<`, `>` must not match
            // half of `<=`, `>=`, `=>`, `->`.
            let single = sep_b.len() == 1;
            let next = bytes.get(i + sep_b.len()).copied();
            let prev = i.checked_sub(1).map(|j| bytes[j]);
            let glued = single
                && (next == Some(sep_b[0])
                    || prev == Some(sep_b[0])
                    || (matches!(sep_b[0], b'<' | b'>') && next == Some(b'='))
                    || (sep_b[0] == b'>' && matches!(prev, Some(b'=' | b'-'))));
            let glued = glued
                || (sep == "=="
                    && (prev == Some(b'!') || prev == Some(b'<') || prev == Some(b'>')))
                || (matches!(sep, ">=" | "<=") && next.is_some_and(|n| n == b'='));
            if !glued {
                parts.push(&text[start..i]);
                start = i + sep_b.len();
                skip_until = start;
            }
        }
        true
    });
    parts.push(&text[start..]);
    parts
}

/// Visit every byte of `text` that is outside a char, byte or string
/// literal.  The callback returns `false` to stop.
fn scan(text: &str, mut f: impl FnMut(usize, u8) -> bool) {
    let b = text.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'"' => {
                i += 1;
                while i < b.len() && b[i] != b'"' {
                    i += if b[i] == b'\\' { 2 } else { 1 };
                }
                i += 1;
                continue;
            }
            b'\'' => {
                if let Some(len) = char_lit_len(&text[i..]) {
                    i += len;
                    continue;
                }
            }
            _ => {}
        }
        if !f(i, b[i]) {
            return;
        }
        i += 1;
    }
}

/// Byte length of a char literal starting at `s[0] == '\''`.
fn char_lit_len(s: &str) -> Option<usize> {
    let rest = &s[1..];
    if let Some(esc) = rest.strip_prefix('\\') {
        // Skip the escaped character itself (it may be a quote).
        let first = esc.chars().next()?;
        let close = esc[first.len_utf8()..].find('\'')?;
        return Some(1 + 1 + first.len_utf8() + close + 1);
    }
    let c = rest.chars().next()?;
    rest[c.len_utf8()..]
        .starts_with('\'')
        .then(|| 1 + c.len_utf8() + 1)
}

pub(crate) fn parse_char_lit(text: &str) -> Option<char> {
    let t = text.trim();
    let t = t.strip_prefix('b').unwrap_or(t);
    let inner = t.strip_prefix('\'')?.strip_suffix('\'')?;
    let mut chars = inner.chars();
    let c = chars.next()?;
    if c != '\\' {
        return chars.next().is_none().then_some(c);
    }
    unescape(chars.as_str())
}

fn unescape(esc: &str) -> Option<char> {
    Some(match esc {
        "n" => '\n',
        "r" => '\r',
        "t" => '\t',
        "0" => '\0',
        "\\" => '\\',
        "'" => '\'',
        "\"" => '"',
        _ => {
            if let Some(hex) = esc.strip_prefix('x') {
                char::from_u32(u32::from_str_radix(hex, 16).ok()?)?
            } else {
                let hex = esc.strip_prefix("u{")?.strip_suffix('}')?;
                char::from_u32(u32::from_str_radix(hex, 16).ok()?)?
            }
        }
    })
}

/// Characters of a plain or raw string literal.
pub(crate) fn parse_str_lit(text: &str) -> Option<Vec<char>> {
    let t = text.trim();
    if let Some(raw) = t.strip_prefix('r') {
        let hashes = raw.len() - raw.trim_start_matches('#').len();
        let body = raw[hashes..].strip_prefix('"')?;
        let body = body.strip_suffix(&"#".repeat(hashes))?.strip_suffix('"')?;
        return Some(body.chars().collect());
    }
    let body = t.strip_prefix('"')?.strip_suffix('"')?;
    let mut out = Vec::new();
    let mut chars = body.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        let e = chars.next()?;
        let esc = match e {
            'x' => {
                let h: String = chars.by_ref().take(2).collect();
                format!("x{h}")
            }
            'u' => {
                let mut s = String::from("u");
                for c in chars.by_ref() {
                    s.push(c);
                    if c == '}' {
                        break;
                    }
                }
                s
            }
            other => other.to_string(),
        };
        out.push(unescape(&esc)?);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn caps(pred: &str) -> Cap {
        predicate_safe_caps(pred)
    }

    const ALL4: Cap = Cap::FILE_IO
        .union(Cap::SHELL_ESCAPE)
        .union(Cap::SQL_QUERY)
        .union(Cap::HTML_ESCAPE);

    #[test]
    fn letters_and_digits_are_safe_everywhere() {
        assert_eq!(caps("|c| c.is_alphanumeric()"), ALL4);
        assert_eq!(caps("|c| c.is_ascii_alphanumeric() || c == '_'"), ALL4);
        assert_eq!(caps("char::is_alphanumeric"), ALL4);
        assert_eq!(caps("|c: char| c.is_ascii_digit()"), ALL4);
        assert_eq!(caps("|&b| b.is_ascii_alphanumeric() || b == b'_'"), ALL4);
        assert_eq!(
            caps("|c| matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '_')"),
            ALL4
        );
        assert_eq!(
            caps("|c| (c >= 'a' && c <= 'z') || c.is_ascii_digit()"),
            ALL4
        );
        assert_eq!(caps("|c| { c.is_alphanumeric() }"), ALL4);
    }

    #[test]
    fn each_extra_character_reopens_its_sink_class() {
        // `-` is no file separator, SQL-safe identifier character or
        // markup, but a word that starts with it is an option, so it is no
        // safe shell word.  `+` and `@` are option and option-file
        // prefixes too.
        let dash = caps("|c| c.is_alphanumeric() || c == '-'");
        assert_eq!(dash, Cap::FILE_IO | Cap::HTML_ESCAPE);
        assert!(!caps("|c| c.is_alphanumeric() || c == '+'").contains(Cap::SHELL_ESCAPE));
        assert!(!caps("|c| c.is_alphanumeric() || c == '@'").contains(Cap::SHELL_ESCAPE));
        // `.` admits `..`.
        let dot = caps("|c| c.is_alphanumeric() || c == '.' || c == '_'");
        assert!(!dot.contains(Cap::FILE_IO));
        assert!(!dot.contains(Cap::SQL_QUERY));
        assert!(dot.contains(Cap::SHELL_ESCAPE | Cap::HTML_ESCAPE));
        // `/` is a separator.
        let slash = caps("|c| c.is_alphanumeric() || \"/_.\".contains(c)");
        assert_eq!(slash, Cap::SHELL_ESCAPE);
        // A space splits shell words and SQL tokens.
        let space = caps("|c| c.is_alphanumeric() || c == ' '");
        assert_eq!(space, Cap::FILE_IO);
        // Quotes and markup.
        let quote = caps("|c| c.is_alphanumeric() || c == '\\''");
        assert!(!quote.intersects(Cap::SQL_QUERY | Cap::SHELL_ESCAPE | Cap::HTML_ESCAPE));
        assert!(!caps("|c| c.is_alphanumeric() || c == '<'").contains(Cap::HTML_ESCAPE));
        assert!(!caps("|c| c.is_alphanumeric() || c == '&'").contains(Cap::HTML_ESCAPE));
        assert!(!caps("|c| c.is_alphanumeric() || c.is_whitespace()").contains(Cap::SQL_QUERY));
    }

    #[test]
    fn structural_guard_tolerates_option_prefixes() {
        let guard = |t: &str| {
            let chk = rust_chars_all_check(t).unwrap();
            (chk.caps, chk.guard_caps)
        };
        // No metacharacter: the structural guard covers the shell, taint
        // does not, because the value may start an option.
        let (caps, guard_caps) = guard("x.chars().all(|c| c.is_alphanumeric() || c == '-')");
        assert!(!caps.contains(Cap::SHELL_ESCAPE));
        assert_eq!(guard_caps, caps | Cap::SHELL_ESCAPE);
        let (_, guard_caps) =
            guard("x.chars().all(|c| c.is_alphanumeric() || \"-/.+\".contains(c))");
        assert_eq!(guard_caps, Cap::SHELL_ESCAPE);
        // A metacharacter voids both.
        let (caps, guard_caps) =
            guard("x.chars().all(|c| c.is_alphanumeric() || \"-;\".contains(c))");
        assert!(!(caps | guard_caps).contains(Cap::SHELL_ESCAPE));
        let (caps, guard_caps) = guard("x.chars().all(char::is_alphanumeric)");
        assert_eq!(caps, guard_caps);
    }

    #[test]
    fn unreadable_sets_earn_nothing() {
        assert_eq!(caps("|c| c.is_ascii()"), Cap::empty());
        assert_eq!(caps("|c| c.is_ascii_graphic()"), Cap::empty());
        assert_eq!(
            caps("|c| c.is_ascii_alphanumeric() || ALLOWED.contains(&c)"),
            Cap::empty()
        );
        assert_eq!(caps("|c| c != '/'"), Cap::empty());
        assert_eq!(caps("|c| !c.is_control()"), Cap::empty());
        assert_eq!(caps("|c| c.is_alphanumeric() || c == sep"), Cap::empty());
        assert_eq!(caps("|c| other.is_alphanumeric()"), Cap::empty());
        assert_eq!(caps("is_ok"), Cap::empty());
        assert_eq!(caps("|c| matches!(c, x if x > 'a')"), Cap::empty());
    }

    #[test]
    fn conjunction_takes_the_bounded_side() {
        assert_eq!(caps("|c| c.is_ascii() && c.is_alphanumeric()"), ALL4);
        assert_eq!(caps("|c| c != '/' && c.is_alphanumeric()"), ALL4);
        assert_eq!(caps("|c| c.is_ascii() && !c.is_control()"), Cap::empty());
    }

    #[test]
    fn literal_sets() {
        assert_eq!(caps("|c| \"abc_\".contains(c)"), ALL4);
        assert_eq!(
            caps("|c| ['_', '-'].contains(&c)"),
            Cap::FILE_IO | Cap::HTML_ESCAPE
        );
        assert_eq!(caps("|c| ('a'..='z').contains(&c)"), ALL4);
        assert_eq!(
            caps("|c| c.is_alphanumeric() || \"|;\".contains(c)"),
            Cap::empty()
        );
        assert_eq!(caps("|c| matches!(c, '|' | 'a')"), Cap::empty());
        assert_eq!(caps("|c| matches!(*c, '!'..='~')"), Cap::empty());
    }

    #[test]
    fn whole_condition_shapes() {
        let chk =
            rust_chars_all_check("!name.chars().all(|c| c.is_alphanumeric() || c == '_')").unwrap();
        assert_eq!(chk.subject, "name");
        assert_eq!(chk.caps, ALL4);
        let chk = rust_chars_all_check("(!id.bytes().all(|b| b.is_ascii_digit()))").unwrap();
        assert_eq!(chk.subject, "id");
        let multi = "name\n        .chars()\n        .all(char::is_alphanumeric)";
        assert_eq!(rust_chars_all_check(multi).unwrap().subject, "name");
        // The receiver must be the tested value itself.
        assert!(rust_chars_all_check("name.trim().chars().all(char::is_alphanumeric)").is_none());
        assert!(rust_chars_all_check("req.name.chars().all(char::is_alphanumeric)").is_none());
        assert!(rust_chars_all_check("items.iter().all(|x| x.ok)").is_none());
        assert!(
            rust_chars_all_check("a.chars().all(char::is_alphanumeric) || b.is_empty()").is_none()
        );
        assert!(mentions_char_scan(
            "a.chars().all(char::is_alphanumeric) || b.is_empty()"
        ));
        assert!(!mentions_char_scan("Promise.all(xs)"));
    }

    #[test]
    fn negations_are_counted() {
        let neg = |t: &str| rust_chars_all_check(t).map(|c| c.negated);
        let scan = "name.chars().all(char::is_alphanumeric)";
        assert_eq!(neg(scan), Some(false));
        assert_eq!(neg(&format!("!{scan}")), Some(true));
        assert_eq!(neg(&format!("!!{scan}")), Some(false));
        assert_eq!(neg(&format!("!(!{scan})")), Some(false));
        assert_eq!(neg(&format!("{scan} == false")), Some(true));
        assert_eq!(neg(&format!("{scan} != true")), Some(true));
        assert_eq!(neg(&format!("{scan} == true")), Some(false));
        assert_eq!(neg(&format!("false == {scan}")), Some(true));
        assert_eq!(neg(&format!("!{scan} == false")), Some(false));
        assert_eq!(neg(&format!("{scan} == other")), None);
        assert_eq!(bool_var_test_negated("!ok", "ok"), Some(true));
        assert_eq!(bool_var_test_negated("(ok)", "ok"), Some(false));
        assert_eq!(bool_var_test_negated("!!ok", "ok"), Some(false));
        assert_eq!(bool_var_test_negated("ok == false", "ok"), Some(true));
        assert_eq!(bool_var_test_negated("not(ok)", "ok"), None);
        assert_eq!(bool_var_test_negated("ok || force", "ok"), None);
    }

    #[test]
    fn one_scan_in_a_conjunction() {
        let chk = rust_chars_all_check(
            "!(name.len() <= 64 && name.chars().all(|c| c.is_ascii_alphanumeric()))",
        )
        .unwrap();
        assert_eq!(
            (chk.subject.as_str(), chk.caps, chk.negated),
            ("name", ALL4, true)
        );
        let chk = rust_chars_all_check("!name.is_empty() && (name.chars().all(char::is_numeric))")
            .unwrap();
        assert_eq!((chk.subject.as_str(), chk.negated), ("name", false));
        // A negated scan inside the conjunction, a second scan, or an `||`
        // anywhere at the top proves nothing about one value.
        for text in [
            "!(n.len() < 9 && !n.chars().all(char::is_alphanumeric))",
            "a.chars().all(char::is_alphanumeric) && b.chars().all(char::is_alphanumeric)",
            "ok && n.chars().all(char::is_alphanumeric) || force",
            "ok && n.chars().all(char::is_alphanumeric) == false",
        ] {
            assert!(rust_chars_all_check(text).is_none(), "{text}");
        }
    }

    #[test]
    fn large_sets_stay_bounded() {
        let ranges: Vec<String> = (0..200)
            .map(|i| {
                let lo = 0xE000 + i * 32;
                format!("'\\u{{{lo:x}}}'..='\\u{{{:x}}}'", lo + 31)
            })
            .collect();
        let pred = format!("|c| matches!(c, {})", ranges.join(" | "));
        assert_eq!(caps(&pred), Cap::empty());
        let many: String = (0x2190u32..0x21FF).filter_map(char::from_u32).collect();
        assert_eq!(caps(&format!("|c| {many:?}.contains(c)")), Cap::empty());
    }
}
