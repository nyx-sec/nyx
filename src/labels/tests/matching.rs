use super::super::matching::{
    CalleeView, starts_with_ignore_ascii_case, strip_turbofish, unpack_matcher,
};
use super::*;

#[test]
fn normalize_chained_call_borrows_when_no_change() {
    // No parens, no `<` → no rewrite, borrow returned.
    let r = normalize_chained_call("plain");
    assert!(matches!(r, std::borrow::Cow::Borrowed(_)));
    assert_eq!(r.as_ref(), "plain");

    // `(` mid-token but not at end of any `.` chain → still owned
    // because the function's policy collapses any `(` followed by
    // EOL or `.`. Use a callee with a non-collapsing shape: bare
    // dotted text.
    let r = normalize_chained_call("a.b.c");
    assert!(matches!(r, std::borrow::Cow::Borrowed(_)));
    assert_eq!(r.as_ref(), "a.b.c");

    // Truncate at `<` (generics) is a borrow with shorter slice.
    let r = normalize_chained_call("Vec<T>");
    assert!(matches!(r, std::borrow::Cow::Borrowed(_)));
    assert_eq!(r.as_ref(), "Vec");
}

#[test]
fn normalize_chained_call_collapses_paren_dot_chain() {
    let r = normalize_chained_call("r.URL.Query().Get");
    assert_eq!(r.as_ref(), "r.URL.Query.Get");

    let r = normalize_chained_call("a.b().c().d");
    assert_eq!(r.as_ref(), "a.b.c.d");

    // Last paren-call before EOL is also collapsed (j >= bytes.len()).
    let r = normalize_chained_call("a.b()");
    assert_eq!(r.as_ref(), "a.b");
}

/// The quadratic scan `normalize_chained_call` used before it learned
/// to match parens in one pass.  Kept as the reference the linear
/// version must agree with byte for byte.
fn normalize_chained_call_reference(text: &str) -> String {
    fn group_end(bytes: &[u8], i: usize) -> usize {
        let mut depth = 1u32;
        let mut j = i + 1;
        while j < bytes.len() && depth > 0 {
            match bytes[j] {
                b'(' => depth += 1,
                b')' => depth -= 1,
                _ => {}
            }
            j += 1;
        }
        j
    }
    let bytes = text.as_bytes();
    let mut i = 0;
    let mut prefix_end = None;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let j = group_end(bytes, i);
                if j >= bytes.len() || bytes[j] == b'.' {
                    prefix_end = Some(i);
                    break;
                }
                i += 1;
            }
            b'<' => return text[..i].to_string(),
            _ => i += 1,
        }
    }
    let Some(prefix_end) = prefix_end else {
        return text.to_string();
    };
    let mut result = String::from(&text[..prefix_end]);
    let mut i = prefix_end;
    while i < bytes.len() {
        match bytes[i] {
            b'(' => {
                let j = group_end(bytes, i);
                if j >= bytes.len() || bytes[j] == b'.' {
                    i = j;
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

#[test]
fn normalize_chained_call_matches_reference_scan() {
    // Hand-picked shapes: nested groups, unmatched and stray parens,
    // `<` inside and after groups, callback bodies in the chain.
    let cases = [
        "",
        "a",
        "(",
        ")",
        "()",
        "(.",
        ").(",
        "f(x)",
        "f(x).g",
        "f(g(x)).h(y)",
        "f(g(x).h)(y)",
        "f(a(b(c)))z",
        "f(a(b(c)).d)z",
        "f((x)",
        "f(x))).g",
        "a.b(c<d>).e",
        "a<b>(c).d",
        "a(b<c).d",
        "a(b(c<d).e)f",
        "items.filter(function(x){ return g(x).h; }).map",
        "wrap(function(){ a(b(c)).d(); }).then",
        "Vec::<u8>::new().len",
        "s.parse::<u32>().unwrap",
        "x.y().🦀_id(z).w",
    ];
    for c in cases {
        assert_eq!(
            normalize_chained_call(c).as_ref(),
            normalize_chained_call_reference(c),
            "input {c:?}"
        );
    }
    // Every string up to length 6 over a small alphabet that exercises
    // all the bytes the scan reacts to.
    let alphabet = ['(', ')', '.', '<', 'a'];
    for len in 0..=6u32 {
        for code in 0..alphabet.len().pow(len) {
            let s: String = (0..len)
                .map(|d| alphabet[(code / alphabet.len().pow(d)) % alphabet.len()])
                .collect();
            assert_eq!(
                normalize_chained_call(&s).as_ref(),
                normalize_chained_call_reference(&s),
                "input {s:?}"
            );
        }
    }
}

#[test]
fn normalize_chained_call_preserves_utf8_after_collapse() {
    // Greek lowercase letters are 2-byte UTF-8 sequences.  The slow
    // path must not split them when copying tail bytes after a
    // collapsed `(...)` group.
    let r = normalize_chained_call("obj.func().αβγ");
    assert_eq!(r.as_ref(), "obj.func.αβγ");

    // CJK ideographs are 3-byte sequences.  Same invariant.
    let r = normalize_chained_call("a.b().名前");
    assert_eq!(r.as_ref(), "a.b.名前");

    // Emoji (4-byte sequence) inside an identifier.  Engines never
    // see this in practice but the byte loop must not corrupt it.
    let r = normalize_chained_call("x.y().🦀_id");
    assert_eq!(r.as_ref(), "x.y.🦀_id");
}

#[test]
fn bare_method_name_strips_chain() {
    // No-dot input → returned as-is.
    assert_eq!(bare_method_name("foo"), "foo");
    // 1-dot → trailing segment.
    assert_eq!(bare_method_name("obj.method"), "method");
    // Multi-dot → trailing segment.
    assert_eq!(bare_method_name("a.b.c.method"), "method");
    // Trailing dot → empty trailing segment.
    assert_eq!(bare_method_name("foo."), "");
    // Empty input.
    assert_eq!(bare_method_name(""), "");
    // SSA-decomposed chains pass through untouched.
    assert_eq!(bare_method_name("Lock"), "Lock");
}

#[test]
fn unpack_matcher_strips_exact_sigil() {
    let (m, exact) = unpack_matcher(b"=open");
    assert_eq!(m, b"open");
    assert!(exact);

    let (m, exact) = unpack_matcher(b"open");
    assert_eq!(m, b"open");
    assert!(!exact);
}

#[test]
fn starts_with_ignore_ascii_case_matches_canonical_shapes() {
    assert!(starts_with_ignore_ascii_case(
        "FILE://etc/passwd",
        "file://"
    ));
    assert!(starts_with_ignore_ascii_case(
        "file://etc/passwd",
        "FILE://"
    ));
    assert!(starts_with_ignore_ascii_case("http://", "http://"));
    assert!(starts_with_ignore_ascii_case("http://", ""));
    assert!(!starts_with_ignore_ascii_case("http", "https"));
    assert!(!starts_with_ignore_ascii_case("", "x"));
    // Multibyte UTF-8: the helper is intentionally ASCII-only; non-ASCII
    // bytes compare byte-for-byte (no Unicode case folding).
    assert!(starts_with_ignore_ascii_case("café", "café"));
    assert!(!starts_with_ignore_ascii_case("café", "CAFÉ"));
}

#[test]
fn normalize_chained_call_collapses_groups_across_a_line_break() {
    assert_eq!(
        normalize_chained_call("db.query_row(&sql, [], |r| r.get(0))\n        .unwrap()"),
        "db.query_row.unwrap"
    );
    assert_eq!(
        normalize_chained_call("a.b(x)\n    .c(y)\n    .d"),
        "a.b.c.d"
    );
    // A group not followed by a chain dot keeps its text.
    assert_eq!(normalize_chained_call("f(x) + g"), "f(x) + g");
}

#[test]
fn strip_turbofish_removes_generic_groups() {
    use std::borrow::Cow;
    let s = |t: &str| strip_turbofish(t).into_owned();
    assert_eq!(s("a::b::<T>(x)"), "a::b(x)");
    assert_eq!(s("Foo::<T>::new"), "Foo::new");
    assert_eq!(s("f::<Vec<u8>>"), "f");
    assert_eq!(s("f::<fn() -> u8>(x)"), "f(x)");
    assert_eq!(
        s("sqlx::query_as::<_, User>(&q).fetch_all"),
        "sqlx::query_as(&q).fetch_all"
    );
    assert_eq!(s("a::<X>::b::<Y>(z)"), "a::b(z)");
    // Unterminated group truncates, like the old `<` split.
    assert_eq!(s("a::b::<Vec<u8"), "a::b");
    assert!(matches!(strip_turbofish("a::b(x)"), Cow::Borrowed(_)));
    assert!(matches!(
        CalleeView::of("go", "a::<b>(x)").text,
        Cow::Borrowed(_)
    ));
    assert!(matches!(
        CalleeView::of("rust", "a::b(x::<T>())").text,
        Cow::Borrowed(_)
    ));
    let v = CalleeView::of("rust", "sqlx::query_as::<_, User>(&q)");
    assert_eq!(v.head(), "sqlx::query_as");
}

#[test]
fn rust_turbofish_calls_classify_like_the_plain_call() {
    let has_sink = |text: &str, cap: Cap| {
        classify_all("rust", text, None)
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(cap)))
    };
    assert!(has_sink(
        "sqlx::query_as::<_, User>(&q).fetch_all",
        Cap::SQL_QUERY
    ));
    assert!(has_sink("sqlx::query_scalar::<_, i64>", Cap::SQL_QUERY));
    assert!(has_sink("serde_yaml::from_str::<Value>", Cap::DESERIALIZE));
    assert!(has_sink("bincode::deserialize::<Cfg>", Cap::DESERIALIZE));
    assert!(has_sink("std::fs::read_to_string::<&str>", Cap::FILE_IO));
    // Generic calls that are not labelled stay unlabelled.
    assert!(classify_all("rust", "Vec::<u8>::new", None).is_empty());
    assert!(classify_all("rust", "x.collect::<Vec<_>>", None).is_empty());
    assert!(classify_all("rust", "s.parse::<u32>", None).is_empty());
    // A method turbofish keeps truncating at the `<`: `res.json::<T>()`
    // decodes a client response and is not a response-builder sink.
    assert_eq!(strip_turbofish("res.json::<T>(x)"), "res.json::<T>(x)");
    assert_eq!(strip_turbofish("a::b.c::<T>(x)"), "a::b.c::<T>(x)");
    // The gated lookup sees the plain callee too.
    let gates = classify_gated_sink(
        "rust",
        "std::fs::write::<&str>",
        |_| None,
        |_| None,
        |_| false,
    );
    assert!(!gates.is_empty());
}
