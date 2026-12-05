use super::super::matching::{CalleeView, match_suffix_cs, starts_with_cs, unpack_matcher};
use super::super::registry::{GATED_REGISTRY, REGISTRY};
use super::*;
use smallvec::SmallVec;

/// Reference (pre-index) linear built-in `classify`: walks every matcher of
/// every rule in registry order, exactly as the old inner loops did. Pins
/// the `LabelIndex` dispatch against the naive scan.
fn ref_classify(lang: &str, text: &str) -> Option<DataLabel> {
    let view = CalleeView::of(lang, text);
    let text = &*view.text;
    let head = view.head();
    let trimmed = head.trim().as_bytes();
    if is_excluded(lang, trimmed) {
        return None;
    }
    let full = normalize_chained_call(text);
    let fb = full.as_bytes();
    let rules = REGISTRY.get(lang).or_else(|| {
        let k = lang.to_ascii_lowercase();
        REGISTRY.get(k.as_str())
    })?;
    for rule in *rules {
        for raw in rule.matchers {
            let m = raw.as_bytes();
            if m.last() == Some(&b'_') {
                continue;
            }
            if match_suffix_cs(trimmed, m, rule.case_sensitive)
                || match_suffix_cs(fb, m, rule.case_sensitive)
            {
                return Some(rule.label);
            }
        }
    }
    for rule in *rules {
        for raw in rule.matchers {
            let m = raw.as_bytes();
            if m.last() == Some(&b'_')
                && (starts_with_cs(trimmed, m, rule.case_sensitive)
                    || starts_with_cs(fb, m, rule.case_sensitive))
            {
                return Some(rule.label);
            }
        }
    }
    None
}

/// Reference (pre-index) linear built-in `classify_all`.
fn ref_classify_all(lang: &str, text: &str) -> SmallVec<[DataLabel; 2]> {
    let view = CalleeView::of(lang, text);
    let text = &*view.text;
    let head = view.head();
    let trimmed = head.trim().as_bytes();
    let mut out: SmallVec<[DataLabel; 2]> = SmallVec::new();
    if is_excluded(lang, trimmed) {
        return out;
    }
    let full = normalize_chained_call(text);
    let fb = full.as_bytes();
    let push = |out: &mut SmallVec<[DataLabel; 2]>, l: DataLabel| {
        if !out.contains(&l) {
            out.push(l);
        }
    };
    if let Some(rules) = REGISTRY.get(lang).or_else(|| {
        let k = lang.to_ascii_lowercase();
        REGISTRY.get(k.as_str())
    }) {
        for rule in *rules {
            for raw in rule.matchers {
                let m = raw.as_bytes();
                if m.last() == Some(&b'_') {
                    continue;
                }
                if match_suffix_cs(trimmed, m, rule.case_sensitive)
                    || match_suffix_cs(fb, m, rule.case_sensitive)
                {
                    push(&mut out, rule.label);
                }
            }
        }
        for rule in *rules {
            for raw in rule.matchers {
                let m = raw.as_bytes();
                if m.last() == Some(&b'_')
                    && (starts_with_cs(trimmed, m, rule.case_sensitive)
                        || starts_with_cs(fb, m, rule.case_sensitive))
                {
                    push(&mut out, rule.label);
                }
            }
        }
    }
    out
}

/// The last-byte dispatch index must be byte-identical to the linear scan
/// for both `classify` (first match) and `classify_all` (ordered multi),
/// across every matcher of every language plus boundary/case/miss shapes.
#[test]
fn label_index_matches_linear_scan_over_full_registry() {
    let langs = [
        "rust",
        "rs",
        "javascript",
        "js",
        "typescript",
        "ts",
        "python",
        "py",
        "go",
        "java",
        "c",
        "cpp",
        "c++",
        "php",
        "ruby",
        "rb",
    ];
    // Extra freeform probes that stress misses, empty, boundaries, chains.
    let extra_texts = [
        "",
        "x",
        "a.b.c",
        "randomFunctionName",
        "foo.bar.Baz",
        "r.URL.Query().Get",
        "obj.method(arg)",
        "Some::Path::to::thing",
        "OPEN",
        "Execute",
        "sqlx::query_as::<_, User>(&q).fetch_all",
        "Foo::<T>::new",
    ];
    for lang in langs {
        let rules = match REGISTRY.get(lang) {
            Some(r) => *r,
            None => continue,
        };
        let mut texts: Vec<String> = extra_texts.iter().map(|s| s.to_string()).collect();
        for rule in rules {
            for raw in rule.matchers {
                let stripped = raw.strip_prefix('=').unwrap_or(raw);
                // Exercise each matcher as a hit and in boundary/case forms.
                texts.push(stripped.to_string());
                texts.push(format!("obj.{stripped}"));
                texts.push(format!("Mod::{stripped}"));
                texts.push(format!("x{stripped}")); // no boundary — exact-only/`.`
                texts.push(stripped.to_ascii_uppercase());
                texts.push(format!("{stripped}(a, b)"));
            }
        }
        for text in &texts {
            assert_eq!(
                classify(lang, text, None),
                ref_classify(lang, text),
                "classify mismatch lang={lang} text={text:?}"
            );
            assert_eq!(
                classify_all(lang, text, None).into_vec(),
                ref_classify_all(lang, text).into_vec(),
                "classify_all mismatch lang={lang} text={text:?}"
            );
        }
    }
}

/// Pin the current set of caps whose `rule_id` is reachable via the
/// diag-id routing in `ast.rs::diag_for_finding`.  When migrating a
/// legacy cap (e.g. SQL_QUERY → `taint-sql-injection`), update both
/// `ast.rs` (add the cap to the cap-specific routing list) and the
/// `emission_active: true` flag in `CAP_RULE_REGISTRY`, then update
/// this assertion.  The split exists because legacy taint findings
/// historically all surfaced under the generic `taint-unsanitised-flow`
/// rule id; the seven cap-specific routes (LDAP / XPath / header /
/// open redirect / SSTI / XXE / prototype pollution) plus
/// `unauthorized_id` and `data_exfil` are the only ones wired through.
#[test]
fn cap_rule_registry_emission_active_set_is_pinned() {
    let active: Vec<Cap> = CAP_RULE_REGISTRY
        .iter()
        .filter(|m| m.emission_active)
        .map(|m| m.cap)
        .collect();
    let expected = [
        Cap::UNAUTHORIZED_ID,
        Cap::DATA_EXFIL,
        Cap::LDAP_INJECTION,
        Cap::XPATH_INJECTION,
        Cap::HEADER_INJECTION,
        Cap::OPEN_REDIRECT,
        Cap::SSTI,
        Cap::XXE,
        Cap::PROTOTYPE_POLLUTION,
        Cap::NOSQL_QUERY,
    ];
    for c in expected {
        assert!(
            active.contains(&c),
            "cap {:?} expected to be emission_active in CAP_RULE_REGISTRY",
            c
        );
    }
    let inactive: Vec<Cap> = CAP_RULE_REGISTRY
        .iter()
        .filter(|m| !m.emission_active)
        .map(|m| m.cap)
        .collect();
    let expected_inactive = [
        Cap::FILE_IO,
        Cap::FMT_STRING,
        Cap::SQL_QUERY,
        Cap::DESERIALIZE,
        Cap::SSRF,
        Cap::CODE_EXEC,
        Cap::CRYPTO,
    ];
    for c in expected_inactive {
        assert!(
            inactive.contains(&c),
            "cap {:?} expected to be emission_inactive in CAP_RULE_REGISTRY (legacy \
             finding still emits as taint-unsanitised-flow)",
            c
        );
    }
}

#[test]
fn receiver_validator_python_relative_to() {
    // Bare method name fires.
    assert_eq!(
        lookup_receiver_validator("python", "relative_to"),
        Some(Cap::FILE_IO)
    );
    // Dotted-method-call form (chained receiver).
    assert_eq!(
        lookup_receiver_validator("python", "filepath.relative_to"),
        Some(Cap::FILE_IO)
    );
    // Other languages without a registry entry return None.
    assert_eq!(lookup_receiver_validator("rust", "relative_to"), None);
    assert_eq!(lookup_receiver_validator("javascript", "relative_to"), None);
    // Unrelated callees return None.
    assert_eq!(lookup_receiver_validator("python", "resolve"), None);
    assert_eq!(lookup_receiver_validator("python", "joinpath"), None);
}

#[test]
fn parse_cap_works() {
    assert_eq!(parse_cap("html_escape"), Some(Cap::HTML_ESCAPE));
    assert_eq!(parse_cap("shell_escape"), Some(Cap::SHELL_ESCAPE));
    assert_eq!(parse_cap("url_encode"), Some(Cap::URL_ENCODE));
    assert_eq!(parse_cap("json_parse"), Some(Cap::JSON_PARSE));
    assert_eq!(parse_cap("env_var"), Some(Cap::ENV_VAR));
    assert_eq!(parse_cap("file_io"), Some(Cap::FILE_IO));
    assert_eq!(parse_cap("all"), Some(Cap::all()));
    assert_eq!(parse_cap("ALL"), Some(Cap::all()));
    assert_eq!(parse_cap("sql_query"), Some(Cap::SQL_QUERY));
    assert_eq!(parse_cap("deserialize"), Some(Cap::DESERIALIZE));
    assert_eq!(parse_cap("ssrf"), Some(Cap::SSRF));
    assert_eq!(parse_cap("code_exec"), Some(Cap::CODE_EXEC));
    assert_eq!(parse_cap("crypto"), Some(Cap::CRYPTO));
    assert_eq!(parse_cap("invalid"), None);
}

/// The gate index visits every gate a linear scan would match, for every
/// language: each matcher, its qualified and upper-cased spellings, and a
/// chained form that only the normalised text matches.
#[test]
fn gate_index_finds_every_matching_gate() {
    for (lang, set) in GATED_REGISTRY.iter() {
        let mut texts: Vec<String> = Vec::new();
        for gate in set.gates {
            let (m, _) = unpack_matcher(gate.callee_matcher.as_bytes());
            let m = std::str::from_utf8(m).unwrap();
            texts.push(m.to_string());
            texts.push(format!("x.{m}"));
            texts.push(m.to_ascii_uppercase());
            texts.push(format!("a().{m}()"));
        }
        texts.push("some_random_function".into());
        for text in &texts {
            let norm = normalize_chained_call(text);
            let linear: Vec<usize> = set
                .gates
                .iter()
                .enumerate()
                .filter(|(_, g)| {
                    let m = g.callee_matcher.as_bytes();
                    match_suffix_cs(text.as_bytes(), m, g.case_sensitive)
                        || match_suffix_cs(norm.as_bytes(), m, g.case_sensitive)
                })
                .map(|(i, _)| i)
                .collect();
            let indexed: Vec<usize> = set
                .candidates(
                    text.as_bytes().last().copied(),
                    norm.as_bytes().last().copied(),
                )
                .into_iter()
                .map(usize::from)
                .filter(|&i| {
                    let g = &set.gates[i];
                    let m = g.callee_matcher.as_bytes();
                    match_suffix_cs(text.as_bytes(), m, g.case_sensitive)
                        || match_suffix_cs(norm.as_bytes(), m, g.case_sensitive)
                })
                .collect();
            assert_eq!(linear, indexed, "{lang} {text}");
        }
    }
}
