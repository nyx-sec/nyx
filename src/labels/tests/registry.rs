use super::super::matching::{CalleeView, match_suffix_cs, starts_with_cs, unpack_matcher};
use super::super::registry::{GATED_REGISTRY, registry, registry_for};
use super::*;
use crate::utils::analysis_options::EnvSourcePolicy;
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
    let rules = registry().get(lang).or_else(|| {
        let k = lang.to_ascii_lowercase();
        registry().get(k.as_str())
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
    if let Some(rules) = registry().get(lang).or_else(|| {
        let k = lang.to_ascii_lowercase();
        registry().get(k.as_str())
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
        let rules = match registry().get(lang) {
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

/// Each language's environment-read rules, per [`EnvSourcePolicy`].
fn env_source_rules(lang: &str) -> &'static EnvSourceRules {
    match lang {
        "c" => &super::super::c::ENV_SOURCES,
        "cpp" => &super::super::cpp::ENV_SOURCES,
        "go" => &super::super::go::ENV_SOURCES,
        "java" => &super::super::java::ENV_SOURCES,
        "javascript" => &super::super::javascript::ENV_SOURCES,
        "typescript" => &super::super::typescript::ENV_SOURCES,
        "php" => &super::super::php::ENV_SOURCES,
        "python" => &super::super::python::ENV_SOURCES,
        "ruby" => &super::super::ruby::ENV_SOURCES,
        "rust" => &super::super::rust::ENV_SOURCES,
        other => panic!("no environment rules for {other}"),
    }
}

const ENV_LANGS: [&str; 10] = [
    "c",
    "cpp",
    "go",
    "java",
    "javascript",
    "typescript",
    "php",
    "python",
    "ruby",
    "rust",
];

/// First built-in label for `text` in one policy's table, by the same
/// linear suffix walk as `ref_classify`.
fn first_label_under(policy: EnvSourcePolicy, lang: &str, text: &str) -> Option<DataLabel> {
    registry_for(policy)[lang].iter().find_map(|rule| {
        rule.matchers
            .iter()
            .any(|m| match_suffix_cs(text.as_bytes(), m.as_bytes(), rule.case_sensitive))
            .then_some(rule.label)
    })
}

/// Both policies are compiled into every build: the attacker set makes an
/// environment read a source for every cap, the operator set marks it
/// operator config, which `cfg::env_reads` then checks read by read.
#[test]
fn env_reads_take_the_label_of_the_policy() {
    use crate::utils::analysis_options::EnvSourcePolicy::{Attacker, Operator};
    let reads = [
        ("c", "getenv"),
        ("cpp", "std::getenv"),
        ("go", "os.Getenv"),
        ("go", "os.LookupEnv"),
        ("java", "System.getenv"),
        ("javascript", "process.env"),
        ("typescript", "process.env"),
        ("php", "_ENV"),
        ("python", "os.environ"),
        ("python", "os.getenv"),
        ("ruby", "ENV"),
        ("rust", "std::env::var"),
    ];
    for (lang, text) in reads {
        assert_eq!(
            first_label_under(Attacker, lang, text),
            Some(DataLabel::Source(Cap::all())),
            "{lang} {text} under the attacker policy"
        );
        assert_eq!(
            first_label_under(Operator, lang, text),
            Some(DataLabel::Source(Cap::OPERATOR_CONFIG)),
            "{lang} {text} under the operator policy"
        );
    }
    // Ruby's lowercase `env` is the Rack request hash under the operator
    // policy, and request data is a source under both.
    assert_eq!(
        first_label_under(Operator, "ruby", "env"),
        Some(DataLabel::Source(Cap::all()))
    );
    assert_eq!(
        first_label_under(Attacker, "ruby", "env"),
        Some(DataLabel::Source(Cap::all()))
    );
}

/// The registry puts a language's environment-read rules in front of its
/// other rules.  That keeps every classification what it would be with the
/// reads anywhere else in the table only while no other built-in matcher of
/// the language can match a text one of them matches: two suffix matchers
/// share a text exactly when one matches the other's text, and a prefix
/// matcher shares one when the environment matcher starts with it.
#[test]
fn env_read_matchers_share_no_text_with_other_rules() {
    use crate::utils::analysis_options::EnvSourcePolicy::{Attacker, Operator};
    for lang in ENV_LANGS {
        let env = env_source_rules(lang);
        for policy in [Attacker, Operator] {
            let own = env.for_policy(policy);
            let rest = &registry_for(policy)[lang][own.len()..];
            for env_rule in own {
                for e in env_rule.matchers {
                    let (e_text, _) = unpack_matcher(e.as_bytes());
                    for rule in rest {
                        for o in rule.matchers {
                            let ob = o.as_bytes();
                            let shared = if ob.last() == Some(&b'_') {
                                starts_with_cs(e_text, ob, rule.case_sensitive)
                            } else {
                                let (o_text, _) = unpack_matcher(ob);
                                match_suffix_cs(e_text, ob, rule.case_sensitive)
                                    || match_suffix_cs(o_text, e.as_bytes(), false)
                            };
                            assert!(
                                !shared,
                                "{lang}: environment matcher {e:?} shares text with {o:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
