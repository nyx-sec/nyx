use crate::cfg::python_bindings::{PythonBindings, unparen};
use crate::evidence::Confidence;
use crate::patterns::crypto_purpose::ValueSource;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

/// Python AST patterns.
///
/// Taint rules cover `eval`/`exec`, `os.system`/`os.popen`/`subprocess.*`,
/// and `cursor.execute`. AST patterns here add coverage for **deserialization**,
/// **subprocess shell=True** (Tier B, taint doesn't check keyword args), and
/// **code execution** sinks that taint cannot structurally verify.
pub const PATTERNS: &[Pattern] = &[
    super::python_cookie::PATTERN,
    // ── Tier A: Code execution ─────────────────────────────────────────
    Pattern {
        id: "py.code_exec.eval",
        description: "eval() runs dynamic code",
        query: r#"(call function: (identifier) @id (#eq? @id "eval")) @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::CodeExec,
        confidence: Confidence::High,
    },
    Pattern {
        id: "py.code_exec.exec",
        description: "exec() runs dynamic code",
        query: r#"(call function: (identifier) @id (#eq? @id "exec")) @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::CodeExec,
        confidence: Confidence::High,
    },
    Pattern {
        id: "py.code_exec.compile",
        description: "compile() with exec/eval mode compiles code from a string",
        query: r#"(call function: (identifier) @id (#eq? @id "compile")) @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::CodeExec,
        confidence: Confidence::High,
    },
    // ── Tier A: Command execution ──────────────────────────────────────
    Pattern {
        id: "py.cmdi.os_system",
        description: "os.system() runs a shell command",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "os")
                       attribute: (identifier) @fn (#eq? @fn "system")))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::CommandExec,
        confidence: Confidence::High,
    },
    Pattern {
        id: "py.cmdi.os_popen",
        description: "os.popen() runs a shell command",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "os")
                       attribute: (identifier) @fn (#eq? @fn "popen")))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::CommandExec,
        confidence: Confidence::High,
    },
    // ── Tier B: subprocess with shell=True ─────────────────────────────
    Pattern {
        id: "py.cmdi.subprocess_shell",
        description: "subprocess call with shell=True",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "subprocess"))
                     arguments: (argument_list
                       (keyword_argument
                         name: (identifier) @k (#eq? @k "shell")
                         value: (true))))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::B,
        category: PatternCategory::CommandExec,
        confidence: Confidence::Medium,
    },
    // ── Tier A: Deserialization ────────────────────────────────────────
    Pattern {
        id: "py.deser.pickle_loads",
        description: "pickle.loads/load deserializes arbitrary objects",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "pickle")
                       attribute: (identifier) @fn (#match? @fn "^loads?$")))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::Deserialization,
        confidence: Confidence::High,
    },
    Pattern {
        id: "py.deser.yaml_load",
        description: "yaml.load() without SafeLoader instantiates arbitrary objects",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "yaml")
                       attribute: (identifier) @fn (#eq? @fn "load")))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::Deserialization,
        confidence: Confidence::High,
    },
    Pattern {
        id: "py.deser.shelve_open",
        description: "shelve.open() performs pickle-backed deserialization",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "shelve")
                       attribute: (identifier) @fn (#eq? @fn "open")))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::Deserialization,
        confidence: Confidence::High,
    },
    // ── Tier B: SQL injection (format/concat heuristic) ────────────────
    // Catches both `cursor.execute(query + user)` (binary_operator concat)
    // and `cursor.execute(f"... {user} ...")` (f-string with interpolation).
    // f-strings appear as a `string` node with `interpolation` children in
    // tree-sitter-python; the alternation lets the same pattern cover both
    // the historical % / + concat shapes and the modern f-string SQLi shape
    // that surfaces in CVE-2025-24793 (snowflake-connector-python),
    // CVE-2025-69662 (geopandas), and dozens of similar cursor.execute
    // call sites across the corpus.
    Pattern {
        id: "py.sqli.execute_format",
        description: "cursor.execute with string concatenation or f-string risks SQL injection",
        query: r#"(call
                     function: (attribute
                       attribute: (identifier) @fn (#eq? @fn "execute"))
                     arguments: (argument_list
                       [(binary_operator)
                        (string (interpolation))] @arg))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::B,
        category: PatternCategory::SqlInjection,
        confidence: Confidence::Medium,
    },
    // SQLAlchemy `text(<concat-or-fstring>)`, same Tier B heuristic
    // applied to the SQLAlchemy raw-SQL constructor.  Catches the
    // CVE-2025-69662 (geopandas) shape:
    //   connection.execute(text(f"SELECT … '{geom_name}' …"))
    // where the f-string interpolation is the injection point and the
    // surrounding `connection.execute` would otherwise hide the unsafe
    // construction from the simple execute_format pattern.
    Pattern {
        id: "py.sqli.text_format",
        description: "sqlalchemy text() with f-string or string concat risks SQL injection",
        query: r#"(call
                     function: [(identifier) @fn (attribute attribute: (identifier) @fn)]
                     (#eq? @fn "text")
                     arguments: (argument_list
                       [(binary_operator)
                        (string (interpolation))] @arg))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::B,
        category: PatternCategory::SqlInjection,
        confidence: Confidence::Medium,
    },
    // ── Tier A: Weak crypto ────────────────────────────────────────────
    Pattern {
        id: "py.crypto.md5",
        description: "hashlib.md5() uses a weak hash algorithm",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "hashlib")
                       attribute: (identifier) @fn (#eq? @fn "md5")))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    Pattern {
        id: "py.crypto.sha1",
        description: "hashlib.sha1() uses a weak hash algorithm",
        query: r#"(call
                     function: (attribute
                       object: (identifier) @pkg (#eq? @pkg "hashlib")
                       attribute: (identifier) @fn (#eq? @fn "sha1")))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    // Bare-call forms after `from hashlib import md5, sha1` (the qualified
    // `hashlib.md5(...)` form above is an `attribute` call and never matches
    // these `identifier`-function queries, so there is no double-count). Closes
    // the dvpwa weak-hash recall gap. Held at Low confidence: a project-local
    // function literally named `md5`/`sha1` is a rare incidental FP, so this
    // sits below the default high-confidence surface.
    Pattern {
        id: "py.crypto.md5_bare",
        description: "md5() (from hashlib) uses a weak hash algorithm",
        query: r#"(call
                     function: (identifier) @fn (#eq? @fn "md5"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Low,
    },
    Pattern {
        id: "py.crypto.sha1_bare",
        description: "sha1() (from hashlib) uses a weak hash algorithm",
        query: r#"(call
                     function: (identifier) @fn (#eq? @fn "sha1"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Low,
    },
    Pattern {
        id: "py.crypto.weak_digest",
        description: "hashlib.new() selects a weak digest algorithm",
        query: r#"(call
                     function: [(identifier) (attribute)]
                     arguments: (argument_list
                       . [(string) (concatenated_string) (parenthesized_expression)
                          (keyword_argument) (comment)])) @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    Pattern {
        id: "py.crypto.insecure_random",
        description: "Python's random module generates a predictable value for a security use",
        // A directly imported function can have any local name. Restrict
        // attribute calls to the method names classified by weak_random_source.
        query: r#"(call function: (identifier) @fn) @vuln
                   (call function: (attribute attribute: (identifier) @fn)
                     (#any-of? @fn "random" "getrandbits" "randbytes" "randint" "randrange"
                       "choice" "choices" "sample" "shuffle" "uniform" "triangular"
                       "betavariate" "binomialvariate" "expovariate" "gammavariate" "gauss"
                       "lognormvariate" "normalvariate" "paretovariate" "vonmisesvariate"
                       "weibullvariate")) @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    // ── Tier A: Template injection ─────────────────────────────────────
    Pattern {
        id: "py.xss.jinja_from_string",
        description: "jinja2.Template from string risks template injection",
        query: r#"(call
                     function: (attribute
                       attribute: (identifier) @fn (#eq? @fn "from_string")))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::Xss,
        confidence: Confidence::High,
    },
    // Flask `make_response(<f-string-or-concat>)` reflection — Tier B
    // heuristic mirroring `py.sqli.execute_format` / `py.sqli.text_format`.
    // Catches CVE-2023-6568 (mlflow auth `create_user` reflected the
    // attacker-controlled `Content-Type` header into the response body
    // via `make_response(f"Invalid content type: '{content_type}'", 400)`)
    // and the equivalent `+`-concat shape.  Recognises both bare
    // `make_response(...)` and `flask.make_response(...)`.
    Pattern {
        id: "py.xss.make_response_format",
        description: "flask make_response with f-string or concat risks reflected XSS",
        query: r#"(call
                     function: [(identifier) @fn (attribute attribute: (identifier) @fn)]
                     (#eq? @fn "make_response")
                     arguments: (argument_list
                       [(binary_operator)
                        (string (interpolation))] @arg))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::B,
        category: PatternCategory::Xss,
        confidence: Confidence::Medium,
    },
];

pub(crate) fn matches_weak_digest_factory(
    call: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    if !bindings.imports_module("hashlib") {
        return false;
    }
    let Some(callee) = call.child_by_field_name("function") else {
        return false;
    };
    if callee.kind() == "attribute"
        && !callee
            .child_by_field_name("attribute")
            .is_some_and(|name| python_text_is(name, b"new", code))
    {
        return false;
    }
    if bindings.qualify_imported(callee, code).as_deref() != Some("hashlib.new") {
        return false;
    }

    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut algorithm = None;
    let mut first_positional = true;
    for arg in args.named_children(&mut cursor) {
        match arg.kind() {
            "comment" => {}
            "keyword_argument" => {
                let (Some(name), Some(value)) = (
                    arg.child_by_field_name("name"),
                    arg.child_by_field_name("value"),
                ) else {
                    continue;
                };
                if python_text_is(name, b"usedforsecurity", code)
                    && unparen(value).kind() == "false"
                {
                    return false;
                }
                if python_text_is(name, b"name", code) {
                    algorithm = Some(value);
                }
            }
            "list_splat" | "dictionary_splat" => first_positional = false,
            _ if first_positional => {
                algorithm = Some(arg);
                first_positional = false;
            }
            _ => {}
        }
    }
    let Some(algorithm) = algorithm else {
        return false;
    };
    let mut name = String::new();
    append_digest_literal(unparen(algorithm), code, &mut name)
        && ["md5", "sha1"]
            .iter()
            .any(|weak| name.eq_ignore_ascii_case(weak))
}

fn append_digest_literal(node: Node, code: &[u8], out: &mut String) -> bool {
    let mut cursor = node.walk();
    if node.kind() == "concatenated_string" {
        return node
            .named_children(&mut cursor)
            .all(|part| part.kind() == "comment" || append_digest_literal(part, code, out));
    }
    if node.kind() != "string" || node.has_error() {
        return false;
    }
    for part in node.named_children(&mut cursor) {
        let Ok(text) = part.utf8_text(code) else {
            return false;
        };
        match part.kind() {
            "string_start" if text.starts_with(['\'', '"', 'r', 'R', 'u', 'U']) => {}
            "string_end" => {}
            "string_content"
                // The longest supported digest name is four ASCII characters.
                if out.len() + text.len() <= 4
                    && text.bytes().all(|b| b.is_ascii_alphanumeric()) =>
            {
                out.push_str(text);
            }
            _ => return false,
        }
    }
    true
}

pub(crate) fn weak_random_source<'tree>(
    call: Node<'tree>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<ValueSource<'tree>> {
    if !bindings.imports_module("random") {
        return None;
    }
    let callee = call.child_by_field_name("function")?;
    let qualified = bindings.qualify_imported(callee, code);
    let method = if let Some(qualified) = &qualified {
        qualified.strip_prefix("random.")?
    } else {
        // Methods on a stdlib Random instance can be written inline or
        // called through a name bound to the constructor result.
        let receiver = unparen(callee.child_by_field_name("object")?);
        let value = if receiver.kind() == "identifier" {
            unparen(bindings.assigned_value(receiver, code)?)
        } else {
            receiver
        };
        if value.kind() != "call"
            || bindings
                .qualify_imported(value.child_by_field_name("function")?, code)
                .as_deref()
                != Some("random.Random")
        {
            return None;
        }
        callee
            .child_by_field_name("attribute")?
            .utf8_text(code)
            .ok()?
    };

    match method {
        "sample" | "choices" => Some(ValueSource::Collection(call)),
        "shuffle" => {
            let args = call.child_by_field_name("arguments")?;
            let mut cursor = args.walk();
            let list = args
                .named_children(&mut cursor)
                .find(|arg| arg.kind() != "comment")?;
            let list = if list.kind() == "keyword_argument" {
                list.child_by_field_name("value")?
            } else {
                list
            };
            Some(ValueSource::MutatedCollection(unparen(list)))
        }
        "random" | "getrandbits" | "randbytes" | "randint" | "randrange" | "choice" | "uniform"
        | "triangular" | "betavariate" | "binomialvariate" | "expovariate" | "gammavariate"
        | "gauss" | "lognormvariate" | "normalvariate" | "paretovariate" | "vonmisesvariate"
        | "weibullvariate" => Some(ValueSource::Expression(call)),
        _ => None,
    }
}

fn python_text_is(node: Node, expected: &[u8], code: &[u8]) -> bool {
    code.get(node.byte_range()) == Some(expected)
}
