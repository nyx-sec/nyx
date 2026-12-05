use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};

pub(crate) const COOKIE_SECURE_RULE_ID: &str = "java.config.insecure_cookie_secure";

/// Java AST patterns.
///
/// Taint rules cover `Runtime.exec` (command injection) and
/// `executeQuery`/`executeUpdate`/`prepareStatement` (SQL sinks).
/// AST patterns here focus on **deserialization**, **reflection**,
/// **SQL with concatenation** (Tier B heuristic), **weak crypto**, and cookie settings.
pub const PATTERNS: &[Pattern] = &[
    Pattern {
        id: COOKIE_SECURE_RULE_ID,
        description: "Cookie has Secure explicitly disabled when passed to servlet addCookie",
        query: r#"(method_invocation
                     name: (identifier) @id (#eq? @id "addCookie"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::InsecureConfig,
        confidence: Confidence::High,
    },
    // ── Tier A: Deserialization ────────────────────────────────────────
    Pattern {
        id: "java.deser.readobject",
        description: "ObjectInputStream.readObject() performs unsafe deserialization",
        // Match any .readObject() call, the method name is specific enough.
        query: r#"(method_invocation
                     name: (identifier) @id (#eq? @id "readObject"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::Deserialization,
        confidence: Confidence::High,
    },
    // ── Tier A: SnakeYAML deserialization (CVE-2022-1471) ──────────────
    // `new Yaml()` constructed without a `SafeConstructor` argument
    // accepts arbitrary YAML tags (`!!javax.script.ScriptEngineManager`,
    // `!!java.net.URLClassLoader`, …) and instantiates any class via
    // reflection. SnakeYAML 2.0 swapped the default to SafeConstructor
    // but pre-2.0 deployments stay vulnerable until call sites are
    // patched. We match the empty-arg form `new Yaml()` only, so the
    // explicit-SafeConstructor remediation form
    // `new Yaml(new SafeConstructor(new LoaderOptions()))` is silent.
    Pattern {
        id: "java.deser.snakeyaml_unsafe_constructor",
        description: "new Yaml() without SafeConstructor accepts arbitrary class tags (CVE-2022-1471)",
        query: r#"(object_creation_expression
                     type: (type_identifier) @t (#eq? @t "Yaml")
                     arguments: (argument_list) @args (#eq? @args "()"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::Deserialization,
        confidence: Confidence::High,
    },
    // ── Tier A: Apache Commons Text Text4Shell (CVE-2022-42889) ────────
    // `StringSubstitutor.createInterpolator()` enables `script:`,
    // `dns:`, and `url:` lookups by default, `${script:js:…}`
    // evaluates JavaScript via the JSR-223 ScriptEngineManager. The
    // factory call is itself the structural bug; the recommended app-
    // side mitigation builds a `StringSubstitutor` directly with a
    // restricted lookup map.
    Pattern {
        id: "java.code_exec.text4shell_interpolator",
        description: "StringSubstitutor.createInterpolator() enables script:/dns:/url: evaluation (CVE-2022-42889)",
        query: r#"(method_invocation
                     object: (identifier) @c (#eq? @c "StringSubstitutor")
                     name: (identifier) @id (#eq? @id "createInterpolator"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::CodeExec,
        confidence: Confidence::High,
    },
    // ── Tier A: Command execution ──────────────────────────────────────
    Pattern {
        id: "java.cmdi.runtime_exec",
        description: "Runtime.getRuntime().exec() runs a shell command",
        query: r#"(method_invocation
                     object: (method_invocation
                       name: (identifier) @n (#eq? @n "getRuntime"))
                     name: (identifier) @id (#eq? @id "exec"))
                   @vuln"#,
        severity: Severity::High,
        tier: PatternTier::A,
        category: PatternCategory::CommandExec,
        confidence: Confidence::High,
    },
    // ── Tier A: Reflection ─────────────────────────────────────────────
    Pattern {
        id: "java.reflection.class_forname",
        description: "Class.forName() performs dynamic class loading",
        query: r#"(method_invocation
                     object: (identifier) @c (#eq? @c "Class")
                     name: (identifier) @id (#eq? @id "forName"))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::Reflection,
        confidence: Confidence::High,
    },
    // `Method.invoke(Object obj, Object... args)` is an instance method of a
    // final JDK class, so a hit needs a receiver expression (never an
    // unqualified, `this.` or `super.` call to the enclosing class's own
    // `invoke` helper, and never a `new X(..)` receiver since `Method` has no
    // public constructor) and at least one argument.  The receiver's declared
    // type and a lambda first argument are judged in `ast_query_diag`, which
    // a query cannot express.
    Pattern {
        id: "java.reflection.method_invoke",
        description: "Method.invoke() is a reflective method invocation",
        query: r#"(method_invocation
                     object: [
                       (identifier)
                       (field_access)
                       (method_invocation)
                       (array_access)
                       (parenthesized_expression)
                       (cast_expression)
                     ]
                     name: (identifier) @id (#eq? @id "invoke")
                     arguments: (argument_list (_)))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::Reflection,
        confidence: Confidence::High,
    },
    // ── Tier B: SQL injection (concatenation heuristic) ────────────────
    Pattern {
        id: "java.sqli.execute_concat",
        description: "SQL execute with concatenated string argument",
        // The receiver is judged in `ast_query_diag`: an instance receiver is
        // JDBC, while a bare or class-name receiver must concatenate visible
        // SQL text (a user helper may wrap a Statement, or be a CLI wrapper).
        query: r#"(method_invocation
                     name: (identifier) @id (#match? @id "^execute(Query|Update)?$")
                     arguments: (argument_list
                       (binary_expression) @concat))
                   @vuln"#,
        severity: Severity::Medium,
        tier: PatternTier::B,
        category: PatternCategory::SqlInjection,
        confidence: Confidence::Medium,
    },
    // ── Tier A: Weak crypto ────────────────────────────────────────────
    //
    // The `type:`/`object:` node is matched with the `(_)` wildcard and a
    // text `#match?` rather than a bare `(type_identifier) (#eq? …)` so the
    // fully-qualified call shapes that dominate real code (and the entire
    // OWASP Benchmark) are caught: `new java.util.Random()` parses the type
    // as a `scoped_type_identifier`, not a `type_identifier`, which the old
    // `#eq? @t "Random"` query silently never matched (0 crypto findings on
    // the whole corpus).  The fix keeps the reliable `#eq?` but captures the
    // LAST type-name segment from either a bare `(type_identifier)` or the
    // direct `(type_identifier)` child of a `(scoped_type_identifier)`, so
    // both `new Random()` and `new java.util.Random()` match while
    // `SecureRandom` (a different whole segment) does not.
    Pattern {
        id: "java.crypto.insecure_random",
        description: "new Random() (java.util.Random) is not cryptographically secure",
        query: r#"(object_creation_expression
                     type: [
                       (type_identifier) @t
                       (scoped_type_identifier (type_identifier) @t)
                     ]
                     (#eq? @t "Random"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    Pattern {
        id: "java.crypto.math_random",
        description: "java.lang.Math.random() is unsuitable for cryptographic use",
        query: r#"(method_invocation
                     object: [(identifier) (field_access)] @obj
                       (#match? @obj "^(java[[:space:]]*[.][[:space:]]*lang[[:space:]]*[.][[:space:]]*)?Math$")
                     name: (identifier) @id (#eq? @id "random")
                     arguments: (argument_list) @args
                       (#match? @args "^[(][[:space:]]*[)]$"))
                   @vuln"#,
        severity: Severity::Low,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    // The diagnostic checks the algorithm argument and resolves the factory
    // for Triple DES literals and classpath properties.
    Pattern {
        id: "java.crypto.weak_algorithm",
        description: "Cipher/MessageDigest.getInstance with a legacy cryptographic algorithm",
        query: r#"(method_invocation name: (identifier) @id (#eq? @id "getInstance"))"#,
        severity: Severity::Medium,
        tier: PatternTier::A,
        category: PatternCategory::Crypto,
        confidence: Confidence::Medium,
    },
    // Tier A reflected-XSS was previously a bare syntactic match on every
    // `response.getWriter().print/println/write(...)` regardless of whether the
    // written value was attacker-controlled or already HTML-encoded.  On the
    // OWASP Benchmark that fired ~4400 times at precision 0.05 (it flagged
    // constant strings and `ESAPI.encoder().encodeForHTML(...)`-wrapped output
    // identically to a raw tainted write).  Reflected XSS is now a taint sink
    // (`Sink(Cap::HTML_ESCAPE)` on the servlet writer verbs in
    // `labels/java.rs`), which fires only when an un-encoded tainted value
    // reaches the writer, so the syntactic pattern is retired.
];
