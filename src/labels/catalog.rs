//! Rule IDs and metadata exposed to the CLI, server, and reports.

use super::registry::{GATED_REGISTRY, registry};
use super::{Cap, DataLabel};
use serde::Serialize;

/// Parse a capability name string into a `Cap` bitflag.
///
/// Prefer `CapName` enum for config values; this remains for ad-hoc string parsing.
#[allow(dead_code)]
pub fn parse_cap(s: &str) -> Option<Cap> {
    match s.to_ascii_lowercase().as_str() {
        "env_var" => Some(Cap::ENV_VAR),
        "html_escape" => Some(Cap::HTML_ESCAPE),
        "shell_escape" => Some(Cap::SHELL_ESCAPE),
        "url_encode" => Some(Cap::URL_ENCODE),
        "json_parse" => Some(Cap::JSON_PARSE),
        "file_io" => Some(Cap::FILE_IO),
        "fmt_string" => Some(Cap::FMT_STRING),
        "sql_query" => Some(Cap::SQL_QUERY),
        "deserialize" => Some(Cap::DESERIALIZE),
        "ssrf" => Some(Cap::SSRF),
        "code_exec" => Some(Cap::CODE_EXEC),
        "crypto" => Some(Cap::CRYPTO),
        "unauthorized_id" => Some(Cap::UNAUTHORIZED_ID),
        "data_exfil" | "data_exfiltration" => Some(Cap::DATA_EXFIL),
        "ldap_injection" | "ldapi" => Some(Cap::LDAP_INJECTION),
        "xpath_injection" | "xpathi" => Some(Cap::XPATH_INJECTION),
        "header_injection" | "crlf" | "response_splitting" => Some(Cap::HEADER_INJECTION),
        "open_redirect" | "redirect" => Some(Cap::OPEN_REDIRECT),
        "ssti" | "template_injection" => Some(Cap::SSTI),
        "xxe" => Some(Cap::XXE),
        "trust_boundary" => Some(Cap::TRUST_BOUNDARY),
        "nosql_query" => Some(Cap::NOSQL_QUERY),
        "prototype_pollution" | "proto_pollution" => Some(Cap::PROTOTYPE_POLLUTION),
        "log_injection" => Some(Cap::LOG_INJECTION),
        "all" => Some(Cap::all()),
        _ => None,
    }
}

/// All canonical language slugs (no aliases).
const CANONICAL_LANGS: &[&str] = &[
    "javascript",
    "typescript",
    "python",
    "go",
    "java",
    "c",
    "cpp",
    "php",
    "ruby",
    "rust",
];

/// Map alias slugs to canonical language name.
pub fn canonical_lang(slug: &str) -> &str {
    // Check exact matches first (fast path, no allocation)
    match slug {
        "javascript" | "js" => "javascript",
        "typescript" | "ts" => "typescript",
        "python" | "py" => "python",
        "go" => "go",
        "java" => "java",
        "c" => "c",
        "cpp" | "c++" => "cpp",
        "php" => "php",
        "ruby" | "rb" => "ruby",
        "rust" | "rs" => "rust",
        // For unknown slugs, return as-is (the caller's borrow keeps it alive)
        _ => slug,
    }
}

/// Human-readable name for a Cap bitflag value.
pub fn cap_to_name(cap: Cap) -> &'static str {
    if cap == Cap::all() {
        return "all";
    }
    match cap {
        Cap::ENV_VAR => "env_var",
        Cap::HTML_ESCAPE => "html_escape",
        Cap::SHELL_ESCAPE => "shell_escape",
        Cap::URL_ENCODE => "url_encode",
        Cap::JSON_PARSE => "json_parse",
        Cap::FILE_IO => "file_io",
        Cap::FMT_STRING => "fmt_string",
        Cap::SQL_QUERY => "sql_query",
        Cap::DESERIALIZE => "deserialize",
        Cap::SSRF => "ssrf",
        Cap::CODE_EXEC => "code_exec",
        Cap::CRYPTO => "crypto",
        Cap::UNAUTHORIZED_ID => "unauthorized_id",
        Cap::DATA_EXFIL => "data_exfil",
        Cap::LDAP_INJECTION => "ldap_injection",
        Cap::XPATH_INJECTION => "xpath_injection",
        Cap::HEADER_INJECTION => "header_injection",
        Cap::OPEN_REDIRECT => "open_redirect",
        Cap::SSTI => "ssti",
        Cap::XXE => "xxe",
        Cap::TRUST_BOUNDARY => "trust_boundary",
        Cap::NOSQL_QUERY => "nosql_query",
        Cap::PROTOTYPE_POLLUTION => "prototype_pollution",
        Cap::LOG_INJECTION => "log_injection",
        _ => "unknown",
    }
}

// ── Cap rule registry ────────────────────────────────────────────────────
//
// Static, single-source-of-truth metadata table keyed by [`Cap`].  Every
// vulnerability class with its own canonical rule id appears here; the
// per-language `RULES` arrays only carry the language-specific match shapes.
// Sink-cap fields on a finding (or `Cap::DATA_EXFIL` carried alongside) feed
// `cap_rule_meta()` to pick the rule id surfaced to SARIF, the dashboard,
// and `enumerate_builtin_rules()` for `nyx rules list`.

/// Static metadata for one cap-defined vulnerability class.
#[derive(Debug, Clone, Copy)]
pub struct CapRuleMeta {
    pub cap: Cap,
    /// Canonical rule id surfaced by finding emission (no source-suffix).
    pub rule_id: &'static str,
    /// Display title for `nyx rules list` and dashboard.
    pub title: &'static str,
    pub severity: crate::patterns::Severity,
    /// OWASP 2021 code (e.g. `"A03"`).
    pub owasp_code: &'static str,
    /// OWASP 2021 long label (e.g. `"Injection"`).
    pub owasp_label: &'static str,
    pub description: &'static str,
    /// `false` only for caps gated behind a config flag (e.g.
    /// `Cap::UNAUTHORIZED_ID`, which still defers to the standalone
    /// `auth_analysis` subsystem unless `enable_auth_as_taint` is on).
    pub default_enabled: bool,
    /// Whether the diag-id emission path in `ast.rs` actually surfaces
    /// findings under [`Self::rule_id`].  When `false`, sink findings
    /// for this cap currently surface under the legacy
    /// `taint-unsanitised-flow` id (the per-language family-token
    /// dispatch in [`crate::server::owasp::owasp_bucket_for`] still
    /// buckets them correctly).  Dashboards and `nyx rules list` consume
    /// this flag to decide whether to surface the synthetic class entry
    /// alongside live findings or hide it as forward-declared.
    ///
    /// Migrating a cap from `false` → `true` requires adding it to the
    /// cap-specific routing list in `ast.rs::diag_for_finding`; tests
    /// that pin the legacy `taint-unsanitised-flow` rule id for that
    /// cap must be updated to the cap-specific id.
    pub emission_active: bool,
}

/// Registry of cap-class metadata.  Keyed in cap-bit order so additions
/// stay clustered with their bitflag declarations.
pub static CAP_RULE_REGISTRY: &[CapRuleMeta] = &[
    CapRuleMeta {
        cap: Cap::FILE_IO,
        rule_id: "taint-path-traversal",
        title: "Path Traversal / Arbitrary File Access",
        severity: crate::patterns::Severity::High,
        owasp_code: "A01",
        owasp_label: "Broken Access Control",
        description: "Attacker-controlled data flows into a filesystem path without canonicalisation \
             or root-confinement, allowing reads or writes outside the intended directory.",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::FMT_STRING,
        rule_id: "taint-format-string",
        title: "Format String Injection",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker-controlled data is used as a format string argument (printf-family, \
             String.format) and can leak memory or crash the process.",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::SQL_QUERY,
        rule_id: "taint-sql-injection",
        title: "SQL Injection",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker-controlled data is concatenated into a SQL query string instead of \
             being bound through a parameterised statement.",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::DESERIALIZE,
        rule_id: "taint-deserialization",
        title: "Unsafe Deserialization",
        severity: crate::patterns::Severity::High,
        owasp_code: "A08",
        owasp_label: "Software and Data Integrity Failures",
        description: "Attacker-controlled bytes are fed to an unsafe object deserialiser \
             (pickle, ObjectInputStream, Marshal, unserialize) enabling arbitrary code \
             execution via crafted payloads.",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::SSRF,
        rule_id: "taint-ssrf",
        title: "Server-Side Request Forgery",
        severity: crate::patterns::Severity::High,
        owasp_code: "A10",
        owasp_label: "Server-Side Request Forgery",
        description: "Attacker-controlled URL reaches the destination of an outbound HTTP request \
             without an allowlist or scheme/host restriction.",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::CODE_EXEC,
        rule_id: "taint-code-execution",
        title: "Code / Command Execution",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker-controlled data reaches an `eval`/`exec`/shell sink, dynamic \
             require/import, or other arbitrary-code construct.",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::CRYPTO,
        rule_id: "taint-crypto-misuse",
        title: "Tainted Cryptographic Parameter",
        severity: crate::patterns::Severity::Medium,
        owasp_code: "A02",
        owasp_label: "Cryptographic Failures",
        description: "Attacker-controlled data drives the algorithm name, key, or seed of a \
             cryptographic primitive (weak-crypto / predictable-randomness).",
        default_enabled: true,
        emission_active: false,
    },
    CapRuleMeta {
        cap: Cap::UNAUTHORIZED_ID,
        rule_id: "rs.auth.missing_ownership_check.taint",
        title: "Missing Ownership Check (taint variant)",
        severity: crate::patterns::Severity::High,
        owasp_code: "A01",
        owasp_label: "Broken Access Control",
        description: "Request-bound identifier reaches a privileged sink without an intervening \
             ownership/membership check.  Companion to the standalone `auth_analysis` \
             rule; gated by `scanner.enable_auth_as_taint`.",
        default_enabled: false,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::DATA_EXFIL,
        rule_id: "taint-data-exfiltration",
        title: "Sensitive Data Exfiltration",
        severity: crate::patterns::Severity::High,
        owasp_code: "A04",
        owasp_label: "Insecure Design",
        description: "Sensitive data (cookies, headers, env, db rows, files) flows into the body, \
             headers, or other payload field of an outbound network request to a fixed \
             destination.",
        default_enabled: true,
        emission_active: true,
    },
    // ── Cap-specific rule ids ────────────────────────────────────────────
    CapRuleMeta {
        cap: Cap::LDAP_INJECTION,
        rule_id: "taint-ldap-injection",
        title: "LDAP Injection",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker-controlled data is concatenated into an LDAP filter or DN without \
             RFC 4515 escaping, letting the attacker rewrite the directory query.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::XPATH_INJECTION,
        rule_id: "taint-xpath-injection",
        title: "XPath Injection",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker-controlled data is concatenated into an XPath expression instead of \
             passed through XPath variable bindings, letting the attacker rewrite the \
             query.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::HEADER_INJECTION,
        rule_id: "taint-header-injection",
        title: "HTTP Header / Response Splitting",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker-controlled data lands in an HTTP response header without `\\r\\n` \
             stripping, enabling response splitting and cache-poisoning attacks.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::OPEN_REDIRECT,
        rule_id: "taint-open-redirect",
        title: "Open Redirect",
        severity: crate::patterns::Severity::Medium,
        owasp_code: "A01",
        owasp_label: "Broken Access Control",
        description: "Attacker-controlled URL drives a redirect / `Location` header without an \
             allowlist or relative-URL check, enabling phishing pivots.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::SSTI,
        rule_id: "taint-template-injection",
        title: "Server-Side Template Injection",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Attacker controls the template *source string* (not just template variables) \
             passed to a server-side renderer (Jinja2, Twig, Handlebars, ERB), enabling \
             arbitrary expression evaluation.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::XXE,
        rule_id: "taint-xxe",
        title: "XML External Entity Resolution",
        severity: crate::patterns::Severity::High,
        owasp_code: "A05",
        owasp_label: "Security Misconfiguration",
        description: "Attacker-controlled XML reaches a parser configured to resolve external \
             entities (or missing the secure-processing feature), enabling SSRF, file \
             read, and DoS.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::LOG_INJECTION,
        rule_id: "taint-log-injection",
        title: "Log Injection",
        severity: crate::patterns::Severity::Low,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Request-controlled text reaches a plain-text log where line breaks can start another record.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::TRUST_BOUNDARY,
        rule_id: "taint-trust-boundary",
        title: "Request-selected session key",
        severity: crate::patterns::Severity::Low,
        owasp_code: "A04",
        owasp_label: "Insecure Design",
        description: "Request data selects the key of a session write. The caller can choose which entry the application creates or replaces.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::NOSQL_QUERY,
        rule_id: "taint-nosql-injection",
        title: "NoSQL Query Injection",
        severity: crate::patterns::Severity::High,
        owasp_code: "A03",
        owasp_label: "Injection",
        description: "Request input controls the structure or an executable operand of a MongoDB query filter.",
        default_enabled: true,
        emission_active: true,
    },
    CapRuleMeta {
        cap: Cap::PROTOTYPE_POLLUTION,
        rule_id: "taint-prototype-pollution",
        title: "Prototype Pollution",
        severity: crate::patterns::Severity::High,
        owasp_code: "A05",
        owasp_label: "Security Misconfiguration",
        description: "Attacker-controlled key reaches an object property assignment that can mutate \
             `Object.prototype` (deep-merge / `__proto__` / dynamic subscript).",
        default_enabled: true,
        emission_active: true,
    },
];

/// Resolve a cap to its canonical rule metadata.  Returns `None` for caps
/// without a rule-emission role (origin / sanitizer markers like
/// [`Cap::ENV_VAR`], [`Cap::HTML_ESCAPE`]).
pub fn cap_rule_meta(cap: Cap) -> Option<&'static CapRuleMeta> {
    CAP_RULE_REGISTRY.iter().find(|m| m.cap == cap)
}

/// Resolve any subset of `effective_caps` to a single rule id.  When
/// multiple bits are set, picks the first registry entry that intersects
/// (registry order is bit-position).  Returns `None` when no bit in the
/// set has a registered rule id.
pub fn rule_id_for_caps(effective_caps: Cap) -> Option<&'static str> {
    CAP_RULE_REGISTRY
        .iter()
        .find(|m| effective_caps.contains(m.cap))
        .map(|m| m.rule_id)
}

/// Generate a stable rule ID from language, kind, and matchers.
pub fn rule_id(lang: &str, kind: &str, matchers: &[&str]) -> String {
    let mut sorted: Vec<&str> = matchers.to_vec();
    sorted.sort_unstable();
    let joined = sorted.join("\0");
    let hash = blake3::hash(joined.as_bytes());
    let hex = hash.to_hex();
    format!("{}.{}.{}", lang, kind, &hex[..8])
}

/// Metadata-enriched view of a label rule (built-in or custom).
#[derive(Debug, Clone, Serialize)]
pub struct RuleInfo {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub required_setting: Option<&'static str>,
    pub id: String,
    pub title: String,
    pub language: String,
    pub kind: String,
    pub cap: String,
    pub cap_bits: u32,
    pub matchers: Vec<String>,
    pub case_sensitive: bool,
    pub is_custom: bool,
    pub is_gated: bool,
    /// Cap-class registry entry (one per `Cap` with a canonical rule id),
    /// distinct from per-language sink/source/sanitizer match rules.  The
    /// dashboard groups these separately so the rules surface does not mix
    /// "the LDAP injection class exists" with "Java's `DirContext.search`
    /// is a sink for that class".
    pub is_class: bool,
    /// For class entries (`is_class == true`), whether the diag-id
    /// emission path in `ast.rs` actually surfaces findings under
    /// [`Self::id`].  When `false`, the class is registered but live
    /// findings still emerge under the legacy `taint-unsanitised-flow`
    /// rule id; dashboards can use this flag to suppress the synthetic
    /// entry until the cap is migrated to its specific rule id.
    /// Always `true` for non-class label rules.
    pub emission_active: bool,
    pub enabled: bool,
}

impl RuleInfo {
    pub fn apply_enabled_config(&mut self, config: &crate::utils::config::Config) {
        if self.is_class && self.cap_bits == Cap::UNAUTHORIZED_ID.bits() {
            self.enabled = config.scanner.enable_auth_as_taint;
            self.required_setting = (!self.enabled).then_some("scanner.enable_auth_as_taint");
        }
        self.enabled &= !config.analysis.disabled_rules.contains(&self.id);
    }
}

/// Enumerate all built-in rules across all languages.
pub fn enumerate_builtin_rules() -> Vec<RuleInfo> {
    let mut out = Vec::new();

    // Cap-class entries (one per registered vulnerability class). Kind
    // `class` so dashboards can distinguish them from per-language
    // sink/source/sanitizer entries.
    for meta in CAP_RULE_REGISTRY {
        out.push(RuleInfo {
            required_setting: None,
            id: meta.rule_id.to_string(),
            title: meta.title.to_string(),
            language: "all".to_string(),
            kind: "class".to_string(),
            cap: cap_to_name(meta.cap).to_string(),
            cap_bits: meta.cap.bits(),
            matchers: Vec::new(),
            case_sensitive: false,
            is_custom: false,
            is_gated: false,
            is_class: true,
            emission_active: meta.emission_active,
            enabled: meta.default_enabled,
        });
    }

    for &lang in CANONICAL_LANGS {
        if let Some(rules) = registry().get(lang) {
            for rule in *rules {
                let (kind_str, cap) = match rule.label {
                    DataLabel::Source(c) => ("source", c),
                    DataLabel::Sanitizer(c) => ("sanitizer", c),
                    DataLabel::Sink(c) => ("sink", c),
                };
                let matchers_strs: Vec<&str> = rule.matchers.to_vec();
                let id = rule_id(lang, kind_str, &matchers_strs);
                let first = rule.matchers.first().copied().unwrap_or("?");
                let title = format!("{} ({})", first, kind_str);
                out.push(RuleInfo {
                    required_setting: None,
                    id,
                    title,
                    language: lang.to_string(),
                    kind: kind_str.to_string(),
                    cap: cap_to_name(cap).to_string(),
                    cap_bits: cap.bits(),
                    matchers: rule.matchers.iter().map(|s| s.to_string()).collect(),
                    case_sensitive: rule.case_sensitive,
                    is_custom: false,
                    is_gated: false,
                    is_class: false,
                    emission_active: true,
                    enabled: true,
                });
            }
        }

        // Include gated sink entries
        if let Some(gate_set) = GATED_REGISTRY.get(lang) {
            for gate in gate_set.gates {
                let cap = match gate.label {
                    DataLabel::Source(c) | DataLabel::Sanitizer(c) | DataLabel::Sink(c) => c,
                };
                let kind_str = "sink";
                let matchers_strs = &[gate.callee_matcher];
                let id = rule_id(lang, &format!("gated_{}", kind_str), matchers_strs);
                let title = format!("{} (gated {})", gate.callee_matcher, kind_str);
                out.push(RuleInfo {
                    required_setting: None,
                    id,
                    title,
                    language: lang.to_string(),
                    kind: kind_str.to_string(),
                    cap: cap_to_name(cap).to_string(),
                    cap_bits: cap.bits(),
                    matchers: vec![gate.callee_matcher.to_string()],
                    case_sensitive: gate.case_sensitive,
                    is_custom: false,
                    is_gated: true,
                    is_class: false,
                    emission_active: true,
                    enabled: true,
                });
            }
        }
    }

    out
}

/// Generate a custom rule ID with `custom.` prefix.
pub fn custom_rule_id(lang: &str, kind: &str, matchers: &[String]) -> String {
    let refs: Vec<&str> = matchers.iter().map(|s| s.as_str()).collect();
    format!("custom.{}", rule_id(lang, kind, &refs))
}
