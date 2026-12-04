//! Hardcoded credentials in Go.
//!
//! A finding needs two pieces of evidence: a string literal (or a `[]byte`
//! conversion of one) and a binding that names a credential.  The binding is
//! the target of `:=`, `=`, `const` or `var`, the field or string key of a
//! composite literal entry, the function a `return` leaves, or the other
//! side of an `==` / `!=` comparison.  The name must end in a credential noun
//! (`password`, `secret`, `token`, `apiKey`), so names that only locate or
//! describe a secret (`secretPath`, `tokenHeader`, `passwordMinLength`) do
//! not count.  The value must be able to hold a credential: empty strings,
//! placeholders, format strings, paths, URLs without userinfo, environment
//! variable names, header names and labels that repeat the name do not.

use crate::evidence::Confidence;
use crate::patterns::crypto_purpose::segments;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

pub(crate) const RULE_ID: &str = "go.secrets.hardcoded_key";

/// The query only names string literals in the positions a binding can give
/// them; [`is_hardcoded_secret`] pairs each with its name and judges both.
pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "Secret-named variable, field, map key, return value or comparison uses a string literal",
    query: r#"[
                 (expression_list [(interpreted_string_literal) (raw_string_literal)] @vuln)
                 (literal_element [(interpreted_string_literal) (raw_string_literal)] @vuln)
                 (binary_expression [(interpreted_string_literal) (raw_string_literal)] @vuln)
                 (type_conversion_expression
                   operand: [(interpreted_string_literal) (raw_string_literal)] @vuln)
               ]"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Secrets,
    confidence: Confidence::High,
};

/// Whether the string literal `lit` matched by [`PATTERN`] is a credential
/// written into the source.
pub(crate) fn is_hardcoded_secret(lit: Node<'_>, code: &[u8]) -> bool {
    let Some(value) = string_content(lit, code) else {
        return false;
    };
    let (expr, as_bytes) = match lit.parent() {
        Some(conv) if conv.kind() == "type_conversion_expression" => {
            if !is_byte_slice(conv.child_by_field_name("type"), code) {
                return false;
            }
            (conv, true)
        }
        _ => (lit, false),
    };
    let Some(name) = binding_name(expr, code) else {
        return false;
    };
    let name_segs = segments(name);
    if !names_a_credential(&name_segs) || !value_may_be_credential(value, &name_segs, as_bytes) {
        return false;
    }
    // A comparison with a plain lowercase word tests for a protocol marker
    // or mode (`passwd == "x-oauth-basic"`), not for a password the code
    // accepts.
    let compared = expr
        .parent()
        .is_some_and(|p| p.kind() == "binary_expression");
    !compared || !is_plain_word_list(value)
}

/// Lowercase words joined by `-` or `_`.
fn is_plain_word_list(value: &str) -> bool {
    value
        .chars()
        .all(|c| c.is_ascii_lowercase() || c == '-' || c == '_')
}

// ── Binding forms ───────────────────────────────────────────────────────

/// The name `expr` is bound to, compared with or returned from.
fn binding_name<'a>(expr: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let parent = expr.parent()?;
    match parent.kind() {
        "expression_list" => {
            let holder = parent.parent()?;
            let idx = expression_index(parent, expr)?;
            match holder.kind() {
                "short_var_declaration" | "assignment_statement" => {
                    if holder.child_by_field_name("right")? != parent {
                        return None;
                    }
                    // `s += "x"` extends a value, it does not set one.
                    if holder.kind() == "assignment_statement"
                        && holder.child_by_field_name("operator")?.kind() != "="
                    {
                        return None;
                    }
                    let target = nth_expression(holder.child_by_field_name("left")?, idx)?;
                    target_name(target, code)
                }
                "const_spec" | "var_spec" => {
                    if holder.child_by_field_name("value")? != parent {
                        return None;
                    }
                    let mut cursor = holder.walk();
                    let name = holder
                        .children_by_field_name("name", &mut cursor)
                        .filter(|n| n.kind() == "identifier")
                        .nth(idx)?;
                    name.utf8_text(code).ok()
                }
                "return_statement" => enclosing_function_name(holder, code),
                _ => None,
            }
        }
        "literal_element" => {
            let entry = parent.parent().filter(|e| e.kind() == "keyed_element")?;
            if entry.child_by_field_name("value")? != parent {
                return None;
            }
            let key = entry.child_by_field_name("key")?.named_child(0)?;
            match key.kind() {
                "identifier" | "field_identifier" => key.utf8_text(code).ok(),
                "interpreted_string_literal" | "raw_string_literal" => string_content(key, code),
                _ => None,
            }
        }
        "binary_expression" => {
            let op = parent.child_by_field_name("operator")?.kind();
            if !matches!(op, "==" | "!=") {
                return None;
            }
            let left = parent.child_by_field_name("left")?;
            let other = if left == expr {
                parent.child_by_field_name("right")?
            } else {
                left
            };
            target_name(other, code)
        }
        _ => None,
    }
}

/// Name of an assignment target or comparison operand: `x`, `cfg.Password`,
/// `headers["Authorization"]`.
fn target_name<'a>(node: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    match node.kind() {
        "identifier" => node.utf8_text(code).ok(),
        "selector_expression" => node.child_by_field_name("field")?.utf8_text(code).ok(),
        "index_expression" => {
            let index = node.child_by_field_name("index")?;
            if !matches!(
                index.kind(),
                "interpreted_string_literal" | "raw_string_literal"
            ) {
                return None;
            }
            string_content(index, code)
        }
        _ => None,
    }
}

/// Name of the declared function or method a `return` leaves.  A function
/// literal has no name of its own.
fn enclosing_function_name<'a>(ret: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let mut cur = ret.parent();
    while let Some(node) = cur {
        match node.kind() {
            "function_declaration" | "method_declaration" => {
                return node.child_by_field_name("name")?.utf8_text(code).ok();
            }
            "func_literal" => return None,
            _ => cur = node.parent(),
        }
    }
    None
}

fn expression_index(list: Node<'_>, child: Node<'_>) -> Option<usize> {
    let mut cursor = list.walk();
    list.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .position(|n| n == child)
}

fn nth_expression(list: Node<'_>, idx: usize) -> Option<Node<'_>> {
    let mut cursor = list.walk();
    list.named_children(&mut cursor)
        .filter(|n| n.kind() != "comment")
        .nth(idx)
}

/// `[]byte` or `[]uint8`.
fn is_byte_slice(ty: Option<Node<'_>>, code: &[u8]) -> bool {
    ty.filter(|t| t.kind() == "slice_type")
        .and_then(|t| t.child_by_field_name("element"))
        .and_then(|e| e.utf8_text(code).ok())
        .is_some_and(|e| matches!(e, "byte" | "uint8"))
}

/// Text between the quotes of an interpreted or raw string literal.
fn string_content<'a>(lit: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let text = lit.utf8_text(code).ok()?;
    let inner = text
        .strip_prefix('"')
        .and_then(|t| t.strip_suffix('"'))
        .or_else(|| text.strip_prefix('`').and_then(|t| t.strip_suffix('`')))?;
    Some(inner)
}

// ── Names ───────────────────────────────────────────────────────────────

/// Words that name a credential when they end an identifier.
const CREDENTIAL_NOUNS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "token",
    "credential",
    "credentials",
    "creds",
    "authorization",
    "apikey",
    "privatekey",
    "secretkey",
    "accesskey",
];

/// Words before a final `key` that make it a secret key (`apiKey`,
/// `signingKey`).  A bare `key`, `cacheKey` or `sortKey` is a lookup key.
const KEY_QUALIFIERS: &[&str] = &[
    "api",
    "secret",
    "private",
    "signing",
    "encryption",
    "encrypt",
    "master",
    "jwt",
    "hmac",
    "access",
];

/// Words before a final `token` that make it a position in a listing or a
/// cancellation handle, not a credential (`nextPageToken`).
const NON_CREDENTIAL_TOKEN_QUALIFIERS: &[&str] = &[
    "page",
    "next",
    "continuation",
    "cursor",
    "sync",
    "cancel",
    "cancellation",
];

/// The last word of the name is what the binding holds: `secretPath` holds
/// a path and `passwordMinLength` a length, while `dbPassword` and
/// `GitHubToken` hold credentials.
fn names_a_credential(segs: &[String]) -> bool {
    let Some((last, rest)) = segs.split_last() else {
        return false;
    };
    let prev = rest.last().map(String::as_str);
    match last.as_str() {
        "key" => prev.is_some_and(|p| KEY_QUALIFIERS.contains(&p)),
        "token" => !prev.is_some_and(|p| NON_CREDENTIAL_TOKEN_QUALIFIERS.contains(&p)),
        word => CREDENTIAL_NOUNS.contains(&word),
    }
}

// ── Values ──────────────────────────────────────────────────────────────

/// Shorter values are lexer tokens, flags and sentinels more often than
/// credentials.
const MIN_CREDENTIAL_LEN: usize = 4;

/// HTTP authorization schemes that prefix the credential in a header value.
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token", "bot"];

/// Whole values that mark a setting as unset or describe it.
const SENTINELS: &[&str] = &[
    "none", "null", "nil", "true", "false", "empty", "unset", "default", "required", "optional",
    "disabled", "enabled", "unknown", "auto",
];

/// Parts of values that stand in for a credential to be filled in.
const PLACEHOLDER_PARTS: &[&str] = &[
    "changeme",
    "change_me",
    "change-me",
    "replace",
    "placeholder",
    "redacted",
    "xxx",
    "***",
    "${",
    "{{",
    "<",
    ">",
    "todo",
    "fixme",
];

/// File extensions of key, certificate and config files: a value ending in
/// one names the file a secret is read from.
const FILE_EXTENSIONS: &[&str] = &[
    ".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".json", ".yaml", ".yml",
    ".toml", ".txt", ".env", ".conf", ".ini",
];

fn value_may_be_credential(raw: &str, name_segs: &[String], as_bytes: bool) -> bool {
    let Some(value) = strip_auth_scheme(raw.trim()) else {
        return false;
    };
    if value.chars().count() < MIN_CREDENTIAL_LEN
        || value.chars().any(char::is_whitespace)
        || !value.chars().any(char::is_alphanumeric)
        || value.chars().all(|c| value.starts_with(c))
    {
        return false;
    }
    let lower = value.to_ascii_lowercase();
    if SENTINELS.contains(&lower.as_str())
        || lower.starts_with("your")
        || PLACEHOLDER_PARTS.iter().any(|p| lower.contains(p))
        || has_format_verb(value)
        || is_locator(&lower)
        || is_relative_path(value)
        || is_constant_name(value)
        || is_header_name(value)
        || is_dotted_key(value)
    {
        return false;
    }
    // A label that repeats the binding's own words (`GrantTypePassword =
    // "password"`, `ClientSecret = "client_secret"`) names the credential
    // instead of holding it.  A `[]byte` conversion is key material, so it
    // keeps the finding.
    as_bytes || !repeats_name(value, name_segs)
}

/// The credential after an authorization scheme (`Bearer abc` -> `abc`), or
/// `None` when the value is only the scheme.
fn strip_auth_scheme(value: &str) -> Option<&str> {
    for scheme in AUTH_SCHEMES {
        let Some(head) = value.get(..scheme.len()) else {
            continue;
        };
        if !head.eq_ignore_ascii_case(scheme) {
            continue;
        }
        let rest = &value[scheme.len()..];
        if rest.is_empty() {
            return None;
        }
        if rest.starts_with(' ') {
            return Some(rest.trim_start());
        }
    }
    Some(value)
}

/// `%s`, `%v` and kindred `fmt` verbs.
fn has_format_verb(value: &str) -> bool {
    value
        .as_bytes()
        .windows(2)
        .any(|w| w[0] == b'%' && b"sdvqxXtTfgep+#".contains(&w[1]))
}

/// Absolute and relative paths, key file names and URLs.  A URL that
/// carries `user:password@` keeps the finding.
fn is_locator(lower: &str) -> bool {
    if lower.starts_with('/')
        || lower.starts_with("./")
        || lower.starts_with("../")
        || lower.starts_with("~/")
        || lower.as_bytes().get(1..3) == Some(&b":\\"[..])
        || FILE_EXTENSIONS.iter().any(|ext| lower.ends_with(ext))
    {
        return true;
    }
    match lower.split_once("://") {
        Some((_, rest)) => {
            let authority = rest.split('/').next().unwrap_or("");
            !authority
                .split_once('@')
                .is_some_and(|(userinfo, _)| userinfo.contains(':'))
        }
        None => false,
    }
}

/// `user/auth/reset_passwd`, a template or resource name.  Encoded keys
/// that contain `/` mix in upper case.
fn is_relative_path(value: &str) -> bool {
    value.contains('/')
        && value.split('/').all(|p| {
            !p.is_empty()
                && p.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-' | '.')
                })
        })
}

/// `DB_PASSWORD` or `SECTIONKIND`: the name of an environment variable or a
/// marker.  Upper case with digits and no `_` is a key id such as
/// `AKIAIOSFODNN7EXAMPLE` and stays.
fn is_constant_name(value: &str) -> bool {
    value.starts_with(|c: char| c.is_ascii_uppercase())
        && value
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
        && (value.contains('_') || !value.chars().any(|c| c.is_ascii_digit()))
}

/// `X-Vault-Token`, an HTTP header name.
fn is_header_name(value: &str) -> bool {
    value.contains('-')
        && value.split('-').all(|p| {
            p.starts_with(|c: char| c.is_ascii_uppercase())
                && p.chars().all(|c| c.is_ascii_alphanumeric())
        })
}

/// `settings.password`, a config or message key.
fn is_dotted_key(value: &str) -> bool {
    value.contains('.')
        && value.split('.').all(|p| {
            p.starts_with(|c: char| c.is_ascii_lowercase())
                && p.chars()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
        })
}

/// Whether the words of `value` are the last words of the name.  A value
/// with digits is never a label.
fn repeats_name(value: &str, name_segs: &[String]) -> bool {
    if value.chars().any(|c| c.is_ascii_digit()) {
        return false;
    }
    let joined = segments(value).concat();
    !joined.is_empty()
        && (1..=name_segs.len()).any(|k| name_segs[name_segs.len() - k..].concat() == joined)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn named(name: &str) -> bool {
        names_a_credential(&segments(name))
    }

    fn credential(name: &str, value: &str) -> bool {
        value_may_be_credential(value, &segments(name), false)
    }

    #[test]
    fn last_word_names_the_credential() {
        for name in [
            "password",
            "dbPassword",
            "DB_PASSWD",
            "GitHubToken",
            "WebhookSecret",
            "JWTSecret",
            "APIKey",
            "api_key",
            "apikey",
            "signingKey",
            "AWSSecretAccessKey",
            "Authorization",
            "X-API-Key",
            "clientCredentials",
        ] {
            assert!(named(name), "{name}");
        }
        for name in [
            "secretPath",
            "tokenHeader",
            "passwordMinLength",
            "secretName",
            "TokenTypeBearer",
            "cacheKey",
            "key",
            "PasswordKey",
            "nextPageToken",
            "defaultUsername",
            "tokens",
        ] {
            assert!(!named(name), "{name}");
        }
    }

    #[test]
    fn credential_values() {
        assert!(credential("apiKey", "sk-live-4eC39HqLyjWDarjtT1zdp7dc"));
        assert!(credential("password", "admin123!"));
        assert!(credential("Authorization", "Bearer abc123def456"));
        assert!(credential("Authorization", "Basic dXNlcjpwYXNz"));
        assert!(credential(
            "secret",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
        ));
        assert!(credential("jwtSecret", "my-jwt-signing-key"));
        assert!(credential("password", "password123"));
        assert!(credential("dsnPassword", "postgres://app:hunter2@db/app"));
        assert!(credential("accessKey", "AKIAIOSFODNN7EXAMPLE"));
        assert!(credential("SecretKey", "!#@FDEWREWR&*("));
    }

    #[test]
    fn values_that_cannot_hold_a_credential() {
        for (name, value) in [
            ("password", ""),
            ("password", "   "),
            ("token", "abc"),
            ("token", "****"),
            ("password", "invalid password"),
            ("apiKey", "REPLACE_WITH_REAL_KEY"),
            ("apiKey", "your-api-key"),
            ("token", "<token>"),
            ("token", "${TOKEN}"),
            ("token", "Bearer %s"),
            ("Authorization", "Bearer"),
            ("Authorization", "Bearer "),
            ("secretPath", "/run/secrets/db"),
            ("privateKey", "server.pem"),
            ("tokenURL", "https://example.com/oauth/token"),
            ("password", "DB_PASSWORD"),
            ("sectionToken", "THESECTION"),
            ("tplResetPassword", "user/auth/reset_passwd"),
            ("vaultToken", "X-Vault-Token"),
            ("password", "settings.password"),
            ("GrantTypePassword", "password"),
            ("ClientSecret", "client_secret"),
            ("APIKey", "apikey"),
            ("password", "none"),
        ] {
            assert!(!credential(name, value), "{name} = {value:?}");
        }
    }

    #[test]
    fn byte_conversion_keeps_a_repeated_word() {
        let segs = segments("jwtSecret");
        assert!(value_may_be_credential("secret", &segs, true));
        assert!(!value_may_be_credential("secret", &segs, false));
    }
}
