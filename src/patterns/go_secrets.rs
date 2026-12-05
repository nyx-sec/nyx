//! Hardcoded credentials in Go.
//!
//! A connection literal may embed its own password. Other findings need a string literal (or a `[]byte`
//! conversion of one) and a binding that names a credential.  The binding is
//! the target of `:=`, `=`, `const` or `var`, the field or string key of a
//! composite literal entry, the function a `return` leaves, or the other
//! side of an `==` / `!=` comparison.  The name must end in a credential noun
//! (`password`, `secret`, `token`, `apiKey`), so names that only locate or
//! describe a secret (`secretPath`, `tokenHeader`, `passwordMinLength`) do
//! not count, and a constant of a named type (`TokenTypeBearer TokenType =
//! "bearer"`) is an enum value.  The value must be able to hold a
//! credential: empty strings, placeholders, format strings, paths, URNs,
//! URLs without userinfo, environment variable names, header names, option
//! lists and labels that repeat the name do not.  Services issue tokens and
//! API keys as generated strings, so a word or snake_case identifier bound
//! to one is a keyword or label; people choose passwords and secrets, so
//! there a word still counts.

use crate::evidence::Confidence;
use crate::patterns::crypto_purpose::segments;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use std::cell::OnceCell;
use std::collections::HashSet;
use tree_sitter::Node;

pub(crate) type FmtReceivers = OnceCell<HashSet<usize>>;

pub(crate) const RULE_ID: &str = "go.secrets.hardcoded_key";

/// One capture per literal. Connection values can also occur directly in
/// arguments without any intermediate binding.
pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "A Go literal embeds a credential in a connection, a private key, or a secret-named binding",
    query: r#"[(interpreted_string_literal) (raw_string_literal)] @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Secrets,
    confidence: Confidence::High,
};

/// Whether the string literal `lit` matched by [`PATTERN`] is a credential
/// written into the source.
pub(crate) fn is_hardcoded_secret(lit: Node<'_>, code: &[u8], fmt: &FmtReceivers) -> bool {
    let Some(value) = string_content(lit, code) else {
        return false;
    };
    if decoded_string(lit, value).is_some_and(|s| {
        if super::secret_values::contains_private_key_material(&s) {
            return true;
        }
        let formatted = s.contains('%') && is_printf_argument(lit, code, fmt);
        super::secret_values::has_connection_password(&s, formatted)
    }) {
        return true;
    }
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
    let Some(kind) = names_a_credential(&name_segs) else {
        return false;
    };
    if !value_may_be_credential(value, &name_segs, kind, as_bytes) {
        return false;
    }
    // A comparison with a plain lowercase word tests for a protocol marker
    // or mode (`passwd == "x-oauth-basic"`), not for a password the code
    // accepts.
    let compared = expr
        .parent()
        .is_some_and(|p| p.kind() == "binary_expression");
    !(compared && is_plain_word_list(value))
}

/// Decode interpreted strings before checking the literal for embedded credentials. The existing
/// binding recognizer judges the source spelling independently.
fn decoded_string<'a>(lit: Node<'_>, value: &'a str) -> Option<std::borrow::Cow<'a, str>> {
    use std::borrow::Cow;
    if lit.kind() != "interpreted_string_literal" || !value.contains('\\') {
        return Some(Cow::Borrowed(value));
    }
    let mut out = Vec::with_capacity(value.len());
    let mut bytes = value.bytes();
    while let Some(b) = bytes.next() {
        if b != b'\\' {
            out.push(b);
            continue;
        }
        let escape = bytes.next()?;
        match escape {
            b'x' | b'u' | b'U' | b'0'..=b'7' => {
                let (mut n, radix, remaining) = match escape {
                    b'x' => (0, 16, 2),
                    b'u' => (0, 16, 4),
                    b'U' => (0, 16, 8),
                    _ => (u32::from(escape - b'0'), 8, 2),
                };
                for _ in 0..remaining {
                    n = n * radix + char::from(bytes.next()?).to_digit(radix)?;
                }
                if matches!(escape, b'u' | b'U') {
                    out.extend_from_slice(char::from_u32(n)?.encode_utf8(&mut [0; 4]).as_bytes());
                } else {
                    out.push(u8::try_from(n).ok()?);
                }
            }
            _ => out.push(match escape {
                b'a' => 7,
                b'b' => 8,
                b'f' => 12,
                b'n' => b'\n',
                b'r' => b'\r',
                b't' => b'\t',
                b'v' => 11,
                b'\\' | b'"' => escape,
                _ => return None,
            }),
        }
    }
    String::from_utf8(out).ok().map(Cow::Owned)
}

/// Identify the format slot of printf-style calls. A URI password can use
/// `%20s` as either percent-encoded data or a padded substitution.
fn is_printf_argument(lit: Node<'_>, code: &[u8], fmt: &FmtReceivers) -> bool {
    let Some(args) = lit.parent().filter(|p| p.kind() == "argument_list") else {
        return false;
    };
    let Some(callee) = args
        .parent()
        .and_then(|p| p.child_by_field_name("function"))
    else {
        return false;
    };
    let Some(receiver) = callee.child_by_field_name("operand") else {
        return false;
    };
    let name = callee
        .child_by_field_name("field")
        .and_then(|n| n.utf8_text(code).ok());
    let index = match name {
        Some("Sprintf" | "Printf" | "Errorf") => 0,
        Some("Fprintf" | "Appendf") => 1,
        _ => return false,
    };
    let mut cursor = args.walk();
    let mut arguments = args
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment");
    arguments.nth(index) == Some(lit)
        && arguments.next().is_some()
        && fmt
            .get_or_init(|| fmt_receivers(receiver, code))
            .contains(&receiver.id())
}

/// Collect package selectors in one pass. Only declarations that might also
/// bind the import name need a lexical lookup for their selector operands.
fn fmt_receivers(mut root: Node<'_>, code: &[u8]) -> HashSet<usize> {
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut result = HashSet::new();
    let Some(package) = crate::cfg::go_imports(root, code)
        .into_iter()
        .find(|i| i.path == "fmt")
    else {
        return result;
    };
    let mut cursor = root.walk();
    for declaration in root.named_children(&mut cursor) {
        let mut stack = vec![declaration];
        let mut uses = Vec::new();
        let mut may_shadow = false;
        while let Some(node) = stack.pop() {
            if matches!(node.kind(), "identifier" | "type_identifier")
                && node.utf8_text(code).ok() == Some(package.name.as_str())
            {
                if node.parent().is_some_and(|p| {
                    p.kind() == "selector_expression"
                        && p.child_by_field_name("operand") == Some(node)
                }) {
                    uses.push(node);
                } else {
                    may_shadow = true;
                }
            }
            stack.extend(node.named_children(&mut node.walk()));
        }
        result.extend(uses.into_iter().filter_map(|receiver| {
            let shadowed =
                may_shadow && crate::labels::go_name_bound_locally(receiver, &package.name, code);
            (!shadowed).then_some(receiver.id())
        }));
    }
    result
}

/// Whether the file imports `testing`.  Only test helpers do: the package
/// registers test flags, so production code leaves it out.
pub(crate) fn imports_testing(node: Node<'_>, code: &[u8]) -> bool {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| match child.kind() {
            "import_declaration" | "import_spec_list" => imports_testing(child, code),
            "import_spec" => {
                child
                    .child_by_field_name("path")
                    .and_then(|p| string_content(p, code))
                    == Some("testing")
            }
            _ => false,
        })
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
                    if holder.child_by_field_name("value")? != parent
                        || holder
                            .child_by_field_name("type")
                            .is_some_and(|ty| is_label_type(ty, code))
                    {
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

/// A declared named type makes the constant a value of that type
/// (`TokenTypeBearer TokenType = "bearer"`, a context key, a template name),
/// unless the type itself names a credential.  `string` declares nothing.
fn is_label_type(ty: Node<'_>, code: &[u8]) -> bool {
    let name = match ty.kind() {
        "type_identifier" => Some(ty),
        "qualified_type" => ty.child_by_field_name("name"),
        _ => None,
    };
    name.and_then(|n| n.utf8_text(code).ok())
        .is_some_and(|n| n != "string" && names_a_credential(&segments(n)).is_none())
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

/// Who makes the credential a name holds.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum CredentialKind {
    /// People pick passwords and secrets, so a plain word can be one.
    Chosen,
    /// A service issues tokens and API keys as generated strings.
    Issued,
}

/// Words that name a credential people choose when they end an identifier.
const CHOSEN_NOUNS: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "passphrase",
    "secret",
    "privatekey",
    "secretkey",
];

/// Words that name an issued credential when they end an identifier.
const ISSUED_NOUNS: &[&str] = &[
    "token",
    "credential",
    "credentials",
    "creds",
    "authorization",
    "apikey",
    "accesskey",
];

/// Words before a final `key` that make it a secret key people choose
/// (`signingKey`).  A bare `key`, `cacheKey` or `sortKey` is a lookup key.
const CHOSEN_KEY_QUALIFIERS: &[&str] = &[
    "secret",
    "private",
    "signing",
    "encryption",
    "encrypt",
    "master",
    "jwt",
    "hmac",
];

/// Words before a final `key` that make it an issued key (`apiKey`).
const ISSUED_KEY_QUALIFIERS: &[&str] = &["api", "access"];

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

/// First words that make the name the key of a form field, query
/// parameter, column, flag or environment variable (`formPassword`,
/// `paramToken`), or an error about a credential (`ErrInvalidToken`,
/// `ERRCODE_INVALID_PASSWORD`): the binding holds that key or code.
pub(crate) const NON_HOLDER_PREFIXES: &[&str] = &[
    "arg", "attr", "col", "column", "env", "err", "errcode", "error", "field", "flag", "form",
    "json", "label", "msg", "param", "query", "xml", "yaml",
];

/// The last word of the name is what the binding holds: `secretPath` holds
/// a path and `passwordMinLength` a length, while `dbPassword` and
/// `GitHubToken` hold credentials.
fn names_a_credential(segs: &[String]) -> Option<CredentialKind> {
    if segs.len() > 1 && NON_HOLDER_PREFIXES.contains(&segs[0].as_str()) {
        return None;
    }
    let (last, rest) = segs.split_last()?;
    let prev = rest.last().map(String::as_str).unwrap_or("");
    let issued = match last.as_str() {
        "key" if CHOSEN_KEY_QUALIFIERS.contains(&prev) => false,
        "key" if ISSUED_KEY_QUALIFIERS.contains(&prev) => true,
        "key" => return None,
        "token" if NON_CREDENTIAL_TOKEN_QUALIFIERS.contains(&prev) => return None,
        word if CHOSEN_NOUNS.contains(&word) => false,
        word if ISSUED_NOUNS.contains(&word) => true,
        _ => return None,
    };
    Some(if issued {
        CredentialKind::Issued
    } else {
        CredentialKind::Chosen
    })
}

/// Whether the name split into `segs` ends in a credential noun, with the
/// exclusions of [`names_a_credential`].
pub(crate) fn names_credential(segs: &[String]) -> bool {
    names_a_credential(segs).is_some()
}

/// Whether a value is a single credential noun (`passwd`, `api_key`): it
/// names the field it would fill.  `password1` and `secret!` hold one.
fn is_credential_noun(value: &str) -> bool {
    if !value
        .chars()
        .all(|c| c.is_ascii_alphabetic() || c == '_' || c == '-')
    {
        return false;
    }
    let joined = segments(value).concat();
    joined == "pass"
        || CHOSEN_NOUNS.contains(&joined.as_str())
        || ISSUED_NOUNS.contains(&joined.as_str())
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
    "dummy",
    "fake",
];

/// File extensions of key, certificate and config files: a value ending in
/// one names the file a secret is read from.
const FILE_EXTENSIONS: &[&str] = &[
    ".pem", ".key", ".crt", ".cer", ".der", ".p12", ".pfx", ".jks", ".json", ".yaml", ".yml",
    ".toml", ".txt", ".env", ".conf", ".ini",
];

fn value_may_be_credential(
    raw: &str,
    name_segs: &[String],
    kind: CredentialKind,
    as_bytes: bool,
) -> bool {
    let Some(value) = strip_auth_scheme(raw.trim()) else {
        return false;
    };
    // A PEM private key block spans lines and words.
    if value.contains("-----BEGIN") && value.contains("PRIVATE KEY-----") {
        return true;
    }
    if value.chars().count() < MIN_CREDENTIAL_LEN
        || value.chars().any(char::is_whitespace)
        || is_filler(value)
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
        || is_option_list(value)
        || is_anchored_pattern(value)
    {
        return false;
    }
    // A `[]byte` conversion is key material, so the checks below, which
    // tell a name or label from a credential, do not apply to it.
    if as_bytes {
        return true;
    }
    // A label that repeats the binding's own words (`GrantTypePassword =
    // "password"`, `ClientSecret = "client_secret"`) or is a credential
    // noun (`fieldPassword = "passwd"`) names the credential instead of
    // holding it.
    if repeats_name(value, name_segs) || is_credential_noun(value) {
        return false;
    }
    // People choose passwords and secrets that are words (`"letmein"`), but
    // an issued token or key is never one.
    kind == CredentialKind::Chosen || !is_word(value)
}

/// A word, keyword or snake_case identifier (`select`, `Jeton`,
/// `email_verify`).  Mixed case after the first letter (`dXNlcjpwYXNz`) is
/// encoded data.
fn is_word(value: &str) -> bool {
    let mut chars = value.chars();
    chars
        .next()
        .is_some_and(|c| c.is_ascii_alphabetic() || c == '_')
        && chars.all(|c| c.is_ascii_lowercase() || c == '_')
}

/// No more than one distinct letter or digit: `****`, `0000-0000`.
fn is_filler(value: &str) -> bool {
    let mut alnum = value.chars().filter(|c| c.is_alphanumeric());
    match alnum.next() {
        Some(first) => alnum.all(|c| c == first),
        None => true,
    }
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
        || lower.starts_with("urn:")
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

/// `X-Vault-Token` or `x-api-key`, an HTTP header or gRPC metadata name.
/// Capitalised words only, so `S3cr3t-Adm1n` stays.
fn is_header_name(value: &str) -> bool {
    let capitalised = value.contains('-')
        && value.split('-').all(|p| {
            p.starts_with(|c: char| c.is_ascii_uppercase())
                && p.chars().all(|c| c.is_ascii_alphabetic())
        });
    let lowercase = value.strip_prefix("x-").is_some_and(|rest| {
        rest.split('-')
            .all(|p| !p.is_empty() && p.chars().all(|c| c.is_ascii_lowercase()))
    });
    capitalised || lowercase
}

/// `required,min=8` or `read,write`: a list of options or scopes.
/// `admin:pw1,root:pw2` lists credentials and stays.
fn is_option_list(value: &str) -> bool {
    value.contains(',')
        && value.split(',').all(|item| {
            let name = item.split_once('=').map_or(item, |(name, _)| name);
            !name.is_empty() && name.chars().all(|c| c.is_ascii_lowercase() || c == '_')
        })
}

/// `^[a-z]+$`, a regular expression, or `{token}`, a template slot.
fn is_anchored_pattern(value: &str) -> bool {
    (value.starts_with('^') && value.ends_with('$'))
        || (value.starts_with('{') && value.ends_with('}'))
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
        names_a_credential(&segments(name)).is_some()
    }

    fn credential(name: &str, value: &str) -> bool {
        let segs = segments(name);
        let kind = names_a_credential(&segs).unwrap_or(CredentialKind::Chosen);
        value_may_be_credential(value, &segs, kind, false)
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
            "formPassword",
            "paramToken",
            "queryAPIKey",
            "ErrInvalidToken",
            "ERRCODE_INVALID_PASSWORD",
        ] {
            assert!(!named(name), "{name}");
        }
    }

    #[test]
    fn credential_values() {
        for (name, value) in [
            ("apiKey", "sk-live-4eC39HqLyjWDarjtT1zdp7dc"),
            ("password", "admin123!"),
            ("password", "S3cr3t-Adm1n"),
            ("password", "letmein"),
            ("jwtSecret", "mysecret"),
            ("jwtSecret", "my_secret_key"),
            ("Authorization", "Bearer abc123def456"),
            ("Authorization", "Basic dXNlcjpwYXNz"),
            ("secret", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"),
            ("jwtSecret", "my-jwt-signing-key"),
            ("AdminToken", "secret-admin-token"),
            ("password", "password123"),
            ("dsnPassword", "postgres://app:hunter2@db/app"),
            ("accessKey", "AKIAIOSFODNN7EXAMPLE"),
            ("SecretKey", "!#@FDEWREWR&*("),
            ("users", "admin:pw1,root:pw2"),
            (
                "privateKey",
                "-----BEGIN RSA PRIVATE KEY-----\\nMIIEowIBAAKCAQEAu1SU1L\\n-----END RSA PRIVATE KEY-----",
            ),
        ] {
            assert!(credential(name, value), "{name} = {value:?}");
        }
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
            ("Authorization", "Bearer {token}"),
            ("secretPath", "/run/secrets/db"),
            ("privateKey", "server.pem"),
            ("tokenURL", "https://example.com/oauth/token"),
            (
                "TokenTypeIDToken",
                "urn:ietf:params:oauth:token-type:id_token",
            ),
            ("password", "DB_PASSWORD"),
            ("sectionToken", "THESECTION"),
            ("tplResetPassword", "user/auth/reset_passwd"),
            ("vaultToken", "X-Vault-Token"),
            ("headerToken", "x-auth-token"),
            ("password", "settings.password"),
            ("GrantTypePassword", "password"),
            ("ClientSecret", "client_secret"),
            ("APIKey", "apikey"),
            ("fieldPassword", "passwd"),
            ("password", "none"),
            ("password", "dummy-pass-1"),
            ("token", "select"),
            ("token", "Jeton"),
            ("authToken", "access_token"),
            ("emailVerifyToken", "email_verify"),
            ("password", "required,min=8"),
            ("token", "^[a-z]+$"),
            ("nilToken", "00000000-0000-0000-0000-000000000000"),
        ] {
            assert!(!credential(name, value), "{name} = {value:?}");
        }
    }

    #[test]
    fn byte_conversion_keeps_a_word() {
        let segs = segments("jwtSecret");
        let chosen = CredentialKind::Chosen;
        assert!(value_may_be_credential("secret", &segs, chosen, true));
        assert!(!value_may_be_credential("secret", &segs, chosen, false));
        let segs = segments("hmacToken");
        let issued = CredentialKind::Issued;
        assert!(value_may_be_credential(
            "signing_token",
            &segs,
            issued,
            true
        ));
        assert!(!value_may_be_credential(
            "signing_token",
            &segs,
            issued,
            false
        ));
    }
}
