//! Go broken cipher constructors.
//!
//! `des.NewCipher`, `rc4.NewCipher` and the legacy 64-bit block ciphers of
//! `golang.org/x/crypto` (Blowfish, CAST5, TEA, XTEA) build a cipher that no
//! longer protects data, whatever key or mode the caller picks.  The call
//! itself is the weakness, so the rule reports it without following the
//! key, and it is not part of the weak-hash purpose check.
//!
//! The query matches any `pkg.NewCipher(..)`; [`constructor_severity`]
//! keeps the call only when `pkg` names an import of one of those packages
//! and no local declaration shadows it.  `aes.NewCipher`, a local or field
//! named `des`, and a project package of the same name stay silent, while an
//! aliased import (`legacy "crypto/des"`) still reports. Triple DES carries
//! a lower severity than single DES or RC4. The rule excludes
//! `blowfish.NewSaltedCipher`: it is the bcrypt key schedule
//! (`x/crypto/bcrypt`, bcrypt_pbkdf), a password hash rather than a cipher
//! that encrypts data.

use crate::evidence::Confidence;
use crate::patterns::{Pattern, PatternCategory, PatternTier, Severity};
use tree_sitter::Node;

pub(crate) const RULE_ID: &str = "go.crypto.weak_cipher";

pub(super) const PATTERN: Pattern = Pattern {
    id: RULE_ID,
    description: "Legacy cipher constructor (DES, Triple DES, RC4, Blowfish, CAST5, TEA or XTEA)",
    query: r#"(selector_expression
                 operand: (identifier) @pkg
                 field: (field_identifier) @f
                   (#match? @f "^(NewCipher|NewTripleDESCipher|NewCipherWithRounds)$"))
               @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

pub(crate) const STATIC_IV: Pattern = Pattern {
    id: "go.crypto.static_iv",
    description: "A fixed initialization vector is used for CBC or CFB encryption",
    query: r#"(call_expression function: (selector_expression field: (field_identifier) @f)
                    (#any-of? @f "NewCBCEncrypter" "NewCFBEncrypter")) @vuln"#,
    severity: Severity::Medium,
    tier: PatternTier::A,
    category: PatternCategory::Crypto,
    confidence: Confidence::High,
};

/// A freshly allocated, zero-filled IV or a byte slice with a literal value.
/// An IV in a named local must have no use other than its declaration and
/// this read, including addresses, slice aliases and calls in nested blocks.
/// Mutable package storage needs a package-wide write proof.
pub(crate) fn fixed_iv(call: Node<'_>, code: &[u8]) -> bool {
    let Some((pkg, "NewCBCEncrypter" | "NewCFBEncrypter")) =
        crate::labels::go_package_call(call, code)
    else {
        return false;
    };
    if imported_path(call, pkg, code) != Some("crypto/cipher") {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut actuals = args
        .named_children(&mut cursor)
        .filter(|n| n.kind() != "comment");
    let Some(iv) = actuals.nth(1) else {
        return false;
    };
    if actuals.next().is_some() {
        return false;
    }
    let mut value = iv;
    if iv.kind() == "identifier" {
        let Ok(name) = iv.utf8_text(code) else {
            return false;
        };
        let Some(binding) = crate::labels::go_local_binding(iv, name, code) else {
            return false;
        };
        let mut ancestors = std::iter::successors(binding.parent(), |n| n.parent());
        let Some(decl) = ancestors.find(|n| {
            matches!(
                n.kind(),
                "short_var_declaration" | "var_spec" | "parameter_declaration"
            )
        }) else {
            return false;
        };
        let Some((initial, None)) = crate::labels::go_bound_expression(decl, name, code) else {
            return false;
        };
        let Some(scope) = ancestors.find(|n| n.kind() == "block") else {
            return false;
        };
        if !only_iv_read(scope, binding, iv, code) {
            return false;
        }
        value = initial;
    }
    literal_iv(value, code)
}

fn only_iv_read(scope: Node<'_>, binding: Node<'_>, read: Node<'_>, code: &[u8]) -> bool {
    let mut pending = vec![scope];
    let name = read.utf8_text(code).ok();
    // The point-only AST rule can decline large bodies without a data-flow proof.
    // Bound the scan separately from source byte length to cover generated expressions.
    for _ in 0..2048 {
        let Some(n) = pending.pop() else {
            return true;
        };
        if n.kind() == "identifier" && n != binding && n != read && n.utf8_text(code).ok() == name {
            return false;
        }
        if n.named_child_count() > 2048 - pending.len() {
            return false;
        }
        pending.extend(n.named_children(&mut n.walk()));
    }
    false
}

fn literal_iv(value: Node<'_>, code: &[u8]) -> bool {
    let is_bytes = |ty: Node<'_>| {
        ty.kind() == "slice_type"
            && ty
                .child_by_field_name("element")
                .is_some_and(|el| matches!(el.utf8_text(code), Ok("byte" | "uint8")))
    };
    match value.kind() {
        "type_conversion_expression" => {
            value.child_by_field_name("type").is_some_and(is_bytes)
                && value.child_by_field_name("operand").is_some_and(|v| {
                    matches!(
                        v.kind(),
                        "interpreted_string_literal" | "raw_string_literal"
                    ) && v.end_byte() > v.start_byte() + 2
                })
        }
        "composite_literal" => {
            value.child_by_field_name("type").is_some_and(is_bytes)
                && value
                    .child_by_field_name("body")
                    .is_some_and(|b| b.named_child(0).is_some())
                && crate::labels::go_composite_of_literals(value)
        }
        "call_expression" => {
            let Some(fun) = value.child_by_field_name("function") else {
                return false;
            };
            if fun.kind() != "identifier"
                || fun.utf8_text(code) != Ok("make")
                || crate::labels::go_name_bound_locally(fun, "make", code)
            {
                return false;
            }
            let Some(args) = value.child_by_field_name("arguments") else {
                return false;
            };
            let mut cursor = args.walk();
            let mut vals = args
                .named_children(&mut cursor)
                .filter(|n| n.kind() != "comment");
            vals.next().is_some_and(is_bytes)
                && vals.next().is_some_and(|len| {
                    len.kind() == "int_literal" && matches!(len.utf8_text(code), Ok("8" | "16"))
                        || len.kind() == "selector_expression"
                            && len
                                .child_by_field_name("field")
                                .is_some_and(|n| n.utf8_text(code) == Ok("BlockSize"))
                            && len.child_by_field_name("operand").is_some_and(|n| {
                                n.kind() == "identifier"
                                    && n.utf8_text(code).ok().is_some_and(|pkg| {
                                        !crate::labels::go_name_bound_locally(n, pkg, code)
                                            && matches!(
                                                imported_path(n, pkg, code),
                                                Some("crypto/aes" | "crypto/des")
                                            )
                                    })
                            })
                })
        }
        _ => false,
    }
}

/// The severity of a deprecated cipher constructor. The callee must be
/// `pkg.F` with `pkg` a package qualifier no local declaration binds
/// ([`crate::labels::go_package_call`]) and `pkg` names an import of one of
/// the modelled packages, with `F` a constructor of that package.
pub(crate) fn constructor_severity(selector: Node, code: &[u8]) -> Option<Severity> {
    let mut function = selector;
    let mut call = function.parent()?;
    while call.kind() == "parenthesized_expression" {
        function = call;
        call = call.parent()?;
    }
    if call.kind() != "call_expression" || call.child_by_field_name("function") != Some(function) {
        return None;
    }
    let (package, function) = crate::labels::go_package_call(call, code)?;
    let path = imported_path(call, package, code)?;
    match (path, function) {
        ("crypto/des", "NewTripleDESCipher") => Some(Severity::Low),
        (
            "crypto/des"
            | "crypto/rc4"
            | "golang.org/x/crypto/blowfish"
            | "golang.org/x/crypto/cast5"
            | "golang.org/x/crypto/xtea",
            "NewCipher",
        )
        | ("golang.org/x/crypto/tea", "NewCipher" | "NewCipherWithRounds") => {
            Some(Severity::Medium)
        }
        _ => None,
    }
}

/// The import path the file of `at` binds to the qualifier `name`: an
/// explicit alias, or the last path element for an unaliased import (every
/// modelled package is named after it).  `_` and `.` imports bind no
/// qualifier.
fn imported_path<'c>(at: Node, name: &str, code: &'c [u8]) -> Option<&'c str> {
    let mut root = at;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut cursor = root.walk();
    let mut specs = Vec::new();
    for decl in root.named_children(&mut cursor) {
        match decl.kind() {
            "import_declaration" => {}
            "package_clause" | "comment" => continue,
            // Go puts every import before the first other declaration.
            _ => break,
        }
        let mut dw = decl.walk();
        for child in decl.named_children(&mut dw) {
            match child.kind() {
                "import_spec" => specs.push(child),
                "import_spec_list" => {
                    let mut lw = child.walk();
                    specs.extend(
                        child
                            .named_children(&mut lw)
                            .filter(|s| s.kind() == "import_spec"),
                    );
                }
                _ => {}
            }
        }
    }
    specs.into_iter().find_map(|spec| {
        let path = spec
            .child_by_field_name("path")?
            .utf8_text(code)
            .ok()?
            .trim_matches(|c| c == '"' || c == '`');
        let local = match spec.child_by_field_name("name") {
            Some(n) if n.kind() == "package_identifier" => n.utf8_text(code).ok()?,
            Some(_) => return None,
            None => path.rsplit('/').next()?,
        };
        (local == name).then_some(path)
    })
}
