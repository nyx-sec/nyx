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

mod fixed_iv;
pub(crate) use fixed_iv::{FixedIvs, STATIC_IV};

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
