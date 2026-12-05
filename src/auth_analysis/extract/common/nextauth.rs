//! NextAuth options and adapter object recognition.

use super::{named_children, text};
use tree_sitter::Node;

/// True when the function body at `node` is a NextAuth authority
/// surface.  Recognises two shapes:
///
///   1. An object literal with a `callbacks: { ... }` property whose
///      nested entries name at least one canonical NextAuth callback
///      (`signIn`, `session`, `jwt`, `redirect`, `authorize`,
///      `authorized`).  Matches the cal.com idiom
///      `export const getOptions = (...) => ({ callbacks: { ... } })`.
///
///   2. An object literal whose entries name at least one distinctive
///      NextAuth Adapter method (`getUserByAccount`, `linkAccount`,
///      `unlinkAccount`, `createVerificationToken`,
///      `useVerificationToken`, `getSessionAndUser`) AND at least one
///      other canonical Adapter method.  Matches the cal.com idiom
///      `function CalComAdapter(prisma): Adapter { return { ... } }`
///      where the returned Adapter object holds the implementation.
///
/// In both shapes the inner method bodies are NOT enumerated as
/// separate units (object method shorthands stay anonymous), so every
/// identity-resolution operation from the inner methods accumulates
/// onto the outer factory's unit.  Without this flag the outer unit's
/// name is `getOptions` / `CalComAdapter`, so `is_nextauth_callback_unit`
/// cannot match by name and the missing-ownership rule fires on every
/// identity lookup inside the surface.
///
/// JS/TS-only by construction (matches `object` / `pair` /
/// `method_definition` / `shorthand_property_identifier` node kinds).
/// Returns false on other languages.
pub(super) fn body_returns_nextauth_options(node: Node<'_>, bytes: &[u8]) -> bool {
    fn scan(node: Node<'_>, bytes: &[u8]) -> bool {
        if matches!(node.kind(), "object" | "object_expression")
            && (object_has_nextauth_callbacks_property(node, bytes)
                || object_is_nextauth_adapter(node, bytes))
        {
            return true;
        }
        for child in named_children(node) {
            if scan(child, bytes) {
                return true;
            }
        }
        false
    }
    scan(node, bytes)
}

fn object_has_nextauth_callbacks_property(node: Node<'_>, bytes: &[u8]) -> bool {
    for entry in named_children(node) {
        let Some((key_text, value_node)) = object_entry_key_value(entry, bytes) else {
            continue;
        };
        if key_text != "callbacks" {
            continue;
        }
        if matches!(value_node.kind(), "object" | "object_expression")
            && object_contains_nextauth_callback_method(value_node, bytes)
        {
            return true;
        }
    }
    false
}

fn object_contains_nextauth_callback_method(node: Node<'_>, bytes: &[u8]) -> bool {
    for entry in named_children(node) {
        if entry.kind() == "method_definition" {
            if let Some(name_node) = entry.child_by_field_name("name") {
                let name = text(name_node, bytes);
                if is_nextauth_callback_name(&name) {
                    return true;
                }
            }
            continue;
        }
        if let Some((key_text, _value_node)) = object_entry_key_value(entry, bytes)
            && is_nextauth_callback_name(&key_text)
        {
            return true;
        }
    }
    false
}

fn object_entry_key_value<'a>(entry: Node<'a>, bytes: &[u8]) -> Option<(String, Node<'a>)> {
    match entry.kind() {
        "pair" => {
            let key = entry.child_by_field_name("key")?;
            let value = entry.child_by_field_name("value")?;
            Some((object_key_text(key, bytes), value))
        }
        "method_definition" => {
            let name = entry.child_by_field_name("name")?;
            Some((text(name, bytes), entry))
        }
        _ => None,
    }
}

fn object_key_text(node: Node<'_>, bytes: &[u8]) -> String {
    match node.kind() {
        "property_identifier" | "identifier" | "shorthand_property_identifier" => text(node, bytes),
        "string" | "string_literal" => {
            let raw = text(node, bytes);
            raw.trim_matches(|c| c == '"' || c == '\'' || c == '`')
                .to_string()
        }
        "computed_property_name" => {
            if let Some(inner) = node.named_child(0) {
                object_key_text(inner, bytes)
            } else {
                String::new()
            }
        }
        _ => text(node, bytes),
    }
}

fn is_nextauth_callback_name(name: &str) -> bool {
    matches!(
        name,
        "signIn" | "session" | "jwt" | "redirect" | "authorize" | "authorized"
    )
}

/// True when the object literal at `node` looks like a NextAuth
/// Adapter implementation: at least one distinctive Adapter method
/// name AND at least two canonical Adapter method names overall.
/// The distinctive subset (`getUserByAccount`, `linkAccount`,
/// `unlinkAccount`, `createVerificationToken`, `useVerificationToken`,
/// `getSessionAndUser`) names operations that are unique to the
/// NextAuth Adapter contract; the broader canonical set (createUser /
/// getUser / getUserByEmail / updateUser / deleteUser / createSession /
/// updateSession / deleteSession) overlaps with generic CRUD repos, so
/// the distinctive-name witness gates the recognition.
fn object_is_nextauth_adapter(node: Node<'_>, bytes: &[u8]) -> bool {
    let mut distinctive_seen = false;
    let mut total = 0_usize;
    for entry in named_children(node) {
        let Some(key_text) = adapter_object_entry_key(entry, bytes) else {
            continue;
        };
        if !is_nextauth_adapter_method_name(&key_text) {
            continue;
        }
        total += 1;
        if is_nextauth_adapter_distinctive_method_name(&key_text) {
            distinctive_seen = true;
        }
    }
    distinctive_seen && total >= 2
}

fn adapter_object_entry_key(entry: Node<'_>, bytes: &[u8]) -> Option<String> {
    match entry.kind() {
        "method_definition" => entry
            .child_by_field_name("name")
            .map(|n| object_key_text(n, bytes)),
        "pair" => entry
            .child_by_field_name("key")
            .map(|n| object_key_text(n, bytes)),
        "shorthand_property_identifier" => Some(text(entry, bytes)),
        _ => None,
    }
}

fn is_nextauth_adapter_method_name(name: &str) -> bool {
    matches!(
        name,
        "createUser"
            | "getUser"
            | "getUserByEmail"
            | "getUserByAccount"
            | "updateUser"
            | "deleteUser"
            | "linkAccount"
            | "unlinkAccount"
            | "createSession"
            | "getSessionAndUser"
            | "updateSession"
            | "deleteSession"
            | "createVerificationToken"
            | "useVerificationToken"
    )
}

fn is_nextauth_adapter_distinctive_method_name(name: &str) -> bool {
    matches!(
        name,
        "getUserByAccount"
            | "linkAccount"
            | "unlinkAccount"
            | "createVerificationToken"
            | "useVerificationToken"
            | "getSessionAndUser"
    )
}
