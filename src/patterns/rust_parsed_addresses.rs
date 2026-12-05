//! Local uses of addresses parsed from text. Keep integer/pointer round trips
//! and numeric handles outside this rule until their origin can be established.
use super::{CrateScope, StandardPath, name_field, resolves_to_std_path, type_path};
use std::{cell::RefCell, collections::HashMap};
use tree_sitter::Node;

fn named(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|n| !n.is_extra())
}

fn unwrap(mut n: Node<'_>) -> Node<'_> {
    while matches!(n.kind(), "parenthesized_expression" | "try_expression") {
        let Some(value) = named(n).next() else { break };
        n = value;
    }
    n
}

fn integer(ty: Node<'_>, bytes: &[u8], scope: CrateScope) -> bool {
    let Some(path) = type_path(ty, bytes) else {
        return false;
    };
    matches!(
        path.rsplit("::").next(),
        Some(
            "usize"
                | "isize"
                | "u8"
                | "u16"
                | "u32"
                | "u64"
                | "u128"
                | "i8"
                | "i16"
                | "i32"
                | "i64"
                | "i128"
        )
    ) && resolves_to_std_path(ty, bytes, path, StandardPath::Primitive, scope)
}

fn parsed(mut expr: Node<'_>, annotated: bool, bytes: &[u8], scope: CrateScope) -> bool {
    loop {
        expr = unwrap(expr);
        let Some(mut function) = expr.child_by_field_name("function") else {
            return false;
        };
        let generic = function.child_by_field_name("type_arguments");
        if function.kind() == "generic_function" {
            let Some(inner) = function.child_by_field_name("function") else {
                return false;
            };
            function = inner;
        }
        if function.kind() == "scoped_identifier" {
            return name_field(function, "name", bytes) == Some("from_str_radix")
                && function
                    .child_by_field_name("path")
                    .is_some_and(|p| integer(p, bytes, scope))
                && expr
                    .child_by_field_name("arguments")
                    .and_then(|args| named(args).next())
                    .is_some_and(|v| {
                        !matches!(unwrap(v).kind(), "raw_string_literal" | "string_literal")
                    });
        }
        let Some(input) = function.child_by_field_name("value") else {
            return false;
        };
        match name_field(function, "field", bytes) {
            Some("unwrap" | "expect" | "unwrap_or" | "unwrap_or_default") => expr = input,
            Some("parse") => {
                return (annotated
                    || generic
                        .and_then(|g| named(g).next())
                        .is_some_and(|t| integer(t, bytes, scope)))
                    && !matches!(
                        unwrap(input).kind(),
                        "string_literal" | "raw_string_literal"
                    );
            }
            _ => return false,
        }
    }
}

fn consumed(cast: Node<'_>, bytes: &[u8], scope: CrateScope) -> bool {
    let mut value = cast;
    while let Some(parent) = value.parent() {
        match parent.kind() {
            "parenthesized_expression" => value = parent,
            "unary_expression" => return parent.child(0).is_some_and(|op| op.kind() == "*"),
            "field_expression" => {
                return name_field(parent, "field", bytes).is_some_and(|m| {
                    matches!(
                        m,
                        "read"
                            | "read_unaligned"
                            | "read_volatile"
                            | "write"
                            | "write_unaligned"
                            | "write_volatile"
                            | "drop_in_place"
                            | "replace"
                    )
                }) && parent
                    .parent()
                    .is_some_and(|call| call.child_by_field_name("function") == Some(parent));
            }
            "arguments" if named(parent).next() == Some(value) => {
                let Some(mut f) = parent
                    .parent()
                    .and_then(|call| call.child_by_field_name("function"))
                else {
                    return false;
                };
                if f.kind() == "generic_function" {
                    let Some(inner) = f.child_by_field_name("function") else {
                        return false;
                    };
                    f = inner;
                }
                let Some(owner) = f.child_by_field_name("path") else {
                    return false;
                };
                let Some(path) = crate::rust_resolve::lexical_module_path(owner, bytes) else {
                    return false;
                };
                let target = match name_field(f, "name", bytes) {
                    Some(
                        "read" | "read_unaligned" | "read_volatile" | "write" | "write_unaligned"
                        | "write_volatile" | "drop_in_place" | "replace",
                    ) => StandardPath::Pointer,
                    Some("from_raw_parts" | "from_raw_parts_mut") => StandardPath::Slice,
                    Some("from_raw") => StandardPath::Box,
                    _ => return false,
                };
                return resolves_to_std_path(owner, bytes, path, target, scope);
            }
            _ => return false,
        }
    }
    false
}

#[derive(Default)]
struct Bindings {
    declarations: HashMap<String, Vec<(usize, usize)>>,
    complex_pattern: Option<usize>,
}

impl Bindings {
    fn collect(block: Node<'_>, bytes: &[u8]) -> Self {
        let mut bindings = Self::default();
        for n in named(block).filter(|n| n.kind() == "let_declaration") {
            let Some(p) = n.child_by_field_name("pattern") else {
                continue;
            };
            if p.kind() == "identifier"
                && let Ok(name) = p.utf8_text(bytes)
            {
                bindings
                    .declarations
                    .entry(name.to_owned())
                    .or_default()
                    .push((n.start_byte(), n.end_byte()));
            } else {
                bindings.complex_pattern.get_or_insert(n.end_byte());
            }
        }
        bindings
    }
}

#[derive(Default)]
pub(crate) struct ParsedAddresses(RefCell<HashMap<usize, Bindings>>);

impl ParsedAddresses {
    pub(crate) fn matches(&self, cast: Node<'_>, bytes: &[u8], scope: CrateScope) -> bool {
        if !consumed(cast, bytes, scope) {
            return false;
        }
        let Some(expr) = cast.child_by_field_name("value").map(unwrap) else {
            return false;
        };
        if expr.kind() != "identifier" {
            return parsed(expr, false, bytes, scope);
        }
        let Ok(name) = expr.utf8_text(bytes) else {
            return false;
        };
        let mut n = cast;
        let mut scopes = self.0.borrow_mut();
        while let Some(parent) = n.parent() {
            match parent.kind() {
                "block" => {
                    let bindings = scopes
                        .entry(parent.id())
                        .or_insert_with(|| Bindings::collect(parent, bytes));
                    if bindings
                        .complex_pattern
                        .is_some_and(|p| p <= n.start_byte())
                    {
                        return false;
                    }
                    if let Some(defs) = bindings.declarations.get(name) {
                        let position = defs.partition_point(|(_, end)| *end <= n.start_byte());
                        if let Some((lo, hi)) = position.checked_sub(1).and_then(|i| defs.get(i)) {
                            let Some(decl) = parent.descendant_for_byte_range(*lo, *hi) else {
                                return false;
                            };
                            if named(decl).any(|v| v.kind() == "mutable_specifier") {
                                return false;
                            }
                            let annotated = decl
                                .child_by_field_name("type")
                                .is_some_and(|t| integer(t, bytes, scope));
                            return decl
                                .child_by_field_name("value")
                                .is_some_and(|v| parsed(v, annotated, bytes, scope));
                        }
                    }
                }
                "closure_expression" | "function_item" | "match_arm" | "for_expression"
                | "while_expression" => return false,
                "if_expression"
                    if parent
                        .child_by_field_name("condition")
                        .is_some_and(|c| matches!(c.kind(), "let_condition" | "let_chain")) =>
                {
                    return false;
                }
                _ => {}
            }
            n = parent;
        }
        false
    }
}
