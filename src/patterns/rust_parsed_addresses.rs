//! Local uses of addresses parsed from text. Keep integer/pointer round trips
//! and numeric handles outside this rule until their origin can be established.
use super::{CrateScope, StandardPath, name_field, resolves_to_std_path, type_path};
use crate::cfg::rust_format_dirs::{StringAccessor, method};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap},
};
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

fn text_transform_arity(member: &str) -> Option<usize> {
    match member {
        "as_str" | "trim" | "trim_start" | "trim_end" | "to_owned" | "clone" => Some(0),
        "trim_start_matches" | "trim_end_matches" => Some(1),
        _ => None,
    }
}

/// A by-value implementation on String can precede a method reached through
/// Deref. Check lexical trait declarations and imports at the method call.
fn ambiguous_method(mut site: Node, member: &str, bytes: &[u8], scope: CrateScope) -> bool {
    loop {
        if matches!(site.kind(), "block" | "declaration_list" | "source_file") {
            let mut conditional = BTreeSet::new();
            let imports = crate::rust_resolve::lexical_scope_uses(bytes, site, &mut conditional);
            if !conditional.is_empty()
                || !imports.wildcards.is_empty()
                || imports.aliases.values().any(|path| {
                    // Standard imports such as std::io::Read do not supply a
                    // custom parse or change the built-in string operations.
                    if member == "parse" || text_transform_arity(member).is_some() {
                        return !resolves_to_std_path(
                            site,
                            bytes,
                            path.clone(),
                            StandardPath::Library,
                            scope,
                        );
                    }
                    let target = match path.rsplit("::").next() {
                        Some("ptr") => StandardPath::Pointer,
                        Some("slice") => StandardPath::Slice,
                        Some("Box") => StandardPath::Box,
                        Some("String") => StandardPath::String,
                        _ => return true,
                    };
                    !resolves_to_std_path(site, bytes, path.clone(), target, scope)
                })
                || named(site)
                    .filter(|item| item.kind() == "trait_item")
                    .filter_map(|item| item.child_by_field_name("body"))
                    .any(|body| {
                        named(body).any(|item| name_field(item, "name", bytes) == Some(member))
                    })
                || super::has_item_macro(site)
            {
                return true;
            }
            if super::module_scope(site) {
                break;
            }
        }
        let Some(parent) = site.parent() else { break };
        site = parent;
    }
    false
}

fn text_type(mut ty: Node, bytes: &[u8], scope: CrateScope) -> bool {
    if ty.kind() == "reference_type" {
        let Some(inner) = ty.child_by_field_name("type") else {
            return false;
        };
        ty = inner;
    }
    type_path(ty, bytes).is_some_and(|path| {
        let target = if path.rsplit("::").next() == Some("str") {
            StandardPath::Str
        } else {
            StandardPath::String
        };
        resolves_to_std_path(ty, bytes, path, target, scope)
    })
}

fn dereference_load(mut place: Node) -> bool {
    while let Some(parent) = place.parent() {
        match parent.kind() {
            "parenthesized_expression" => place = parent,
            "field_expression" if parent.child_by_field_name("value") == Some(place) => {
                place = parent
            }
            "reference_expression" => {
                return !parent
                    .children(&mut parent.walk())
                    .any(|n| n.kind() == "raw");
            }
            "let_declaration"
                if parent
                    .child_by_field_name("pattern")
                    .is_some_and(|n| n.kind() == "_") =>
            {
                return false;
            }
            _ => break,
        }
    }
    true
}

fn consumed(mut value: Node<'_>, mutable: bool, bytes: &[u8], scope: CrateScope) -> bool {
    while let Some(parent) = value.parent() {
        match parent.kind() {
            "parenthesized_expression" => value = parent,
            "unary_expression" => {
                return parent.child(0).is_some_and(|op| op.kind() == "*")
                    && dereference_load(parent);
            }
            "field_expression" => {
                let Some(call) = parent.parent() else {
                    return false;
                };
                let Some((receiver, member, args)) = method(call, bytes) else {
                    return false;
                };
                if receiver != value {
                    return false;
                }
                let argc = named(args).count();
                return matches!(
                    (member, argc),
                    ("read" | "read_unaligned" | "read_volatile", 0)
                ) || mutable
                    && matches!(
                        (member, argc),
                        (
                            "write" | "write_unaligned" | "write_volatile" | "replace",
                            1
                        ) | ("drop_in_place", 0)
                    );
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
    opaque_binding: Option<usize>,
}

impl Bindings {
    fn collect(block: Node<'_>, bytes: &[u8]) -> Self {
        let mut bindings = Self::default();
        for n in named(block) {
            if n.kind() == "macro_invocation"
                || (n.kind() == "expression_statement"
                    && named(n)
                        .next()
                        .is_some_and(|v| v.kind() == "macro_invocation"))
            {
                // A statement macro can introduce a binding passed by the caller.
                bindings.opaque_binding.get_or_insert(n.end_byte());
            }
            if n.kind() != "let_declaration" {
                continue;
            }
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
                bindings.opaque_binding.get_or_insert(n.end_byte());
            }
        }
        bindings
    }
}

#[derive(Default)]
pub(crate) struct ParsedAddresses(RefCell<HashMap<usize, Bindings>>);

impl ParsedAddresses {
    fn binding<'a>(&self, ident: Node<'a>, bytes: &[u8]) -> Option<Node<'a>> {
        let name = ident.utf8_text(bytes).ok()?;
        let mut n = ident;
        let mut scopes = self.0.borrow_mut();
        while let Some(parent) = n.parent() {
            match parent.kind() {
                "block" => {
                    let bindings = scopes
                        .entry(parent.id())
                        .or_insert_with(|| Bindings::collect(parent, bytes));
                    if bindings.opaque_binding.is_some_and(|p| p <= n.start_byte()) {
                        return None;
                    }
                    if let Some(defs) = bindings.declarations.get(name) {
                        let position = defs.partition_point(|(_, end)| *end <= n.start_byte());
                        if let Some((lo, hi)) = position.checked_sub(1).and_then(|i| defs.get(i)) {
                            let decl = parent.descendant_for_byte_range(*lo, *hi)?;
                            return (!named(decl).any(|v| v.kind() == "mutable_specifier"))
                                .then_some(decl);
                        }
                    }
                }
                "function_item" => {
                    return named(parent.child_by_field_name("parameters")?).find(|p| {
                        !named(*p).any(|n| n.kind() == "mutable_specifier")
                            && name_field(*p, "pattern", bytes) == Some(name)
                    });
                }
                "closure_expression" | "match_arm" | "for_expression" | "while_expression" => {
                    return None;
                }
                "if_expression"
                    if parent
                        .child_by_field_name("condition")
                        .is_some_and(|c| matches!(c.kind(), "let_condition" | "let_chain")) =>
                {
                    return None;
                }
                _ => {}
            }
            n = parent;
        }
        None
    }

    fn variable_text(
        &self,
        mut value: Node,
        bytes: &[u8],
        scope: CrateScope,
        getter: &impl Fn(&StringAccessor) -> bool,
    ) -> bool {
        loop {
            value = unwrap(value);
            if value.kind() == "identifier" {
                let Some(decl) = self.binding(value, bytes) else {
                    return false;
                };
                if decl.kind() == "parameter" {
                    return decl
                        .child_by_field_name("type")
                        .is_some_and(|ty| text_type(ty, bytes, scope));
                }
                let Some(init) = decl.child_by_field_name("value") else {
                    return false;
                };
                value = init;
                continue;
            }
            let Some((recv, member, args)) = method(value, bytes) else {
                return false;
            };
            if ambiguous_method(value, member, bytes, scope) {
                return false;
            }
            if text_transform_arity(member) == Some(named(args).count()) {
                value = recv;
                continue;
            }
            let Some(param) = self
                .binding(recv, bytes)
                .filter(|p| recv.kind() == "identifier" && p.kind() == "parameter")
            else {
                return false;
            };
            let Some(mut ty) = param.child_by_field_name("type") else {
                return false;
            };
            if ty.kind() == "reference_type" {
                let Some(inner) = ty.child_by_field_name("type") else {
                    return false;
                };
                ty = inner;
            }
            let Some(owner) = type_path(ty, bytes) else {
                return false;
            };
            if !owner.contains("::")
                && std::iter::successors(Some(param), |n| n.parent())
                    .any(|n| n.child_by_field_name("type_parameters").is_some())
            {
                return false;
            }
            return getter(&StringAccessor {
                receiver_type: owner,
                method: member.to_owned(),
            });
        }
    }

    fn parsed(
        &self,
        mut expr: Node,
        annotated: bool,
        bytes: &[u8],
        scope: CrateScope,
        getter: &impl Fn(&StringAccessor) -> bool,
    ) -> bool {
        loop {
            expr = unwrap(expr);
            let Some(mut function) = expr.child_by_field_name("function") else {
                return false;
            };
            let Some(args) = expr.child_by_field_name("arguments") else {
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
                    && named(args).count() == 2
                    && function
                        .child_by_field_name("path")
                        .is_some_and(|p| integer(p, bytes, scope))
                    && named(args)
                        .next()
                        .is_some_and(|v| self.variable_text(v, bytes, scope, getter));
            }
            let Some(input) = function.child_by_field_name("value") else {
                return false;
            };
            match (name_field(function, "field", bytes), named(args).count()) {
                (Some("unwrap" | "unwrap_or_default"), 0) | (Some("expect" | "unwrap_or"), 1) => {
                    expr = input
                }
                (Some("parse"), 0) => {
                    return !ambiguous_method(expr, "parse", bytes, scope)
                        && generic.map_or(annotated, |g| {
                            named(g).next().is_some_and(|t| integer(t, bytes, scope))
                        })
                        && self.variable_text(input, bytes, scope, getter);
                }
                _ => return false,
            }
        }
    }

    pub(crate) fn matches(
        &self,
        cast: Node,
        bytes: &[u8],
        scope: CrateScope,
        getter: &impl Fn(&StringAccessor) -> bool,
    ) -> bool {
        let Some(mut expr) = cast.child_by_field_name("value").map(unwrap) else {
            return false;
        };
        let mut annotated = false;
        if expr.kind() == "identifier" {
            let Some(binding) = self.binding(expr, bytes) else {
                return false;
            };
            annotated = binding
                .child_by_field_name("type")
                .is_some_and(|ty| integer(ty, bytes, scope));
            let Some(init) = binding.child_by_field_name("value") else {
                return false;
            };
            expr = init;
        }
        if !self.parsed(expr, annotated, bytes, scope, getter) {
            return false;
        }
        let mutable = cast
            .child_by_field_name("type")
            .is_some_and(|t| named(t).any(|n| n.kind() == "mutable_specifier"));
        if consumed(cast, mutable, bytes, scope) {
            return true;
        }

        let mut value = cast;
        while let Some(paren) = value
            .parent()
            .filter(|n| n.kind() == "parenthesized_expression")
        {
            value = paren;
        }
        let Some(decl) = value.parent().filter(|n| {
            n.kind() == "let_declaration" && n.child_by_field_name("value") == Some(value)
        }) else {
            return false;
        };
        if decl.child_by_field_name("type").is_some_and(|ty| {
            ty.kind() != "pointer_type"
                || named(ty).any(|n| n.kind() == "mutable_specifier") != mutable
        }) {
            return false;
        }
        let Some(name) = name_field(decl, "pattern", bytes) else {
            return false;
        };
        let mut pending: Vec<_> =
            std::iter::successors(decl.next_named_sibling(), |n| n.next_named_sibling()).collect();
        while let Some(n) = pending.pop() {
            if n.kind() == "identifier"
                && n.utf8_text(bytes) == Ok(name)
                && self.binding(n, bytes) == Some(decl)
                && consumed(n, mutable, bytes, scope)
            {
                return true;
            }
            if !matches!(
                n.kind(),
                "function_item" | "closure_expression" | "token_tree"
            ) {
                pending.extend(named(n));
            }
        }
        false
    }
}
