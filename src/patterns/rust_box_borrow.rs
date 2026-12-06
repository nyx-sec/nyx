use super::{CrateScope, StandardPath, name_field, resolves_to_std_path, type_path};
use std::collections::{BTreeMap, BTreeSet};
use tree_sitter::Node;

fn children(n: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..n.named_child_count())
        .filter_map(move |i| n.named_child(i as u32))
        .filter(|n| !n.is_extra())
}

fn ident<'s>(n: Node<'_>, bytes: &'s [u8]) -> Option<&'s str> {
    if n.kind() != "identifier" {
        return None;
    }
    Some(n.utf8_text(bytes).ok()?.trim_start_matches("r#"))
}

fn path_is(n: Node, target: StandardPath, bytes: &[u8], scope: CrateScope) -> bool {
    type_path(n, bytes).is_some_and(|p| resolves_to_std_path(n, bytes, p, target, scope))
}

fn affects_scope(n: Node, bytes: &[u8]) -> bool {
    matches!(n.kind(), "attribute_item" | "inner_attribute_item")
        && !n
            .named_child(0)
            .and_then(|attr| attr.named_child(0))
            .and_then(|name| ident(name, bytes))
            .is_some_and(|name| {
                matches!(
                    name,
                    "allow" | "warn" | "deny" | "forbid" | "expect" | "doc"
                )
            })
}

fn scalar_literal(n: Node) -> bool {
    matches!(
        n.kind(),
        "integer_literal" | "boolean_literal" | "char_literal" | "float_literal"
    )
}

// Arguments are evaluated before their call. A return from a nested closure,
// item or conditional arm need not leave the calling function.
fn returns_before_value(n: Node, fuel: &mut u16) -> bool {
    if *fuel == 0 {
        return false;
    }
    *fuel -= 1;
    match n.kind() {
        "return_expression" => true,
        "block"
            if n.named_child(0)
                .is_some_and(|first| first.kind() == "label") =>
        {
            false
        }
        "call_expression"
        | "arguments"
        | "expression_statement"
        | "parenthesized_expression"
        | "unsafe_block"
        | "block" => children(n).any(|child| returns_before_value(child, fuel)),
        "let_declaration" => n
            .child_by_field_name("value")
            .is_some_and(|v| returns_before_value(v, fuel)),
        _ => false,
    }
}

// A bare function call can resolve to a local value as well as an item.
// Only accept the prelude drop when every enclosing scope is visible.
fn is_prelude_drop(site: Node, bytes: &[u8]) -> bool {
    let mut child = site;
    for parent in std::iter::successors(site.parent(), |n| n.parent()) {
        match parent.kind() {
            "function_item" => {
                if !parent.child_by_field_name("parameters").is_some_and(|p| {
                    children(p).all(|v| {
                        v.child_by_field_name("pattern")
                            .is_some_and(|pat| ident(pat, bytes).is_some_and(|id| id != "drop"))
                    })
                }) || parent.child_by_field_name("type_parameters").is_some()
                {
                    return false;
                }
            }
            "source_file" | "block" | "declaration_list" => {
                let imports =
                    crate::rust_resolve::lexical_scope_uses(bytes, parent, &mut BTreeSet::new());
                if !imports.wildcards.is_empty()
                    || imports
                        .aliases
                        .keys()
                        .any(|k| k.trim_start_matches("r#") == "drop")
                    || super::has_item_macro(parent)
                    || children(parent).any(|item| {
                        affects_scope(item, bytes)
                            || item.kind() == "foreign_mod_item"
                            || name_field(item, "name", bytes) == Some("drop")
                            || (item.kind() == "let_declaration"
                                && item.end_byte() <= child.start_byte()
                                && !item.child_by_field_name("pattern").is_some_and(|p| {
                                    ident(p, bytes).is_some_and(|id| id != "drop")
                                }))
                    })
                {
                    return false;
                }
            }
            "expression_statement" | "let_declaration" | "unsafe_block" | "mod_item" => {}
            _ => return false,
        }
        child = parent;
    }
    true
}

#[derive(Clone, Copy)]
enum Value {
    Owner(usize),
    Pointer(usize),
}

// Allocation identities survive moves and copies. An unmodeled statement can
// replace an owner or a pointer, so it invalidates the current proof.
struct Borrows<'s> {
    bytes: &'s [u8],
    scope: CrateScope<'s>,
    bindings: Vec<BTreeMap<&'s str, Option<Value>>>,
    released: BTreeSet<usize>,
    remaining: usize,
}

impl<'s> Borrows<'s> {
    fn forget(&mut self) -> Option<Value> {
        for frame in &mut self.bindings {
            frame.clear();
        }
        self.released.clear();
        None
    }

    fn binding(&mut self, n: Node) -> Option<&mut Option<Value>> {
        let name = ident(n, self.bytes)?;
        self.bindings.iter_mut().rev().find_map(|f| f.get_mut(name))
    }

    fn borrow(&mut self, cast: Node) -> Option<Value> {
        let pointer = cast.child_by_field_name("type")?;
        if pointer.kind() != "pointer_type"
            || !super::requires_initialized_bytes(
                pointer.child_by_field_name("type")?,
                self.bytes,
                self.scope,
            )
        {
            return None;
        }
        let reference = cast.child_by_field_name("value")?;
        let deref = reference.child_by_field_name("value")?;
        if reference.kind() != "reference_expression"
            || deref.kind() != "unary_expression"
            || deref.child(0)?.kind() != "*"
        {
            return None;
        }
        match *self.binding(children(deref).next()?)? {
            Some(Value::Owner(id)) => Some(Value::Pointer(id)),
            _ => None,
        }
    }

    fn call(&mut self, n: Node) -> Option<Value> {
        let function = n.child_by_field_name("function")?;
        let arguments = n.child_by_field_name("arguments")?;
        let mut args = children(arguments);
        let single = args.next().filter(|_| args.next().is_none());
        let path = function.child_by_field_name("path");
        if name_field(function, "name", self.bytes) == Some("new")
            && single.is_some_and(scalar_literal)
            && path.is_some_and(|p| path_is(p, StandardPath::Box, self.bytes, self.scope))
        {
            return Some(Value::Owner(n.id()));
        }
        if let Some(arg) = single
            && let Some(Some(Value::Owner(id))) = self.binding(arg).copied()
            && ((ident(function, self.bytes) == Some("drop") && is_prelude_drop(n, self.bytes))
                || (name_field(function, "name", self.bytes) == Some("drop")
                    && path.is_some_and(|p| path_is(p, StandardPath::Mem, self.bytes, self.scope))))
        {
            self.released.insert(id);
            self.binding(arg)?.take();
            return None;
        }
        // A direct call receiving only values cannot replace a local pointer.
        // Moved owners have an unknown destination, so forget those bindings.
        if type_path(function, self.bytes).is_some()
            && children(arguments)
                .all(|arg| ident(arg, self.bytes).is_some() || scalar_literal(arg))
        {
            for arg in children(arguments) {
                if let Some(owner @ Some(Value::Owner(_))) = self.binding(arg) {
                    owner.take();
                }
            }
            return None;
        }
        self.forget()
    }

    fn evaluate(&mut self, n: Node, sink: Node, depth: u8, found: &mut bool) -> Option<Value> {
        if self.remaining == 0
            || depth > 24
            || n.start_byte() > sink.start_byte()
            || super::conditional_item(n, self.bytes)
        {
            return self.forget();
        }
        self.remaining -= 1;
        if n.kind() == "call_expression" && returns_before_value(n, &mut 128) {
            self.remaining = 0;
            return None;
        }
        if n == sink {
            let arg = children(n.child_by_field_name("arguments")?).next()?;
            if let Some(Some(Value::Pointer(id))) = self.binding(arg).copied() {
                *found = self.released.contains(&id);
            }
            return None;
        }
        match n.kind() {
            "return_expression" => {
                if let Some(value) = children(n).next() {
                    self.evaluate(value, sink, depth + 1, found);
                }
                self.remaining = 0;
                None
            }
            "block"
                if n.named_child(0)
                    .is_some_and(|first| first.kind() == "label") =>
            {
                self.forget()
            }
            "block" => {
                self.bindings.push(BTreeMap::new());
                let mut value = None;
                for child in children(n) {
                    if child.start_byte() > sink.start_byte() || self.remaining == 0 {
                        break;
                    }
                    value = self.evaluate(child, sink, depth + 1, found);
                }
                self.bindings.pop();
                value
            }
            "let_declaration" => {
                let Some(name) = n
                    .child_by_field_name("pattern")
                    .and_then(|p| ident(p, self.bytes))
                else {
                    return self.forget();
                };
                let value = n
                    .child_by_field_name("value")
                    .and_then(|v| self.evaluate(v, sink, depth + 1, found));
                self.bindings.last_mut()?.insert(name, value);
                None
            }
            "expression_statement" | "unsafe_block" | "parenthesized_expression" => {
                let value = self.evaluate(children(n).next()?, sink, depth + 1, found);
                if n.kind() == "expression_statement" {
                    None
                } else {
                    value
                }
            }
            "identifier" => {
                let value = self.binding(n)?;
                match *value {
                    Some(Value::Owner(_)) => value.take(),
                    other => other,
                }
            }
            "type_cast_expression" => self.borrow(n).or_else(|| self.forget()),
            "call_expression" => self.call(n),
            "integer_literal" | "boolean_literal" | "char_literal" | "float_literal"
            | "string_literal" => None,
            _ => self.forget(),
        }
    }
}

pub(crate) fn uses_dropped_box(call: Node, bytes: &[u8], scope: CrateScope) -> bool {
    let Some(function) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(path) = function.child_by_field_name("path") else {
        return false;
    };
    if scope.is_some_and(|(s, file)| !s.standard_storage_scope(file))
        || !path_is(path, StandardPath::Pointer, bytes, scope)
        || std::iter::successors(Some(call), |n| n.parent()).any(|n| {
            matches!(n.kind(), "source_file" | "declaration_list" | "block")
                && (super::has_item_macro(n) || children(n).any(|c| affects_scope(c, bytes)))
        })
    {
        return false;
    }
    let Some(body) = std::iter::successors(call.parent(), |n| n.parent())
        .find(|n| n.kind() == "function_item")
        .and_then(|n| n.child_by_field_name("body"))
    else {
        return false;
    };
    if body.has_error() {
        return false;
    }
    let mut facts = Borrows {
        bytes,
        scope,
        bindings: Vec::new(),
        released: BTreeSet::new(),
        remaining: 256,
    };
    let mut found = false;
    facts.evaluate(body, call, 0, &mut found);
    found
}
