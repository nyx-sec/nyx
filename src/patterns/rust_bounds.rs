//! Local bounds checks on built-in slices and arrays.
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    (0..node.named_child_count())
        .filter_map(move |i| node.named_child(i as u32))
        .filter(|n| !n.is_extra())
}

fn text<'s>(node: Node<'_>, src: &'s [u8]) -> Option<&'s str> {
    node.utf8_text(src).ok()
}

fn identifier<'s>(node: Node<'_>, src: &'s [u8]) -> Option<&'s str> {
    (node.kind() == "identifier")
        .then(|| text(node, src))
        .flatten()
        .map(|name| name.trim_start_matches("r#"))
}

fn previous(mut node: Node<'_>) -> Option<Node<'_>> {
    while let Some(prev) = node.prev_named_sibling() {
        if !prev.is_extra() {
            return Some(prev);
        }
        node = prev;
    }
    None
}

fn single(node: Node<'_>) -> Option<Node<'_>> {
    let mut items = children(node);
    let first = items.next()?;
    items.next().is_none().then_some(first)
}

fn call_parts<'t, 's>(call: Node<'t>, src: &'s [u8]) -> Option<(Node<'t>, &'s str, Node<'t>)> {
    let fun = call.child_by_field_name("function")?;
    if fun.kind() != "field_expression" {
        return None;
    }
    Some((
        fun.child_by_field_name("value")?,
        text(fun.child_by_field_name("field")?, src)?,
        call.child_by_field_name("arguments")?,
    ))
}

fn comparison(cond: Node<'_>, index: &str, buffer: &str, op: &str, src: &[u8]) -> bool {
    let condition = if cond.kind() == "parenthesized_expression" {
        single(cond).unwrap_or(cond)
    } else {
        cond
    };
    if condition.kind() != "binary_expression"
        || condition
            .child_by_field_name("operator")
            .and_then(|n| text(n, src))
            != Some(op)
        || condition
            .child_by_field_name("left")
            .and_then(|n| identifier(n, src))
            != Some(index)
    {
        return false;
    }
    condition
        .child_by_field_name("right")
        .and_then(|n| call_parts(n, src))
        .is_some_and(|(obj, method, args)| {
            method == "len"
                && identifier(obj, src) == Some(buffer)
                && children(args).next().is_none()
        })
}

fn exits(block: Node<'_>) -> bool {
    single(block).is_some_and(|n| {
        let tail = if n.kind() == "expression_statement" {
            single(n).unwrap_or(n)
        } else {
            n
        };
        tail.kind() == "return_expression"
    })
}

fn has_guard(mut node: Node<'_>, index: &str, buffer: &str, src: &[u8]) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "block" => {
                if let Some(prev) = previous(node) {
                    let stmt = if prev.kind() == "expression_statement" {
                        single(prev).unwrap_or(prev)
                    } else {
                        prev
                    };
                    return stmt.kind() == "if_expression"
                        && !previous(prev).is_some_and(|attr| attr.kind() == "attribute_item")
                        && stmt.child_by_field_name("alternative").is_none()
                        && stmt
                            .child_by_field_name("condition")
                            .is_some_and(|n| comparison(n, index, buffer, ">=", src))
                        && stmt.child_by_field_name("consequence").is_some_and(exits);
                }
                if let Some(branch) = parent.parent().filter(|p| p.kind() == "if_expression") {
                    return branch.child_by_field_name("consequence") == Some(parent)
                        && branch
                            .child_by_field_name("condition")
                            .is_some_and(|n| comparison(n, index, buffer, "<", src));
                }
            }
            "let_declaration" if parent.child_by_field_name("value") == Some(node) => {}
            "unsafe_block"
            | "expression_statement"
            | "parenthesized_expression"
            | "unary_expression"
            | "return_expression" => {}
            _ => return false,
        }
        node = parent;
    }
    false
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Binding {
    Index,
    Buffer,
    Other,
}

fn binding(decl: Node<'_>, src: &[u8]) -> Binding {
    let Some(ty) = decl.child_by_field_name("type") else {
        return if decl
            .child_by_field_name("value")
            .is_some_and(|v| v.kind() == "array_expression")
        {
            Binding::Buffer
        } else {
            Binding::Other
        };
    };
    match ty.kind() {
        "primitive_type" if text(ty, src) == Some("usize") => Binding::Index,
        "array_type" => Binding::Buffer,
        "reference_type"
            if ty
                .child_by_field_name("type")
                .is_some_and(|n| n.kind() == "array_type") =>
        {
            Binding::Buffer
        }
        _ => Binding::Other,
    }
}

fn attribute_name<'s>(node: Node<'_>, src: &'s [u8]) -> Option<&'s str> {
    text(node.named_child(0)?.named_child(0)?, src)
}

fn lint_or_doc(attr: Option<&str>) -> bool {
    matches!(attr, Some("allow" | "warn" | "deny" | "forbid" | "doc"))
}

#[derive(Default)]
struct Scope<'s> {
    ambiguous: bool,
    imports: bool,
    array_imports: Option<bool>,
    items: HashSet<&'s str>,
    locals: HashMap<&'s str, Vec<(usize, Binding)>>,
    first_unknown_pattern: Option<usize>,
}

impl<'s> Scope<'s> {
    fn collect(scope: Node<'_>, src: &'s [u8]) -> Self {
        let mut facts = Self::default();
        let mut conditional = false;
        let mut cursor = scope.walk();
        for stmt in scope.named_children(&mut cursor).filter(|n| !n.is_extra()) {
            match stmt.kind() {
                "attribute_item" | "inner_attribute_item" => {
                    // Other attributes may expand to traits, imports or bindings.
                    let attr = attribute_name(stmt, src);
                    if attr == Some("cfg") {
                        conditional |= stmt.kind() == "attribute_item";
                    } else if !lint_or_doc(attr) {
                        facts.ambiguous = true;
                        break;
                    }
                    continue;
                }
                "use_declaration" => facts.imports = true,
                "trait_item" | "macro_invocation" | "foreign_mod_item" | "ERROR" => {
                    facts.ambiguous = true;
                    break;
                }
                "expression_statement"
                    if single(stmt).is_some_and(|n| n.kind() == "macro_invocation") =>
                {
                    facts.ambiguous = true;
                    break;
                }
                "let_declaration" => {
                    if let Some(name) = stmt
                        .child_by_field_name("pattern")
                        .and_then(|n| identifier(n, src))
                        .filter(|s| s.is_ascii())
                    {
                        let ty = if conditional {
                            Binding::Other
                        } else {
                            binding(stmt, src)
                        };
                        facts
                            .locals
                            .entry(name)
                            .or_default()
                            .push((stmt.end_byte(), ty));
                    } else {
                        facts.first_unknown_pattern.get_or_insert(stmt.end_byte());
                    }
                }
                _ => {
                    if let Some(name) = stmt.child_by_field_name("name").and_then(|n| text(n, src))
                    {
                        let name = name.trim_start_matches("r#");
                        if name == "usize" || !name.is_ascii() {
                            facts.ambiguous = true;
                            break;
                        }
                        if scope.kind() == "block" {
                            facts.items.insert(name);
                        }
                    }
                }
            }
            conditional = false;
        }
        facts
    }

    fn local(&self, name: &str, before: usize) -> Option<Binding> {
        let defs = self.locals.get(name)?;
        let count = defs.partition_point(|(end, _)| *end <= before);
        Some(defs.get(count.checked_sub(1)?)?.1)
    }
}

// Collect item-wide names and ordered local bindings once per lexical scope.
#[derive(Default)]
pub(crate) struct RustBounds<'s>(RefCell<HashMap<usize, Scope<'s>>>);

impl<'s> RustBounds<'s> {
    fn bindings_match(&self, mut node: Node<'_>, index: &str, buffer: &str, src: &'s [u8]) -> bool {
        let targets = [(index, Binding::Index), (buffer, Binding::Buffer)];
        let mut seen = [false; 2];
        let mut inside_function = true;
        let mut scopes = self.0.borrow_mut();
        while let Some(parent) = node.parent() {
            if parent.child_by_field_name("type_parameters").is_some() {
                return false;
            }
            if matches!(parent.kind(), "source_file" | "declaration_list" | "block") {
                let scope = scopes
                    .entry(parent.id())
                    .or_insert_with(|| Scope::collect(parent, src));
                if scope.ambiguous
                    || scope.imports
                    || targets.iter().any(|(name, _)| scope.items.contains(name))
                {
                    return false;
                }
                if inside_function {
                    let before = node.start_byte();
                    if scope.first_unknown_pattern.is_some_and(|end| end <= before) {
                        return false;
                    }
                    for (i, (name, expected)) in targets.iter().enumerate() {
                        if !seen[i]
                            && let Some(ty) = scope.local(name, before)
                        {
                            if ty != *expected {
                                return false;
                            }
                            seen[i] = true;
                        }
                    }
                }
            }
            if inside_function {
                match parent.kind() {
                    "function_item" => {
                        let Some(params) = parent.child_by_field_name("parameters") else {
                            return false;
                        };
                        for param in children(params) {
                            if param.kind() == "attribute_item"
                                && !lint_or_doc(attribute_name(param, src))
                            {
                                return false;
                            }
                            let Some(pat) = param.child_by_field_name("pattern") else {
                                continue;
                            };
                            let Some(name) = identifier(pat, src).filter(|s| s.is_ascii()) else {
                                return false;
                            };
                            for (i, (target, expected)) in targets.iter().enumerate() {
                                if !seen[i] && name == *target {
                                    seen[i] = binding(param, src) == *expected;
                                }
                            }
                        }
                        if seen != [true, true] || parent.has_error() {
                            return false;
                        }
                        inside_function = false;
                    }
                    "if_expression"
                        if parent
                            .child_by_field_name("condition")
                            .is_some_and(|c| matches!(c.kind(), "let_condition" | "let_chain")) =>
                    {
                        return false;
                    }
                    "block"
                    | "if_expression"
                    | "unsafe_block"
                    | "expression_statement"
                    | "let_declaration"
                    | "return_expression"
                    | "parenthesized_expression"
                    | "unary_expression" => {}
                    _ => return false,
                }
            }
            node = parent;
        }
        !inside_function
    }

    /// Array method calls can resolve to a trait before coercion to a slice.
    /// Use the same conservative scope information as the index proof.
    pub(crate) fn array_methods_unambiguous(
        &self,
        mut node: Node<'_>,
        src: &'s [u8],
        is_module: impl Fn(Node<'_>) -> bool,
    ) -> bool {
        while let Some(parent) = node.parent() {
            if matches!(parent.kind(), "block" | "declaration_list" | "source_file") {
                let mut scopes = self.0.borrow_mut();
                let scope = scopes
                    .entry(parent.id())
                    .or_insert_with(|| Scope::collect(parent, src));
                if scope.ambiguous
                    || (scope.imports
                        && !*scope.array_imports.get_or_insert_with(|| {
                            parent
                                .named_children(&mut parent.walk())
                                .filter(|n| n.kind() == "use_declaration")
                                .all(&is_module)
                        }))
                {
                    return false;
                }
            }
            node = parent;
        }
        true
    }

    pub(crate) fn unchecked_index_is_bounded(&self, call: Node<'_>, src: &'s [u8]) -> bool {
        let Some((receiver, method, args)) = call_parts(call, src) else {
            return false;
        };
        if !matches!(method, "get_unchecked" | "get_unchecked_mut") {
            return false;
        }
        let (Some(buffer), Some(index)) = (
            identifier(receiver, src),
            single(args).and_then(|n| identifier(n, src)),
        ) else {
            return false;
        };
        index.is_ascii()
            && buffer.is_ascii()
            && has_guard(call, index, buffer, src)
            && self.bindings_match(call, index, buffer, src)
    }
}
