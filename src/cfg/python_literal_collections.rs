//! Exact element values of fresh local Python containers. The proof stops if
//! the container escapes or its mutations cannot be replayed in one suite.

use super::{
    python_bindings::{BINDINGS, PythonBindings},
    unwrap_parens,
};
use std::collections::HashMap;
use tree_sitter::Node;

fn named(node: Node) -> impl Iterator<Item = Node> {
    node.named_children(&mut node.walk())
        .filter(|child| !child.is_extra())
        .collect::<smallvec::SmallVec<[Node; 6]>>()
        .into_iter()
}

fn references(node: Node, name: &str, code: &[u8]) -> bool {
    if node.kind() == "identifier" {
        return node.utf8_text(code).ok() == Some(name);
    }
    named(node).any(|child| references(child, name, code))
}

fn subscript(node: Node) -> Option<(Node, Node)> {
    let node = unwrap_parens(node);
    // Even one index becomes a tuple when the brackets contain a comma.
    if node.kind() != "subscript" || node.children(&mut node.walk()).any(|n| n.kind() == ",") {
        return None;
    }
    let base = node.child_by_field_name("value")?;
    let mut keys = named(node).filter(|child| child.id() != base.id());
    let index = keys.next()?;
    (base.kind() == "identifier" && keys.next().is_none()).then_some((base, index))
}

fn name_is(node: Node, name: &str, code: &[u8]) -> bool {
    node.kind() == "identifier" && node.utf8_text(code).ok() == Some(name)
}

pub(super) fn string_key<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let node = unwrap_parens(node);
    let raw = (node.kind() == "string").then(|| node.utf8_text(code).ok())??;
    let quote = raw.as_bytes().first().copied()? as char;
    let value = raw.strip_prefix(quote)?.strip_suffix(quote)?;
    (matches!(quote, '\'' | '"') && !value.contains(['\\', '\'', '"', '\n', '\r'])).then_some(value)
}

fn index_value(node: Node, len: usize, code: &[u8]) -> Option<usize> {
    let node = unwrap_parens(node);
    if !matches!(node.kind(), "integer" | "unary_operator") {
        return None;
    }
    let index: isize = node.utf8_text(code).ok()?.parse().ok()?;
    let normalized = if index < 0 {
        len.checked_sub(index.unsigned_abs())?
    } else {
        index as usize
    };
    (normalized < len).then_some(normalized)
}

fn constant(node: Node) -> bool {
    let node = unwrap_parens(node);
    match node.kind() {
        "string" => !named(node).any(|part| part.kind() == "interpolation"),
        "integer" | "float" | "true" | "false" | "none" => true,
        _ => false,
    }
}

enum Collection<'tree, 'code> {
    Dict(HashMap<&'code str, Node<'tree>>),
    List(Vec<Node<'tree>>),
}

impl<'tree, 'code> Collection<'tree, 'code> {
    fn new(node: Node<'tree>, code: &'code [u8]) -> Option<Self> {
        match node.kind() {
            "dictionary" => {
                let mut entries = HashMap::new();
                for pair in named(node) {
                    let key = string_key(pair.child_by_field_name("key")?, code)?;
                    let value = pair.child_by_field_name("value")?;
                    entries.insert(key, value);
                }
                Some(Self::Dict(entries))
            }
            "list" => {
                let mut entries = Vec::new();
                for item in named(node) {
                    if item.kind() == "list_splat" {
                        return None;
                    }
                    entries.push(item);
                }
                Some(Self::List(entries))
            }
            _ => None,
        }
    }

    fn read(&self, key: Node, code: &[u8]) -> Option<Node<'tree>> {
        match self {
            Self::Dict(entries) => entries.get(string_key(key, code)?).copied(),
            Self::List(entries) => entries.get(index_value(key, entries.len(), code)?).copied(),
        }
    }

    fn write(&mut self, key: Node, value: Node<'tree>, code: &'code [u8]) -> Option<()> {
        match self {
            Self::Dict(entries) => {
                entries.insert(string_key(key, code)?, value);
            }
            Self::List(entries) => {
                let index = index_value(key, entries.len(), code)?;
                entries[index] = value;
            }
        }
        Some(())
    }

    fn list_call(&mut self, call: Node<'tree>, name: &str, code: &[u8]) -> Option<()> {
        let Self::List(entries) = self else {
            return None;
        };
        let function = call.child_by_field_name("function")?;
        if function.kind() != "attribute"
            || !name_is(function.child_by_field_name("object")?, name, code)
        {
            return None;
        }
        let method = function
            .child_by_field_name("attribute")?
            .utf8_text(code)
            .ok()?;
        let mut args = named(call.child_by_field_name("arguments")?);
        let arg = args.next()?;
        if args.next().is_some() {
            return None;
        }
        match method {
            "append"
                if !references(arg, name, code)
                    && !matches!(
                        arg.kind(),
                        "list_splat" | "dictionary_splat" | "keyword_argument"
                    ) =>
            {
                entries.push(arg);
            }
            "pop" => {
                let index = index_value(arg, entries.len(), code)?;
                entries.remove(index);
            }
            _ => return None,
        }
        Some(())
    }

    fn replay(&mut self, stmt: Node<'tree>, name: &str, code: &'code [u8]) -> Option<()> {
        if !references(stmt, name, code) {
            return Some(());
        }
        if stmt.kind() != "expression_statement" {
            return None;
        }
        let expr = stmt.named_child(0)?;
        if expr.kind() == "call" {
            return self.list_call(expr, name, code);
        }
        let (left, right) = plain_assignment(expr)?;
        if let Some((base, key)) = subscript(left)
            && name_is(base, name, code)
            && !references(right, name, code)
        {
            return self.write(key, right, code);
        }
        // A standalone read of a known element never passes the container
        // itself to another operation. It may precede the read we care about.
        let (base, key) = subscript(right)?;
        if left.kind() == "identifier"
            && !name_is(left, name, code)
            && name_is(base, name, code)
            && self.read(key, code).is_some()
        {
            return Some(());
        }
        None
    }
}

fn plain_assignment(node: Node) -> Option<(Node, Node)> {
    if node.kind() != "assignment" || node.child_by_field_name("type").is_some() {
        return None;
    }
    Some((
        node.child_by_field_name("left")?,
        node.child_by_field_name("right")?,
    ))
}

fn suite_statement(mut node: Node) -> Option<Node> {
    while let Some(parent) = node.parent() {
        if parent.kind() == "block" {
            return Some(node);
        }
        node = parent;
    }
    None
}

fn has_non_ascii_identifier(node: Node, code: &[u8]) -> bool {
    if node.kind() == "identifier" {
        return !node.utf8_text(code).is_ok_and(str::is_ascii);
    }
    named(node).any(|child| has_non_ascii_identifier(child, code))
}

fn captured_before(node: Node, start: usize, name: &str, code: &[u8]) -> bool {
    if node.start_byte() >= start {
        return false;
    }
    if matches!(
        node.kind(),
        "function_definition" | "class_definition" | "lambda"
    ) {
        return references(node, name, code);
    }
    named(node).any(|child| captured_before(child, start, name, code))
}

/// The last value stored in one exact slot of a fresh local collection.
fn selected_value<'t>(expr: Node<'t>, code: &[u8], bindings: &PythonBindings) -> Option<Node<'t>> {
    let (base, key) = subscript(expr)?;
    let name = base.utf8_text(code).ok()?;
    let init = bindings.assigned_value(base, code)?;
    let mut state = Collection::new(unwrap_parens(init), code)?;
    let first = suite_statement(init)?;
    let last = suite_statement(expr)?;
    // Chained assignments expose the same fresh container under another
    // name at allocation time, outside the replay.
    let (allocated, initializer) = plain_assignment(first.named_child(0)?)?;
    if !name_is(allocated, name, code) || initializer.id() != init.id() {
        return None;
    }
    if first.parent()?.id() != last.parent()?.id() || first.end_byte() >= last.start_byte() {
        return None;
    }
    let scope = std::iter::successors(first.parent(), |node| node.parent())
        .find(|node| node.kind() == "function_definition")?;
    // Python normalizes identifiers before binding. A distinct spelling
    // might refer to the same object even when the syntax differs.
    if !scope.utf8_text(code).ok()?.is_ascii() && has_non_ascii_identifier(scope, code) {
        return None;
    }
    if captured_before(
        scope.child_by_field_name("body")?,
        first.start_byte(),
        name,
        code,
    ) {
        return None;
    }
    // Bound the replay for pathological suites. An incomplete walk is no proof.
    let mut later = first.next_named_sibling();
    for _ in 0..64 {
        let stmt = later?;
        if stmt.id() == last.id() {
            return state.read(key, code);
        }
        state.replay(stmt, name, code)?;
        later = stmt.next_named_sibling();
    }
    None
}

pub(crate) fn is_constant_read(expr: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    selected_value(expr, code, bindings).is_some_and(constant)
}

/// Prove the stored expression for a standalone assignment. A read nested
/// in a larger expression can be preceded by an unseen same-statement write.
pub(super) fn assigned_selected_value<'t>(
    expr: Node<'t>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<Node<'t>> {
    let assignment = expr.parent()?;
    let (target, value) = plain_assignment(assignment)?;
    if value != expr
        || target.kind() != "identifier"
        || assignment.parent()?.kind() != "expression_statement"
    {
        return None;
    }
    selected_value(expr, code, bindings)
}

pub(super) fn assignment_read(node: Node) -> Option<Node> {
    let expr = if node.kind() == "expression_statement" {
        node.named_child(0)?
    } else {
        node
    };
    let (left, right) = plain_assignment(expr)?;
    (left.kind() == "identifier" && subscript(right).is_some()).then_some(right)
}

pub(super) fn assignment_reads_constant_key(node: Node, code: &[u8]) -> bool {
    let Some(read) = assignment_read(node) else {
        return false;
    };
    // Lists use integer indexes. A string key limits this proof to dict reads.
    subscript(read).is_some_and(|(_, key)| string_key(key, code).is_some())
        && BINDINGS.with_borrow(|bindings| {
            bindings
                .as_ref()
                .is_some_and(|bindings| is_constant_read(read, code, bindings))
        })
}
