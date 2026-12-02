//! Prove the value of a literal-index read from a fresh local ArrayList.

use super::{language::java_types::java_type_refers_to, unwrap_parens};
use smallvec::SmallVec;
use std::cell::Cell;
use tree_sitter::Node;

const MAX_STATEMENTS: usize = 64;
const MAX_INSPECTED_NODES: usize = 1024;
const MAX_SOURCE_BYTES: usize = 16 * 1024;

thread_local! {
    static REPLAY_ALLOWED: Cell<bool> = const { Cell::new(false) };
}

pub(super) fn with_file_scope<R>(root: Node, code: &[u8], build: impl FnOnce() -> R) -> R {
    struct Restore(bool);
    impl Drop for Restore {
        fn drop(&mut self) {
            REPLAY_ALLOWED.set(self.0);
        }
    }

    // Java interprets Unicode escapes before tokenization, including in comments
    // before the declaration. Tree-sitter works from the original source bytes.
    let allowed = code
        .windows("ArrayList".len())
        .any(|bytes| bytes == b"ArrayList")
        && !code.windows(2).any(|bytes| bytes == b"\\u")
        && !root.has_error()
        && !file_may_shadow_java_package(root, code);
    let _restore = Restore(REPLAY_ALLOWED.replace(allowed));
    build()
}

fn could_name_java(node: Node, code: &[u8]) -> bool {
    // Identifier-ignorable characters include non-ASCII format characters and
    // ASCII controls. Keep coarse flow when dropping those could expose `java`.
    code[node.byte_range()]
        .iter()
        .copied()
        .filter(|byte| byte.is_ascii_graphic())
        .eq(b"java".iter().copied())
}

fn file_may_shadow_java_package(root: Node, code: &[u8]) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        let mut cursor = node.walk();
        match node.kind() {
            "class_declaration"
            | "interface_declaration"
            | "enum_declaration"
            | "record_declaration"
            | "annotation_type_declaration" => {
                if node
                    .child_by_field_name("name")
                    .is_some_and(|name| could_name_java(name, code))
                {
                    return true;
                }
            }
            "type_parameter" => {
                if node
                    .named_children(&mut cursor)
                    .any(|child| child.kind() == "type_identifier" && could_name_java(child, code))
                {
                    return true;
                }
            }
            "import_declaration" => {
                if node
                    .named_children(&mut cursor)
                    .any(|child| match child.kind() {
                        "asterisk" => true,
                        "identifier" => could_name_java(child, code),
                        "scoped_identifier" => child
                            .child_by_field_name("name")
                            .is_some_and(|name| could_name_java(name, code)),
                        _ => false,
                    })
                {
                    return true;
                }
            }
            _ => {}
        }
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra()),
        );
    }
    false
}

fn declaration(node: Node) -> Option<(Node, Node)> {
    if node.kind() != "local_variable_declaration" {
        return None;
    }
    let mut cursor = node.walk();
    let mut declarators = node
        .named_children(&mut cursor)
        .filter(|child| child.kind() == "variable_declarator");
    let declarator = declarators.next()?;
    if declarators.next().is_some() {
        return None;
    }
    Some((
        declarator.child_by_field_name("name")?,
        declarator.child_by_field_name("value")?,
    ))
}

fn expression(stmt: Node) -> Option<Node> {
    if stmt.kind() != "expression_statement" {
        return None;
    }
    let mut cursor = stmt.walk();
    stmt.named_children(&mut cursor)
        .find(|child| !child.is_extra())
}

fn assignment(stmt: Node) -> Option<(Node, Node)> {
    if let Some(decl) = declaration(stmt) {
        return Some(decl);
    }
    let expr = expression(stmt)?;
    if expr.kind() != "assignment_expression" || expr.child_by_field_name("operator")?.kind() != "="
    {
        return None;
    }
    let target = expr.child_by_field_name("left")?;
    (target.kind() == "identifier").then_some((target, expr.child_by_field_name("right")?))
}

fn one_arg_call<'tree, 'code>(
    expr: Node<'tree>,
    code: &'code [u8],
) -> Option<(&'code str, &'code str, Node<'tree>)> {
    let expr = unwrap_parens(expr);
    if expr.kind() != "method_invocation" {
        return None;
    }
    let receiver = expr.child_by_field_name("object")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let method = expr.child_by_field_name("name")?.utf8_text(code).ok()?;
    let args = expr.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let first = args.next()?;
    (args.next().is_none()).then_some((receiver.utf8_text(code).ok()?, method, first))
}

fn empty_array_list(expr: Node, code: &[u8]) -> Option<()> {
    let expr = unwrap_parens(expr);
    if expr.kind() != "object_creation_expression" {
        return None;
    }
    let mut cursor = expr.walk();
    if expr
        .children(&mut cursor)
        .find(|child| !child.is_extra())?
        .kind()
        != "new"
        || expr
            .named_children(&mut cursor)
            .any(|child| child.kind() == "class_body")
    {
        return None;
    }
    let args = expr.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    if args.named_children(&mut cursor).any(|arg| !arg.is_extra()) {
        return None;
    }
    let mut ty = expr.child_by_field_name("type")?;
    if ty.kind() == "generic_type" {
        ty = ty.named_child(0)?;
    }
    let spelling = ty.utf8_text(code).ok()?;
    // Require the qualified spelling after the file-level shadowing check.
    (ty.kind() == "scoped_type_identifier"
        && java_type_refers_to(ty, spelling, "java.util.ArrayList", code))
    .then_some(())
}

/// Java `remove` also accepts `Object`. Only a direct decimal `int` literal
/// proves the positional overload; retain coarse taint for other spellings.
fn position(expr: Node, code: &[u8]) -> Option<usize> {
    let expr = unwrap_parens(expr);
    let text = expr.utf8_text(code).ok()?;
    if expr.kind() != "decimal_integer_literal"
        || (text.starts_with('0') && text.len() != 1)
        || !text.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    text.parse().ok()
}

fn string_literal<'code>(expr: Node, code: &'code [u8]) -> Option<&'code str> {
    let expr = unwrap_parens(expr);
    let text = expr.utf8_text(code).ok()?;
    let content = text.strip_prefix('"')?.strip_suffix('"')?;
    (expr.kind() == "string_literal" && !content.contains(['"', '\\', '\r', '\n'])).then_some(text)
}

fn references(node: Node, name: &str, code: &[u8], budget: &mut usize) -> Option<bool> {
    *budget = budget.checked_sub(1)?;
    if node.kind() == "identifier" {
        let spelling = node.utf8_text(code).ok()?;
        // Java ignores identifier-ignorable characters during lookup.
        if !spelling.is_ascii() || spelling.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        return Some(spelling == name);
    }
    let mut cursor = node.walk();
    for child in node
        .named_children(&mut cursor)
        .filter(|child| !child.is_extra())
    {
        if references(child, name, code, budget)? {
            return Some(true);
        }
    }
    Some(false)
}

fn replay<'code>(
    stmt: Node,
    list: &str,
    code: &'code [u8],
    slots: &mut SmallVec<[Option<&'code str>; 8]>,
    budget: &mut usize,
) -> Option<()> {
    if !references(stmt, list, code, budget)? {
        return Some(());
    }
    // An earlier standalone read yields the element, never the list, which
    // cannot have been inserted without referencing the list in `add`.
    if let Some((target, rhs)) = assignment(stmt)
        && target.utf8_text(code).ok()? != list
        && let Some((receiver, "get", arg)) = one_arg_call(rhs, code)
        && receiver == list
    {
        slots.get(position(arg, code)?)?;
        return Some(());
    }

    let (receiver, method, arg) = one_arg_call(expression(stmt)?, code)?;
    if receiver != list {
        return None;
    }
    match method {
        "add" if !references(arg, list, code, budget)? => slots.push(string_literal(arg, code)),
        "remove" => {
            let index = position(arg, code)?;
            slots.get(index)?;
            slots.remove(index);
        }
        _ => return None,
    }
    Some(())
}

/// A plain assignment gets a fixed string when its receiver was allocated
/// in the same block and has only the supported, replayable operations.
pub(super) fn assignment_reads_literal<'code>(ast: Node, code: &'code [u8]) -> Option<&'code str> {
    if !REPLAY_ALLOWED.get() {
        return None;
    }
    let stmt = match ast.kind() {
        "expression_statement" | "local_variable_declaration" => ast,
        "assignment_expression" | "variable_declarator" => ast.parent()?,
        _ => return None,
    };
    if !matches!(stmt.parent()?.kind(), "block" | "constructor_body") || stmt.has_error() {
        return None;
    }
    let (target, rhs) = assignment(stmt)?;
    let (list, "get", arg) = one_arg_call(rhs, code)? else {
        return None;
    };
    let index = position(arg, code)?;
    if !list.is_ascii() || target.utf8_text(code).ok()? == list {
        return None;
    }

    let mut preceding = SmallVec::<[Node; 8]>::new();
    let mut previous = stmt.prev_named_sibling();
    for _ in 0..MAX_STATEMENTS {
        let prior = previous?;
        if prior.has_error() {
            return None;
        }
        if let Some((name, init)) = declaration(prior)
            && name.utf8_text(code).ok()? == list
        {
            if stmt.end_byte() - prior.start_byte() > MAX_SOURCE_BYTES {
                return None;
            }
            empty_array_list(init, code)?;
            let mut slots = SmallVec::new();
            let mut budget = MAX_INSPECTED_NODES;
            for operation in preceding.into_iter().rev() {
                replay(operation, list, code, &mut slots, &mut budget)?;
            }
            return slots.get(index).copied().flatten();
        }
        previous = prior.prev_named_sibling();
        if !prior.is_extra() {
            preceding.push(prior);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read_literal(source: &str) -> Option<&str> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_java::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let root = tree.root_node();
        assert!(!root.has_error());
        let call = "values.get(0)";
        let start = source.rfind(call).unwrap();
        let mut stmt = root
            .descendant_for_byte_range(start, start + call.len())
            .unwrap();
        while stmt.kind() != "local_variable_declaration" {
            stmt = stmt.parent().unwrap();
        }
        with_file_scope(root, source.as_bytes(), || {
            assignment_reads_literal(stmt, source.as_bytes())
        })
    }

    #[test]
    fn java_array_list_literal_read_respects_package_shadowing() {
        let method = r#"
            void inspect(String earlier) {
                java.util.ArrayList<String> values = new java.util.ArrayList<>();
                values.add(earlier);
                values.add("fixed");
                values.remove(0);
                String result = values.get(0);
            }
        "#;
        assert_eq!(
            read_literal(&format!("class Fixture {{ {method} }}")),
            Some("\"fixed\"")
        );

        let member = r#"
            static class java {
                static class util {
                    static class ArrayList<T> {
                        private T first;
                        void add(T value) { if (first == null) first = value; }
                        void remove(int index) {}
                        T get(int index) { return first; }
                    }
                }
            }
        "#;
        assert_eq!(
            read_literal(&format!("class Fixture {{ {method} {member} }}")),
            None
        );
    }

    #[test]
    fn java_array_list_literal_read_checks_unicode_escapes_before_allocation() {
        let source = r#"
            class Fixture {
                void inspect() {
                    java.util.List<String> values = new java.util.ArrayList<>();
                    values.add("earlier");
                    {
                        // \u000a /*
                        java.util.List<String> values = new java.util.ArrayList<>();
                        values.add("fixed");
                        // */
                        String result = values.get(0);
                    }
                }
            }
        "#;
        assert_eq!(read_literal(source), None);
    }
}
