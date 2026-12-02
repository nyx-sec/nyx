//! Resolve literal-backed `String.charAt` selectors in Java colon switches.

use super::{java_type_refers_to, unwrap_parens};
use std::cell::{OnceCell, RefCell};
use std::collections::HashSet;
use tree_sitter::Node;

thread_local! {
    // Check lazily so Java files without an eligible selector incur no source scan.
    static SOURCE_LEXING: RefCell<Option<OnceCell<bool>>> = const { RefCell::new(None) };
}

pub(super) struct SourceScope(Option<OnceCell<bool>>);

impl SourceScope {
    pub(super) fn enter() -> Self {
        Self(SOURCE_LEXING.with(|cached| cached.replace(Some(OnceCell::new()))))
    }
}

impl Drop for SourceScope {
    fn drop(&mut self) {
        SOURCE_LEXING.with(|cached| cached.replace(self.0.take()));
    }
}

/// Check that Java and the raw parser agree about source boundaries.
pub(crate) fn java_source_matches_raw_lexing(code: &[u8]) -> bool {
    // Java translates Unicode escapes before lexing and ends line comments
    // at bare CR. The raw parser stops scanning line comments at NUL.
    !code.contains(&0)
        && code.last() != Some(&b'\r')
        && !code
            .windows(2)
            .any(|pair| pair == b"\\u" || (pair[0] == b'\r' && pair[1] != b'\n'))
}

fn source_can_use_raw_lexing(code: &[u8]) -> bool {
    let check = || java_source_matches_raw_lexing(code);
    SOURCE_LEXING.with(|cached| {
        cached
            .borrow()
            .as_ref()
            .map_or_else(check, |result| *result.get_or_init(check))
    })
}

/// The case group whose label matches, or a proven no-match when there is no
/// default. The caller retains the source-order fallthrough from this group.
pub(super) fn select_case(
    statement: Node,
    cases: &[(Node, bool)],
    code: &[u8],
) -> Option<Option<usize>> {
    let body = statement.child_by_field_name("body")?;
    if statement.kind() != "switch_expression"
        || !matches!(statement.parent()?.kind(), "block" | "constructor_body")
        || statement.has_error()
        || cases.is_empty()
        || cases.len() > 64
    {
        return None;
    }
    let selector = unwrap_parens(statement.child_by_field_name("condition")?);
    let value = char_at_selector(statement, selector, code)?;
    if inside_try_with_cleanup(statement)
        || !source_can_use_raw_lexing(code)
        || body
            .named_children(&mut body.walk())
            .filter(|child| !child.is_extra())
            .count()
            != cases.len()
        || cases
            .iter()
            .any(|(case, _)| case.kind() != "switch_block_statement_group")
    {
        return None;
    }

    let mut selected = None;
    let mut default = None;
    let mut seen = HashSet::new();
    for (index, (case, _)) in cases.iter().enumerate() {
        let mut cursor = case.walk();
        for label in case
            .named_children(&mut cursor)
            .filter(|child| child.kind() == "switch_label")
        {
            if label.child(0)?.kind() == "default" {
                if default.replace(index).is_some() {
                    return None;
                }
                continue;
            }
            let mut cursor = label.walk();
            for literal in label
                .named_children(&mut cursor)
                .filter(|node| !node.is_extra())
            {
                if literal.kind() != "character_literal" {
                    return None;
                }
                let mut units = literal_body(literal, '\'', code)?.encode_utf16();
                let unit = units.next()?;
                if units.next().is_some() || seen.len() == 128 || !seen.insert(unit) {
                    return None;
                }
                if unit == value {
                    selected = Some(index);
                }
            }
        }
    }
    let selected = selected.or(default);
    if let Some(index) = selected
        && !supports_case_exits(&cases[index..])
    {
        return None;
    }
    Some(selected)
}

fn inside_try_with_cleanup(statement: Node) -> bool {
    std::iter::successors(statement.parent(), |node| node.parent())
        .take_while(|node| {
            !matches!(
                node.kind(),
                "method_declaration" | "constructor_declaration" | "lambda_expression"
            )
        })
        .any(|node| {
            node.kind() == "try_with_resources_statement"
                || (node.kind() == "try_statement"
                    && node
                        .named_children(&mut node.walk())
                        .any(|child| child.kind() == "finally_clause"))
        })
}

fn supports_case_exits(cases: &[(Node, bool)]) -> bool {
    let mut pending: Vec<_> = cases.iter().map(|&(node, _)| node).collect();
    for _ in 0..4_096 {
        let Some(node) = pending.pop() else {
            return true;
        };
        // Current Java lowering does not carry all abrupt exits through
        // cleanup, so keep the ordinary dispatch around those constructs.
        if matches!(
            node.kind(),
            "finally_clause" | "try_with_resources_statement"
        ) {
            return false;
        }
        let mut cursor = node.walk();
        if matches!(node.kind(), "break_statement" | "continue_statement")
            && node
                .named_children(&mut cursor)
                .any(|child| !child.is_extra())
        {
            // These exits can target a construct outside the switch.
            return false;
        }
        pending.extend(
            node.named_children(&mut cursor)
                .filter(|child| !child.is_extra()),
        );
    }
    false
}

fn char_at_selector<'tree>(
    statement: Node<'tree>,
    selector: Node<'tree>,
    code: &[u8],
) -> Option<u16> {
    let (context, selector) = if selector.kind() == "identifier" {
        let name = selector.utf8_text(code).ok()?;
        let (decl, ty, value) = preceding_local(statement, name, code)?;
        if !matches!(ty.utf8_text(code), Ok("char" | "var")) {
            return None;
        }
        (decl, unwrap_parens(value))
    } else {
        (statement, selector)
    };
    if selector.kind() != "method_invocation"
        || selector.child_by_field_name("name")?.utf8_text(code).ok()? != "charAt"
        || selector.child_by_field_name("type_arguments").is_some()
    {
        return None;
    }
    let args = selector.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let index = unwrap_parens(args.next()?);
    if index.kind() != "decimal_integer_literal" || args.next().is_some() {
        return None;
    }
    let index = index
        .utf8_text(code)
        .ok()?
        .replace('_', "")
        .parse::<i32>()
        .ok()?;
    let mut receiver = unwrap_parens(selector.child_by_field_name("object")?);
    if receiver.kind() == "identifier" {
        let (_, ty, value) = preceding_local(context, receiver.utf8_text(code).ok()?, code)?;
        let written = ty.utf8_text(code).ok()?;
        if written != "var" && !java_type_refers_to(ty, written, "java.lang.String", code) {
            return None;
        }
        receiver = unwrap_parens(value);
    }
    if receiver.kind() != "string_literal" {
        return None;
    }
    literal_body(receiver, '"', code)?
        .encode_utf16()
        .nth(usize::try_from(index).ok()?)
}

/// Adjacent, single-variable declarations prove the reaching value without
/// making assumptions about reassignments, other calls, or branch merges.
fn preceding_local<'tree>(
    at: Node<'tree>,
    name: &str,
    code: &[u8],
) -> Option<(Node<'tree>, Node<'tree>, Node<'tree>)> {
    let mut declaration = at.prev_named_sibling()?;
    while declaration.is_extra() {
        declaration = declaration.prev_named_sibling()?;
    }
    if declaration.kind() != "local_variable_declaration" || declaration.has_error() {
        return None;
    }
    let mut cursor = declaration.walk();
    let mut declarators = declaration.children_by_field_name("declarator", &mut cursor);
    let variable = declarators.next()?;
    if declarators.next().is_some()
        || variable.child_by_field_name("name")?.utf8_text(code).ok()? != name
        || variable.child_by_field_name("dimensions").is_some()
    {
        return None;
    }
    Some((
        declaration,
        declaration.child_by_field_name("type")?,
        variable.child_by_field_name("value")?,
    ))
}

fn literal_body<'a>(node: Node, quote: char, code: &'a [u8]) -> Option<&'a str> {
    let text = node.utf8_text(code).ok()?;
    let body = text.strip_prefix(quote)?.strip_suffix(quote)?;
    (body.len() <= 4_096 && !body.contains([quote, '\\', '\n', '\r'])).then_some(body)
}
