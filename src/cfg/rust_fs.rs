//! Resolve single-path std::fs inspection and directory creation calls.
use super::fast_kind::FastKind;
use super::helpers::node_str;
use crate::rust_resolve::parse_scope_uses_tracking_conditions;
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tree_sitter::Node;

#[derive(Default)]
struct Names {
    parent: Option<usize>,
    aliases: BTreeMap<String, String>,
    has_wildcard: bool,
    blocked: HashSet<String>,
    values: HashMap<String, usize>,
}

thread_local! {
    static CALLS: RefCell<HashSet<usize>> = RefCell::default();
}

pub(super) struct Scope(HashSet<usize>);

impl Scope {
    pub(super) fn enter(root: Node, code: &[u8]) -> Self {
        Self(CALLS.replace(collect(root, code)))
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        CALLS.replace(std::mem::take(&mut self.0));
    }
}

pub(super) fn is_path_sink(call: Node) -> bool {
    CALLS.with_borrow(|calls| calls.contains(&call.id()))
}

pub(super) fn statement_sink<'t>(ast: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    CALLS.with_borrow(|calls| {
        if calls.is_empty() {
            return None;
        }
        super::rust_collections::statement_value(ast, code)
            .filter(|call| calls.contains(&call.id()))
    })
}

impl Names {
    fn new(node: Node, code: &[u8], parent: Option<usize>) -> Self {
        let mut conditional = BTreeSet::new();
        let mut aliases =
            parse_scope_uses_tracking_conditions(code, node, Some(&mut conditional)).aliases;
        // A raw identifier binds the ordinary spelling as well.
        if aliases
            .iter()
            .any(|(alias, path)| alias.contains("r#") || path.contains("r#"))
        {
            aliases = aliases
                .into_iter()
                .map(|(alias, path)| {
                    (
                        alias.trim_start_matches("r#").to_owned(),
                        path.replace("r#", ""),
                    )
                })
                .collect();
        }
        let blocked = conditional
            .into_iter()
            .map(|name| name.trim_start_matches("r#").to_owned())
            .collect();
        Self {
            parent,
            aliases,
            has_wildcard: false,
            blocked,
            values: HashMap::new(),
        }
    }

    fn block_pattern(&mut self, pattern: Node, code: &[u8], start: usize) {
        let mut parts = vec![pattern];
        while let Some(p) = parts.pop() {
            if matches!(p.fkind(), "identifier" | "shorthand_field_identifier") {
                if let Some(name) = spelling(p, code) {
                    let pos = self.values.entry(name.to_owned()).or_insert(start);
                    *pos = (*pos).min(start);
                }
            } else if p.fkind() == "match_pattern" {
                parts.extend(p.named_child(0));
            } else if p.fkind() == "parameter" {
                parts.extend(p.child_by_field_name("pattern"));
            } else {
                parts.extend(p.named_children(&mut p.walk()));
            }
        }
    }
}

fn spelling<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    node_str(node, code).map(|s| s.trim_start_matches("r#"))
}

fn collect(root: Node, code: &[u8]) -> HashSet<usize> {
    if !root.utf8_text(code).is_ok_and(|text| {
        ["metadata", "read_dir", "read_link", "create_dir"]
            .iter()
            .any(|word| text.contains(word))
    }) {
        return HashSet::new();
    }
    let mut names = vec![Names::default()];
    let mut calls = Vec::new();
    let mut pending = vec![(root, 0)];
    while let Some((n, mut scope)) = pending.pop() {
        let declared = match n.fkind() {
            "extern_crate_declaration" => n
                .child_by_field_name("alias")
                .or_else(|| n.child_by_field_name("name")),
            "mod_item"
            | "type_item"
            | "struct_item"
            | "enum_item"
            | "union_item"
            | "trait_item"
            | "function_item"
            | "function_signature_item"
            | "const_item"
            | "static_item"
            | "type_parameter"
            | "const_parameter" => n.child_by_field_name("name"),
            _ => None,
        };
        if let Some(name) = declared.and_then(|id| spelling(id, code)) {
            names[scope].blocked.insert(name.to_owned());
        }
        let outer_scope = scope;
        match n.fkind() {
            "source_file" | "block" | "function_item" | "impl_item" | "trait_item"
            | "closure_expression" | "match_arm" | "for_expression" | "if_expression"
            | "while_expression" => {
                names.push(Names::new(n, code, Some(scope)));
                scope = names.len() - 1;
            }
            "declaration_list" if n.parent().is_some_and(|p| p.fkind() == "mod_item") => {
                names.push(Names::new(n, code, None));
                scope = names.len() - 1;
            }
            "call_expression" => calls.push((n, scope)),
            // Any glob, including the star in a grouped import, can hide a
            // module or function. No imported name can be inferred from it.
            "use_wildcard" => names[scope].has_wildcard = true,
            _ => {}
        }
        let pattern = match n.fkind() {
            "let_declaration" | "parameter" | "let_condition" | "match_arm" | "for_expression" => {
                n.child_by_field_name("pattern")
            }
            "closure_parameters" => Some(n),
            _ => None,
        };
        if let Some(pattern) = pattern {
            let start = match n.fkind() {
                "let_declaration" | "let_condition" => n.end_byte(),
                "for_expression" => n
                    .child_by_field_name("body")
                    .map_or(n.end_byte(), |b| b.start_byte()),
                _ => 0,
            };
            names[scope].block_pattern(pattern, code, start);
        }
        let alternative = (n.fkind() == "if_expression")
            .then(|| n.child_by_field_name("alternative"))
            .flatten();
        pending.extend(n.named_children(&mut n.walk()).map(|child| {
            (
                child,
                if Some(child) == alternative {
                    outer_scope
                } else {
                    scope
                },
            )
        }));
    }
    calls
        .into_iter()
        .filter(|&(n, scope)| resolved_call(n, scope, &names, code).is_some())
        .map(|(n, _)| n.id())
        .collect()
}

// An explicit import is resolved where it was declared. A nested module starts
// a fresh namespace, and a local binding can shadow an imported function.
fn binding<'a>(
    names: &'a [Names],
    mut scope: usize,
    name: &str,
    value_pos: Option<usize>,
) -> Option<(usize, Option<&'a str>)> {
    for _ in 0..64 {
        let here = &names[scope];
        if here.blocked.contains(name)
            || value_pos.is_some_and(|pos| here.values.get(name).is_some_and(|&start| start <= pos))
        {
            return None;
        }
        if let Some(path) = here.aliases.get(name) {
            return Some((scope, Some(path)));
        }
        if here.has_wildcard {
            return None;
        }
        if let Some(parent) = here.parent {
            scope = parent;
        } else {
            return (name == "std").then_some((scope, None));
        }
    }
    None
}

fn resolved_call(call: Node, scope: usize, names: &[Names], code: &[u8]) -> Option<()> {
    let mut node = call.child_by_field_name("function")?;
    if node.fkind() == "generic_function" {
        node = node.child_by_field_name("function")?;
    }
    let mut segments = smallvec::SmallVec::<[&str; 3]>::new();
    let absolute = loop {
        match node.fkind() {
            "identifier" => {
                segments.push(spelling(node, code)?);
                break false;
            }
            "scoped_identifier" if segments.len() < 3 => {
                segments.push(spelling(node.child_by_field_name("name")?, code)?);
                let Some(parent) = node.child_by_field_name("path") else {
                    break true;
                };
                node = parent;
            }
            _ => return None,
        }
    };
    let mut scope = scope;
    let mut value_pos = (segments.len() == 1).then(|| call.start_byte());
    if absolute && segments.last() != Some(&"std") {
        return None;
    }
    // Expand the head of each import in its declaration's scope. A long or
    // cyclic alias chain cannot prove a standard-library origin.
    for _ in 0..64 {
        let head = segments.pop()?;
        let (origin, path) = binding(names, scope, head, value_pos.take())?;
        let Some(path) = path else {
            let [leaf, "fs"] = segments.as_slice() else {
                return None;
            };
            return supported_leaf(leaf).then_some(());
        };
        for segment in path.rsplit("::") {
            if segments.len() == 3 {
                return None;
            }
            segments.push(segment);
        }
        scope = origin;
    }
    None
}

fn supported_leaf(leaf: &str) -> bool {
    matches!(
        leaf,
        "metadata"
            | "symlink_metadata"
            | "read_dir"
            | "read_link"
            | "create_dir"
            | "create_dir_all"
    )
}

fn path_operand(call: Node<'_>) -> Option<Node<'_>> {
    let args = call.child_by_field_name("arguments")?;
    let mut arg = args
        .named_children(&mut args.walk())
        .find(|n| !n.is_extra())?;
    while matches!(
        arg.fkind(),
        "reference_expression" | "parenthesized_expression"
    ) {
        arg = arg
            .child_by_field_name("value")
            .or_else(|| arg.named_child(0))?;
    }
    Some(arg)
}

/// When the path is a block or branch, only the values it yields are passed to
/// the filesystem. Conditions and earlier statements need not supply a path.
pub(super) fn path_value_uses(call: Node, code: &[u8]) -> Option<Vec<String>> {
    let arg = path_operand(call)?;
    if !matches!(
        arg.fkind(),
        "block" | "if_expression" | "match_expression" | "unsafe_block"
    ) {
        return None;
    }
    let tails = super::language::rust_value_branch::value_tails(arg)?;
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    for tail in tails {
        let value = tail_binding_value(tail, code).unwrap_or(tail);
        super::collect_idents_with_paths(value, code, &mut idents, &mut paths);
    }
    idents.extend(paths);
    Some(idents)
}

/// A block can name its result with a final immutable let binding.
fn tail_binding_value<'t>(tail: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    if tail.fkind() != "identifier" {
        return None;
    }
    let mut statement = tail.prev_named_sibling()?;
    while statement.is_extra() {
        statement = statement.prev_named_sibling()?;
    }
    let pattern = statement.child_by_field_name("pattern")?;
    (statement.fkind() == "let_declaration"
        && pattern.fkind() == "identifier"
        && spelling(pattern, code) == spelling(tail, code))
    .then(|| statement.child_by_field_name("value"))
    .flatten()
}

/// A request accessor passed directly as the filesystem path. Its receiver
/// must be the request formal established by the current function's scope.
pub(super) fn inline_path_read<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let arg = path_operand(call)?;
    let method = arg.child_by_field_name("function")?;
    let receiver = method.child_by_field_name("value")?;
    let member = method.child_by_field_name("field")?;
    (receiver.fkind() == "identifier"
        && crate::labels::receiver_alias_prefix(spelling(receiver, code)?) == Some("Request")
        && crate::labels::rust_request_text_source(spelling(member, code)?))
    .then_some(arg)
}

pub(super) fn nested_sinks<'t>(root: Node<'t>, code: &[u8]) -> Vec<Node<'t>> {
    CALLS.with_borrow(|calls| {
        if calls.is_empty() {
            return Vec::new();
        }
        let primary = super::rust_collections::statement_value(root, code);
        let mut sinks = Vec::new();
        let mut pending = vec![root];
        while let Some(n) = pending.pop() {
            if calls.contains(&n.id())
                && (Some(n) != primary || inline_path_read(n, code).is_some())
            {
                sinks.push(n);
            }
            if matches!(
                n.fkind(),
                "block"
                    | "if_expression"
                    | "match_expression"
                    | "loop_expression"
                    | "while_expression"
                    | "for_expression"
                    | "closure_expression"
                    | "function_item"
                    | "macro_invocation"
                    | "async_block"
                    | "const_block"
            ) || (n.fkind() == "binary_expression"
                && n.child_by_field_name("operator")
                    .is_some_and(|op| matches!(op.fkind(), "&&" | "||")))
            {
                continue;
            }
            pending.extend(n.named_children(&mut n.walk()));
        }
        sinks.reverse();
        sinks
    })
}
