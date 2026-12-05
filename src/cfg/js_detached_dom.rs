//! A private, detached DOM node can receive markup without rendering it in
//! the live page. An alias that escapes, including a later attachment, keeps
//! the write visible. Only unique local const bindings establish this proof.

use super::helpers::{node_str, unwrap_ts_expression_wrappers};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

fn child_text<'a>(n: Node, field: &str, code: &'a [u8]) -> Option<&'a str> {
    node_str(n.child_by_field_name(field)?, code)
}

fn node_method<'a, 't>(n: Node<'t>, code: &'a [u8]) -> Option<(Node<'t>, &'a str)> {
    let member = n.child_by_field_name("function")?;
    Some((
        member.child_by_field_name("object")?,
        child_text(member, "property", code)?,
    ))
}

fn projects_element(method: &str) -> bool {
    matches!(
        method,
        "querySelector" | "getElementById" | "createElement" | "createElementNS"
    )
}

fn projects_child(prop: &str) -> bool {
    matches!(
        prop,
        "body" | "head" | "documentElement" | "firstElementChild" | "lastElementChild"
    )
}

fn parser_expr(n: Node, code: &[u8]) -> bool {
    n.kind() == "new_expression" && child_text(n, "constructor", code) == Some("DOMParser")
}

fn binding_scope(mut n: Node) -> Node {
    while !matches!(
        n.kind(),
        "statement_block"
            | "program"
            | "for_statement"
            | "for_in_statement"
            | "switch_body"
            | "function_declaration"
            | "function_expression"
            | "method_definition"
            | "arrow_function"
    ) {
        let Some(parent) = n.parent() else { break };
        n = parent;
    }
    n
}

fn initializer<'a, 't>(
    n: Node<'t>,
    code: &'a [u8],
    defs: &HashMap<&'a str, Node<'t>>,
) -> Option<Node<'t>> {
    let init = *defs.get(node_str(n, code)?)?;
    let scope = binding_scope(init);
    (scope.start_byte() <= n.start_byte() && n.end_byte() <= scope.end_byte()).then_some(init)
}

/// Map a statically recognizable DOM expression to its origin binding.
/// The depth limit drops the proof for unusually long alias chains.
fn origin<'a, 't>(
    n: Node<'t>,
    code: &'a [u8],
    defs: &HashMap<&'a str, Node<'t>>,
    depth: usize,
) -> Option<&'a str> {
    if depth == 16 {
        return None;
    }
    let n = unwrap_ts_expression_wrappers(n);
    match n.kind() {
        "identifier" | "shorthand_property_identifier" => {
            let name = node_str(n, code)?;
            let value = unwrap_ts_expression_wrappers(initializer(n, code, defs)?);
            if value.kind() == "call_expression"
                && let Some((recv, method)) = node_method(value, code)
            {
                if matches!(method, "createElement" | "createElementNS")
                    && node_str(recv, code) == Some("document")
                {
                    return Some(name);
                }
                if method == "parseFromString"
                    && (parser_expr(recv, code)
                        || (recv.kind() == "identifier"
                            && initializer(recv, code, defs).is_some_and(|n| parser_expr(n, code))))
                {
                    return Some(name);
                }
            }
            origin(value, code, defs, depth + 1)
        }
        "member_expression" if child_text(n, "property", code).is_some_and(projects_child) => {
            origin(n.child_by_field_name("object")?, code, defs, depth + 1)
        }
        "call_expression" => {
            let (recv, method) = node_method(n, code)?;
            projects_element(method)
                .then(|| origin(recv, code, defs, depth + 1))
                .flatten()
        }
        _ => None,
    }
}

/// Passing an element itself, returning it, or storing it on another
/// object can attach it. Scalar property reads cannot attach their node.
fn stays_private(mut value: Node, code: &[u8], defs: &HashMap<&str, Node>) -> bool {
    while let Some(next) = value.parent() {
        match next.kind() {
            "variable_declarator" if next.child_by_field_name("name") == Some(value) => {
                return true;
            }
            "variable_declarator" => {
                return child_text(next, "name", code).is_some_and(|name| defs.contains_key(name));
            }
            "member_expression" if next.child_by_field_name("object") == Some(value) => {
                let prop = child_text(next, "property", code).unwrap_or_default();
                if projects_child(prop) {
                    value = next;
                    continue;
                }
                if projects_element(prop)
                    && let Some(call) = next.parent().filter(|n| n.kind() == "call_expression")
                {
                    value = call;
                    continue;
                }
                return matches!(
                    prop,
                    "innerHTML"
                        | "outerHTML"
                        | "textContent"
                        | "innerText"
                        | "title"
                        | "doctype"
                        | "nodeType"
                        | "tagName"
                );
            }
            "as_expression"
            | "satisfies_expression"
            | "non_null_expression"
            | "parenthesized_expression" => value = next,
            "if_statement" if next.child_by_field_name("condition") == Some(value) => return true,
            _ => return false,
        }
    }
    false
}

pub(super) fn private_writes(root: Node, code: &[u8]) -> HashSet<usize> {
    if !code.windows(9).any(|w| w == b"DOMParser")
        && !code.windows(13).any(|w| w == b"createElement")
    {
        return HashSet::new();
    }
    let Some(mut writes) = scope_writes(root, code) else {
        return HashSet::new();
    };
    // Disjoint function bindings may have the same local names. Keep the
    // module-wide proof for captured globals, then prove each independent
    // outer function in its own scope, including all its closures.
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if matches!(
            node.kind(),
            "function_declaration"
                | "function_expression"
                | "function"
                | "generator_function"
                | "generator_function_declaration"
                | "method_definition"
                | "arrow_function"
        ) {
            if let Some(local) = scope_writes(node, code) {
                writes.extend(local);
            }
            continue;
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    writes
}

fn scope_writes(root: Node, code: &[u8]) -> Option<HashSet<usize>> {
    let mut defs = HashMap::new();
    let mut dirty = HashSet::new();
    let mut declared = HashSet::new();
    let mut shadows = Vec::new();
    let mut reads = Vec::new();
    let mut writes = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => {
                let Some(name) = node_str(n, code) else {
                    continue;
                };
                let parent = n.parent();
                let decl = parent.filter(|p| {
                    p.kind() == "variable_declarator" && p.child_by_field_name("name") == Some(n)
                });
                if let Some(decl) = decl {
                    if !declared.insert(name) {
                        dirty.insert(name);
                    }
                    if decl
                        .parent()
                        .and_then(|p| p.child_by_field_name("kind"))
                        .and_then(|k| node_str(k, code))
                        == Some("const")
                        && let Some(v) = decl.child_by_field_name("value")
                    {
                        defs.insert(name, v);
                    }
                } else if parent.is_some_and(|p| {
                    matches!(
                        p.kind(),
                        "formal_parameters"
                            | "required_parameter"
                            | "optional_parameter"
                            | "import_clause"
                            | "import_specifier"
                            | "namespace_import"
                            | "object_pattern"
                            | "array_pattern"
                    ) || p.child_by_field_name("parameter") == Some(n)
                        || p.child_by_field_name("name") == Some(n)
                }) {
                    if matches!(name, "document" | "DOMParser") {
                        dirty.insert(name);
                    }
                    shadows.push((name, binding_scope(n).byte_range()));
                }
                reads.push(n);
            }
            "assignment_expression" | "augmented_assignment_expression" => {
                if let Some(lhs) = n.child_by_field_name("left") {
                    if lhs.kind() == "identifier"
                        && let Some(name) = node_str(lhs, code)
                    {
                        dirty.insert(name);
                    }
                    if lhs.kind() == "member_expression"
                        && let Some(prop) = child_text(lhs, "property", code)
                        && matches!(
                            prop,
                            "createElement"
                                | "createElementNS"
                                | "document"
                                | "DOMParser"
                                | "prototype"
                                | "parseFromString"
                        )
                    {
                        dirty.insert("document");
                    }
                    if lhs.kind() == "member_expression"
                        && child_text(lhs, "property", code)
                            .is_some_and(|p| matches!(p, "innerHTML" | "outerHTML" | "srcdoc"))
                        && let Some(receiver) = lhs.child_by_field_name("object")
                    {
                        writes.push((n.start_byte(), receiver))
                    }
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    if ["document", "DOMParser"]
        .iter()
        .any(|name| declared.contains(*name) || dirty.contains(*name))
    {
        return None;
    }
    for (name, shadow) in shadows {
        if let Some(&init) = defs.get(name) {
            let scope = binding_scope(init).byte_range();
            if scope.start < shadow.end && shadow.start < scope.end {
                dirty.insert(name);
            }
        }
    }
    if writes.is_empty() {
        return Some(HashSet::new());
    }
    defs.retain(|name, _| !dirty.contains(name));
    let mut escaped = HashSet::new();
    for n in reads {
        if let Some(base) = origin(n, code, &defs, 0)
            && !stays_private(n, code, &defs)
        {
            escaped.insert(base);
        }
    }
    Some(
        writes
            .into_iter()
            .filter_map(|(at, recv)| {
                origin(recv, code, &defs, 0)
                    .filter(|s| !escaped.contains(s))
                    .map(|_| at)
            })
            .collect(),
    )
}
