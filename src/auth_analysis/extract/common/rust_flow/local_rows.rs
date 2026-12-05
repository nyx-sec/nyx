//! Follow the returned value of a handler to an awaited, same-file row read.

use super::{has_child_kind, named_children, passthrough_match_scrutinee, text};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub(super) fn find_returned_calls<'a>(
    unit: Node<'a>,
    bytes: &[u8],
    calls: &HashMap<usize, (&str, usize)>,
    counts: &HashMap<String, u32>,
    locals: &[(String, Node<'a>, usize)],
    returns: Vec<Node<'a>>,
    prelude_wrappers: bool,
) -> HashMap<usize, usize> {
    let mut bindings = Bindings {
        params: HashSet::new(),
        locals: HashMap::new(),
        counts,
    };
    for (name, expr, end) in locals {
        bindings
            .locals
            .entry(name.strip_prefix("r#").unwrap_or(name))
            .or_default()
            .push((*expr, *end));
    }
    if let Some(params) = unit.child_by_field_name("parameters") {
        for param in named_children(params) {
            if let Some(name) = param.child_by_field_name("pattern")
                && name.kind() == "identifier"
                && !has_child_kind(param, "mutable_specifier")
            {
                let name = name.utf8_text(bytes).unwrap_or("");
                bindings
                    .params
                    .insert(name.strip_prefix("r#").unwrap_or(name));
            }
        }
    }
    let mut found = HashMap::new();
    let mut seen = HashSet::new();
    let mut stack = returns;
    stack.extend(unit.child_by_field_name("body"));
    while let Some(n) = stack.pop() {
        if !seen.insert(n.id()) {
            continue;
        }
        match n.kind() {
            "block" => stack.extend(named_children(n).into_iter().rev().find(|c| !c.is_extra())),
            "return_expression"
            | "parenthesized_expression"
            | "try_expression"
            | "else_clause"
            | "await_expression"
            | "tuple_expression" => stack.extend(named_children(n)),
            "field_expression" | "reference_expression" | "match_arm" => {
                stack.extend(n.child_by_field_name("value"))
            }
            "if_expression" => {
                stack.extend(n.child_by_field_name("consequence"));
                stack.extend(n.child_by_field_name("alternative"));
            }
            "match_expression" => {
                stack.extend(passthrough_match_scrutinee(n, bytes));
                if let Some(body) = n.child_by_field_name("body") {
                    stack.extend(named_children(body))
                }
            }
            "struct_expression" => stack.extend(n.child_by_field_name("body")),
            "field_initializer_list" => stack.extend(named_children(n)),
            "field_initializer" => stack.extend(n.child_by_field_name("value")),
            "shorthand_field_initializer" => stack.extend(n.named_child(0)),
            "identifier" => {
                if let Some(Origin::Local(value)) = bindings.resolve(n, bytes) {
                    stack.push(value);
                }
            }
            "call_expression" => {
                if let Some(&(name, slot)) = calls.get(&n.id())
                    && bindings.count(name) == 0
                    && let Some(arg) = n
                        .child_by_field_name("arguments")
                        .and_then(|a| a.named_child(slot as u32))
                    && bindings.reads_input(arg, bytes)
                {
                    found.insert(n.id(), slot);
                } else if prelude_wrappers
                    && let Some(f) = n.child_by_field_name("function")
                    && f.kind() == "identifier"
                    && let Ok(name @ ("Ok" | "Some")) = f.utf8_text(bytes)
                    && bindings.count(name) == 0
                    && let Some(args) = n.child_by_field_name("arguments")
                    && args.named_child_count() == 1
                {
                    stack.extend(args.named_child(0));
                }
            }
            _ => {}
        }
    }
    found
}

struct Bindings<'a, 'b> {
    params: HashSet<&'b str>,
    locals: HashMap<&'b str, Vec<(Node<'a>, usize)>>,
    counts: &'b HashMap<String, u32>,
}

enum Origin<'a> {
    Param,
    Local(Node<'a>),
}

impl<'a> Bindings<'a, '_> {
    fn count(&self, name: &str) -> u32 {
        self.counts.get(name).copied().unwrap_or_default()
            + self
                .counts
                .get(&format!("r#{name}"))
                .copied()
                .unwrap_or_default()
    }

    fn resolve(&self, n: Node<'_>, bytes: &[u8]) -> Option<Origin<'a>> {
        let name = n.utf8_text(bytes).ok()?;
        let name = name.strip_prefix("r#").unwrap_or(name);
        let param = self.params.contains(name);
        let defs = self.locals.get(name).map(Vec::as_slice).unwrap_or_default();
        // Assignments and complex patterns may replace the value.
        if self.count(name) as usize != defs.len() + usize::from(param) {
            return None;
        }
        defs.iter()
            .rev()
            .find(|(value, end)| value.end_byte() <= n.start_byte() && n.start_byte() < *end)
            .map(|(value, _)| Origin::Local(*value))
            .or_else(|| param.then_some(Origin::Param))
    }

    fn reads_input(&self, mut n: Node<'a>, bytes: &[u8]) -> bool {
        for _ in 0..64 {
            let next = match n.kind() {
                "identifier" => match self.resolve(n, bytes) {
                    Some(Origin::Param) => {
                        let name = n.utf8_text(bytes).unwrap_or("");
                        return crate::auth_analysis::naming::is_id_like_name(name)
                            || matches!(
                                name,
                                "req"
                                    | "request"
                                    | "params"
                                    | "input"
                                    | "query"
                                    | "path"
                                    | "body"
                                    | "form"
                                    | "payload"
                            );
                    }
                    Some(Origin::Local(value)) => Some(value),
                    None => None,
                },
                "field_expression" | "reference_expression" => n.child_by_field_name("value"),
                "parenthesized_expression" | "try_expression" => n.named_child(0),
                "call_expression" => {
                    let Some(f) = n.child_by_field_name("function") else {
                        return false;
                    };
                    let Some(method) = f.child_by_field_name("field") else {
                        return false;
                    };
                    if !matches!(
                        text(method, bytes).as_str(),
                        "param"
                            | "get"
                            | "query"
                            | "path"
                            | "as_str"
                            | "as_ref"
                            | "clone"
                            | "to_owned"
                    ) {
                        return false;
                    }
                    f.child_by_field_name("value")
                }
                _ => None,
            };
            let Some(value) = next else { return false };
            n = value;
        }
        false
    }
}
