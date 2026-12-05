//! Literal property reads that do not carry taint from another object field.
use super::fast_kind::FastKind;
use super::helpers::{node_str, unwrap_ts_expression_wrappers};
use super::js_host_guard::{descendants, intrinsic_method_input, stable_builtins_except};
use std::cell::{OnceCell, RefCell};
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

thread_local! {
    static READS: RefCell<Option<OnceCell<HashSet<usize>>>> = const { RefCell::new(None) };
}

pub(super) struct FileScope(Option<OnceCell<HashSet<usize>>>);

impl FileScope {
    pub(super) fn enter() -> Self {
        Self(READS.replace(Some(OnceCell::new())))
    }
}

impl Drop for FileScope {
    fn drop(&mut self) {
        READS.replace(self.0.take());
    }
}

pub(super) fn reads_literal(member: Node, code: &[u8]) -> bool {
    READS.with_borrow(|current| {
        current.as_ref().is_some_and(|cache| {
            cache
                .get_or_init(|| {
                    let root = std::iter::successors(Some(member), |node| node.parent())
                        .last()
                        .unwrap();
                    collect(root, code)
                })
                .contains(&member.id())
        })
    })
}

#[derive(Default)]
struct References<'t> {
    binding: Option<(Node<'t>, Node<'t>, Node<'t>)>,
    total: usize,
    other: Vec<Node<'t>>,
}

/// A binding and its use may cross a function boundary. Reject a second
/// declaration, a write or an untracked alias anywhere in the file.
fn collect(root: Node, code: &[u8]) -> HashSet<usize> {
    let mut reads = HashSet::new();
    for_each_projection(root, code, |member, value| {
        if matches!(
            value.fkind(),
            "string" | "number" | "true" | "false" | "null"
        ) {
            reads.insert(member.id());
        }
    });
    reads
}

pub(super) fn for_each_projection<'t>(
    root: Node<'t>,
    code: &[u8],
    mut visit: impl FnMut(Node<'t>, Node<'t>),
) {
    let mut names: HashMap<&str, References> = HashMap::new();
    let mut members = Vec::new();
    let mut freezes = HashMap::new();
    if root.has_error() || !stable_builtins_except(root, code, |_| false) {
        return;
    }
    for node in descendants(root) {
        match node.fkind() {
            "member_expression" => members.push(node),
            "identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern" => {
                let Some(name) = node_str(node, code) else {
                    continue;
                };
                let refs = names.entry(name).or_default();
                refs.total += 1;
                if refs.other.len() < 3 && !is_property_read(node) {
                    refs.other.push(node);
                }
                if let Some((decl, pattern)) = declarator(node, code) {
                    refs.binding = Some((node, decl, pattern));
                }
            }
            _ => {}
        }
    }
    for member in members {
        let Some(object) = member.child_by_field_name("object") else {
            continue;
        };
        let Some(property) = member
            .child_by_field_name("property")
            .and_then(|node| node_str(node, code))
        else {
            continue;
        };
        let mut path = vec![property];
        if let Some(value) = resolve(object, &mut path, &names, &mut freezes, code, 16) {
            visit(member, value);
        }
    }
}

fn declarator<'t>(node: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Node<'t>)> {
    let parent = node.parent()?;
    let pattern = match parent.fkind() {
        "object_pattern" => parent,
        "pair_pattern" if parent.child_by_field_name("value") == Some(node) => parent.parent()?,
        _ => node,
    };
    let decl = pattern.parent()?;
    (decl.fkind() == "variable_declarator"
        && decl.child_by_field_name("name") == Some(pattern)
        && decl.parent()?.child_by_field_name("kind")?.fkind() == "const"
        && (decl.parent()?.parent()?.fkind() != "export_statement"
            || super::js_http_context::export_used_only_here(node_str(node, code)?)))
    .then_some((decl, pattern))
}

fn resolve<'t, 'c>(
    expression: Node<'t>,
    path: &mut Vec<&'c str>,
    names: &HashMap<&str, References<'t>>,
    freezes: &mut HashMap<Node<'t>, Option<Node<'t>>>,
    code: &'c [u8],
    depth: u8,
) -> Option<Node<'t>> {
    let depth = depth.checked_sub(1)?;
    let expr = unwrap_ts_expression_wrappers(expression);
    if path.is_empty() {
        return Some(expr);
    }
    let next = match expr.fkind() {
        "identifier" => {
            let refs = names.get(node_str(expr, code)?)?;
            let (binding, decl, pattern) = refs.binding?;
            let init = decl.child_by_field_name("value")?;
            let scope = decl.parent()?.parent()?;
            let scope = if scope.fkind() == "export_statement" {
                scope.parent()?
            } else {
                scope
            };
            if init.end_byte() >= expr.start_byte()
                || scope.start_byte() > expr.start_byte()
                || scope.end_byte() < expr.end_byte()
                || refs.other.len() > 2
                || refs.other.iter().any(|&n| n != binding && n != expr)
                || (path.len() > 1 && refs.total > 2)
            {
                return None;
            }
            if pattern.fkind() == "object_pattern" {
                let mut cursor = pattern.walk();
                let mut items = pattern
                    .named_children(&mut cursor)
                    .filter(|n| !n.is_extra());
                let item = items.next()?;
                if items.next().is_some() {
                    return None;
                }
                let key = if item == binding {
                    binding
                } else {
                    item.child_by_field_name("key")?
                };
                path.push(node_str(key, code)?);
            }
            init
        }
        "object" => {
            let wanted = path.pop()?;
            let mut selected = None;
            for field in expr
                .named_children(&mut expr.walk())
                .filter(|n| !n.is_extra())
            {
                let key = field.child_by_field_name("key")?;
                if field.fkind() != "pair" || key.fkind() != "property_identifier" {
                    return None;
                }
                if node_str(key, code)? == wanted {
                    selected = field.child_by_field_name("value");
                }
            }
            selected?
        }
        "member_expression" => {
            path.push(node_str(expr.child_by_field_name("property")?, code)?);
            expr.child_by_field_name("object")?
        }
        "call_expression"
            if node_str(expr.child_by_field_name("function")?, code)? == "Object.freeze" =>
        {
            (*freezes
                .entry(expr)
                .or_insert_with(|| intrinsic_method_input(expr, "Object", "freeze", code)))?
        }
        _ => return None,
    };
    resolve(next, path, names, freezes, code, depth)
}

fn is_property_read(object: Node) -> bool {
    let Some(member) = object.parent() else {
        return false;
    };
    if member.fkind() != "member_expression" || member.child_by_field_name("object") != Some(object)
    {
        return false;
    }
    let Some(parent) = member.parent() else {
        return false;
    };
    match parent.fkind() {
        "pair" | "variable_declarator" => parent.child_by_field_name("value") == Some(member),
        "arguments" | "template_substitution" | "binary_expression" | "return_statement" => true,
        _ => false,
    }
}
