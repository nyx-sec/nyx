//! React effects can update the text a component reads on its next render.
use super::helpers::{node_str, single_binding_name_value};
use super::js_host_guard::{arguments, descendants, member, sole_argument, string_literal};
use super::js_http_route_proof::h3::value_binding_region;
use super::{BodyCfg, NodeInfo, StmtKind};
use crate::labels::DataLabel;
use petgraph::graph::NodeIndex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use tree_sitter::{Node, Tree};

struct Hooks<'a> {
    code: &'a [u8],
    bindings: HashMap<&'a str, Vec<(Node<'a>, Node<'a>)>>,
    namespaces: HashSet<(usize, usize)>,
}

impl<'a> Hooks<'a> {
    fn binding(&self, site: Node<'a>) -> Option<Node<'a>> {
        let declarations = self.bindings.get(node_str(site, self.code)?)?;
        declarations
            .iter()
            .filter(|(region, _)| {
                region.start_byte() <= site.start_byte() && site.end_byte() <= region.end_byte()
            })
            .min_by_key(|(region, _)| region.end_byte() - region.start_byte())
            .map(|&(_, binding)| binding)
    }

    fn calls(&self, call: Node<'a>, name: &str) -> bool {
        if call.kind() != "call_expression" {
            return false;
        }
        let Some(callee) = call.child_by_field_name("function") else {
            return false;
        };
        let (local, qualified) = if let Some((object, method)) = member(callee, self.code) {
            if method != name {
                return false;
            }
            if self
                .namespaces
                .contains(&(call.start_byte(), call.end_byte()))
            {
                return true;
            }
            (object, true)
        } else {
            (callee, false)
        };
        if local.kind() != "identifier" {
            return false;
        }
        let Some(import) = self.binding(local).and_then(|n| n.parent()) else {
            return false;
        };
        let export = if qualified {
            import.kind() == "namespace_import"
        } else {
            import.kind() == "import_specifier"
                && import
                    .child_by_field_name("name")
                    .and_then(|n| node_str(n, self.code))
                    == Some(name)
        };
        export
            && std::iter::successors(Some(import), |n| n.parent())
                .find(|n| n.kind() == "import_statement")
                .and_then(|n| n.child_by_field_name("source"))
                .and_then(|n| string_literal(n, self.code))
                == Some("react")
    }

    fn state(&self, decl: Node<'a>) -> Option<(&'a str, Node<'a>)> {
        let (pattern, call) = single_binding_name_value(decl)?;
        if pattern.kind() != "array_pattern"
            || !self.calls(call, "useState")
            || pattern
                .parent()?
                .parent()?
                .child_by_field_name("kind")?
                .kind()
                != "const"
            || sole_argument(call)?.kind() != "string"
        {
            return None;
        }
        let parts: smallvec::SmallVec<[_; 6]> = pattern
            .children(&mut pattern.walk())
            .filter(|n| !n.is_extra())
            .collect();
        let ([_, state, _, setter, _] | [_, state, _, setter, _, _]) = parts.as_slice() else {
            return None;
        };
        if state.kind() != "identifier" || setter.kind() != "identifier" {
            return None;
        }
        Some((node_str(*state, self.code)?, *setter))
    }

    fn effect(&self, callback: Node<'a>) -> bool {
        if !matches!(callback.kind(), "arrow_function" | "function_expression") {
            return false;
        }
        callback
            .parent()
            .and_then(|arguments| arguments.parent())
            .is_some_and(|call| {
                self.calls(call, "useEffect")
                    && arguments(call).is_some_and(|args| args.first() == Some(&callback))
            })
    }

    fn text(&self, value: Node<'a>) -> bool {
        if super::literals::js_known_string_receiver(value, self.code) {
            return true;
        }
        // Location fields are strings. Verify their receiver, including when the effect saves one in a const.
        let read = if value.kind() == "identifier" {
            let Some(decl) = self.binding(value).and_then(|n| n.parent()).filter(|decl| {
                decl.kind() == "variable_declarator"
                    && decl
                        .parent()
                        .and_then(|p| p.child_by_field_name("kind"))
                        .is_some_and(|n| n.kind() == "const")
            }) else {
                return false;
            };
            let Some(init) = decl.child_by_field_name("value") else {
                return false;
            };
            init
        } else {
            value
        };
        let Some((receiver, "hash" | "search" | "href")) = member(read, self.code) else {
            return false;
        };
        let global = if let Some((obj, "location")) = member(receiver, self.code) {
            if node_str(obj, self.code) != Some("window") {
                return false;
            }
            obj
        } else {
            if node_str(receiver, self.code) != Some("location") {
                return false;
            }
            receiver
        };
        global.kind() == "identifier" && self.binding(global).is_none()
    }
}

struct Cell<'a> {
    body: usize,
    node: NodeIndex,
    read: &'a str,
    key: String,
}

fn call_at(node: Node) -> Option<Node> {
    let call = if node.kind() == "expression_statement" {
        node.named_child(0)?
    } else {
        node
    };
    (call.kind() == "call_expression").then_some(call)
}

pub(super) fn mark<'a>(bodies: &mut [BodyCfg], tree: &'a Tree, code: &'a [u8]) {
    if std::str::from_utf8(code)
        .is_ok_and(|source| !source.contains("useState") || !source.contains("useEffect"))
    {
        return;
    }
    let root = tree.root_node();
    let mut hooks = Hooks {
        code,
        bindings: HashMap::new(),
        namespaces: super::js_package_calls::namespace_calls(
            tree,
            code,
            "react",
            &["useState", "useEffect"],
            false,
        )
        .unwrap_or_default(),
    };
    for n in descendants(root) {
        if matches!(
            n.kind(),
            "identifier" | "type_identifier" | "shorthand_property_identifier_pattern"
        ) && let Some(scope) = value_binding_region(n, code)
            && let Some(name) = node_str(n, code)
        {
            hooks.bindings.entry(name).or_default().push((scope, n));
        }
    }
    let mut cells = HashMap::new();
    for (index, body) in bodies.iter().enumerate().skip(1) {
        for node in body.graph.node_indices() {
            let info = &body.graph[node];
            if info.taint.extra_defines.is_empty() {
                continue;
            }
            let (start, end) = info.ast.span;
            if let Some((read, setter)) = root
                .descendant_for_byte_range(start, end)
                .and_then(|n| hooks.state(n))
                && info.taint.defines.as_deref() == Some(read)
            {
                cells.insert(
                    setter.start_byte(),
                    Cell {
                        body: index,
                        node,
                        read,
                        key: format!("@react-state-{}", setter.start_byte()),
                    },
                );
            }
        }
    }
    if cells.is_empty() {
        return;
    }
    let mut written = BTreeSet::new();
    for body in bodies.iter_mut() {
        let (start, end) = body.meta.span;
        if root
            .descendant_for_byte_range(start, end)
            .is_some_and(|n| hooks.effect(n))
        {
            mark_writes(body, root, &hooks, &cells, &mut written);
        }
    }
    // Each declaration has its own file-local key in the JS cross-body fixed point.
    for setter in written {
        let cell = &cells[&setter];
        let body = &mut bodies[cell.body];
        let mut read = NodeInfo {
            ast: body.graph[cell.node].ast.clone(),
            cross_body_operand: super::CrossBodyOperand::StateRead,
            ..Default::default()
        };
        read.taint.defines = Some(cell.read.to_owned());
        read.taint.uses = vec![cell.read.to_owned(), cell.key.clone()];
        body.insert_after(cell.node, read);
    }
}

fn mark_writes<'a>(
    body: &mut BodyCfg,
    root: Node<'a>,
    hooks: &Hooks<'a>,
    cells: &HashMap<usize, Cell>,
    written: &mut BTreeSet<usize>,
) {
    let sources: HashMap<_, _> = body
        .graph
        .node_weights()
        .filter(|n| {
            n.taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Source(_)))
        })
        .filter_map(|n| Some((n.ast.span, n.taint.defines.clone()?)))
        .collect();
    let mut pending = BTreeMap::<_, Vec<_>>::new();
    for at in body.graph.node_indices() {
        let info = &body.graph[at];
        if info.kind != StmtKind::Call {
            continue;
        }
        let (start, end) = info.ast.span;
        let Some(call) = root.descendant_for_byte_range(start, end).and_then(call_at) else {
            continue;
        };
        let Some(setter) = call
            .child_by_field_name("function")
            .filter(|n| n.kind() == "identifier")
            .and_then(|n| hooks.binding(n))
        else {
            continue;
        };
        let Some(cell) = cells.get(&setter.start_byte()) else {
            continue;
        };
        let mut store = NodeInfo {
            ast: info.ast.clone(),
            ..Default::default()
        };
        if let Some(value) = sole_argument(call).filter(|&v| hooks.text(v)) {
            store.ast.span = (value.start_byte(), value.end_byte());
            let operand = if value.kind() == "identifier" {
                node_str(value, hooks.code).map(str::to_owned)
            } else {
                sources.get(&store.ast.span).cloned()
            };
            store.taint.uses.extend(operand);
        }
        pending
            .entry((cell.key.as_str(), setter.start_byte()))
            .or_default()
            .push((at, store));
    }
    let Some(exit) = body
        .graph
        .node_indices()
        .find(|&n| body.graph[n].kind == StmtKind::Exit)
    else {
        return;
    };
    // Publish the last value on each path. A later fixed write in the same effect replaces an earlier one.
    for ((key, setter), stores) in pending {
        if !stores.iter().any(|(_, store)| !store.taint.uses.is_empty()) {
            continue;
        }
        let local = format!("{key}-effect-{}", body.meta.id.0);
        for (at, mut store) in stores {
            store.taint.defines = Some(local.clone());
            body.insert_after(at, store);
        }
        let mut publish = NodeInfo {
            ast: body.graph[exit].ast.clone(),
            cross_body_operand: super::CrossBodyOperand::Export,
            ..Default::default()
        };
        publish.taint.defines = Some(key.to_owned());
        publish.taint.uses.push(local);
        use petgraph::{Direction, visit::EdgeRef};
        let node = body.graph.add_node(publish);
        while let Some((edge, from, kind)) = body
            .graph
            .edges_directed(exit, Direction::Incoming)
            .next()
            .map(|e| (e.id(), e.source(), *e.weight()))
        {
            body.graph.remove_edge(edge);
            body.graph.add_edge(from, node, kind);
        }
        body.graph.add_edge(node, exit, super::EdgeKind::Seq);
        written.insert(setter);
    }
}
