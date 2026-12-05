use super::lower::calls::apply_arg_source_bindings;
use super::lower::emit::make_empty_node_info;
use super::python_bindings::{PythonBindings, unparen};
use super::{BodyCfg, Cfg, EdgeKind, PythonReturnedClosure, StmtKind};
use crate::symbol::FuncKey;
use petgraph::Direction::Incoming;
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;
use std::cmp::Reverse;
use std::collections::HashMap;
use tree_sitter::Node;

fn children(node: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect::<Vec<_>>()
        .into_iter()
}

fn span(node: Node<'_>) -> (usize, usize) {
    (node.start_byte(), node.end_byte())
}

/// The factory's only operations define and return the same plain nested
/// function. Its arguments remain the closure's initial captured bindings.
fn factory<'tree>(node: Node<'tree>, code: &[u8]) -> Option<(Node<'tree>, Vec<String>)> {
    if node.kind() != "function_definition" || node.child(0)?.kind() != "def" {
        return None;
    }
    let mut statements = children(node.child_by_field_name("body")?);
    let closure = statements.next()?;
    let ret = statements.next()?;
    if closure.kind() != "function_definition"
        || closure.child(0)?.kind() != "def"
        || closure.child_by_field_name("return_type").is_some()
        || children(closure.child_by_field_name("parameters")?)
            .next()
            .is_some()
        || ret.kind() != "return_statement"
        || statements.next().is_some()
    {
        return None;
    }
    let returned = unparen(children(ret).next()?);
    let closure_name = closure.child_by_field_name("name")?.utf8_text(code).ok()?;
    if returned.kind() != "identifier" || returned.utf8_text(code).ok()? != closure_name {
        return None;
    }

    let mut work = vec![closure.child_by_field_name("body")?];
    while let Some(node) = work.pop() {
        match node.kind() {
            "yield" => return None,
            "function_definition" | "lambda" | "class_definition" => continue,
            _ => work.extend(node.named_children(&mut node.walk())),
        }
    }

    let params = children(node.child_by_field_name("parameters")?)
        .map(|param| {
            let name = param.utf8_text(code).ok()?;
            (param.kind() == "identifier" && name != closure_name).then(|| name.to_owned())
        })
        .collect::<Option<Vec<_>>>()?;
    (!params.is_empty()).then_some((closure, params))
}

fn statement_call(node: Node<'_>) -> Option<Node<'_>> {
    let value = match node.kind() {
        "expression_statement" | "return_statement" => children(node).next()?,
        _ => node,
    };
    let value = if value.kind() == "assignment" {
        value.child_by_field_name("right")?
    } else {
        value
    };
    let value = unparen(value);
    (value.kind() == "call").then_some(value)
}

fn factory_call<'tree>(
    binding: Node<'tree>,
    bindings: &PythonBindings,
    code: &[u8],
) -> Option<Node<'tree>> {
    let mut binding = binding;
    for _ in 0..8 {
        binding = unparen(bindings.constant_candidate(binding, code)?);
        if binding.kind() == "call" {
            return Some(binding);
        }
    }
    None
}

fn resolve_invocation<'a>(
    call: Node<'_>,
    bindings: &PythonBindings,
    factories: &HashMap<usize, (FuncKey, Vec<String>)>,
    code: &'a [u8],
) -> Option<(&'a str, Box<PythonReturnedClosure>)> {
    if call.kind() != "call" {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let function = unparen(call.child_by_field_name("function")?);
    if args.kind() != "argument_list"
        || children(args).next().is_some()
        || function.kind() != "identifier"
    {
        return None;
    }
    let name = function.utf8_text(code).ok()?;
    let factory_call = factory_call(function, bindings, code)?;
    let factory_def =
        bindings.module_function(factory_call.child_by_field_name("function")?, code)?;
    let (callee, params) = factories.get(&factory_def.id())?;
    let positional = factory_call.child_by_field_name("arguments")?;
    let args: Vec<_> = children(positional).map(unparen).collect();
    if positional.kind() != "argument_list"
        || args.len() != params.len()
        || params.iter().any(|name| bindings.may_write_nonlocal(name))
        || !args.iter().all(|arg| {
            matches!(
                arg.kind(),
                "identifier" | "integer" | "float" | "true" | "false" | "none"
            ) || (arg.kind() == "string"
                && children(*arg).all(|child| child.kind() != "interpolation"))
        })
    {
        return None;
    }
    Some((
        name,
        Box::new(PythonReturnedClosure {
            callee: callee.clone(),
            factory_span: span(factory_call),
            factory_params: params.clone(),
        }),
    ))
}

/// Lower a closure used as the entire argument of an enclosing call.
fn insert_argument_call(
    graph: &mut Cfg,
    outer: NodeIndex,
    invocation: Node<'_>,
    name: &str,
    closure: Box<PythonReturnedClosure>,
) {
    let mut incoming: Vec<_> = graph
        .edges_directed(outer, Incoming)
        .map(|edge| (edge.id(), edge.source(), *edge.weight()))
        .collect();
    incoming.sort_unstable_by_key(|(edge, _, _)| Reverse(edge.index()));
    let binding = format!("<python closure return {}>", invocation.start_byte());
    let mut node = make_empty_node_info(
        StmtKind::Call,
        span(invocation),
        graph[outer].ast.enclosing_func.as_deref(),
    );
    node.call.callee = Some(name.to_owned());
    node.call.receiver = Some(name.to_owned());
    node.call.python_returned_closure = Some(closure);
    node.taint.defines = Some(binding.clone());
    let inner = graph.add_node(node);
    for (edge, predecessor, kind) in incoming {
        graph.remove_edge(edge);
        graph.add_edge(predecessor, inner, kind);
    }
    graph.add_edge(inner, outer, EdgeKind::Seq);
    apply_arg_source_bindings(graph, outer, &[(0, binding)], &[]);
}

pub(super) fn resolve_calls(bodies: &mut [BodyCfg], root: Node<'_>, code: &[u8]) {
    let mut keys: HashMap<_, _> = bodies
        .iter()
        .filter(|body| body.meta.parent_body_id.is_some_and(|id| id.0 != 0))
        .filter_map(|body| Some((body.meta.span, body.meta.func_key.as_ref()?)))
        .collect();
    if keys.is_empty() {
        return;
    }

    let factories: HashMap<_, (FuncKey, Vec<String>)> = children(root)
        .filter_map(|node| {
            let (closure, params) = factory(node, code)?;
            Some((node.id(), ((*keys.remove(&span(closure))?).clone(), params)))
        })
        .collect();
    if factories.is_empty() {
        return;
    }

    let bindings = PythonBindings::build(root, code);
    for body in bodies {
        let graph = &mut body.graph;
        let indices: Vec<_> = graph.node_indices().collect();
        for idx in indices {
            let info = &graph[idx];
            if info.kind != StmtKind::Call || info.call.outer_callee.is_some() {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(call) = root
                .named_descendant_for_byte_range(start, end)
                .and_then(statement_call)
            else {
                continue;
            };
            if info.taint.labels.is_empty()
                && info.call.receiver.is_none()
                && let Some((name, closure)) = resolve_invocation(call, &bindings, &factories, code)
                && info.call.callee.as_deref() == Some(name)
            {
                // Keep the callable SSA operand so transfer can read the values
                // supplied to its original factory call after caller rebindings.
                let info = &mut graph[idx];
                info.call.receiver = Some(name.to_owned());
                info.call.python_returned_closure = Some(closure);
                continue;
            }
            let Some(args) = call
                .child_by_field_name("arguments")
                .filter(|args| args.kind() == "argument_list")
            else {
                continue;
            };
            let mut args = children(args);
            if let (Some(arg), None) = (args.next().map(unparen), args.next())
                && let Some((name, closure)) = resolve_invocation(arg, &bindings, &factories, code)
            {
                insert_argument_call(graph, idx, arg, name, closure);
            }
        }
    }
}
