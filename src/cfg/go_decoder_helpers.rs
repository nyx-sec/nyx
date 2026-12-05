//! Effects of Go helpers that decode a reader into a caller-provided pointer.
use super::{Imports, Kind, Model, Node, node_str};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, serde::Serialize)]
pub(super) struct Effect {
    pub(super) reader: usize,
    pub(super) output: usize,
    pub(super) request_body: bool,
}

fn children(n: Node) -> impl Iterator<Item = Node> {
    let children: Vec<_> = n
        .named_children(&mut n.walk())
        .filter(|n| !n.is_extra())
        .collect();
    children.into_iter()
}

fn sole(n: Node) -> Option<Node> {
    let mut c = children(n);
    let first = c.next()?;
    c.next().is_none().then_some(first)
}

fn helper<'t>(decl: Node<'t>, model: &Model<'_, 't>) -> Option<Effect> {
    let body = decl.child_by_field_name("body")?;
    let statements = sole(body)?;
    let mut nodes: Vec<_> = children(statements).collect();
    let ret = nodes.pop()?;
    if ret.kind() != "return_statement"
        || !nodes.iter().all(|n| n.kind() == "short_var_declaration")
    {
        return None;
    }
    let call = sole(sole(ret)?)?;
    let method = call.child_by_field_name("function")?;
    if node_str(method.child_by_field_name("field")?, model.code)? != "Decode" {
        return None;
    }
    let mut ctor = method.child_by_field_name("operand")?;
    let mut output = sole(call.child_by_field_name("arguments")?)?;
    let params = decl.child_by_field_name("parameters")?;
    let names: Vec<_> = children(params)
        .flat_map(|p| {
            p.children_by_field_name("name", &mut p.walk())
                .collect::<Vec<_>>()
        })
        .filter_map(|n| node_str(n, model.code))
        .collect();
    // Every declaration must be on the reader, decoder or output path. An
    // unrelated call could replace the request body or redirect the output.
    let mut aliases = BTreeMap::new();
    for n in nodes {
        let left = sole(n.child_by_field_name("left")?)?;
        let right = sole(n.child_by_field_name("right")?)?;
        if left.kind() != "identifier"
            || aliases.insert(node_str(left, model.code)?, right).is_some()
        {
            return None;
        }
    }
    let mut resolve = |mut value: Node<'t>| {
        while value.kind() == "identifier" {
            let Some(right) = node_str(value, model.code).and_then(|name| aliases.remove(name))
            else {
                break;
            };
            value = right;
        }
        value
    };
    output = resolve(output);
    ctor = resolve(ctor);
    if ctor.kind() != "call_expression" || model.kind(ctor, 0) != Kind::JsonDecoder {
        return None;
    }
    let constructor = ctor.child_by_field_name("function")?;
    if model.pkg_of(constructor.child_by_field_name("operand")?)? != "encoding/json"
        || node_str(constructor.child_by_field_name("field")?, model.code)? != "NewDecoder"
    {
        return None;
    }
    let input = resolve(sole(ctor.child_by_field_name("arguments")?)?);
    if !aliases.is_empty() {
        return None;
    }
    let (source, request_body) = match input.kind() {
        "identifier" => (input, false),
        "selector_expression"
            if node_str(input.child_by_field_name("field")?, model.code)? == "Body" =>
        {
            let root = input.child_by_field_name("operand")?;
            if model.kind(root, 0) != Kind::Request {
                return None;
            }
            (root, true)
        }
        _ => return None,
    };
    if output.kind() != "identifier" || source.kind() != "identifier" {
        return None;
    }
    let pos = |n| {
        names
            .iter()
            .position(|&name| node_str(n, model.code) == Some(name))
    };
    Some(Effect {
        reader: pos(source)?,
        output: pos(output)?,
        request_body,
    })
}

pub(super) fn collect(root: Node, code: &[u8], imports: Imports) -> BTreeMap<String, Effect> {
    let model = Model::new(root, code, imports, None);
    children(root)
        .filter(|n| n.kind() == "function_declaration")
        .filter_map(|f| {
            Some((
                node_str(f.child_by_field_name("name")?, code)?.to_owned(),
                helper(f, &model)?,
            ))
        })
        .collect()
}

pub(super) fn custom_receivers(root: Node, code: &[u8]) -> Vec<String> {
    children(root)
        .filter(|n| n.kind() == "method_declaration")
        .filter_map(|m| {
            if !matches!(
                node_str(m.child_by_field_name("name")?, code)?,
                "UnmarshalJSON" | "UnmarshalText"
            ) {
                return None;
            }
            let receiver = sole(m.child_by_field_name("receiver")?)?;
            let mut ty = receiver.child_by_field_name("type")?;
            if ty.kind() == "pointer_type" {
                ty = sole(ty)?;
            }
            if ty.kind() == "generic_type" {
                ty = ty.child_by_field_name("type")?;
            }
            node_str(ty, code).map(str::to_owned)
        })
        .collect()
}

// A method can be declared on a local alias of the defined receiver type.
pub(super) fn type_aliases(root: Node, code: &[u8], aliases: &mut BTreeMap<String, Vec<String>>) {
    for decl in children(root).filter(|n| n.kind() == "type_declaration") {
        for spec in children(decl).filter(|n| n.kind() == "type_alias") {
            let Some(name) = spec
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
            else {
                continue;
            };
            let Some(mut ty) = spec.child_by_field_name("type") else {
                continue;
            };
            if ty.kind() == "pointer_type"
                && let Some(base) = sole(ty)
            {
                ty = base;
            }
            if ty.kind() == "type_identifier"
                && let Some(target) = node_str(ty, code)
            {
                aliases
                    .entry(name.to_owned())
                    .or_default()
                    .push(target.to_owned());
                aliases
                    .entry(target.to_owned())
                    .or_default()
                    .push(name.to_owned());
            }
        }
    }
}

pub(super) fn extend_receivers(
    custom: &mut BTreeSet<String>,
    aliases: &BTreeMap<String, Vec<String>>,
) {
    let mut pending: Vec<_> = custom.iter().cloned().collect();
    while let Some(name) = pending.pop() {
        for target in aliases.get(&name).into_iter().flatten() {
            if custom.insert(target.clone()) {
                pending.push(target.clone());
            }
        }
    }
}

pub(super) fn called_helper(call: &super::CallMeta, package: &super::PackageBindings) -> bool {
    call.outer_callee
        .iter()
        .chain(&call.callee)
        .any(|name| package.decoders.contains_key(name))
}
