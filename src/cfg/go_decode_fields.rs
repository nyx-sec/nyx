//! SSA storage for fields populated by encoding/json on anonymous Go locals.
use super::{BodyCfg, Kind, Model, Node, NodeInfo, node_str};
use std::collections::{BTreeMap, HashMap};

struct Field {
    name: String,
    path: String,
    slot: String,
}

#[derive(Default)]
pub(super) struct Fields {
    // The declaration offset distinguishes shadowed locals with the same name.
    locals: HashMap<(usize, String), Vec<Field>>,
    declarations: HashMap<usize, Vec<String>>,
    reads: BTreeMap<usize, (usize, String, String)>,
}

impl Fields {
    pub(super) fn collect<'t>(root: Node<'t>, bodies: &[BodyCfg], model: &Model<'_, 't>) -> Self {
        let mut result = Self::default();
        for info in bodies.iter().flat_map(|b| b.graph.node_weights()) {
            if !info
                .call
                .callee
                .as_deref()
                .is_some_and(|s| s.ends_with(".Decode"))
            {
                continue;
            }
            let (lo, hi) = info.ast.span;
            if lo >= hi {
                continue;
            }
            let Some(owner) = root
                .descendant_for_byte_range(lo, hi)
                .and_then(|n| decode_owner(n, model))
            else {
                continue;
            };
            let Some(binding) = model.binding(owner) else {
                continue;
            };
            let Some(spec) = binding.ty.and_then(|ty| ty.parent()) else {
                continue;
            };
            if spec.kind() == "var_spec"
                && binding.start == spec.end_byte()
                && let Some(name) = node_str(owner, model.code)
                && !result
                    .locals
                    .contains_key(&(binding.start, name.to_owned()))
            {
                result.declare(spec, name, model.code);
            }
        }
        if result.locals.is_empty() {
            return result;
        }
        let mut pending = vec![root];
        while let Some(n) = pending.pop() {
            if n.kind() == "selector_expression"
                && let Some(owner) = n.child_by_field_name("operand")
                && let Some(fields) = result.for_owner(owner, model)
                && let Some(name) = n
                    .child_by_field_name("field")
                    .and_then(|p| node_str(p, model.code))
                && let Some(field) = fields.iter().find(|f| f.name == name)
            {
                result.reads.insert(
                    n.start_byte(),
                    (n.end_byte(), field.path.clone(), field.slot.clone()),
                );
            }
            pending.extend(n.named_children(&mut n.walk()).filter(|c| !c.is_extra()));
        }
        result
    }

    fn declare(&mut self, spec: Node, owner: &str, code: &[u8]) {
        let Some(ty) = spec.child_by_field_name("type") else {
            return;
        };
        if ty.kind() != "struct_type" || spec.child_by_field_name("value").is_some() {
            return;
        }
        let Some(list) = ty.named_child(0) else {
            return;
        };
        let mut writable = Vec::new();
        for field in list
            .named_children(&mut list.walk())
            .filter(|n| n.kind() == "field_declaration")
        {
            let mut cursor = field.walk();
            let names: Vec<_> = field.children_by_field_name("name", &mut cursor).collect();
            // Embedded fields may promote names or an UnmarshalJSON method.
            if names.is_empty() {
                return;
            }
            if let Some(tag) = field.child_by_field_name("tag")
                && node_str(tag, code).is_none_or(|s| {
                    !s.starts_with('`')
                        || s.contains('\\')
                        || s.trim_matches('`')
                            .split_ascii_whitespace()
                            .any(|part| part == "json:\"-\"")
                })
            {
                continue;
            }
            writable.extend(
                names
                    .into_iter()
                    .filter_map(|n| node_str(n, code))
                    .filter(|s| s.starts_with(char::is_uppercase)),
            );
        }
        if writable.is_empty() {
            return;
        }
        let Some(decl) = spec.parent().and_then(|p| match p.kind() {
            "var_declaration" => Some(p),
            "var_spec_list" => p.parent(),
            _ => None,
        }) else {
            return;
        };
        let fields: Vec<_> = writable
            .iter()
            .map(|name| Field {
                name: (*name).to_owned(),
                path: format!("{owner}.{name}"),
                slot: format!("@go.{}.{owner}.{name}", spec.end_byte()),
            })
            .collect();
        self.declarations
            .entry(decl.start_byte())
            .or_default()
            .extend(fields.iter().map(|f| f.slot.clone()));
        self.locals
            .insert((spec.end_byte(), owner.to_owned()), fields);
    }

    fn for_owner<'t>(&self, n: Node<'t>, model: &Model<'_, 't>) -> Option<&[Field]> {
        if n.kind() != "identifier" {
            return None;
        }
        let binding = model.binding(n)?;
        if binding.ty?.kind() != "struct_type" {
            return None;
        }
        self.locals
            .get(&(binding.start, node_str(n, model.code)?.to_owned()))
            .map(Vec::as_slice)
    }

    pub(super) fn annotate<'t>(&self, n: Node<'t>, info: &mut NodeInfo, model: &Model<'_, 't>) {
        if self.locals.is_empty() {
            return;
        }
        if n.kind() == "var_declaration"
            && let Some(names) = self.declarations.get(&n.start_byte())
            && info.call.callee.is_none()
            && info.taint.defines.is_none()
        {
            info.taint.uses.clear();
            let (first, rest) = names.split_first().expect("a local has at least one field");
            info.taint.defines = Some(first.clone());
            info.taint.extra_defines.extend_from_slice(rest);
        }
        if info.taint.defines.is_some()
            || !info.taint.uses.is_empty()
            || !info.call.arg_uses.is_empty()
        {
            for (_, (end, path, slot)) in self.reads.range(n.start_byte()..n.end_byte()) {
                if *end > n.end_byte() {
                    continue;
                }
                if info.taint.defines.as_ref() == Some(path) {
                    if !info.taint.extra_defines.contains(slot) {
                        info.taint.extra_defines.push(slot.clone());
                    }
                } else if info.taint.uses.contains(path) && !info.taint.uses.contains(slot) {
                    info.taint.uses.push(slot.clone());
                }
                for arg in &mut info.call.arg_uses {
                    if arg.contains(path) && !arg.contains(slot) {
                        arg.push(slot.clone());
                    }
                }
            }
        }
        if !info
            .call
            .callee
            .as_deref()
            .is_some_and(|s| s.ends_with(".Decode"))
        {
            return;
        }
        if let Some(fields) = decode_owner(n, model).and_then(|owner| self.for_owner(owner, model))
            && let Some(dest) = info.call.arg_uses.first_mut()
        {
            dest.extend(fields.iter().map(|f| f.slot.clone()));
        }
    }
}

fn decode_owner<'t>(n: Node<'t>, model: &Model<'_, 't>) -> Option<Node<'t>> {
    let call = super::super::literals::find_call_node(n, "go")?;
    let callee = call.child_by_field_name("function")?;
    if node_str(callee.child_by_field_name("field")?, model.code)? != "Decode"
        || model.kind(callee.child_by_field_name("operand")?, 0) != Kind::JsonDecoder
    {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args.named_children(&mut cursor).filter(|c| !c.is_extra());
    let arg = args.next()?;
    if args.next().is_some() {
        return None;
    }
    if arg.kind() != "unary_expression" || arg.child(0)?.kind() != "&" {
        return None;
    }
    let owner = arg.child_by_field_name("operand")?;
    (owner.kind() == "identifier").then_some(owner)
}
