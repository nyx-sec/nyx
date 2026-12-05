//! SSA storage for fields populated by encoding/json on anonymous Go locals.
use super::{BodyCfg, Kind, Model, Node, NodeInfo, TaintMeta, node_str};
use crate::{abstract_interp::string_domain::go_literal_value, cfg::RhsArraySlot, labels::Cap};
use regex::Regex;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::LazyLock;

fn json_tag(tag: Option<Node>, code: &[u8]) -> Option<String> {
    let Some(node) = tag else {
        return Some(String::new());
    };
    let raw = node_str(node, code)?;
    let value = if let Some(raw) = raw.strip_prefix('`').and_then(|s| s.strip_suffix('`')) {
        raw.to_owned()
    } else {
        go_literal_value(raw.strip_prefix('"')?.strip_suffix('"')?, false)?
    };
    // reflect.StructTag.Get stops at the first malformed key/value pair.
    static PAIR: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r#"^ *([^\x00-\x20:"\x7f]+):"((?:\\.|[^"\\])*)""#).unwrap());
    let mut rest = value.as_str();
    while let Some(pair) = PAIR.captures(rest) {
        if &pair[1] == "json" {
            return go_literal_value(&pair[2], false)
                .or_else(|| serde_json::from_str(&format!("\"{}\"", &pair[2])).ok());
        }
        rest = &rest[pair.get(0)?.end()..];
    }
    Some(String::new())
}

struct Field {
    name: String,
    path: String,
    slot: String,
}

#[derive(Default)]
pub(super) struct Fields {
    // The declaration offset distinguishes shadowed locals with the same name.
    locals: HashMap<(usize, String), Vec<Field>>,
    reads: BTreeMap<usize, (usize, String, String)>,
}

impl Fields {
    pub(super) fn fixed_read(&mut self, node: Node, owner: &str, field: &str, declaration: usize) {
        self.reads.insert(
            node.start_byte(),
            (
                node.end_byte(),
                format!("{owner}.{field}"),
                format!("@go.fixed.{declaration}.{field}"),
            ),
        );
    }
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
            let Some((owner, _)) = root
                .descendant_for_byte_range(lo, hi)
                .and_then(|n| decode_owner(n, model))
            else {
                continue;
            };
            if let Some((spec, name)) = declared_local(owner, model)
                && !result
                    .locals
                    .contains_key(&(spec.end_byte(), name.to_owned()))
            {
                result.declare(spec, name, model.code);
            }
        }
        if result.locals.is_empty() {
            return result;
        }
        let mut selectors = Vec::new();
        let mut copies: HashMap<(usize, String), Vec<(Node, &str)>> = HashMap::new();
        let mut pending = vec![root];
        while let Some(n) = pending.pop() {
            if n.kind() == "selector_expression" {
                selectors.push(n);
            } else if n.kind() == "assignment_statement" {
                for (left, right) in assignment_pairs(n) {
                    if let Some((src, name)) = declared_local(right, model)
                        && let Some(dest) = declared_local(left, model)
                    {
                        copies
                            .entry((src.end_byte(), name.to_owned()))
                            .or_default()
                            .push(dest);
                    }
                }
            }
            pending.extend(n.named_children(&mut n.walk()).filter(|c| !c.is_extra()));
        }
        let mut owners: Vec<_> = result.locals.keys().cloned().collect();
        while let Some(owner) = owners.pop() {
            for (spec, name) in copies.remove(&owner).unwrap_or_default() {
                let key = (spec.end_byte(), name.to_owned());
                if !result.locals.contains_key(&key) {
                    result.declare(spec, name, model.code);
                    if result.locals.contains_key(&key) {
                        owners.push(key);
                    }
                }
            }
        }
        for n in selectors {
            if let Some(owner) = n.child_by_field_name("operand")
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
        let mut candidates: BTreeMap<String, Vec<(&str, bool)>> = BTreeMap::new();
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
            let Some(tag) = json_tag(field.child_by_field_name("tag"), code) else {
                return;
            };
            if tag == "-" {
                continue;
            }
            let wire = tag.split(',').next().unwrap_or_default();
            static VALID_NAME: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"\A[\p{L}\p{Nd}!#$%&()*+./:;<=>?@\[\]\^_{|}~ \-]+\z").unwrap()
            });
            let tagged_name = VALID_NAME.is_match(wire).then_some(wire);
            for name in names
                .into_iter()
                .filter_map(|n| node_str(n, code))
                .filter(|s| s.starts_with(char::is_uppercase))
            {
                candidates
                    .entry(tagged_name.unwrap_or(name).to_owned())
                    .or_default()
                    .push((name, tagged_name.is_some()));
            }
        }
        // At this depth, one explicitly tagged field wins over untagged names.
        // Multiple equally dominant fields are ignored by encoding/json.
        let writable: Vec<_> = candidates
            .into_values()
            .filter_map(|group| {
                if group.len() == 1 {
                    return Some(group[0].0);
                }
                let mut tagged = group.iter().filter(|(_, tagged)| *tagged);
                let winner = tagged.next()?.0;
                tagged.next().is_none().then_some(winner)
            })
            .collect();
        if writable.is_empty() {
            return;
        }
        let fields: Vec<_> = writable
            .iter()
            .map(|name| Field {
                name: (*name).to_owned(),
                path: format!("{owner}.{name}"),
                slot: format!("@go.{}.{owner}.{name}", spec.end_byte()),
            })
            .collect();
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
            .get(&(
                binding.ty?.parent()?.end_byte(),
                node_str(n, model.code)?.to_owned(),
            ))
            .map(Vec::as_slice)
    }

    fn scoped_uses(&self, n: Node, uses: &mut Vec<String>, code: &[u8]) {
        if uses.is_empty()
            || !self
                .reads
                .range(n.start_byte()..n.end_byte())
                .any(|(_, (end, path, _))| *end <= n.end_byte() && uses.contains(path))
        {
            return;
        }
        let mut replaced = HashSet::new();
        let mut keep = HashSet::new();
        let mut slots = Vec::new();
        let mut pending = vec![n];
        while let Some(node) = pending.pop() {
            if let Some((end, path, slot)) = self.reads.get(&node.start_byte())
                && *end == node.end_byte()
                && uses.contains(path)
            {
                replaced.insert(path.as_str());
                replaced.extend(path.split('.'));
                if !slots.contains(slot) {
                    slots.push(slot.clone());
                }
            } else if matches!(node.kind(), "identifier" | "field_identifier") {
                if let Some(name) = node_str(node, code) {
                    keep.insert(name);
                }
            } else {
                pending.extend(
                    node.named_children(&mut node.walk())
                        .filter(|c| !c.is_extra()),
                );
            }
        }
        uses.retain(|name| !replaced.contains(name.as_str()) || keep.contains(name.as_str()));
        uses.extend(slots);
    }

    pub(super) fn annotate(&self, n: Node, info: &mut NodeInfo, code: &[u8]) {
        if self.reads.is_empty() {
            return;
        }
        if let Some(define) = &info.taint.defines {
            for (_, (end, path, slot)) in self.reads.range(n.start_byte()..n.end_byte()) {
                if *end <= n.end_byte()
                    && define == path
                    && !info.taint.extra_defines.contains(slot)
                {
                    info.taint.extra_defines.push(slot.clone());
                }
            }
        }
        self.scoped_uses(n, &mut info.taint.uses, code);
        if !info.call.arg_uses.is_empty()
            && let Some(args) = super::super::literals::find_call_node(n, "go")
                .and_then(|c| c.child_by_field_name("arguments"))
        {
            for (arg, names) in args
                .named_children(&mut args.walk())
                .filter(|node| !node.is_extra())
                .zip(&mut info.call.arg_uses)
            {
                self.scoped_uses(arg, names, code);
            }
        }
    }

    fn copy_inputs<'t>(
        &self,
        field: &Field,
        left: Node<'t>,
        right: Node<'t>,
        model: &Model<'_, 't>,
    ) -> Vec<String> {
        if right.kind() == "identifier"
            && let Some(name) = node_str(right, model.code)
        {
            let slot = self
                .for_owner(right, model)
                .and_then(|fields| fields.iter().find(|f| f.name == field.name))
                .map(|f| f.slot.clone())
                .unwrap_or_else(|| format!("{name}.{}", field.name));
            return vec![slot];
        }
        if right.kind() == "composite_literal"
            && let Some(body) = right.child_by_field_name("body")
        {
            let mut entries = body
                .named_children(&mut body.walk())
                .filter(|c| !c.is_extra())
                .collect::<Vec<_>>();
            if entries.iter().all(|e| e.kind() == "keyed_element") {
                let Some(value) = entries.drain(..).find_map(|e| {
                    let key = e.child_by_field_name("key")?;
                    (node_str(key, model.code) == Some(field.name.as_str()))
                        .then(|| e.child_by_field_name("value"))
                        .flatten()
                }) else {
                    return Vec::new();
                };
                let value = super::unwrap(value);
                if matches!(value.kind(), "identifier" | "selector_expression") {
                    let mut uses = node_str(value, model.code)
                        .into_iter()
                        .map(str::to_owned)
                        .collect();
                    self.scoped_uses(value, &mut uses, model.code);
                    return uses;
                }
                if matches!(
                    value.kind(),
                    "interpreted_string_literal"
                        | "raw_string_literal"
                        | "int_literal"
                        | "nil"
                        | "true"
                        | "false"
                ) {
                    return Vec::new();
                }
            }
        }
        // Other expressions yield a new aggregate. Preserve its reaching taint.
        node_str(left, model.code)
            .into_iter()
            .map(str::to_owned)
            .collect()
    }

    // Each RHS field is read before any destination field is replaced, including swaps.
    fn copy_store<'t>(
        &self,
        n: Node<'t>,
        info: &NodeInfo,
        model: &Model<'_, 't>,
    ) -> Option<NodeInfo> {
        let mut targets = Vec::new();
        let mut inputs = Vec::new();
        for (left, right) in assignment_pairs(n) {
            let Some(fields) = self.for_owner(left, model) else {
                continue;
            };
            for field in fields {
                targets.push(field.slot.clone());
                inputs.push(self.copy_inputs(field, left, right, model));
            }
        }
        let (first, rest) = targets.split_first()?;
        let mut store = NodeInfo {
            ast: info.ast.clone(),
            ..Default::default()
        };
        store.taint.defines = Some(first.clone());
        store.taint.extra_defines.extend_from_slice(rest);
        store.taint.array_pattern_indices.extend(0..targets.len());
        for names in inputs {
            store.taint.uses.extend_from_slice(&names);
            store.taint.rhs_array_elements.push(if names.is_empty() {
                RhsArraySlot::Literal
            } else {
                RhsArraySlot::Complex {
                    uses: names.into(),
                    source_cap: Cap::empty(),
                }
            });
        }
        Some(store)
    }

    /// Materialize the member definitions after the call. A JSON object may
    /// omit a field, so a decode also retains that field's previous value.
    pub(super) fn stores<'t>(
        &self,
        n: Node<'t>,
        info: &NodeInfo,
        model: &Model<'_, 't>,
    ) -> Vec<NodeInfo> {
        if self.locals.is_empty() {
            return Vec::new();
        }
        if n.kind() == "assignment_statement" {
            return self.copy_store(n, info, model).into_iter().collect();
        }
        if !info
            .call
            .callee
            .as_deref()
            .is_some_and(|s| s.ends_with(".Decode"))
        {
            return Vec::new();
        }
        let Some((owner, receiver)) = decode_owner(n, model) else {
            return Vec::new();
        };
        let Some(fields) = self.for_owner(owner, model) else {
            return Vec::new();
        };
        let mut inputs: Vec<_> = info
            .taint
            .uses
            .iter()
            .filter(|s| s.starts_with("__nyx_chainsrc_"))
            .cloned()
            .collect();
        let input = if receiver.kind() == "call_expression" {
            receiver
                .child_by_field_name("arguments")
                .and_then(|a| a.named_child(0))
        } else {
            Some(receiver)
        };
        if let Some(input) = input
            && matches!(input.kind(), "identifier" | "selector_expression")
            && let Some(name) = node_str(input, model.code)
        {
            inputs.push(name.to_owned());
        }
        fields
            .iter()
            .map(|f| {
                let mut uses = inputs.clone();
                uses.push(f.slot.clone());
                field_store(f, uses, info)
            })
            .collect()
    }
}

fn declared_local<'a, 't>(n: Node<'t>, model: &Model<'a, 't>) -> Option<(Node<'t>, &'a str)> {
    if n.kind() != "identifier" {
        return None;
    }
    let ty = model.binding(n)?.ty?;
    let spec = ty.parent()?;
    (ty.kind() == "struct_type"
        && spec.kind() == "var_spec"
        && model.parents.contains_key(model.scopes.get(&spec.id())?))
    .then_some((spec, node_str(n, model.code)?))
}

fn assignment_pairs(n: Node) -> Vec<(Node, Node)> {
    let (Some(left), Some(right)) = (
        n.child_by_field_name("left"),
        n.child_by_field_name("right"),
    ) else {
        return Vec::new();
    };
    let mut lhs = left.walk();
    let mut rhs = right.walk();
    left.named_children(&mut lhs)
        .filter(|c| !c.is_extra())
        .zip(right.named_children(&mut rhs).filter(|c| !c.is_extra()))
        .collect()
}

fn field_store(field: &Field, uses: Vec<String>, info: &NodeInfo) -> NodeInfo {
    NodeInfo {
        taint: TaintMeta {
            defines: Some(field.slot.clone()),
            uses,
            ..Default::default()
        },
        ast: info.ast.clone(),
        ..Default::default()
    }
}

fn decode_owner<'t>(n: Node<'t>, model: &Model<'_, 't>) -> Option<(Node<'t>, Node<'t>)> {
    let call = super::super::literals::find_call_node(n, "go")?;
    let callee = call.child_by_field_name("function")?;
    let receiver = callee.child_by_field_name("operand")?;
    if node_str(callee.child_by_field_name("field")?, model.code)? != "Decode"
        || model.kind(receiver, 0) != Kind::JsonDecoder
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
    (owner.kind() == "identifier").then_some((owner, receiver))
}
