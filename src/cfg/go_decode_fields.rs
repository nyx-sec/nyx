//! SSA field storage for Go locals populated by encoding/json and its helper calls.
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

// Preserve ordinary local scalar types and containers in anonymous structs.
// Foreign or custom decoding can consume a value without assigning the field.
fn ordinary_anonymous_field(ty: Node, model: &Model, depth: u8) -> bool {
    if depth == 16 {
        return false;
    }
    match ty.kind() {
        "type_identifier" => {
            let Some(name) = node_str(ty, model.code) else {
                return false;
            };
            if model.globals.is_some_and(|g| g.custom_json.contains(name)) {
                return false;
            }
            if let Some(underlying) = model.binding(ty).and_then(|b| b.ty) {
                return ordinary_anonymous_field(underlying, model, depth + 1);
            }
            true
        }
        "pointer_type" | "array_type" | "slice_type" => ty
            .child_by_field_name("element")
            .or_else(|| ty.named_child(0))
            .is_some_and(|t| ordinary_anonymous_field(t, model, depth + 1)),
        "map_type" => ["key", "value"].iter().all(|f| {
            ty.child_by_field_name(f)
                .is_some_and(|t| ordinary_anonymous_field(t, model, depth + 1))
        }),
        _ => false,
    }
}

struct Field {
    name: String,
    path: String,
    slot: String,
    helper_writable: bool,
}

#[derive(Default)]
pub(super) struct Fields {
    // The declaration offset distinguishes shadowed locals with the same name.
    locals: HashMap<(usize, String), Vec<Field>>,
    first_uses: HashMap<(usize, String), usize>,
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
            if !is_decode(info, model) {
                continue;
            }
            let (lo, hi) = info.ast.span;
            if lo >= hi {
                continue;
            }
            let Some((owner, input)) = root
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
                let Some(ty) = spec.child_by_field_name("type") else {
                    continue;
                };
                if ty.kind() == "struct_type"
                    || !matches!(input, Input::Decoder(_)) && plain_record(ty, model)
                {
                    result.declare(spec, name, model.resolved_type(ty), model);
                }
            }
        }
        if result.locals.is_empty() {
            return result;
        }
        let mut selectors = Vec::new();
        let mut copies: HashMap<(usize, String), Vec<(Node, &str)>> = HashMap::new();
        let mut pending = vec![root];
        while let Some(n) = pending.pop() {
            if n.kind() == "identifier"
                && !n.parent().is_some_and(|p| {
                    p.kind() == "selector_expression"
                        && p.child_by_field_name("operand") == Some(n)
                        && matches!(
                            p.child_by_field_name("field")
                                .and_then(|f| node_str(f, model.code)),
                            Some(
                                "Method"
                                    | "Host"
                                    | "RequestURI"
                                    | "Proto"
                                    | "ContentLength"
                                    | "RemoteAddr"
                            )
                        )
                })
                && let Some(binding) = model.binding(n)
                && let Some(ty) = binding.ty
                && ty.parent().is_some_and(|p| {
                    p.kind() == "parameter_declaration" && n.start_byte() >= p.end_byte()
                })
                && let Some(name) = node_str(n, model.code)
            {
                result
                    .first_uses
                    .entry((ty.id(), name.to_owned()))
                    .and_modify(|b| *b = (*b).min(n.start_byte()))
                    .or_insert(n.start_byte());
            }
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
                    if let Some(ty) = spec.child_by_field_name("type")
                        && plain_record(ty, model)
                    {
                        result.declare(spec, name, model.resolved_type(ty), model);
                    }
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

    fn declare(&mut self, spec: Node, owner: &str, ty: Node, model: &Model) {
        let code = model.code;
        if ty.kind() != "struct_type" || spec.child_by_field_name("value").is_some() {
            return;
        }
        let Some(list) = ty.named_child(0) else {
            return;
        };
        let named_destination = spec
            .child_by_field_name("type")
            .is_some_and(|t| t.kind() == "type_identifier");
        let mut candidates: BTreeMap<String, Vec<(&str, bool, bool)>> = BTreeMap::new();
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
            let supported = field.child_by_field_name("type").is_some_and(|t| {
                if !named_destination {
                    return ordinary_anonymous_field(t, model, 0);
                }
                t.kind() == "type_identifier"
                    && model.binding(t).is_none()
                    && !model.globals.is_some_and(|g| {
                        node_str(t, code).is_some_and(|name| g.custom_json.contains(name))
                    })
                    && matches!(
                        node_str(t, code),
                        Some(
                            "string"
                                | "bool"
                                | "int"
                                | "int8"
                                | "int16"
                                | "int32"
                                | "int64"
                                | "uint"
                                | "uint8"
                                | "uint16"
                                | "uint32"
                                | "uint64"
                                | "float32"
                                | "float64"
                                | "byte"
                                | "rune"
                        )
                    )
            });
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
                    .push((name, tagged_name.is_some(), supported));
            }
        }
        // At this depth, one explicitly tagged field wins over untagged names.
        // Multiple equally dominant fields are ignored by encoding/json.
        let writable: Vec<_> = candidates
            .into_values()
            .filter_map(|group| {
                if group.len() == 1 {
                    return Some((group[0].0, group[0].2));
                }
                let mut tagged = group.iter().filter(|(_, tagged, _)| *tagged);
                let &(winner, _, supported) = tagged.next()?;
                tagged.next().is_none().then_some((winner, supported))
            })
            .filter(|(_, supported)| !named_destination || *supported)
            .collect();
        if writable.is_empty() {
            return;
        }
        let fields: Vec<_> = writable
            .iter()
            .map(|(name, supported)| Field {
                helper_writable: *supported,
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
        if n.kind() == "assignment_statement"
            && let Some(store) = self.copy_store(n, info, model)
        {
            return vec![store];
        }
        if !is_decode(info, model) {
            return Vec::new();
        }
        let Some((owner, input)) = decode_owner(n, model) else {
            return Vec::new();
        };
        let Some(fields) = self.for_owner(owner, model) else {
            return Vec::new();
        };
        let direct = matches!(input, Input::Decoder(_));
        let (mut inputs, actual, request) = match input {
            Input::Decoder(receiver) => {
                let chains = info
                    .taint
                    .uses
                    .iter()
                    .filter(|s| s.starts_with("__nyx_chainsrc_"))
                    .cloned()
                    .collect::<Vec<_>>();
                let value = if receiver.kind() == "call_expression" {
                    receiver
                        .child_by_field_name("arguments")
                        .and_then(|a| a.named_child(0))
                } else {
                    Some(receiver)
                };
                (chains, value, None)
            }
            Input::Reader(arg) => {
                let req = (arg.kind() == "selector_expression"
                    && arg
                        .child_by_field_name("field")
                        .and_then(|n| node_str(n, model.code))
                        == Some("Body"))
                .then(|| arg.child_by_field_name("operand"))
                .flatten();
                (Vec::new(), Some(arg), req)
            }
            Input::Request(arg) => (Vec::new(), None, Some(arg)),
        };
        if let Some(actual) = actual
            && matches!(actual.kind(), "identifier" | "selector_expression")
            && let Some(name) = node_str(actual, model.code)
        {
            inputs.push(name.to_owned());
        }
        let inbound = request.filter(|arg| {
            let Some(ty) = model.binding(*arg).and_then(|b| b.ty) else {
                return false;
            };
            let Some(name) = node_str(*arg, model.code) else {
                return false;
            };
            model.ty(ty) == Kind::Request
                && self.first_uses.get(&(ty.id(), name.to_owned())) == Some(&arg.start_byte())
        });
        let mut stores = Vec::new();
        if let Some(source) = inbound
            && let Some(name) = node_str(source, model.code)
        {
            let slot = format!("@go.reader.{}", source.start_byte());
            let mut read = NodeInfo {
                kind: super::StmtKind::Call,
                ast: info.ast.clone(),
                ..Default::default()
            };
            read.ast.span = (source.start_byte(), source.end_byte());
            read.call.callee = Some(format!("{name}.Body"));
            read.taint.defines = Some(slot.clone());
            read.taint
                .labels
                .push(crate::labels::DataLabel::Source(Cap::all()));
            stores.push(read);
            inputs.push(slot);
        }
        stores.extend(
            fields
                .iter()
                .filter(|f| direct || f.helper_writable)
                .map(|f| {
                    let mut uses = inputs.clone();
                    uses.push(f.slot.clone());
                    field_store(f, uses, info)
                }),
        );
        // insert_after places each new node directly after the call. Put the
        // reader definition first in control-flow order, before its uses.
        stores.reverse();
        stores
    }
}

fn declared_local<'a, 't>(n: Node<'t>, model: &Model<'a, 't>) -> Option<(Node<'t>, &'a str)> {
    if n.kind() != "identifier" {
        return None;
    }
    let ty = model.binding(n)?.ty?;
    let spec = ty.parent()?;
    ((ty.kind() == "struct_type" || ty.kind() == "type_identifier")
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

fn is_decode(info: &NodeInfo, model: &Model) -> bool {
    info.call
        .callee
        .as_deref()
        .is_some_and(|s| s.ends_with(".Decode"))
        || model
            .globals
            .is_some_and(|g| super::decoder_helpers::called_helper(&info.call, g))
}

fn plain_record(ty: Node, model: &Model) -> bool {
    if ty.kind() == "struct_type" {
        return true;
    }
    let Some(name) = node_str(ty, model.code) else {
        return false;
    };
    let Some(record) = model.binding(ty).filter(|b| b.type_name).and_then(|b| b.ty) else {
        return false;
    };
    ty.kind() == "type_identifier"
        && record.kind() == "struct_type"
        && record.parent().is_some_and(|d| d.kind() == "type_spec")
        && model.globals.is_some_and(|g| !g.custom_json.contains(name))
}

enum Input<'t> {
    Decoder(Node<'t>),
    Reader(Node<'t>),
    Request(Node<'t>),
}

fn decode_owner<'t>(n: Node<'t>, model: &Model<'_, 't>) -> Option<(Node<'t>, Input<'t>)> {
    let call = super::super::literals::find_call_node(n, "go")?;
    let callee = call.child_by_field_name("function")?;
    if callee.kind() == "identifier" && model.binding(callee).is_none() {
        let effect = model.globals?.decoders.get(node_str(callee, model.code)?)?;
        let args: Vec<_> = call
            .child_by_field_name("arguments")?
            .named_children(&mut call.walk())
            .filter(|n| !n.is_extra())
            .collect();
        let source = *args.get(effect.reader)?;
        let dest = *args.get(effect.output)?;
        if dest.kind() != "unary_expression" || dest.child(0)?.kind() != "&" {
            return None;
        }
        let owner = dest.child_by_field_name("operand")?;
        return (owner.kind() == "identifier").then_some((
            owner,
            if effect.request_body {
                Input::Request(source)
            } else {
                Input::Reader(source)
            },
        ));
    }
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
    (owner.kind() == "identifier").then_some((owner, Input::Decoder(receiver)))
}
