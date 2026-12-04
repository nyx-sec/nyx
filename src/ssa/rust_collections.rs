//! Element slots for Rust local maps and vectors.
//!
//! A `HashMap` / `BTreeMap` or a `Vec` built in the function body is given
//! per-element heap slots only when every use of it is a call this pass
//! models, so no write can happen that the taint engine does not see:
//!
//! * a map keyed by literals stores and reads `HeapSlot::Key(hash(key))`;
//! * a vector whose length is known (`Vec::new()` or `vec![a, b]`) and whose
//!   `push` / `insert(i, _)` / `remove(i)` / `pop()` calls with literal `i` all
//!   run in the block that creates it gives each element its own identity
//!   (`HeapSlot::Index(id)`, numbered in creation order) and reads the
//!   element at a literal position through that identity, so a removal
//!   shifts the later elements the way it does at run time.
//!
//! Any other use (passed to a call, borrowed into a field or binding,
//! returned, captured by a closure, merged at a phi, a method outside the
//! list, a call in a branch or loop header that may change it, any other
//! node that names it without an instruction using it, a non-literal
//! position for a vector mutation, a mutation in another block) leaves the
//! collection with the coarse `HeapSlot::Elements` model, where every read
//! sees every write.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::heap::{HeapObjectId, HeapSlot, MAX_TRACKED_INDICES, PointsToSet, hash_const_key};
use super::ir::{SsaBody, SsaInst, SsaOp, SsaValue, Terminator};
use crate::cfg::{Cfg, NodeInfo, RustCollectionCall};
use petgraph::graph::NodeIndex;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Map,
    Vec(u32),
}

/// The collection a call creates: `HashMap::new()`, `BTreeMap::new()`,
/// `Vec::new()`, or `vec![..]` of known length.
fn allocation_kind(callee: &str, info: &NodeInfo) -> Option<Kind> {
    if let Some(RustCollectionCall::VecLiteral(n)) = &info.call.rust_collection {
        return Some(Kind::Vec(*n));
    }
    let mut parts = callee.rsplit("::");
    if parts.next()? != "new" {
        return None;
    }
    match parts.next()? {
        "HashMap" | "BTreeMap" => Some(Kind::Map),
        "Vec" => Some(Kind::Vec(0)),
        _ => None,
    }
}

/// True when `info` creates a `vec![..]` of known length, which the
/// points-to pass treats as an allocation for this pass to examine.
pub(crate) fn is_vec_literal(info: &NodeInfo) -> bool {
    matches!(
        info.call.rust_collection,
        Some(RustCollectionCall::VecLiteral(_))
    )
}

/// Method the call node applies to its receiver, when the node's callee
/// agrees with the recorded shape.  A node whose call sits inside a closure
/// (`let f = || m.insert(..)`) keeps the closure's text as its callee and is
/// not matched.
pub(crate) fn receiver_method(info: &NodeInfo) -> Option<&str> {
    let Some(RustCollectionCall::Method(method)) = &info.call.rust_collection else {
        return None;
    };
    let method: &str = method;
    let callee = info.call.callee.as_deref()?;
    if method == "__index_get__" {
        return (callee == method).then_some(method);
    }
    let recv = info.call.receiver.as_deref()?;
    let matches = |text: &str| {
        text.strip_prefix(recv)
            .and_then(|t| t.strip_prefix('.'))
            .and_then(|t| t.strip_prefix(method))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('('))
    };
    (matches(callee) || info.call.outer_callee.as_deref().is_some_and(matches)).then_some(method)
}

/// Literal first argument of the call, if any.
fn literal_arg(info: &NodeInfo) -> Option<&str> {
    info.call.arg_string_literals.first()?.as_deref()
}

/// A literal vector position: plain decimal digits.
fn literal_position(info: &NodeInfo) -> Option<usize> {
    let text = literal_arg(info)?;
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// A literal map key.  Numeric text other than plain digits (`1u8`, `0x1`)
/// is refused: two spellings of one key would get different slots.
fn literal_key(info: &NodeInfo) -> Option<HeapSlot> {
    let text = literal_arg(info)?;
    let numeric = text.starts_with(|c: char| c.is_ascii_digit() || c == '-');
    if numeric && !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some(HeapSlot::Key(hash_const_key(text)))
}

struct Use<'a> {
    block: usize,
    pos: usize,
    value: SsaValue,
    method: &'a str,
    info: &'a NodeInfo,
}

/// Rust collections proven by [`prove`] and the element slot of every call
/// on them that reads or writes one element.
#[derive(Default)]
pub(super) struct Proven {
    pub(super) objects: BTreeSet<HeapObjectId>,
    pub(super) slots: BTreeMap<SsaValue, HeapSlot>,
}

/// Prove which Rust maps and vectors keep per-element slots.  Vector
/// literals that are not proven lose their points-to entry, so they keep
/// the scalar model they had before.
pub(super) fn prove(body: &SsaBody, cfg: &Cfg, pts: &mut HashMap<SsaValue, PointsToSet>) -> Proven {
    let mut proven_out = Proven::default();
    let mut dropped: Vec<HeapObjectId> = Vec::new();
    for (bi, block) in body.blocks.iter().enumerate() {
        for (pos, inst) in block.body.iter().enumerate() {
            let SsaOp::Call { callee, .. } = &inst.op else {
                continue;
            };
            let Some(info) = cfg.node_weight(inst.cfg_node) else {
                continue;
            };
            let Some(kind) = allocation_kind(callee, info) else {
                continue;
            };
            // A source inside `vec![..]` labels the node itself; the dynamic
            // build stores that taint on the value, not in its elements, so
            // such a vector keeps the scalar model.
            if is_vec_literal(info) && !info.taint.labels.is_empty() {
                dropped.push(HeapObjectId(inst.value));
                continue;
            }
            let obj = HeapObjectId(inst.value);
            if !pts.get(&inst.value).is_some_and(|p| p.contains(obj)) {
                continue;
            }
            let proven = uses_of(body, cfg, pts, obj).and_then(|uses| match kind {
                Kind::Map => map_slots(&uses),
                Kind::Vec(len) => vec_slots(&uses, bi, pos, len),
            });
            match proven {
                Some(found) => {
                    proven_out.objects.insert(obj);
                    proven_out.slots.extend(found);
                }
                None if is_vec_literal(info) => dropped.push(obj),
                None => {}
            }
        }
    }
    if !dropped.is_empty() {
        pts.retain(|_, set| {
            let kept: Vec<HeapObjectId> = set
                .iter()
                .copied()
                .filter(|id| !dropped.contains(id))
                .collect();
            if kept.len() != set.len() {
                let mut next = PointsToSet::empty();
                for id in kept {
                    next.insert(id);
                }
                *set = next;
            }
            !set.is_empty()
        });
    }
    proven_out
}

/// Every use of `obj`, each a modelled call on it as receiver, in block and
/// instruction order.  `None` as soon as one use is anything else, or when
/// a node names the collection without an instruction that shows it.
fn uses_of<'a>(
    body: &SsaBody,
    cfg: &'a Cfg,
    pts: &HashMap<SsaValue, PointsToSet>,
    obj: HeapObjectId,
) -> Option<Vec<Use<'a>>> {
    let holds = |v: SsaValue| pts.get(&v).is_some_and(|p| p.contains(obj));
    // A value that may also name another collection is not tracked.
    if pts.values().any(|p| p.len() > 1 && p.contains(obj)) {
        return None;
    }
    // Copy propagation folds a binding such as `let g = &mut v[0];` into
    // `v`, so a call on `g` would read as a call on the collection.  Each
    // modelled call must name the collection itself, and that name must
    // denote nothing else in the body (`let v = &mut v[0];` shadows it).
    let own: BTreeSet<&str> = body
        .value_defs
        .iter()
        .enumerate()
        .filter(|&(i, _)| holds(SsaValue(i as u32)))
        .filter_map(|(_, d)| d.var_name.as_deref())
        .collect();
    if body.value_defs.iter().enumerate().any(|(i, d)| {
        !holds(SsaValue(i as u32)) && d.var_name.as_deref().is_some_and(|n| own.contains(n))
    }) {
        return None;
    }
    // A node that names the collection but has no instruction using it (a
    // branch or loop header, a match guard, a `break` value, a binding that
    // copy propagation folded away) may change it unseen.  Only a header
    // whose possible writes were listed and leave the collection alone is
    // accepted.
    let shown: BTreeSet<NodeIndex> = body
        .blocks
        .iter()
        .flat_map(|b| b.phis.iter().chain(b.body.iter()))
        .filter(|inst| inst_mentions(inst, &holds))
        .map(|inst| inst.cfg_node)
        .collect();
    for idx in cfg.node_indices() {
        let n = &cfg[idx];
        if let Some(RustCollectionCall::HeaderWrites(writes)) = &n.call.rust_collection {
            if writes.iter().any(|w| own.contains(&**w)) {
                return None;
            }
            continue;
        }
        let names_it = n.taint.uses.iter().any(|u| own.contains(u.as_str()))
            || n.call.receiver.as_deref().is_some_and(|r| own.contains(r));
        if names_it && !shown.contains(&idx) {
            return None;
        }
    }
    let mut out = Vec::new();
    for (bi, block) in body.blocks.iter().enumerate() {
        for inst in &block.phis {
            if let SsaOp::Phi(ops) = &inst.op
                && ops.iter().any(|&(_, v)| holds(v))
            {
                return None;
            }
        }
        for (pos, inst) in block.body.iter().enumerate() {
            if !inst_mentions(inst, &holds) {
                continue;
            }
            let SsaOp::Call { args, receiver, .. } = &inst.op else {
                return None;
            };
            let info = cfg.node_weight(inst.cfg_node)?;
            // A call without arguments (`v.len()`) lowers every use of its
            // node as one argument group, the receiver among them.  A
            // modelled call is its statement's whole value, so that receiver
            // is the only mention of the collection.
            let receiver_only = info.call.arg_uses.is_empty();
            if !receiver.is_some_and(holds)
                || args
                    .iter()
                    .flatten()
                    .any(|&v| holds(v) && !(receiver_only && Some(v) == *receiver))
            {
                return None;
            }
            if info
                .call
                .receiver
                .as_deref()
                .is_some_and(|r| !own.contains(r))
            {
                return None;
            }
            let method = receiver_method(info)?;
            out.push(Use {
                block: bi,
                pos,
                value: inst.value,
                method,
                info,
            });
        }
        match &block.terminator {
            Terminator::Return(Some(v)) if holds(*v) => return None,
            Terminator::Switch { scrutinee, .. } if holds(*scrutinee) => return None,
            _ => {}
        }
    }
    Some(out)
}

fn inst_mentions(inst: &SsaInst, holds: &impl Fn(SsaValue) -> bool) -> bool {
    match &inst.op {
        SsaOp::Assign(uses) => uses.iter().any(|&v| holds(v)),
        SsaOp::Call { args, receiver, .. } => {
            receiver.is_some_and(holds) || args.iter().flatten().any(|&v| holds(v))
        }
        SsaOp::FieldProj { receiver, .. } => holds(*receiver),
        SsaOp::Phi(ops) => ops.iter().any(|&(_, v)| holds(v)),
        _ => false,
    }
}

/// Slots of a map whose uses are all modelled.  Mutations are keyed, so
/// their order does not matter.
fn map_slots(uses: &[Use]) -> Option<Vec<(SsaValue, HeapSlot)>> {
    let mut out = Vec::new();
    for u in uses {
        match u.method {
            "insert" | "get" | "remove" | "__index_get__" => {
                if let Some(slot) = literal_key(u.info) {
                    out.push((u.value, slot));
                }
            }
            "extend" | "contains_key" | "len" | "is_empty" | "iter" | "values" | "keys"
            | "into_values" | "into_keys" | "into_iter" => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Slots of a vector created at `(alloc_block, alloc_pos)` with `len`
/// elements.  Mutations must all follow the creation in its block, so they
/// run once each, in order, before any read in a later block.
fn vec_slots(
    uses: &[Use],
    alloc_block: usize,
    alloc_pos: usize,
    len: u32,
) -> Option<Vec<(SsaValue, HeapSlot)>> {
    let mut ids: Vec<u64> = (0..u64::from(len)).collect();
    let mut next = u64::from(len);
    let mut fresh = || {
        let id = next;
        next += 1;
        (id < MAX_TRACKED_INDICES as u64).then_some(id)
    };
    let mut out = Vec::new();
    let (here, later): (Vec<&Use>, Vec<&Use>) = uses.iter().partition(|u| u.block == alloc_block);
    for u in here.iter().chain(later.iter()) {
        let in_sequence = u.block == alloc_block && u.pos > alloc_pos;
        let slot = match u.method {
            "push" | "insert" | "remove" | "pop" if !in_sequence => return None,
            "push" => {
                let id = fresh()?;
                ids.push(id);
                Some(id)
            }
            "insert" => {
                let at = literal_position(u.info)?;
                if at > ids.len() {
                    return None;
                }
                let id = fresh()?;
                ids.insert(at, id);
                Some(id)
            }
            "remove" => {
                let at = literal_position(u.info)?;
                if at >= ids.len() {
                    return None;
                }
                Some(ids.remove(at))
            }
            "pop" => Some(ids.pop()?),
            "get" | "__index_get__" => literal_position(u.info).and_then(|i| ids.get(i).copied()),
            "first" => ids.first().copied(),
            "last" => ids.last().copied(),
            "iter" | "into_iter" | "len" | "is_empty" | "contains" => None,
            _ => return None,
        };
        if let Some(id) = slot {
            out.push((u.value, HeapSlot::Index(id)));
        }
    }
    Some(out)
}
