//! Accessor field cells: taint a setter stores into an object field and a
//! getter reads back, possibly in another function.
//!
//! The facts come from callee summaries
//! ([`crate::summary::field_flow::FieldFlowSummary`]).  The stored taint
//! lives in [`SsaTaintState::field_taint`] under a key built from the
//! object's root SSA value and the field name ([`accessor_field_key`]), not
//! from the points-to locations the pointer analysis interns: the object is
//! named by the SSA value the receiver occurrence resolves to, which works
//! in summary probes and with the pointer analysis off.  Accessor keys set
//! the top bit of the location id, which the per-body location interner
//! never reaches, so they never meet a points-to cell.
//!
//! * A setter call writes the cell of each field it stores (a strong
//!   update: the call names one object).  A fluent chain
//!   (`$o->setA($a)->setB($b)`) writes through every link whose receiver
//!   is, through `returns_self` links, the chain's root variable.
//! * A getter call reads its field's cell into the call value.  Getters
//!   nested in a larger expression are read by the nested-operand machinery
//!   (`operands::NestedOperands::field_source`).
//! * A call to a function whose summary lists a parameter-object field
//!   reaching a sink reports that sink when the argument's cell for the
//!   field is tainted ([`emit_param_field_sinks`]).

use super::state::{FieldCell, FieldTaintKey, SsaTaintState};
use super::{
    SsaTaintEvent, SsaTaintTransfer, emit_ssa_taint_events, inst_use_values,
    pick_primary_sink_sites, push_origin_bounded, resolve_callee_hinted, ssa_value_validated_bits,
};
use crate::cfg::{Cfg, NodeInfo};
use crate::labels::{Cap, SourceKind};
use crate::pointer::LocId;
use crate::ssa::ir::{FieldId, SsaBody, SsaInst, SsaOp, SsaValue};
use crate::summary::SinkSite;
use crate::summary::field_flow::FieldFlowSummary;
use crate::taint::domain::{TaintOrigin, VarTaint};
use smallvec::SmallVec;

/// Location-id bit reserved for accessor cells.
const ACCESSOR_LOC_BIT: u32 = 1 << 31;

/// Field-probe origin span marker (see [`seed_probe_field`]).
const PROBE_FIELD_SPAN: (usize, usize) = (usize::MAX, usize::MAX);

/// Upper bound on the `(formal, field)` pairs a summary probes.
pub(super) const MAX_FIELD_PROBES: usize = 16;

/// Upper bound on the plain-copy steps [`object_root`] follows.
const MAX_ROOT_STEPS: usize = 8;

/// Cell key for `field` of the object whose root SSA value is `root`.
pub(super) fn accessor_field_key(root: SsaValue, field: &str) -> FieldTaintKey {
    // FNV-1a; two fields of one object that collide share a cell, which
    // over-approximates and stays sound.
    let mut h: u32 = 0x811c_9dc5;
    for b in field.bytes() {
        h ^= u32::from(b);
        h = h.wrapping_mul(0x0100_0193);
    }
    FieldTaintKey {
        loc: LocId(ACCESSOR_LOC_BIT | (root.0 & !ACCESSOR_LOC_BIT)),
        // Stay clear of the `ELEM` / `ANY_FIELD` sentinels at the top.
        field: FieldId(h >> 2),
    }
}

/// True when the state holds any accessor cell.  Cells sort by location,
/// and accessor locations sort after every interned one.
pub(super) fn has_accessor_cells(state: &SsaTaintState) -> bool {
    state
        .field_taint
        .last()
        .is_some_and(|(k, _)| k.loc.0 & ACCESSOR_LOC_BIT != 0)
}

/// The SSA value naming the object `v` refers to: `v` itself, or what a
/// plain copy (`$b = $a`) copied.  A synthetic base update for a field
/// write (`o = o.f`) is not a copy of the object and stops the walk.
pub(super) fn object_root(ssa: &SsaBody, v: SsaValue) -> SsaValue {
    let name_of = |x: SsaValue| {
        ssa.value_defs
            .get(x.0 as usize)
            .and_then(|d| d.var_name.as_deref())
    };
    let mut cur = v;
    for _ in 0..MAX_ROOT_STEPS {
        let def = ssa.def_of(cur);
        let Some(inst) = ssa
            .blocks
            .get(def.block.0 as usize)
            .and_then(|b| b.body.iter().find(|i| i.value == cur))
        else {
            break;
        };
        let SsaOp::Assign(uses) = &inst.op else {
            break;
        };
        let [src] = uses.as_slice() else {
            break;
        };
        if let (Some(dst), Some(src_name)) = (name_of(cur), name_of(*src))
            && src_name
                .strip_prefix(dst)
                .is_some_and(|rest| rest.starts_with('.'))
        {
            break;
        }
        cur = *src;
    }
    cur
}

/// The accessor cell for `field` of the object `v` refers to.
pub(super) fn field_cell<'s>(
    state: &'s SsaTaintState,
    ssa: &SsaBody,
    v: SsaValue,
    field: &str,
) -> Option<&'s FieldCell> {
    state.get_field(accessor_field_key(object_root(ssa, v), field))
}

/// Replace the accessor cell for `field` of the object `v` refers to.  An
/// empty `taint` clears the cell (the setter stored a clean value).
pub(super) fn store_field(
    state: &mut SsaTaintState,
    ssa: &SsaBody,
    v: SsaValue,
    field: &str,
    taint: VarTaint,
    validated_must: bool,
    validated_may: bool,
) {
    let key = accessor_field_key(object_root(ssa, v), field);
    if let Ok(idx) = state.field_taint.binary_search_by_key(&key, |(k, _)| *k) {
        state.field_taint.remove(idx);
    }
    state.add_field(key, taint, validated_must, validated_may);
}

/// The operand of `inst` whose variable is `name`.
pub(super) fn operand_named(inst: &SsaInst, ssa: &SsaBody, name: &str) -> Option<SsaValue> {
    inst_use_values(inst).into_iter().find(|v| {
        ssa.value_defs
            .get(v.0 as usize)
            .and_then(|d| d.var_name.as_deref())
            == Some(name)
    })
}

/// Source caps of an operand occurrence that is a PHP superglobal read
/// (`$_POST['email']` records the occurrence `_POST`), which the op carries
/// as a label rather than as a tainted operand.
pub(super) fn occurrence_source_caps(transfer: &SsaTaintTransfer, text: &str) -> Cap {
    if transfer.lang != crate::symbol::Lang::Php || !text.starts_with('_') {
        return Cap::empty();
    }
    match crate::labels::classify("php", &format!("${text}"), transfer.extra_labels) {
        Some(crate::labels::DataLabel::Source(bits)) => bits,
        _ => Cap::empty(),
    }
}

/// Field probe: seed the accessor cell of the formal defined by `inst` for
/// `field`.  The origin carries [`PROBE_FIELD_SPAN`] so the probe can tell
/// its own flows from the body's internal sources.
pub(super) fn seed_probe_field(state: &mut SsaTaintState, inst: &SsaInst, field: &str) {
    let origin = TaintOrigin {
        node: inst.cfg_node,
        source_kind: SourceKind::UserInput,
        source_span: Some(PROBE_FIELD_SPAN),
    };
    state.add_field(
        accessor_field_key(inst.value, field),
        VarTaint {
            caps: Cap::all(),
            origins: SmallVec::from_elem(origin, 1),
            uses_summary: false,
        },
        false,
        false,
    );
}

/// True for the origin [`seed_probe_field`] seeds.
pub(super) fn is_probe_origin(o: &TaintOrigin) -> bool {
    o.source_span == Some(PROBE_FIELD_SPAN)
}

/// `(formal index, field)` for every getter the body calls on one of its
/// formals, directly (`$x = $p->getEmail()`) or nested in an expression
/// (`sprintf(.., $p->getEmail())`), and for every field a callee reaches a
/// sink through when the body passes it a formal (`$repo->save($p)`), so
/// a wrapper republishes its callee's field sinks.  Bounded by
/// [`MAX_FIELD_PROBES`].
pub(super) fn param_getter_reads(
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
) -> Vec<(usize, String)> {
    let mut formals: SmallVec<[(SsaValue, usize); 4]> = SmallVec::new();
    for block in &ssa.blocks {
        for inst in block.phis.iter().chain(block.body.iter()) {
            if let SsaOp::Param { index } = inst.op
                && !ssa.synthetic_externals.contains(&inst.value)
            {
                formals.push((inst.value, index));
            }
        }
    }
    if formals.is_empty() {
        return Vec::new();
    }
    let formal_of = |v: SsaValue| {
        let root = object_root(ssa, v);
        formals.iter().find(|(f, _)| *f == root).map(|(_, i)| *i)
    };
    let mut out: Vec<(usize, String)> = Vec::new();
    let mut push = |idx: usize, field: &str| {
        if out.len() < MAX_FIELD_PROBES && !out.iter().any(|(i, f)| *i == idx && f == field) {
            out.push((idx, field.to_string()));
        }
    };
    for block in &ssa.blocks {
        for inst in &block.body {
            let SsaOp::Call {
                callee, receiver, ..
            } = &inst.op
            else {
                continue;
            };
            let info = &cfg[inst.cfg_node];
            let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");
            let getter_field = |callee: &str| -> Option<String> {
                match resolve_callee_hinted(
                    transfer,
                    callee,
                    caller_func,
                    info.call.call_ordinal,
                    Some(0),
                ) {
                    Some(r) => r.field_flow.self_field_to_return.clone(),
                    None => fanout_field_flow(transfer, callee, 0)?.self_field_to_return,
                }
            };
            // The op's own call, when it is a getter on a formal.
            let own_receiver = receiver.or_else(|| {
                let name = info.call.receiver.as_deref()?.trim_start_matches('$');
                operand_named(inst, ssa, name)
            });
            if let Some(idx) = own_receiver.and_then(formal_of)
                && info.call.arg_uses.is_empty()
                && let Some(field) = getter_field(callee)
            {
                push(idx, &field);
            }
            // Fields a callee reaches a sink through, on a formal passed to it.
            let callee_field_sinks = match resolve_callee_hinted(
                transfer,
                callee,
                caller_func,
                info.call.call_ordinal,
                Some(info.call.arg_uses.len()),
            ) {
                Some(r) => Some(r.field_flow.param_field_to_sink.clone()),
                None if transfer.lang == crate::symbol::Lang::Php => {
                    fanout_field_flow(transfer, callee, info.call.arg_uses.len())
                        .map(|f| f.param_field_to_sink)
                }
                None => None,
            };
            if let SsaOp::Call { args, .. } = &inst.op {
                for entry in callee_field_sinks.iter().flatten() {
                    let param = entry.param as usize;
                    if param >= info.call.arg_uses.len() {
                        continue;
                    }
                    for &v in args.get(param).into_iter().flatten() {
                        if let Some(idx) = formal_of(v) {
                            push(idx, &entry.field);
                        }
                    }
                }
            }
            // Getters nested in the expression.
            let Some(tree) = info.call.nested_calls.as_deref() else {
                continue;
            };
            for (ci, call) in tree.calls.iter().enumerate() {
                if call.arity != Some(0) || call.callee.is_empty() {
                    continue;
                }
                let ci = ci as u16;
                let chained = tree
                    .calls
                    .iter()
                    .any(|d| d.parent == Some(ci) && d.slot == crate::cfg::CallSlot::Receiver);
                if chained {
                    continue;
                }
                let Some(recv) = tree
                    .uses
                    .iter()
                    .find(|u| u.call == Some(ci) && u.slot == crate::cfg::CallSlot::Receiver)
                else {
                    continue;
                };
                let Some(idx) = operand_named(inst, ssa, &recv.text).and_then(formal_of) else {
                    continue;
                };
                if let Some(field) = getter_field(&call.callee) {
                    push(idx, &field);
                }
            }
        }
    }
    out
}

/// Taint of the values in `vals` with their validation bits (`must` over
/// the tainted ones, `may` over all).
fn values_taint(
    vals: &[SsaValue],
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> (VarTaint, bool, bool) {
    let mut taint = VarTaint {
        caps: Cap::empty(),
        origins: SmallVec::new(),
        uses_summary: false,
    };
    let mut must = true;
    let mut may = false;
    for &v in vals {
        let Some(t) = state.get(v) else {
            continue;
        };
        if t.caps.is_empty() {
            continue;
        }
        taint.caps |= t.caps;
        taint.uses_summary |= t.uses_summary;
        for o in &t.origins {
            push_origin_bounded(&mut taint.origins, *o);
        }
        let (m, y) = ssa_value_validated_bits(v, ssa, transfer.interner, state);
        must &= m;
        may |= y;
    }
    if taint.caps.is_empty() {
        must = false;
    }
    (taint, must, may)
}

/// The object a Call op's own call runs on: the op's receiver, or the
/// operand named by the CFG receiver text when lowering could not bind it
/// (PHP keeps the `$` on some receiver spellings).
fn call_receiver(inst: &SsaInst, info: &NodeInfo, ssa: &SsaBody) -> Option<SsaValue> {
    let SsaOp::Call { receiver, .. } = &inst.op else {
        return None;
    };
    receiver.or_else(|| {
        let name = info.call.receiver.as_deref()?.trim_start_matches('$');
        operand_named(inst, ssa, name)
    })
}

/// Setter writes of a Call op that has no nested-call record: the op is
/// the setter call itself, on the op's receiver.
pub(super) fn apply_direct_setter(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    ff: &FieldFlowSummary,
    state: &mut SsaTaintState,
) {
    let SsaOp::Call { args, .. } = &inst.op else {
        return;
    };
    let Some(recv) = call_receiver(inst, info, ssa) else {
        return;
    };
    for (param, field) in &ff.param_to_self_field {
        let Some(group) = args.get(*param as usize) else {
            continue;
        };
        let group: SmallVec<[SsaValue; 2]> = group.iter().copied().filter(|v| *v != recv).collect();
        let (taint, must, may) = values_taint(&group, ssa, transfer, state);
        store_field(state, ssa, recv, field, taint, must, may);
    }
}

/// Getter read of a Call op that is the getter call itself: the cell of the
/// receiver's field, `None` when no cell holds taint.
pub(super) fn direct_getter_taint(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    ff: &FieldFlowSummary,
    state: &SsaTaintState,
) -> Option<VarTaint> {
    let field = ff.self_field_to_return.as_deref()?;
    let recv = call_receiver(inst, info, ssa)?;
    field_cell(state, ssa, recv, field).map(|c| c.taint.clone())
}

/// Report the sinks a call reaches through the fields of its argument
/// objects: for each parameter-object field the callee summary lists as
/// reaching a sink, the caller's accessor cell for that field of the
/// argument.  An argument whose whole value is tainted is left to the
/// callee's `param_to_sink`, which already covers every field.
pub(super) fn emit_param_field_sinks(
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
    events: &mut Vec<SsaTaintEvent>,
) {
    let SsaOp::Call { callee, args, .. } = &inst.op else {
        return;
    };
    let caller_func = info.ast.enclosing_func.as_deref().unwrap_or("");
    let arity = info.call.arg_uses.len();
    let resolved = resolve_callee_hinted(
        transfer,
        callee,
        caller_func,
        info.call.call_ordinal,
        Some(arity),
    );
    // A unique callee speaks for itself; a name shared by several functions
    // contributes the field sinks of each candidate whose declared class
    // fits the argument.
    let fanout;
    let (ff, by_name): (&FieldFlowSummary, bool) = match &resolved {
        Some(r) => (&r.field_flow, false),
        None => match fanout_field_flow(transfer, callee, arity) {
            Some(f) => {
                fanout = f;
                (&fanout, true)
            }
            None => return,
        },
    };
    if ff.param_field_to_sink.is_empty() {
        return;
    }
    let whole_param_sinks: SmallVec<[usize; 2]> = resolved
        .as_ref()
        .map(|r| r.param_to_sink.iter().map(|(i, _)| *i).collect())
        .unwrap_or_default();
    for entry in &ff.param_field_to_sink {
        let param = entry.param as usize;
        if param >= info.call.arg_uses.len() {
            continue;
        }
        let Some(group) = args.get(param) else {
            continue;
        };
        for &v in group {
            if state.get(v).is_some_and(|t| t.caps.intersects(entry.caps))
                && whole_param_sinks.contains(&param)
            {
                continue;
            }
            if by_name
                && let (Some(declared), Some(built)) =
                    (entry.param_class.as_deref(), constructed_class(ssa, cfg, v))
                && !declared.eq_ignore_ascii_case(built)
            {
                continue;
            }
            let Some(cell) = field_cell(state, ssa, v, &entry.field) else {
                continue;
            };
            let caps = cell.taint.caps & entry.caps;
            if caps.is_empty() {
                continue;
            }
            let tainted = vec![(v, caps, cell.taint.origins.clone())];
            let sites: Vec<(usize, SmallVec<[SinkSite; 1]>)> = vec![(param, entry.sites.clone())];
            let primary = pick_primary_sink_sites(
                inst,
                &tainted,
                caps,
                &sites,
                transfer.namespace,
                transfer.recording_summary,
            );
            let all_validated = cell.validated_must;
            emit_ssa_taint_events(
                events,
                inst.cfg_node,
                tainted,
                caps,
                all_validated,
                all_validated.then_some(crate::taint::path_state::PredicateKind::ValidationCall),
                true,
                primary,
                false,
            );
        }
    }
}

/// Class a value was built from (`new User(..)`): the last name segment of
/// the constructor call that defines its root.
pub(super) fn constructed_class<'s>(ssa: &'s SsaBody, cfg: &Cfg, v: SsaValue) -> Option<&'s str> {
    let root = object_root(ssa, v);
    let def = ssa.def_of(root);
    let inst = ssa
        .blocks
        .get(def.block.0 as usize)?
        .body
        .iter()
        .find(|i| i.value == root)?;
    let SsaOp::Call { callee, .. } = &inst.op else {
        return None;
    };
    if !cfg[inst.cfg_node].call.is_constructor {
        return None;
    }
    let leaf = callee.rsplit('\\').next().unwrap_or(callee);
    (!leaf.is_empty() && !leaf.contains(['.', ':'])).then_some(leaf)
}

/// Accessor facts of a method call whose name does not resolve to one
/// function: the method of the receiver's class when this body built the
/// receiver with `new`, otherwise [`fanout_field_flow`].
pub(super) fn method_field_flow(
    transfer: &SsaTaintTransfer,
    inst: &SsaInst,
    info: &NodeInfo,
    ssa: &SsaBody,
    cfg: &Cfg,
    callee: &str,
) -> Option<FieldFlowSummary> {
    let arity = info.call.arg_uses.len();
    if let Some(class) = call_receiver(inst, info, ssa).and_then(|r| constructed_class(ssa, cfg, r))
        && let Some(r) = super::resolve_callee_full(
            transfer,
            callee,
            info.ast.enclosing_func.as_deref().unwrap_or(""),
            info.call.call_ordinal,
            Some(arity),
            Some(class),
            super::ReceiverDecl {
                class: info.call.receiver_decl_class.as_deref(),
                dispatch: false,
            },
        )
    {
        return (!r.field_flow.is_empty()).then(|| r.field_flow.clone());
    }
    fanout_field_flow(transfer, callee, arity)
}

/// Upper bound on the same-name candidates [`fanout_field_flow`] reads.
const MAX_FANOUT_CANDIDATES: usize = 32;

/// Accessor facts of a call whose callee name does not resolve to one
/// function (`$entity->getEmail()` when several classes define
/// `getEmail()`): the setter / getter facts every same-name, same-arity
/// candidate agrees on, and the union of the candidates' parameter-field
/// sinks.  A sink entry keeps the declared class of its parameter, so the
/// call site can drop a candidate whose class the argument is not
/// ([`emit_param_field_sinks`]).  `None` when a candidate has no SSA
/// summary (its behaviour is unknown) or the name has too many candidates.
pub(super) fn fanout_field_flow(
    transfer: &SsaTaintTransfer,
    callee: &str,
    arity: usize,
) -> Option<crate::summary::field_flow::FieldFlowSummary> {
    use crate::summary::field_flow::FieldFlowSummary;
    let leaf = crate::callgraph::callee_leaf_name(callee);
    if leaf.is_empty() {
        return None;
    }
    let mut flows: SmallVec<[&FieldFlowSummary; 4]> = SmallVec::new();
    if let Some(gs) = transfer.global_summaries {
        // The project-wide table already holds this file's functions.
        for key in gs.keys_same_lang(transfer.lang, leaf) {
            if key.arity != Some(arity) {
                continue;
            }
            flows.push(&gs.get_ssa(key)?.field_flow);
            if flows.len() > MAX_FANOUT_CANDIDATES {
                return None;
            }
        }
    } else if let Some(local) = transfer.ssa_summaries {
        // Same-file candidates only (summary extraction before the
        // project-wide table exists).  A candidate without an SSA summary
        // has unknown behaviour.
        for key in transfer.local_summaries.keys() {
            if key.name != leaf || key.arity != Some(arity) {
                continue;
            }
            let summary = local.iter().find(|(s, _)| {
                s.container == key.container
                    && s.name == key.name
                    && s.arity == key.arity
                    && s.disambig == key.disambig
                    && s.kind == key.kind
            })?;
            flows.push(&summary.1.field_flow);
            if flows.len() > MAX_FANOUT_CANDIDATES {
                return None;
            }
        }
    }
    let (first, rest) = flows.split_first()?;
    let agree = rest.iter().all(|f| {
        f.param_to_self_field == first.param_to_self_field
            && f.self_field_to_return == first.self_field_to_return
            && f.returns_self == first.returns_self
    });
    let mut out = FieldFlowSummary::default();
    if agree {
        out.param_to_self_field = first.param_to_self_field.clone();
        out.self_field_to_return = first.self_field_to_return.clone();
        out.returns_self = first.returns_self;
    }
    for f in &flows {
        out.merge_sinks(&f.param_field_to_sink);
    }
    // Candidate order follows the summary tables; keep the result stable.
    out.param_field_to_sink.sort_by(|a, b| {
        (a.param, &a.field, &a.param_class).cmp(&(b.param, &b.field, &b.param_class))
    });
    for entry in &mut out.param_field_to_sink {
        entry
            .sites
            .sort_by(|a, b| (&a.file_rel, a.line, a.col).cmp(&(&b.file_rel, b.line, b.col)));
    }
    (!out.is_empty()).then_some(out)
}
