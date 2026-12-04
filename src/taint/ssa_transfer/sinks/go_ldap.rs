//! go-ldap escapes a value for one context only.  `ldap.EscapeFilter`
//! escapes the filter metacharacters (`\ * ( )` and NUL) and leaves
//! `, + = ; < > "` alone, so it does not protect a distinguished name;
//! `ldap.EscapeDN` escapes those and leaves `* ( )` alone, so it does not
//! protect a search filter.  Both carry the one LDAP sanitizer cap, which
//! clears the taint for every LDAP sink.  At a go-ldap sink this pass gives
//! back the taint that reached a DN argument through `EscapeFilter`, or a
//! filter argument through `EscapeDN`, either in the sink's own expression
//! or in the statements that built the argument.

use crate::cfg::{CallSlot, Cfg, NestedCallTree, NodeInfo};
use crate::labels::{Cap, DataLabel, bare_method_name, infer_source_kind};
use crate::ssa::ir::{SsaBody, SsaInst, SsaOp, SsaValue};
use crate::taint::domain::TaintOrigin;
use crate::taint::ssa_transfer::calls::resolve::resolve_callee;
use crate::taint::ssa_transfer::{
    SsaTaintState, SsaTaintTransfer, inst_use_values, push_origin_bounded,
};
use smallvec::SmallVec;

/// How far back the def chain of a sink operand is followed.
const MAX_DEPTH: usize = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Context {
    Dn,
    Filter,
}

type Tainted = (SsaValue, Cap, SmallVec<[TaintOrigin; 2]>);

/// Context of positional argument `pos` of the go-ldap sink `callee`.
fn sink_context(callee: &str, pos: usize) -> Option<Context> {
    match (bare_method_name(callee), pos) {
        ("NewSearchRequest", 0) => Some(Context::Dn),
        ("NewSearchRequest", 6) => Some(Context::Filter),
        ("NewModifyDNRequest" | "NewModifyDNWithControlsRequest", 0 | 1 | 3) => Some(Context::Dn),
        (
            "NewModifyRequest"
            | "NewAddRequest"
            | "NewDelRequest"
            | "NewPasswordModifyRequest"
            | "NewSimpleBindRequest"
            | "Bind"
            | "UnauthenticatedBind"
            | "Compare",
            0,
        ) => Some(Context::Dn),
        _ => None,
    }
}

/// Context the escaper `callee` protects, when it is a labelled go-ldap
/// escaper.
fn escaper_context(callee: &str, transfer: &SsaTaintTransfer) -> Option<Context> {
    let context = match bare_method_name(callee) {
        "EscapeDN" => Context::Dn,
        "EscapeFilter" => Context::Filter,
        _ => return None,
    };
    crate::labels::classify_all("go", callee, transfer.extra_labels)
        .iter()
        .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::LDAP_INJECTION)))
        .then_some(context)
}

/// The escaper contexts on the path from an occurrence in `call` up to the
/// tree's anchor, and the anchor slot the occurrence sits in.  `None` when
/// the occurrence is outside the anchor.
fn path_to_anchor(
    tree: &NestedCallTree,
    anchor: u16,
    mut call: Option<u16>,
    mut slot: CallSlot,
    transfer: &SsaTaintTransfer,
) -> Option<(CallSlot, SmallVec<[Context; 1]>)> {
    let mut escapers = SmallVec::new();
    while let Some(c) = call {
        if c == anchor {
            return Some((slot, escapers));
        }
        let node = &tree.calls[c as usize];
        if let Some(context) = escaper_context(&node.callee, transfer) {
            escapers.push(context);
        }
        slot = node.slot;
        call = node.parent;
    }
    None
}

/// LDAP taint reaching the go-ldap sink `inst` through an escaper made for
/// the other context.  Values already in `tainted` are skipped.
#[allow(clippy::too_many_arguments)]
pub(in crate::taint::ssa_transfer) fn wrong_escaper_values(
    inst: &SsaInst,
    info: &NodeInfo,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    tainted: &[Tainted],
) -> Vec<Tainted> {
    let mut out: Vec<Tainted> = Vec::new();
    let SsaOp::Call { args, .. } = &inst.op else {
        return out;
    };
    let is_context_sink = |c: &str| (0..=6).any(|p| sink_context(c, p).is_some());
    let tree = info.call.nested_calls.as_deref();
    // The sink is the node's callee, or the outer call when a source call
    // in its arguments took the callee (`conn.Bind(dn, r.FormValue("pw"))`,
    // a type-qualified sink).  The nested-call record is anchored on the
    // callee, so the outer call is its outermost call.
    let (callee, tree) = match info.call.callee.as_deref() {
        Some(c) if is_context_sink(c) => (c, tree.and_then(|t| Some((t, t.anchor?)))),
        _ => match info.call.outer_callee.as_deref() {
            Some(c) if is_context_sink(c) => {
                let outermost = |t: &NestedCallTree| {
                    t.calls
                        .iter()
                        .position(|n| n.parent.is_none() && n.callee == c)
                        .map(|i| i as u16)
                };
                (c, tree.and_then(|t| Some((t, outermost(t)?))))
            }
            _ => return out,
        },
    };
    // A Go sink nested in an argument keeps the outer call's operand groups,
    // so only the nested-call record places its operands.
    let groups_aligned = info.call.hoisted_sink.is_none();

    let mut operands = inst_use_values(inst);
    operands.sort_unstable_by_key(|v| v.0);
    operands.dedup();
    for v in operands {
        if tainted.iter().any(|(t, _, _)| *t == v) {
            continue;
        }
        // (context, escaped for another context in the sink expression,
        // escaped for this context there)
        let mut sites: SmallVec<[(Context, bool, bool); 2]> = SmallVec::new();
        let name = ssa.def_of(v).var_name.as_deref();
        let mut placed = false;
        if let (Some((tree, anchor)), Some(name)) = (tree, name) {
            for u in tree.uses_of(name) {
                let Some((CallSlot::Arg(p), escapers)) =
                    path_to_anchor(tree, anchor, u.call, u.slot, transfer)
                else {
                    continue;
                };
                placed = true;
                if let Some(context) = sink_context(callee, p as usize) {
                    sites.push((
                        context,
                        escapers.iter().any(|e| *e != context),
                        escapers.contains(&context),
                    ));
                }
            }
        }
        if !placed && groups_aligned {
            for (p, group) in args.iter().enumerate() {
                if group.contains(&v)
                    && let Some(context) = sink_context(callee, p)
                {
                    sites.push((context, false, false));
                }
            }
        }
        let mut caps = Cap::empty();
        let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
        for (context, wrong_here, right_here) in sites {
            if right_here {
                continue;
            }
            if wrong_here {
                if let Some(t) = state.get(v)
                    && t.caps.contains(Cap::LDAP_INJECTION)
                {
                    caps |= t.caps;
                    for o in &t.origins {
                        push_origin_bounded(&mut origins, *o);
                    }
                }
                continue;
            }
            let mut seen: SmallVec<[SsaValue; 8]> = SmallVec::new();
            trace(
                v,
                context,
                state,
                ssa,
                cfg,
                transfer,
                0,
                &mut seen,
                &mut caps,
                &mut origins,
            );
        }
        if caps.contains(Cap::LDAP_INJECTION) && !origins.is_empty() {
            out.push((v, caps, origins));
        }
    }

    // Source calls nested in a wrong escaper inside the sink expression
    // (`ldap.NewDelRequest("uid="+ldap.EscapeFilter(r.FormValue("u")), nil)`)
    // carry no SSA value; report them on the sink's own value.
    if let Some((tree, anchor)) = tree {
        let mut caps = Cap::empty();
        let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
        for call in &tree.calls {
            if !call.label_source.contains(Cap::LDAP_INJECTION) {
                continue;
            }
            let Some((CallSlot::Arg(p), escapers)) =
                path_to_anchor(tree, anchor, call.parent, call.slot, transfer)
            else {
                continue;
            };
            let Some(context) = sink_context(callee, p as usize) else {
                continue;
            };
            if escapers.contains(&context) || !escapers.iter().any(|e| *e != context) {
                continue;
            }
            caps |= call.label_source;
            push_origin_bounded(
                &mut origins,
                TaintOrigin {
                    node: inst.cfg_node,
                    source_kind: infer_source_kind(call.label_source, &call.callee),
                    source_span: Some(call.span),
                },
            );
        }
        if !origins.is_empty() && !out.iter().any(|(t, _, _)| *t == inst.value) {
            out.push((inst.value, caps, origins));
        }
    }
    out
}

/// Follow the definition of `v` back through assignments, phis and calls
/// that are not LDAP escapers, and collect the LDAP taint that entered an
/// escaper for a context other than `context`.  An escaper for `context`
/// ends the walk on that path.
#[allow(clippy::too_many_arguments)]
fn trace(
    v: SsaValue,
    context: Context,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    transfer: &SsaTaintTransfer,
    depth: usize,
    seen: &mut SmallVec<[SsaValue; 8]>,
    caps: &mut Cap,
    origins: &mut SmallVec<[TaintOrigin; 2]>,
) {
    if depth >= MAX_DEPTH || seen.contains(&v) {
        return;
    }
    seen.push(v);
    let def = ssa.def_of(v);
    let Some(block) = ssa.blocks.get(def.block.0 as usize) else {
        return;
    };
    let Some(def_inst) = block
        .phis
        .iter()
        .chain(block.body.iter())
        .find(|i| i.value == v)
    else {
        return;
    };
    let recurse = |u: SsaValue,
                   seen: &mut SmallVec<[SsaValue; 8]>,
                   caps: &mut Cap,
                   origins: &mut SmallVec<[TaintOrigin; 2]>| {
        trace(
            u,
            context,
            state,
            ssa,
            cfg,
            transfer,
            depth + 1,
            seen,
            caps,
            origins,
        )
    };
    match &def_inst.op {
        SsaOp::Phi(operands) => {
            for &(_, u) in operands {
                recurse(u, seen, caps, origins);
            }
        }
        SsaOp::Assign(uses) => {
            for &u in uses {
                recurse(u, seen, caps, origins);
            }
        }
        SsaOp::Call { callee, args, .. } => {
            let node = cfg.node_weight(def_inst.cfg_node);
            let tree = node
                .and_then(|n| n.call.nested_calls.as_deref())
                .and_then(|t| Some((t, t.anchor?)));
            match escaper_context(callee, transfer) {
                Some(found) if found == context => {}
                Some(_) => escaper_input(def_inst, tree, args, state, ssa, caps, origins),
                None => {
                    // An unlabelled call (`fmt.Sprintf`, `strings.ToLower`)
                    // passes its arguments into its result; an escaper may
                    // still sit inside its expression.  A helper whose
                    // summary escapes for LDAP itself, or returns none of its
                    // input, ends the walk.
                    let labelled = node.is_some_and(|n| !n.taint.labels.is_empty());
                    let caller = node
                        .and_then(|n| n.ast.enclosing_func.as_deref())
                        .unwrap_or("");
                    let opaque = resolve_callee(transfer, callee, caller, 0).is_some_and(|r| {
                        !r.propagates_taint || r.sanitizer_caps.contains(Cap::LDAP_INJECTION)
                    });
                    if labelled || opaque {
                        return;
                    }
                    if let Some((tree, _)) = tree {
                        nested_escaper_input(
                            def_inst, tree, context, state, ssa, transfer, caps, origins,
                        );
                    }
                    for group in args {
                        for &u in group {
                            recurse(u, seen, caps, origins);
                        }
                    }
                }
            }
        }
        _ => {}
    }
}

/// LDAP taint entering the escaper call `def_inst` stands for: the operands
/// inside the escaper call and the source calls nested in it.
#[allow(clippy::too_many_arguments)]
fn escaper_input(
    def_inst: &SsaInst,
    tree: Option<(&NestedCallTree, u16)>,
    args: &[SmallVec<[SsaValue; 2]>],
    state: &SsaTaintState,
    ssa: &SsaBody,
    caps: &mut Cap,
    origins: &mut SmallVec<[TaintOrigin; 2]>,
) {
    let Some((tree, anchor)) = tree else {
        for &u in args.iter().flatten() {
            add_value(u, state, caps, origins);
        }
        return;
    };
    add_inside(def_inst, tree, anchor, state, ssa, caps, origins);
}

/// Taint entering any escaper for a context other than `context` nested in
/// the expression of `def_inst`.
#[allow(clippy::too_many_arguments)]
fn nested_escaper_input(
    def_inst: &SsaInst,
    tree: &NestedCallTree,
    context: Context,
    state: &SsaTaintState,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    caps: &mut Cap,
    origins: &mut SmallVec<[TaintOrigin; 2]>,
) {
    for (i, call) in tree.calls.iter().enumerate() {
        if escaper_context(&call.callee, transfer).is_some_and(|e| e != context) {
            add_inside(def_inst, tree, i as u16, state, ssa, caps, origins);
        }
    }
}

/// Operands of `def_inst` that occur inside call `within` of `tree`, and the
/// source calls nested in it.
#[allow(clippy::too_many_arguments)]
fn add_inside(
    def_inst: &SsaInst,
    tree: &NestedCallTree,
    within: u16,
    state: &SsaTaintState,
    ssa: &SsaBody,
    caps: &mut Cap,
    origins: &mut SmallVec<[TaintOrigin; 2]>,
) {
    for u in inst_use_values(def_inst) {
        let Some(name) = ssa.def_of(u).var_name.as_deref() else {
            continue;
        };
        let inside = if name.starts_with("__nyx_src_") {
            // An inline member source bound to an argument of the statement.
            true
        } else {
            tree.uses_of(name)
                .any(|o| o.call.is_some_and(|c| tree.call_within(c, within)))
        };
        if inside {
            add_value(u, state, caps, origins);
        }
    }
    for (i, call) in tree.calls.iter().enumerate() {
        let i = i as u16;
        if i != within
            && tree.call_within(i, within)
            && call.label_source.contains(Cap::LDAP_INJECTION)
        {
            *caps |= call.label_source;
            push_origin_bounded(
                origins,
                TaintOrigin {
                    node: def_inst.cfg_node,
                    source_kind: infer_source_kind(call.label_source, &call.callee),
                    source_span: Some(call.span),
                },
            );
        }
    }
}

fn add_value(
    u: SsaValue,
    state: &SsaTaintState,
    caps: &mut Cap,
    origins: &mut SmallVec<[TaintOrigin; 2]>,
) {
    if let Some(t) = state.get(u)
        && t.caps.contains(Cap::LDAP_INJECTION)
    {
        *caps |= t.caps;
        for o in &t.origins {
            push_origin_bounded(origins, *o);
        }
    }
}
