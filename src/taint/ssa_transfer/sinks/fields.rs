use crate::taint::ssa_transfer::sinks::labels::is_likely_method_expression;
use crate::taint::ssa_transfer::*;

/// Suppress plain-ident taint when a dotted-path field value used by the same
/// instruction is untainted. Prevents false positives from base-ident bleed
/// (e.g. `obj.safe = "const"; sink(obj.safe)` where `obj` is tainted).
///
/// A field value only counts as clean evidence when it is backed by
/// something.  A real def (`obj.safe = "const"`) carries its own taint.  A
/// read of a property the body never writes (`body.dir` after `const body =
/// req.body`) lowers to an unbacked phantom `Param` with no taint at all, so
/// on its own it says nothing about the field: it is clean only when the
/// object's defining literal proves it (see
/// [`phantom_field_provably_clean`]).
pub(in crate::taint::ssa_transfer) fn apply_field_aware_suppression(
    result: &mut Vec<(SsaValue, Cap, SmallVec<[TaintOrigin; 2]>)>,
    inst: &SsaInst,
    info: &NodeInfo,
    state: &SsaTaintState,
    sink_caps: Cap,
    ssa: &SsaBody,
    cfg: &Cfg,
) {
    if result.is_empty() {
        return;
    }
    #[cfg(feature = "dynamic")]
    let all_used = inst_use_values(inst);

    #[cfg(not(feature = "dynamic"))]
    let mut fs = FieldSuppression::new(inst, info, state, sink_caps, ssa, cfg);

    #[cfg(feature = "dynamic")]
    result.retain(|(v, _, _)| {
        let Some(base) = ssa.def_of(*v).var_name.as_deref() else {
            return true;
        };
        // Only suppress plain idents (no dots)
        if base.contains('.') {
            return true;
        }
        let prefix = format!("{}.", base);
        // Collect callee-like names to exclude from field suppression.
        // Method call expressions like "items.join" (from inner calls within
        // this node's arguments) should NOT be treated as field accesses.
        let callee_name = match &inst.op {
            SsaOp::Call { callee, .. } => Some(callee.as_str()),
            _ => None,
        };
        // Collect all field values matching "base.X" (excluding method-call
        // expressions and the callee itself).
        //
        // Phantom Param ops with dotted var_names (e.g. `u.String` for the
        // method ref in `u.String()`) represent free-identifier references
        // hoisted by SSA lowering, not real data field accesses.  Owncast
        // CVE-2023-3188 hit this: `http.DefaultClient.Get(u.String())`
        // includes both `u` (tainted) and `u.String` (untainted phantom)
        // as uses; treating `u.String` as a clean field of `u` suppressed
        // the SSRF.  The CFG distinguishes method refs from field reads via
        // `arg_callees`: when an argument expression is itself a call, its
        // callee text is recorded; pure member-access args leave the slot
        // `None`.  Skip phantoms whose var_name appears as an arg_callee.
        let field_values: SmallVec<[SsaValue; 4]> = all_used
            .iter()
            .copied()
            .filter(|&u| {
                if u == *v {
                    return false;
                }
                let uname = match ssa.def_of(u).var_name.as_deref() {
                    Some(n) => n,
                    None => return false,
                };
                if !uname.starts_with(&prefix) {
                    return false;
                }
                if callee_name.is_some_and(|cn| uname == cn) {
                    return false;
                }
                if is_likely_method_expression(uname) {
                    return false;
                }
                if is_phantom_param_value(u, ssa)
                    && info.arg_callees.iter().any(|c| c.as_deref() == Some(uname))
                {
                    return false;
                }
                true
            })
            .collect();
        // Suppress base only if there ARE field values AND ALL of them
        // are clean for the relevant sink caps.
        let all_fields_clean = !field_values.is_empty()
            && field_values.iter().all(|&u| {
                let untainted = match state.get(u) {
                    None => true,
                    Some(t) => (t.caps & sink_caps).is_empty(),
                };
                if !untainted {
                    return false;
                }
                if !is_phantom_param_value(u, ssa) {
                    return true;
                }
                let path = ssa
                    .def_of(u)
                    .var_name
                    .as_deref()
                    .and_then(|n| n.strip_prefix(&prefix))
                    .unwrap_or("");
                phantom_field_provably_clean(*v, path, sink_caps, state, ssa, cfg)
            });
        !all_fields_clean
    });

    #[cfg(not(feature = "dynamic"))]
    result.retain(|(v, _, _)| fs.keeps(*v));
}

#[cfg(not(feature = "dynamic"))]
type DottedUses<'a> = SmallVec<[(SsaValue, &'a str); 4]>;

#[cfg(not(feature = "dynamic"))]
/// State for one [`apply_field_aware_suppression`] call.
///
/// The keep decision for a result value depends only on the value, so it is
/// computed once per distinct value.  A single instruction can carry
/// thousands of uses (a JS IIFE whose use list spans a whole bundled module)
/// over an entry block with as many phantom `Param` defs, so the use, block
/// and name lookups are indexed on first need instead of rescanned for every
/// result entry.
struct FieldSuppression<'a> {
    inst: &'a SsaInst,
    info: &'a NodeInfo,
    state: &'a SsaTaintState,
    sink_caps: Cap,
    ssa: &'a SsaBody,
    cfg: &'a Cfg,
    defs: SsaDefIndex<'a>,
    /// Distinct dotted uses of `inst`, keyed by the name before the first dot.
    dotted_uses: Option<rustc_hash::FxHashMap<&'a str, DottedUses<'a>>>,
    arg_callees: Option<rustc_hash::FxHashSet<&'a str>>,
    /// Field candidates per base name, after the value-independent filters.
    fields: rustc_hash::FxHashMap<&'a str, DottedUses<'a>>,
    decided: rustc_hash::FxHashMap<SsaValue, bool>,
}

#[cfg(not(feature = "dynamic"))]
impl<'a> FieldSuppression<'a> {
    fn new(
        inst: &'a SsaInst,
        info: &'a NodeInfo,
        state: &'a SsaTaintState,
        sink_caps: Cap,
        ssa: &'a SsaBody,
        cfg: &'a Cfg,
    ) -> Self {
        Self {
            inst,
            info,
            state,
            sink_caps,
            ssa,
            cfg,
            defs: SsaDefIndex::new(ssa),
            dotted_uses: None,
            arg_callees: None,
            fields: rustc_hash::FxHashMap::default(),
            decided: rustc_hash::FxHashMap::default(),
        }
    }

    fn keeps(&mut self, v: SsaValue) -> bool {
        if let Some(&keep) = self.decided.get(&v) {
            return keep;
        }
        let keep = self.decide(v);
        self.decided.insert(v, keep);
        keep
    }

    fn decide(&mut self, v: SsaValue) -> bool {
        let ssa = self.ssa;
        let Some(base) = ssa.def_of(v).var_name.as_deref() else {
            return true;
        };
        // Only suppress plain idents (no dots)
        if base.contains('.') {
            return true;
        }
        let fields = self.field_candidates(base);
        // Suppress base only if there ARE field values AND ALL of them
        // are clean for the relevant sink caps.
        let all_fields_clean = !fields.is_empty()
            && fields.iter().all(|&(u, uname)| {
                let untainted = match self.state.get(u) {
                    None => true,
                    Some(t) => (t.caps & self.sink_caps).is_empty(),
                };
                if !untainted {
                    return false;
                }
                if !self.defs.is_phantom_param(u) {
                    return true;
                }
                let path = &uname[base.len() + 1..];
                phantom_field_provably_clean(
                    v,
                    path,
                    self.sink_caps,
                    self.state,
                    ssa,
                    self.cfg,
                    &mut self.defs,
                )
            });
        !all_fields_clean
    }

    /// The uses of `inst` named `base.X`, minus method-call expressions and
    /// the callee itself.
    ///
    /// Phantom Param ops with dotted var_names (e.g. `u.String` for the
    /// method ref in `u.String()`) represent free-identifier references
    /// hoisted by SSA lowering, not real data field accesses.  Owncast
    /// CVE-2023-3188 hit this: `http.DefaultClient.Get(u.String())`
    /// includes both `u` (tainted) and `u.String` (untainted phantom)
    /// as uses; treating `u.String` as a clean field of `u` suppressed
    /// the SSRF.  The CFG distinguishes method refs from field reads via
    /// `arg_callees`: when an argument expression is itself a call, its
    /// callee text is recorded; pure member-access args leave the slot
    /// `None`.  Skip phantoms whose var_name appears as an arg_callee.
    ///
    /// A plain-ident result value never has a dotted name, so it is never
    /// one of its own candidates and the list is shared by every value with
    /// the same base name.
    fn field_candidates(&mut self, base: &'a str) -> DottedUses<'a> {
        if let Some(found) = self.fields.get(base) {
            return found.clone();
        }
        let ssa = self.ssa;
        let inst = self.inst;
        let dotted = self.dotted_uses.get_or_insert_with(|| {
            let mut by_base: rustc_hash::FxHashMap<&'a str, DottedUses<'a>> =
                rustc_hash::FxHashMap::default();
            let mut seen: rustc_hash::FxHashSet<SsaValue> = rustc_hash::FxHashSet::default();
            for u in inst_use_values(inst) {
                if !seen.insert(u) {
                    continue;
                }
                let Some(name) = ssa.def_of(u).var_name.as_deref() else {
                    continue;
                };
                if let Some(dot) = name.find('.') {
                    by_base.entry(&name[..dot]).or_default().push((u, name));
                }
            }
            by_base
        });
        let callee_name = match &inst.op {
            SsaOp::Call { callee, .. } => Some(callee.as_str()),
            _ => None,
        };
        let mut kept: DottedUses<'a> = SmallVec::new();
        for &(u, uname) in dotted.get(base).map(|d| d.as_slice()).unwrap_or(&[]) {
            if callee_name.is_some_and(|cn| uname == cn) {
                continue;
            }
            if is_likely_method_expression(uname) {
                continue;
            }
            if self.defs.is_phantom_param(u) {
                let info = self.info;
                let arg_callees = self.arg_callees.get_or_insert_with(|| {
                    info.arg_callees
                        .iter()
                        .flatten()
                        .map(String::as_str)
                        .collect()
                });
                if arg_callees.contains(uname) {
                    continue;
                }
            }
            kept.push((u, uname));
        }
        self.fields.insert(base, kept.clone());
        kept
    }
}

#[cfg(not(feature = "dynamic"))]
/// Lazily built def lookups over one SSA body.
///
/// Each answer matches a linear scan of the body (first matching instruction
/// wins), but a block is indexed once on first use, so repeated lookups cost
/// O(1) instead of the block length.
struct SsaDefIndex<'a> {
    ssa: &'a SsaBody,
    blocks: rustc_hash::FxHashMap<u32, BlockDefs<'a>>,
    unique_by_name: std::cell::OnceCell<rustc_hash::FxHashMap<&'a str, Option<SsaValue>>>,
}

#[cfg(not(feature = "dynamic"))]
#[derive(Default)]
struct BlockDefs<'a> {
    /// First instruction defining a value, phis before body.
    first: rustc_hash::FxHashMap<SsaValue, &'a SsaInst>,
    /// First body instruction defining a value.
    first_in_body: rustc_hash::FxHashMap<SsaValue, &'a SsaInst>,
}

#[cfg(not(feature = "dynamic"))]
impl<'a> SsaDefIndex<'a> {
    fn new(ssa: &'a SsaBody) -> Self {
        Self {
            ssa,
            blocks: rustc_hash::FxHashMap::default(),
            unique_by_name: std::cell::OnceCell::new(),
        }
    }

    fn block(&mut self, v: SsaValue) -> &BlockDefs<'a> {
        let ssa = self.ssa;
        let block_id = ssa.def_of(v).block.0;
        self.blocks.entry(block_id).or_insert_with(|| {
            let block = &ssa.blocks[block_id as usize];
            let mut defs = BlockDefs::default();
            for inst in block.phis.iter().chain(block.body.iter()) {
                defs.first.entry(inst.value).or_insert(inst);
            }
            for inst in &block.body {
                defs.first_in_body.entry(inst.value).or_insert(inst);
            }
            defs
        })
    }

    /// Whether `v` is defined by a phantom `Param` op (a free identifier like
    /// `u.String` hoisted by SSA lowering, not a real positional parameter).
    /// Used by field-aware suppression to skip method/function references
    /// that share a base name with a tainted variable.
    fn is_phantom_param(&mut self, v: SsaValue) -> bool {
        self.block(v)
            .first
            .get(&v)
            .is_some_and(|inst| matches!(inst.op, SsaOp::Param { .. } | SsaOp::SelfParam))
    }

    /// The body instruction of `v`'s def block that defines `v`.
    fn body_def(&mut self, v: SsaValue) -> Option<&'a SsaInst> {
        self.block(v).first_in_body.get(&v).copied()
    }

    /// The value of the only def named `name` in the body, or `None` when the
    /// name has no def or more than one.
    fn unique_def_named(&self, name: &str) -> Option<SsaValue> {
        let by_name = self.unique_by_name.get_or_init(|| {
            let mut by_name: rustc_hash::FxHashMap<&'a str, Option<SsaValue>> =
                rustc_hash::FxHashMap::default();
            for (idx, vd) in self.ssa.value_defs.iter().enumerate() {
                if let Some(n) = vd.var_name.as_deref() {
                    by_name
                        .entry(n)
                        .and_modify(|slot| *slot = None)
                        .or_insert(Some(SsaValue(idx as u32)));
                }
            }
            by_name
        });
        by_name.get(name).copied().flatten()
    }
}

#[cfg(feature = "dynamic")]
/// True when reading the dotted property `path` (e.g. `auth.template`) off
/// the object held by `base` provably yields no taint for `sink_caps`.
///
/// The read is a phantom: the body never writes that property, so the only
/// evidence is how the object was built.  Walks synthetic `obj.f = rhs`
/// updates back to the object's root def, which must be a single-binding
/// object literal ([`crate::cfg::TaintMeta::rhs_object_literal`]).  Any other
/// root (a source, a call result, a parameter, a copy, a phi) is opaque and
/// the read is treated as carrying the object's own taint.
fn phantom_field_provably_clean(
    base: SsaValue,
    path: &str,
    sink_caps: Cap,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
) -> bool {
    let segments: SmallVec<[&str; 4]> = path.split('.').collect();
    let Some(&first) = segments.first() else {
        return false;
    };
    if first.is_empty() {
        return false;
    }
    let mut root = base;
    let mut hops = 0usize;
    while let Some(&(recv, field)) = ssa.field_writes.get(&root) {
        // A write to the read property would have given it a real def.
        if ssa.field_name(field) == first || hops >= 64 {
            return false;
        }
        root = recv;
        hops += 1;
    }
    let def = ssa.def_of(root);
    let Some(def_inst) = ssa.blocks[def.block.0 as usize]
        .body
        .iter()
        .find(|i| i.value == root)
    else {
        return false;
    };
    let Some(info) = cfg.node_weight(def.cfg_node) else {
        return false;
    };
    if def.var_name.is_none() || info.taint.defines != def.var_name {
        return false;
    }
    let Some(lit) = info.taint.rhs_object_literal.as_deref() else {
        return false;
    };
    let ident_clean = |name: &str| -> bool {
        let Some(u) = object_literal_ident_value(name, def_inst, ssa) else {
            return false;
        };
        match state.get(u) {
            None => true,
            Some(t) => (t.caps & sink_caps).is_empty(),
        }
    };
    object_literal_path_clean(lit, &segments, &ident_clean)
}

#[cfg(not(feature = "dynamic"))]
/// True when reading the dotted property `path` (e.g. `auth.template`) off
/// the object held by `base` provably yields no taint for `sink_caps`.
///
/// The read is a phantom: the body never writes that property, so the only
/// evidence is how the object was built.  Walks synthetic `obj.f = rhs`
/// updates back to the object's root def, which must be a single-binding
/// object literal ([`crate::cfg::TaintMeta::rhs_object_literal`]).  Any other
/// root (a source, a call result, a parameter, a copy, a phi) is opaque and
/// the read is treated as carrying the object's own taint.
fn phantom_field_provably_clean(
    base: SsaValue,
    path: &str,
    sink_caps: Cap,
    state: &SsaTaintState,
    ssa: &SsaBody,
    cfg: &Cfg,
    defs: &mut SsaDefIndex<'_>,
) -> bool {
    let segments: SmallVec<[&str; 4]> = path.split('.').collect();
    let Some(&first) = segments.first() else {
        return false;
    };
    if first.is_empty() {
        return false;
    }
    let mut root = base;
    let mut hops = 0usize;
    while let Some(&(recv, field)) = ssa.field_writes.get(&root) {
        // A write to the read property would have given it a real def.
        if ssa.field_name(field) == first || hops >= 64 {
            return false;
        }
        root = recv;
        hops += 1;
    }
    let def = ssa.def_of(root);
    let Some(def_inst) = defs.body_def(root) else {
        return false;
    };
    let Some(info) = cfg.node_weight(def.cfg_node) else {
        return false;
    };
    if def.var_name.is_none() || info.taint.defines != def.var_name {
        return false;
    }
    let Some(lit) = info.taint.rhs_object_literal.as_deref() else {
        return false;
    };
    let defs = &*defs;
    let ident_clean = |name: &str| -> bool {
        let Some(u) = object_literal_ident_value(name, def_inst, ssa, defs) else {
            return false;
        };
        match state.get(u) {
            None => true,
            Some(t) => (t.caps & sink_caps).is_empty(),
        }
    };
    object_literal_path_clean(lit, &segments, &ident_clean)
}

#[cfg(feature = "dynamic")]
/// The SSA value an identifier inside an object literal reads.  Prefers the
/// operand of the literal's own `Assign`; otherwise accepts the name only
/// when the body defines it exactly once.
fn object_literal_ident_value(name: &str, def_inst: &SsaInst, ssa: &SsaBody) -> Option<SsaValue> {
    if let SsaOp::Assign(uses) = &def_inst.op {
        if let Some(&u) = uses
            .iter()
            .find(|&&u| ssa.def_of(u).var_name.as_deref() == Some(name))
        {
            return Some(u);
        }
    }
    let mut defs = ssa
        .value_defs
        .iter()
        .enumerate()
        .filter(|(_, vd)| vd.var_name.as_deref() == Some(name));
    let (idx, _) = defs.next()?;
    if defs.next().is_some() {
        return None;
    }
    Some(SsaValue(idx as u32))
}

#[cfg(not(feature = "dynamic"))]
/// The SSA value an identifier inside an object literal reads.  Prefers the
/// operand of the literal's own `Assign`; otherwise accepts the name only
/// when the body defines it exactly once.
fn object_literal_ident_value(
    name: &str,
    def_inst: &SsaInst,
    ssa: &SsaBody,
    defs: &SsaDefIndex<'_>,
) -> Option<SsaValue> {
    if let SsaOp::Assign(uses) = &def_inst.op {
        if let Some(&u) = uses
            .iter()
            .find(|&&u| ssa.def_of(u).var_name.as_deref() == Some(name))
        {
            return Some(u);
        }
    }
    defs.unique_def_named(name)
}

fn object_literal_path_clean(
    lit: &crate::cfg::RhsObjectLiteral,
    path: &[&str],
    ident_clean: &dyn Fn(&str) -> bool,
) -> bool {
    let Some((&seg, rest)) = path.split_first() else {
        return object_literal_all_clean(lit, ident_clean);
    };
    if lit.open {
        return false;
    }
    match lit.fields.iter().rev().find(|(k, _)| k == seg) {
        // Absent from a closed literal: the read is `undefined`.
        None => true,
        Some((_, slot)) => object_slot_clean(slot, rest, ident_clean),
    }
}

fn object_slot_clean(
    slot: &crate::cfg::RhsObjectSlot,
    rest: &[&str],
    ident_clean: &dyn Fn(&str) -> bool,
) -> bool {
    use crate::cfg::RhsObjectSlot;
    match slot {
        // A literal, or a property of one (`"abc".length`).
        RhsObjectSlot::Literal => true,
        RhsObjectSlot::Ident(name) => ident_clean(name),
        RhsObjectSlot::Object(inner) => object_literal_path_clean(inner, rest, ident_clean),
        RhsObjectSlot::Complex => false,
    }
}

fn object_literal_all_clean(
    lit: &crate::cfg::RhsObjectLiteral,
    ident_clean: &dyn Fn(&str) -> bool,
) -> bool {
    !lit.open
        && lit
            .fields
            .iter()
            .all(|(_, slot)| object_slot_clean(slot, &[], ident_clean))
}

#[cfg(feature = "dynamic")]
/// Check whether an SSA value is defined by a phantom `Param` op (a free
/// identifier like `u.String` hoisted by SSA lowering, not a real positional
/// parameter).  Used by field-aware suppression to skip method/function
/// references that share a base name with a tainted variable.
fn is_phantom_param_value(v: SsaValue, ssa: &SsaBody) -> bool {
    let def = ssa.def_of(v);
    let block = &ssa.blocks[def.block.0 as usize];
    block
        .phis
        .iter()
        .chain(block.body.iter())
        .find(|inst| inst.value == v)
        .is_some_and(|inst| matches!(inst.op, SsaOp::Param { .. } | SsaOp::SelfParam))
}
