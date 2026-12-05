use crate::taint::ssa_transfer::sinks::labels::defining_inst;
use crate::taint::ssa_transfer::*;

/// W4: container ELEM read counterpart.  When the call is a
/// recognised container read, walks `pt(receiver)`'s `(loc, ELEM)`
/// cells and:
///
/// * Unions their `taint.caps` into the call result's value taint
///   (additive, preserves any caps already set by upstream
///   `try_container_propagation` / heap analysis).
/// * AND-intersects the cells' `validated_must`; OR-unions
///   `validated_may`; seeds the call result's symbol-level bits
///   accordingly.
///
/// Strict-additive: skips when no cell exists, when `pt(receiver)`
/// saturates / is empty, or when no contributing cell is found.
pub(in crate::taint::ssa_transfer) fn apply_container_elem_read_w4(
    inst: &SsaInst,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    let SsaOp::Call {
        callee, receiver, ..
    } = &inst.op
    else {
        return;
    };
    let (Some(pf), Some(rcv)) = (transfer.pointer_facts, *receiver) else {
        return;
    };
    if !crate::pointer::is_container_read_callee_pub(callee) {
        return;
    }
    // A read of one proven element of a Rust collection takes that
    // element's slot; the cell holds every element.
    if rust_proven_slot(transfer, inst.value).is_some() {
        return;
    }
    let pt = pf.pt(rcv);
    if pt.is_empty() || pt.is_top() {
        return;
    }
    let mut elem_caps = Cap::empty();
    let mut elem_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
    let mut elem_summary = false;
    let mut cell_must_all: Option<bool> = None;
    let mut cell_may_any = false;
    for loc in pt.iter() {
        let key = crate::taint::ssa_transfer::state::FieldTaintKey {
            loc,
            field: crate::ssa::ir::FieldId::ELEM,
        };
        if let Some(cell) = state.get_field(key) {
            elem_caps |= cell.taint.caps;
            elem_summary |= cell.taint.uses_summary;
            for o in &cell.taint.origins {
                push_origin_bounded(&mut elem_origins, *o);
            }
            cell_must_all = Some(match cell_must_all {
                Some(prev) => prev && cell.validated_must,
                None => cell.validated_must,
            });
            cell_may_any |= cell.validated_may;
        }
    }
    if cell_must_all.is_none() {
        return;
    }
    if !elem_caps.is_empty() {
        let cur = state.get(inst.value).cloned();
        let merged = match cur {
            Some(mut acc) => {
                acc.caps |= elem_caps;
                acc.uses_summary |= elem_summary;
                for o in &elem_origins {
                    push_origin_bounded(&mut acc.origins, *o);
                }
                acc
            }
            None => VarTaint {
                caps: elem_caps,
                origins: elem_origins,
                uses_summary: elem_summary,
            },
        };
        state.set(inst.value, merged);
    }
    if let Some(name) = ssa
        .value_defs
        .get(inst.value.0 as usize)
        .and_then(|vd| vd.var_name.as_deref())
    {
        if let Some(sym) = transfer.interner.get(name) {
            if cell_must_all == Some(true) {
                state.validated_must.insert(sym);
            }
            if cell_may_any {
                state.validated_may.insert(sym);
            }
        }
    }
}

/// Validated-reconstruction support (read side): when reading an
/// element of a container whose BASE symbol was validated by a
/// branch guard on this path (e.g. the true branch of
/// `if (is_numeric($octet[0]) && is_numeric($octet[1]) && …)` marks
/// the `octet` symbol validated), propagate that validation to the
/// element-read result so a value later rebuilt from the elements
/// (`$target = $octet[0] . '.' . $octet[1]`) is recognised as
/// validated by the Assign-arm reconstruction propagation.
///
/// This is the symbol-level counterpart to `apply_container_elem_read_w4`,
/// which lifts validation off `(loc, ELEM)` field cells; the branch
/// guard marks the symbol, not the cells, so the cell path alone misses
/// the "validate each element then rebuild" idiom.  Consistent with the
/// engine's existing policy of validating the whole base symbol on a
/// single element type-check — it extends the reach of that decision to
/// element reads, it does not introduce a new validation criterion.
pub(in crate::taint::ssa_transfer) fn apply_container_read_receiver_validation(
    inst: &SsaInst,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &mut SsaTaintState,
) {
    let SsaOp::Call {
        callee, receiver, ..
    } = &inst.op
    else {
        return;
    };
    if !crate::pointer::is_container_read_callee_pub(callee) {
        return;
    }
    let Some(rcv) = *receiver else {
        return;
    };
    let (rcv_must, rcv_may) = ssa_value_validated_bits(rcv, ssa, transfer.interner, state);
    if !rcv_must && !rcv_may {
        return;
    }
    if let Some(name) = ssa
        .value_defs
        .get(inst.value.0 as usize)
        .and_then(|vd| vd.var_name.as_deref())
        && let Some(sym) = transfer.interner.get(name)
    {
        if rcv_must {
            state.validated_must.insert(sym);
        }
        if rcv_may {
            state.validated_may.insert(sym);
        }
    }
}

/// W4: look up the symbol-keyed `validated_must` / `validated_may`
/// flags for an SSA value via its `var_name`.  Returns `(false,
/// false)` when the value has no name, when the name isn't interned,
/// or when the symbol bits aren't set.
pub(in crate::taint::ssa_transfer) fn ssa_value_validated_bits(
    v: SsaValue,
    ssa: &SsaBody,
    interner: &crate::state::symbol::SymbolInterner,
    state: &SsaTaintState,
) -> (bool, bool) {
    let name = match ssa
        .value_defs
        .get(v.0 as usize)
        .and_then(|vd| vd.var_name.as_deref())
    {
        Some(n) => n,
        None => return (false, false),
    };
    match interner.get(name) {
        Some(sym) => (
            state.validated_must.contains(sym),
            state.validated_may.contains(sym),
        ),
        None => (false, false),
    }
}

/// Resolve a container index SSA operand to a `HeapSlot`.
///
/// Uses the current function's `const_values` (from `SsaTaintTransfer`) to
/// determine whether the index is a provably non-negative integer constant
/// within `MAX_TRACKED_INDICES`.
///
/// - Intraprocedural: guaranteed, each function's own const propagation
///   results are used.
/// - Inline callee analysis (k=1): guaranteed, `inline_analyse_callee()`
///   sets `const_values: Some(&callee_body.opt.const_values)` on the child
///   transfer, so callee-local constants are resolved.
/// - Unknown / non-integer / out-of-bounds: falls back to `HeapSlot::Elements`.
///
/// Map a proven constant index/key to its precise `HeapSlot`, or `None`
/// (caller falls back to `HeapSlot::Elements`).
///
/// * Non-negative integer within `MAX_TRACKED_INDICES` → `Index(n)`.
/// * Any other string constant → `Key(hash)` — a keyed read sees only its own
///   key's cell (plus dynamic-key taint in `Elements`); a read of a *different*
///   constant key cannot inherit it.  Unknown/dynamic keys keep the coarse
///   `Elements` merge, so no precision is lost and no false negative arises.
///
/// Both the SSA-value path (`resolve_container_index`) and the
/// literal-argument path (`resolve_op_slot`) funnel through here so a
/// `put("k", …)` written with a literal and a `get(kVar)` whose `kVar`
/// const-props to `"k"` resolve to the *same* slot.
fn slot_from_const(c: &crate::ssa::const_prop::ConstLattice) -> Option<HeapSlot> {
    use crate::ssa::const_prop::ConstLattice;
    use crate::ssa::heap::{MAX_TRACKED_INDICES, hash_const_key};
    match c {
        ConstLattice::Int(n) if *n >= 0 && (*n as u64) < MAX_TRACKED_INDICES as u64 => {
            Some(HeapSlot::Index(*n as u64))
        }
        ConstLattice::Str(s) => Some(HeapSlot::Key(hash_const_key(s))),
        _ => None,
    }
}

/// Look up the SSA op that defines value `v`, searching `v`'s defining block.
pub(in crate::taint) fn op_for_value(ssa: &SsaBody, v: SsaValue) -> Option<&SsaOp> {
    let vd = ssa.value_defs.get(v.0 as usize)?;
    let blk = ssa.blocks.iter().find(|b| b.id == vd.block)?;
    blk.phis
        .iter()
        .chain(blk.body.iter())
        .find(|i| i.value == v)
        .map(|i| &i.op)
}

/// Resolve a container index/key SSA value to a `HeapSlot` by tracing its
/// definition to an underlying constant.  Handles the case where a literal
/// key (`map.get("k")`) surfaces as a *copy* of a `Const` (e.g.
/// `v = Assign([const])` from a cast/temporary) that the optimised
/// `const_values` map records as `Varying` rather than the literal.  Bounded
/// depth; follows single-use `Assign` copies only (no phi merge, to stay
/// precise — a key joined across paths is genuinely dynamic).
fn slot_from_ssa_value(v: SsaValue, ssa: &SsaBody, depth: u32) -> Option<HeapSlot> {
    if depth > 8 {
        return None;
    }
    match op_for_value(ssa, v)? {
        SsaOp::Const(Some(text)) => {
            slot_from_const(&crate::ssa::const_prop::ConstLattice::parse(text))
        }
        SsaOp::Assign(uses) if uses.len() == 1 => slot_from_ssa_value(uses[0], ssa, depth + 1),
        _ => None,
    }
}

/// Rust: the element slot `ssa::rust_collections` proved for the container
/// call defining `call`, if any.
pub(in crate::taint::ssa_transfer) fn rust_proven_slot(
    transfer: &SsaTaintTransfer,
    call: SsaValue,
) -> Option<HeapSlot> {
    if transfer.lang != Lang::Rust {
        return None;
    }
    transfer.points_to?.rust_slot(call)
}

fn resolve_container_index(index_val: SsaValue, transfer: &SsaTaintTransfer) -> HeapSlot {
    transfer
        .const_values
        .and_then(|cv| cv.get(&index_val))
        .and_then(slot_from_const)
        .unwrap_or(HeapSlot::Elements)
}

/// Use Java's explicitly captured literals for indexed methods. The SSA
/// argument group contains every identifier in the expression: for
/// `map.put(prefix + "-suffix", value)` a constant on `prefix` does
/// not identify the key. Escapes, text blocks and noncanonical numeric
/// spellings also need the coarse slot because the literal metadata is
/// shared with string keys and records their source spelling.
pub(in crate::taint::ssa_transfer) fn java_literal_slot(literal: &str) -> HeapSlot {
    if literal.contains(['\\', '\n', '\r']) || matches!(literal, "true" | "false" | "null") {
        return HeapSlot::Elements;
    }
    if let [digit @ b'0'..=b'9', rest @ ..] = literal.as_bytes() {
        let index = usize::from(digit - b'0');
        if rest.is_empty() && index < crate::ssa::heap::MAX_TRACKED_INDICES {
            return HeapSlot::Index(index as u64);
        }
        return HeapSlot::Elements;
    }
    HeapSlot::Key(crate::ssa::heap::hash_const_key(literal))
}

/// Resolve the `HeapSlot` for a container operation given its `index_arg`.
///
/// When `index_arg` is `Some(idx_pos)`, applies `arg_offset` and resolves
/// the index/key.  Two channels, checked in order:
///   1. the SSA value at that argument position (a *variable* index/key that
///      const-props to an int/string);
///   2. the parallel `arg_string_literals` slot (a *literal* index/key, e.g.
///      `map.get("keyB")`, which carries no SSA value because it is not a
///      variable — the dominant OWASP shape).
///
/// Java uses the literal channel exclusively, since its grouped SSA uses can
/// describe an expression's operand. Otherwise returns `HeapSlot::Elements`.
fn resolve_op_slot(
    call: SsaValue,
    index_arg: Option<usize>,
    arg_offset: usize,
    args: &[SmallVec<[SsaValue; 2]>],
    arg_string_literals: &[Option<String>],
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
) -> HeapSlot {
    // Rust: a vector's `remove` shifts positions and an unseen write can move
    // a value between keys, so only the slots `ssa::rust_collections` proved
    // for the collection are precise.
    if transfer.lang == Lang::Rust {
        return rust_proven_slot(transfer, call).unwrap_or(HeapSlot::Elements);
    }
    if let Some(idx_pos) = index_arg {
        let effective = idx_pos + arg_offset;
        if transfer.lang == Lang::Java {
            return arg_string_literals
                .get(effective)
                .and_then(Option::as_deref)
                .map_or(HeapSlot::Elements, java_literal_slot);
        }

        // 1. Variable index/key channel: an SSA value that const-props to an
        //    int/string.  Only claim resolution when it yields a *precise*
        //    slot — a literal key/index often surfaces here as an SSA value
        //    that const-prop could not pin down (so `resolve_container_index`
        //    returns `Elements`); in that case fall through to the next
        //    channel rather than collapsing to the coarse merge.
        if let Some(&v) = args.get(effective).and_then(|g| g.first()) {
            let slot = resolve_container_index(v, transfer);
            if slot != HeapSlot::Elements {
                return slot;
            }
            // 1b. SSA-trace channel: the value is a literal that surfaced as a
            //     copy of a `Const` (e.g. `(String) map.get("k")` lowers the
            //     key to `v = Assign([const])`, which optimised `const_values`
            //     records as `Varying`).  Follow the def to the underlying
            //     constant so the keyed slot is recovered.
            if let Some(slot) = slot_from_ssa_value(v, ssa, 0) {
                return slot;
            }
        }
        // 2. Literal index/key channel: the constant (string/int) literal
        //    captured at CFG build, parsed through the same `slot_from_const`
        //    mapping the variable path uses.  This is the dominant OWASP
        //    shape (`map.get("keyB")`), where the key is a bare literal.
        if let Some(Some(lit)) = arg_string_literals.get(effective) {
            let parsed = crate::ssa::const_prop::ConstLattice::parse(lit);
            if let Some(slot) = slot_from_const(&parsed) {
                return slot;
            }
        }
    }
    HeapSlot::Elements
}

/// True when `v` is the synthetic Param scoped lowering made for a free
/// Java name that is a class (`Paths`, `java.nio.file.Files`): a free name
/// whose last segment is UpperCamelCase.  Free fields are lowerCamelCase and
/// constants UPPER_SNAKE_CASE, so neither matches.
fn is_java_class_receiver(ssa: &SsaBody, v: SsaValue) -> bool {
    if !ssa.synthetic_externals.contains(&v) {
        return false;
    }
    let Some(name) = ssa
        .value_defs
        .get(v.0 as usize)
        .and_then(|d| d.var_name.as_deref())
    else {
        return false;
    };
    let leaf = name.rsplit('.').next().unwrap_or(name);
    leaf.starts_with(|c: char| c.is_ascii_uppercase())
        && leaf.chars().any(|c| c.is_ascii_lowercase())
}

/// True when `v` is a path module the file imports under a free name: Node
/// `path` (`path.posix`, `path.win32`, `path/posix`, `path/win32`) or Python
/// `os.path`, `posixpath`, `ntpath`.  `path.join(dir, name)` builds a string
/// from its arguments; read as a load from the module object it would drop
/// their taint.  The name must reach a free variable of the body, so a
/// parameter or local that happens to be called `path` or `os` keeps the
/// container reading.
fn is_path_module_receiver(ssa: &SsaBody, v: SsaValue, lang: Lang) -> bool {
    let Some(name) = ssa
        .value_defs
        .get(v.0 as usize)
        .and_then(|d| d.var_name.as_deref())
    else {
        return false;
    };
    // `os.path` lowers to a field projection off the free name `os`.
    let mut root = v;
    while let Some(SsaOp::FieldProj { receiver, .. }) =
        defining_inst(ssa, root).map(|inst| &inst.op)
    {
        root = *receiver;
    }
    if !ssa.synthetic_externals.contains(&root) {
        return false;
    }
    let (head, rest) = name.split_once('.').unwrap_or((name, ""));
    let Some(module) = crate::ssa::type_facts::file_import_path(head) else {
        return false;
    };
    match lang {
        Lang::JavaScript | Lang::TypeScript => {
            let module = module.strip_prefix("node:").unwrap_or(&module);
            matches!(
                (module, rest),
                ("path", "" | "posix" | "win32") | ("path/posix" | "path/win32", "")
            )
        }
        Lang::Python => {
            let qualified = if rest.is_empty() {
                module
            } else {
                format!("{module}.{rest}")
            };
            matches!(qualified.as_str(), "os.path" | "posixpath" | "ntpath")
        }
        _ => false,
    }
}

/// Java `sb.append(x)` / `sb.insert(i, x)` on a receiver known to be a
/// `StringBuilder` / `StringBuffer`: the argument is written into the
/// builder.  The receiver type comes from the SSA type facts, the path
/// environment, or the declared type of the receiver, so an unrelated user
/// class with an `append` method keeps the default call propagation.
///
/// A chained statement `sb.append(a).append(b);` is one call node on the
/// root builder; the inner calls' arguments sit in a trailing implicit
/// argument group.  Every argument group is therefore written into the
/// builder, not only the first.
pub(in crate::taint::ssa_transfer) fn java_builder_store_op(
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    transfer: &SsaTaintTransfer,
    callee: &str,
    state: &SsaTaintState,
) -> Option<crate::ssa::pointsto::ContainerOp> {
    use crate::ssa::pointsto::ContainerOp;
    use crate::ssa::type_facts::TypeKind;
    if transfer.lang != Lang::Java {
        return None;
    }
    crate::ssa::pointsto::classify_java_builder_op(crate::labels::bare_method_name(callee))?;
    let rv = (*receiver)?;
    let kind = transfer
        .type_facts
        .and_then(|tf| tf.get_type(rv))
        .cloned()
        .or_else(|| {
            state
                .path_env
                .as_ref()
                .and_then(|env| env.get(rv).types.as_singleton())
        })
        .filter(|k| !matches!(k, TypeKind::Unknown))
        .or_else(|| info.call.receiver_decl_type.clone());
    if !matches!(kind, Some(TypeKind::StringBuilder)) {
        return None;
    }
    Some(ContainerOp::Store {
        value_args: (0..args.len()).collect(),
        index_arg: None,
    })
}

/// Taint a value brings into a builder append, after the calls wrapping its
/// occurrences in the node (`sb.append(escapeHtml4(x))` keeps nothing of
/// `x`).  A value with no recorded occurrence keeps its full taint, and a
/// value an earlier check validated (an allowlist guard) brings none.
fn builder_operand_caps(
    nested: Option<&operands::NestedOperands>,
    v: SsaValue,
    caps: Cap,
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    state: &SsaTaintState,
) -> Cap {
    let validated = ssa
        .value_defs
        .get(v.0 as usize)
        .and_then(|d| d.var_name.as_deref())
        .and_then(|n| transfer.interner.get(n))
        .is_some_and(|sym| state.validated_must.contains(sym));
    if validated {
        return Cap::empty();
    }
    nested
        .and_then(|ops| ops.builder_value_caps(v, caps, ssa, state))
        .unwrap_or(caps)
}

/// Handle container operations: propagate taint between receiver and arguments.
///
/// **Store** operations (push, append, set, add, insert, etc.):
///   Merge value-argument taint into receiver SSA value.
///
/// **Load** operations (pop, get, join, shift, values, etc.):
///   Propagate receiver taint to the instruction's result value.
///
/// Returns `true` if the operation was handled and the caller should skip
/// default propagation.
pub(in crate::taint::ssa_transfer) fn try_container_propagation(
    inst: &SsaInst,
    info: &NodeInfo,
    args: &[SmallVec<[SsaValue; 2]>],
    receiver: &Option<SsaValue>,
    state: &mut SsaTaintState,
    transfer: &SsaTaintTransfer,
    callee: &str,
    ssa: &SsaBody,
    #[cfg(not(feature = "dynamic"))] inline_source: Option<(Cap, &SmallVec<[TaintOrigin; 2]>)>,
) -> bool {
    let lang = transfer.lang;
    if info.bson_unmarshal
        && let (Some(bytes), Some(dest)) = (args.first(), args.get(1))
    {
        for v in bytes {
            if let Some(mut t) = state.get(*v).cloned()
                && t.caps.contains(Cap::NOSQL_QUERY)
            {
                t.caps = Cap::NOSQL_QUERY;
                taint_writeback_dest(state, transfer, dest, &t);
                for &target in dest {
                    state.heap.store(
                        HeapObjectId(target),
                        HeapSlot::BsonStructure,
                        t.caps,
                        &t.origins,
                    );
                }
            }
        }
    }
    use crate::ssa::pointsto::{ContainerOp, classify_container_op};

    // Rust `vec![a, b]` proven local: the elements are stored into the new
    // vector, which reads its elements from the heap from here on.
    if lang == Lang::Rust
        && crate::ssa::rust_collections::is_vec_literal(info)
        && let Some(pts) = lookup_pts(transfer, inst.value)
    {
        let mut caps = Cap::empty();
        let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
        for &v in args.iter().flatten() {
            if let Some(taint) = state.get(v) {
                caps |= taint.caps;
                for orig in &taint.origins {
                    push_origin_bounded(&mut origins, *orig);
                }
            }
        }
        state
            .heap
            .store_set(&pts, HeapSlot::Elements, caps, &origins);
        return true;
    }

    // Rust `m.get("k").unwrap()`: the callee ends in `unwrap`; the container
    // call underneath is recorded on the node.  Only a collection created in
    // this body is read this way, so other receivers keep the plain call
    // propagation.
    let rust_method =
        if lang == Lang::Rust && receiver.is_some_and(|r| lookup_pts(transfer, r).is_some()) {
            crate::ssa::rust_collections::receiver_method(info)
        } else {
            None
        };
    let by_callee = classify_container_op(callee, lang);
    // The read was a plain call before (`m.get(k).unwrap()`), which carried
    // the receiver's and the arguments' taint.
    let rust_method_op = rust_method.and_then(|m| classify_container_op(m, lang));
    let was_plain_call = by_callee.is_none() && rust_method_op.is_some();
    let mut is_builder_store = false;
    let op = match rust_method_op.or(by_callee) {
        Some(op) => op,
        None => match java_builder_store_op(info, args, receiver, transfer, callee, state) {
            Some(op) => {
                is_builder_store = true;
                op
            }
            None => return false,
        },
    };

    // A static call on a Java class (`Paths.get(p)`) is not a container
    // operation.  Scoped lowering gives the free class name a synthetic
    // Param, so it would read as a load from a container named `Paths` and
    // drop the argument taint.  Plain lowering leaves that receiver unset;
    // treat the class receiver the same way.
    let receiver = &receiver.filter(|&r| !(lang == Lang::Java && is_java_class_receiver(ssa, r)));

    // Resolve the container SSA value.
    // Languages with `Kind::CallMethod` (Java, Ruby, PHP, Rust, etc.) set
    // `receiver` explicitly. For languages like JS/TS where method calls are
    // `Kind::CallFn`, the receiver is embedded in the args. We find it by
    // looking for an SSA value whose var_name matches the receiver portion
    // of the dotted callee (e.g. "items" from "items.push").
    let resolve_container = |recv: &Option<SsaValue>| -> Option<SsaValue> {
        if let Some(v) = *recv {
            return Some(v);
        }
        // Go append: no receiver, arg 0 is the slice
        if lang == Lang::Go {
            return args.first().and_then(|a| a.first().copied());
        }
        // For dotted callees like "items.push", find the SSA value for "items"
        let dot_pos = callee.rfind('.')?;
        let receiver_name = &callee[..dot_pos];
        // Search all arg groups for an SSA value with matching var_name
        for arg_group in args {
            for &v in arg_group {
                if let Some(def) = ssa.value_defs.get(v.0 as usize) {
                    if def.var_name.as_deref() == Some(receiver_name) {
                        return Some(v);
                    }
                }
            }
        }
        None
    };

    // `path.join` / `os.path.join` concatenate their arguments; the module
    // is not a container, so the default call propagation applies.
    if matches!(lang, Lang::JavaScript | Lang::TypeScript | Lang::Python)
        && resolve_container(receiver).is_some_and(|r| is_path_module_receiver(ssa, r, lang))
    {
        return false;
    }

    match op {
        ContainerOp::Store {
            value_args,
            index_arg,
        } => {
            let container_val = match resolve_container(receiver) {
                Some(v) => v,
                None => return false,
            };

            // For Go `append`, args[0] is the slice itself and value args
            // follow at index 1.  For method-style container ops the receiver
            // is a separate channel on `SsaOp::Call.receiver`, so `args`
            // contains positional arguments only.
            let arg_offset = if lang == Lang::Go && receiver.is_none() {
                1usize
            } else {
                0
            };

            // Resolve index argument to HeapSlot (Index(n) or Elements).
            let slot = resolve_op_slot(
                inst.value,
                index_arg,
                arg_offset,
                args,
                &info.call.arg_string_literals,
                ssa,
                transfer,
            );

            // Collect taint from value argument(s).  A builder append is one
            // node for the whole chain, so each value is narrowed by the
            // calls that wrap it there.
            let builder_nested = is_builder_store
                .then(|| operands::NestedOperands::for_call_chain(info, transfer))
                .flatten();
            let mut val_caps = Cap::empty();
            let mut val_origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
            for &arg_idx in &value_args {
                let effective_idx = arg_idx + arg_offset;
                if let Some(arg_vals) = args.get(effective_idx) {
                    for &v in arg_vals {
                        if let Some(taint) = state.get(v) {
                            let caps = if is_builder_store {
                                builder_operand_caps(
                                    builder_nested.as_ref(),
                                    v,
                                    taint.caps,
                                    ssa,
                                    transfer,
                                    state,
                                )
                            } else {
                                taint.caps
                            };
                            if caps.is_empty() {
                                continue;
                            }
                            val_caps |= caps;
                            for orig in &taint.origins {
                                push_origin_bounded(&mut val_origins, *orig);
                            }
                        }
                    }
                }
            }
            if let Some(roles) = info.bson_structure.as_deref() {
                val_caps.remove(Cap::NOSQL_QUERY);
                let mut structure = SmallVec::<[TaintOrigin; 2]>::new();
                for &v in args.iter().flatten() {
                    if ssa
                        .def_of(v)
                        .var_name
                        .as_deref()
                        .is_some_and(|n| roles.binary_search_by(|s| s.as_str().cmp(n)).is_ok())
                        && let Some(t) = state.get(v)
                        && t.caps.contains(Cap::NOSQL_QUERY)
                    {
                        for &origin in &t.origins {
                            push_origin_bounded(&mut structure, origin);
                        }
                    }
                }
                if !structure.is_empty() {
                    state.heap.store(
                        HeapObjectId(container_val),
                        HeapSlot::BsonStructure,
                        Cap::NOSQL_QUERY,
                        &structure,
                    );
                    if let Some(pts) = lookup_pts(transfer, container_val) {
                        state.heap.store_set(
                            &pts,
                            HeapSlot::BsonStructure,
                            Cap::NOSQL_QUERY,
                            &structure,
                        );
                    }
                    merge_taint_into(state, container_val, Cap::NOSQL_QUERY, &structure);
                }
            }
            // A store such as items.push(req.query.item) can carry its
            // argument's Source label on the outer call. Loads carry the
            // source on their result and never write it back to the receiver.
            #[cfg(not(feature = "dynamic"))]
            if let Some((caps, origins)) = inline_source {
                if let Some(pts) = lookup_pts(transfer, container_val) {
                    // A proven Rust element slot comes from a literal key or
                    // position, so the source is in the stored value.
                    let inline_slot = if lang == Lang::Rust {
                        slot
                    } else {
                        HeapSlot::Elements
                    };
                    state.heap.store_set(&pts, inline_slot, caps, origins);
                }
                merge_taint_into(state, container_val, caps, origins);
            }

            if val_caps.is_empty() {
                return true; // Container op handled, but no taint to propagate
            }

            // When points-to info available, store through heap objects
            if let Some(pts) = lookup_pts(transfer, container_val) {
                state.heap.store_set(&pts, slot, val_caps, &val_origins);
                // For Go append, result also points to same heap objects
                if lang == Lang::Go && receiver.is_none() {
                    if let Some(ht) = state.heap.load_set(&pts, HeapSlot::Elements) {
                        state.set(
                            inst.value,
                            VarTaint {
                                caps: ht.caps,
                                origins: ht.origins,
                                uses_summary: false,
                            },
                        );
                    }
                }
                return true;
            }
            // Fallback: direct SSA value taint (no pts info for this container)
            merge_taint_into(state, container_val, val_caps, &val_origins);

            // For Go append, the result is the new slice, propagate merged taint
            if lang == Lang::Go && receiver.is_none() {
                if let Some(merged) = state.get(container_val) {
                    state.set(inst.value, merged.clone());
                }
            }

            true
        }
        ContainerOp::Load { index_arg } => {
            // In `String(input).split(...).join(...)` the flattened op's
            // receiver points at the root callee, not the split result.
            // Read the nested receiver expression instead of that SSA value.
            if matches!(lang, Lang::JavaScript | Lang::TypeScript)
                && crate::labels::bare_method_name(callee) == "join"
                && let Some(taint) = operands::NestedOperands::new(info, transfer)
                    .and_then(|ops| ops.split_receiver_taint(callee, inst, ssa, state))
            {
                if !taint.caps.is_empty() {
                    state.set(inst.value, taint);
                }
                return true;
            }
            let container_val = match resolve_container(receiver) {
                Some(v) => v,
                None => {
                    // Java safe-lookup field fallback: when the receiver is a
                    // free identifier (no SSA value to look up) and the
                    // callee text is `<NAME>.get`, check whether `<NAME>`
                    // is a class field whose initializer is a recognised
                    // safe map (`final ... = Map.of(literal, literal,
                    // ...)`).  In that case the lookup result is bounded
                    // to the literal value set, so a tainted key cannot
                    // taint the result; leave `inst.value` untainted and
                    // claim the call as handled.
                    if lang == Lang::Java && try_java_safe_field_lookup_load(callee) {
                        return true;
                    }
                    return false;
                }
            };

            // Resolve index argument to HeapSlot.
            // For Go container ops, args[0] is the container itself (value args
            // start at 1).  For method-style calls the receiver is a separate
            // channel, so `args` holds positional arguments from index 0.
            let arg_offset = if lang == Lang::Go && receiver.is_none() {
                1usize
            } else {
                0
            };
            let slot = resolve_op_slot(
                inst.value,
                index_arg,
                arg_offset,
                args,
                &info.call.arg_string_literals,
                ssa,
                transfer,
            );

            // When points-to info available, load from heap objects
            if let Some(pts) = lookup_pts(transfer, container_val) {
                if let Some(ht) = state.heap.load_set(&pts, slot) {
                    state.set(
                        inst.value,
                        VarTaint {
                            caps: ht.caps,
                            origins: ht.origins,
                            uses_summary: false,
                        },
                    );
                }
                // Rust: a collection not proven by `ssa::rust_collections`
                // can be written where the heap does not record it (a helper
                // taking `&mut`, an out-parameter source), and that taint
                // sits on the collection's own value.  Read it too, as the
                // copy or plain call this read used to be did.
                if lang == Lang::Rust
                    && !transfer
                        .points_to
                        .is_some_and(|result| result.rust_proven(&pts))
                {
                    let mut extra: Vec<SsaValue> = vec![container_val];
                    if was_plain_call {
                        extra.extend(args.iter().flatten().copied());
                    }
                    for v in extra {
                        if let Some(taint) = state.get(v).cloned() {
                            merge_taint_into(state, inst.value, taint.caps, &taint.origins);
                        }
                    }
                }
                return true;
            }
            // Fallback: direct SSA value taint
            if let Some(taint) = state.get(container_val) {
                state.set(inst.value, taint.clone());
            }
            true
        }
        ContainerOp::Writeback { dest_arg } => {
            // Receiver carries the source taint (e.g.
            // `json.NewDecoder(r.Body).Decode(&dest)`, the decoder's
            // receiver chain is tainted by `r.Body`).  Propagate that taint
            // into the call's destination argument so downstream sinks see
            // the flow through the decoded struct.
            //
            // Go method calls lower to `Kind::CallFn` with the receiver
            // implicit in the dotted callee text (`d.Decode`), there's no
            // explicit `receiver` channel and no slice-as-arg-0 convention
            // (unlike Go's `append`), so the existing `resolve_container`
            // helper either returns the wrong value or `None` here.  Look
            // up the receiver SSA value by var-name from the callee prefix.
            // Detect a chained-call receiver shape (`a.b(c).d(e)`) where
            // the receiver of the writeback method is itself a call
            // expression, so its return value never gets a separate SSA
            // value and there is no `var_name` to look up.
            //
            // For `json.NewDecoder(r.Body).Decode(emoji)` the callee text
            // is `"json.NewDecoder(r.Body).Decode"`: parens appear inside
            // the dotted prefix.  In that case we fall back to unioning
            // the taint of every implicit-arg group (the synth-source
            // bindings produced by `walk_chain_inner_call_args`) and
            // treating that as the receiver taint.
            let chain_shape = {
                let dot_pos = callee.rfind('.');
                match dot_pos {
                    Some(p) => callee[..p].contains('('),
                    None => false,
                }
            };
            let recv_val = if let Some(v) = *receiver {
                Some(v)
            } else if !chain_shape && let Some(dot_pos) = callee.rfind('.') {
                let recv_name = &callee[..dot_pos];
                let mut found = None;
                'outer: for arg_group in args {
                    for &v in arg_group {
                        if let Some(def) = ssa.value_defs.get(v.0 as usize) {
                            if def.var_name.as_deref() == Some(recv_name) {
                                found = Some(v);
                                break 'outer;
                            }
                        }
                    }
                }
                if found.is_none() {
                    // Receiver isn't in args (Go CallFn).  Search the SSA
                    // body for a value whose var_name matches the receiver.
                    for (idx, def) in ssa.value_defs.iter().enumerate() {
                        if def.var_name.as_deref() == Some(recv_name) {
                            found = Some(SsaValue(idx as u32));
                            break;
                        }
                    }
                }
                found
            } else {
                None
            };
            let recv_taint = if let Some(v) = recv_val {
                if let Some(t) = state.get(v) {
                    t.clone()
                } else if chain_shape {
                    // Receiver SSA value found but carries no direct
                    // taint, fall through to chain-shape arg union.
                    let mut caps = Cap::empty();
                    let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
                    for (idx, arg_group) in args.iter().enumerate() {
                        if idx == dest_arg {
                            continue;
                        }
                        for &v in arg_group {
                            if let Some(t) = state.get(v) {
                                caps |= t.caps;
                                for orig in &t.origins {
                                    push_origin_bounded(&mut origins, *orig);
                                }
                            }
                        }
                    }
                    if caps.is_empty() {
                        return true;
                    }
                    VarTaint {
                        caps,
                        origins,
                        uses_summary: false,
                    }
                } else {
                    return true; // claimed but receiver carries no taint
                }
            } else if chain_shape {
                // Sum taint across every arg group except the destination
                // arg.  In the chained shape, synth-source bindings
                // emitted by `walk_chain_inner_call_args` land in the
                // implicit-arg slot (`info.taint.uses` → `args[N]`); the
                // dest_arg itself is the writeback's destination, never
                // a source.
                let mut caps = Cap::empty();
                let mut origins: SmallVec<[TaintOrigin; 2]> = SmallVec::new();
                for (idx, arg_group) in args.iter().enumerate() {
                    if idx == dest_arg {
                        continue;
                    }
                    for &v in arg_group {
                        if let Some(t) = state.get(v) {
                            caps |= t.caps;
                            for orig in &t.origins {
                                push_origin_bounded(&mut origins, *orig);
                            }
                        }
                    }
                }
                if caps.is_empty() {
                    return true;
                }
                VarTaint {
                    caps,
                    origins,
                    uses_summary: false,
                }
            } else {
                if std::env::var("NYX_DEBUG_WRITEBACK").is_ok() {
                    eprintln!("  writeback: no receiver SSA value for callee {callee:?}");
                }
                return false;
            };
            // For method-call form, the receiver is implicit in the callee
            // string and `args` holds positional args starting at 0.
            if let Some(arg_vals) = args.get(dest_arg) {
                taint_writeback_dest(state, transfer, arg_vals, &recv_taint);
            }
            true
        }
    }
}

/// Taint the destination pointer of a decode-into call
/// (`dec.Decode(&dest)`, `c.ShouldBindJSON(&dest)`) at three layers:
/// (1) the SSA-value level so downstream uses of the pointer itself see
/// taint; (2) the heap-Elements slot via the simpler-tier `lookup_pts`
/// channel; and (3) the field-cell channel via `pointer_facts.pt(v)` with
/// [`FieldId::ANY_FIELD`] as a tainted-at-all-fields wildcard so subsequent
/// `dest.Field` projections (which read through the higher-tier
/// `pointer_facts.pt(receiver)` channel, see the `SsaOp::FieldProj` arm)
/// inherit the taint.  Without (3), CVE shapes like
/// `json.NewDecoder(r.Body).Decode(&dest)` followed by
/// `os.Remove(filepath.Join(_, dest.Name))` left the dest field channel empty
/// even though the heap was tainted; the wildcard bridges the two channels
/// and is read back by the `FieldProj` arm's fallback.
pub(in crate::taint::ssa_transfer) fn taint_writeback_dest(
    state: &mut SsaTaintState,
    transfer: &SsaTaintTransfer,
    dest_vals: &[SsaValue],
    taint: &VarTaint,
) {
    for &v in dest_vals {
        merge_taint_into(state, v, taint.caps, &taint.origins);
        if let Some(pts) = lookup_pts(transfer, v) {
            state.heap.store_set(
                &pts,
                crate::ssa::heap::HeapSlot::Elements,
                taint.caps,
                &taint.origins,
            );
        }
        if let Some(pf) = transfer.pointer_facts {
            let pt_arg = pf.pt(v);
            if !pt_arg.is_empty() && !pt_arg.is_top() {
                for loc in pt_arg.iter() {
                    let key = crate::taint::ssa_transfer::state::FieldTaintKey {
                        loc,
                        field: crate::ssa::ir::FieldId::ANY_FIELD,
                    };
                    state.add_field(key, taint.clone(), false, false);
                }
            }
        }
    }
}

#[cfg(feature = "dynamic")]
/// Find the container receiver SSA value for a container operation.
/// Reuses the same logic as `try_container_propagation`'s resolve_container.
pub(in crate::taint::ssa_transfer) fn find_container_receiver(
    callee: &str,
    receiver: &Option<SsaValue>,
    args: &[SmallVec<[SsaValue; 2]>],
    ssa: &SsaBody,
    lang: Lang,
) -> Option<SsaValue> {
    if let Some(v) = *receiver {
        return Some(v);
    }
    if lang == Lang::Go {
        return args.first().and_then(|a| a.first().copied());
    }
    let dot_pos = callee.rfind('.')?;
    let receiver_name = &callee[..dot_pos];
    for arg_group in args {
        for &v in arg_group {
            if let Some(def) = ssa.value_defs.get(v.0 as usize) {
                if def.var_name.as_deref() == Some(receiver_name) {
                    return Some(v);
                }
            }
        }
    }
    None
}

/// Look up points-to set for an SSA value, checking both the static
/// pre-pass result and the dynamic inter-procedural set.
pub(in crate::taint::ssa_transfer) fn lookup_pts(
    transfer: &SsaTaintTransfer,
    v: SsaValue,
) -> Option<PointsToSet> {
    if let Some(pts_result) = transfer.points_to {
        if let Some(pts) = pts_result.get(v) {
            return Some(pts.clone());
        }
    }
    if let Some(dyn_ref) = transfer.dynamic_pts {
        if let Some(pts) = dyn_ref.borrow().get(&v) {
            return Some(pts.clone());
        }
    }
    None
}

/// Merge taint caps and origins into an existing SSA value's taint (monotone).
pub(in crate::taint::ssa_transfer) fn merge_taint_into(
    state: &mut SsaTaintState,
    target: SsaValue,
    caps: Cap,
    origins: &SmallVec<[TaintOrigin; 2]>,
) {
    match state.get(target) {
        Some(existing) => {
            let mut merged = existing.clone();
            merged.caps |= caps;
            for orig in origins {
                push_origin_bounded(&mut merged.origins, *orig);
            }
            state.set(target, merged);
        }
        None => {
            state.set(
                target,
                VarTaint {
                    caps,
                    origins: origins.clone(),
                    uses_summary: false,
                },
            );
        }
    }
}

/// Return `true` when every value in `values` was proved by the static-map
/// analysis to be drawn from a finite set of metacharacter-free literals.
/// Returns `false` when `static_map` is `None`, when any value is missing,
/// or when any value's bounded set contains a shell metacharacter, the
/// predicate is conservative, so a missing entry never suppresses.
/// Java-only suppression for the free-identifier `<FIELD>.get(key)` shape.
///
/// When a class field is initialized with `Map.of(literal, literal, ...)`
/// and the consumer references it via the bare field name (no `this.` /
/// no SSA-resolved receiver) the receiver lookup in `try_container_
/// propagation` fails, leaving the engine to fall back to default
/// arg-to-result propagation.  This walks the callee text - required to
/// be a single-segment `<FIELD>.get` - and consults the per-file
/// safe-lookup map populated by the build_cfg pre-pass.  Returns `true`
/// when the lookup is safe to suppress.
fn try_java_safe_field_lookup_load(callee: &str) -> bool {
    let Some(dot_pos) = callee.rfind('.') else {
        return false;
    };
    let receiver_name = &callee[..dot_pos];
    let method = &callee[dot_pos + 1..];
    if method != "get" {
        return false;
    }
    if receiver_name.is_empty() || receiver_name.contains('.') || receiver_name.contains('(') {
        return false;
    }
    crate::cfg::safe_fields::safe_lookup_field_values(receiver_name).is_some()
}
