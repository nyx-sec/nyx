use crate::ssa::ir::{SsaBody, SsaOp, SsaValue};
use crate::taint::ssa_transfer::SsaTaintTransfer;

/// True when `value` is a dotted free name (`item.name`) whose root is a real
/// formal typed as a request-body model (a Pydantic class or a `dict`), the
/// shape SSA lowering gives an attribute read on that formal.
pub(in crate::taint::ssa_transfer) fn is_body_model_field(
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    value: SsaValue,
) -> bool {
    let var_name = |v: SsaValue| {
        ssa.value_defs
            .get(v.0 as usize)
            .and_then(|vd| vd.var_name.as_deref())
    };
    let Some((root, _)) = var_name(value).and_then(|n| n.split_once('.')) else {
        return false;
    };
    let eb = &ssa.blocks[ssa.entry.0 as usize];
    eb.phis.iter().chain(eb.body.iter()).any(|i| {
        matches!(i.op, SsaOp::Param { .. })
            && !ssa.synthetic_externals.contains(&i.value)
            && var_name(i.value) == Some(root)
            && transfer
                .type_facts
                .and_then(|tf| tf.get_type(i.value))
                .is_some_and(|t| {
                    matches!(
                        t,
                        crate::ssa::type_facts::TypeKind::Dto(_)
                            | crate::ssa::type_facts::TypeKind::Object
                    )
                })
    })
}

/// True when `name` is a real formal of the body (not a synthetic external)
/// whose `param_route_capture` flag marks it as filled from the request.
pub(in crate::taint::ssa_transfer) fn request_bound_formal(
    ssa: &SsaBody,
    transfer: &SsaTaintTransfer,
    name: &str,
) -> bool {
    let Some(flags) = transfer.param_route_capture else {
        return false;
    };
    let eb = &ssa.blocks[ssa.entry.0 as usize];
    eb.phis.iter().chain(eb.body.iter()).any(|i| match i.op {
        SsaOp::Param { index } => {
            flags.get(index).copied().unwrap_or(false)
                && !ssa.synthetic_externals.contains(&i.value)
                && ssa
                    .value_defs
                    .get(i.value.0 as usize)
                    .and_then(|vd| vd.var_name.as_deref())
                    == Some(name)
        }
        _ => false,
    })
}
