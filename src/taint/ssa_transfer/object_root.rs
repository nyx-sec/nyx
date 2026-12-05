use crate::ssa::ir::{SsaBody, SsaOp, SsaValue};

/// Upper bound on the plain-copy steps [`object_root`] follows.
const MAX_ROOT_STEPS: usize = 8;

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
