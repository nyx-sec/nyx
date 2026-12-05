//! Offsets of indexed stores from the beginning of a local array.
use super::*;

/// Largest element offset on any incoming path. Each input must lead back to
/// a local array with the same element unit. An unknown pointer may already
/// point inside a larger allocation.
pub(super) fn upper_offset<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    at: NodeIndex,
    base: Node<'t>,
) -> Option<i64> {
    let unit = facts.syn.element_unit(base)?;
    let mut budget = MAX_DEF_WALK;
    expression(facts, at, base, &unit, &mut budget, 0)
}

fn expression<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    at: NodeIndex,
    expr: Node<'t>,
    unit: &Unit,
    budget: &mut usize,
    depth: usize,
) -> Option<i64> {
    *budget = budget.checked_sub(1)?;
    if depth > 24 {
        return None;
    }
    let expr = strip_parens(expr);
    if expr.kind() == "binary_expression" {
        let right = strip_parens(expr.child_by_field_name("right")?);
        if right.kind() != "number_literal" {
            return None;
        }
        let step = parse_c_int(facts.syn.text(right))?;
        let base = expression(
            facts,
            at,
            expr.child_by_field_name("left")?,
            unit,
            budget,
            depth + 1,
        )?;
        return match facts.syn.text(expr.child_by_field_name("operator")?) {
            "+" => base.checked_add(step),
            "-" => base.checked_sub(step),
            _ => None,
        };
    }
    if expr.kind() != "identifier" || facts.syn.element_unit(expr).as_ref() != Some(unit) {
        return None;
    }
    let name = facts.syn.text(expr);
    let decl = facts.syn.lookup(name, expr)?;
    if matches!(facts.syn.shape(decl), LocalShape::Array { .. }) {
        return Some(0);
    }
    if !facts.follows_ssa(name, decl, expr) || facts.node_rebinds(at, name) {
        return None;
    }
    let value = facts
        .value_read_at(at, name)
        .or_else(|| facts.value_reaching(at, name))?;
    if !facts.defs_match_decl(value, name, decl) {
        return None;
    }
    let mut inputs = vec![value];
    let mut seen = HashSet::new();
    let mut upper: Option<i64> = None;
    while let Some(input) = inputs.pop() {
        if !seen.insert(input) {
            continue;
        }
        *budget = budget.checked_sub(1)?;
        let inst = facts.defs.get(input)?;
        if let SsaOp::Phi(arms) = &inst.op {
            inputs.extend(arms.iter().map(|(_, value)| *value));
            continue;
        }
        let (definition, _) = facts.def_decl(inst, name)?;
        let rhs = match definition.kind() {
            "init_declarator" => definition.child_by_field_name("value")?,
            "assignment_expression"
                if definition.child_by_field_name("operator")?.kind() == "=" =>
            {
                let left = strip_parens(definition.child_by_field_name("left")?);
                if left.kind() != "identifier" {
                    // An indexed store can lower as a definition of its base.
                    let ExtentTransfer::Copy(previous) = facts.copy_of_var(inst, name, decl) else {
                        return None;
                    };
                    inputs.push(previous);
                    continue;
                }
                definition.child_by_field_name("right")?
            }
            _ => return None,
        };
        let next = expression(facts, inst.cfg_node, rhs, unit, budget, depth + 1)?;
        upper = Some(upper.map_or(next, |old| old.max(next)));
    }
    upper
}
