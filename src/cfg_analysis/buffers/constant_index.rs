//! Direct element writes beyond the end of a fixed-size local array.
use super::*;

pub(super) struct IndexedWrite<'t> {
    statement: Node<'t>,
    pub(super) array: Node<'t>,
    index: Node<'t>,
}

pub(super) fn indexed_assignment(statement: Node<'_>) -> Option<IndexedWrite<'_>> {
    let assignment = statement.named_child(0)?;
    if assignment.kind() != "assignment_expression" {
        return None;
    }
    let dest = strip_parens(assignment.child_by_field_name("left")?);
    if dest.kind() != "subscript_expression" {
        return None;
    }
    let array = strip_parens(dest.child_by_field_name("argument")?);
    let index = strip_parens(subscript_index(dest)?);
    (array.kind() == "identifier" && matches!(index.kind(), "number_literal" | "identifier"))
        .then_some(IndexedWrite {
            statement,
            array,
            index,
        })
}

fn truth<'t>(facts: &BodyFacts<'_, 't, '_>, node: Node<'t>, budget: &mut usize) -> Option<bool> {
    *budget = budget.checked_sub(1)?;
    let node = if node.kind() == "condition_clause" {
        if node.child_by_field_name("initializer").is_some() {
            return None;
        }
        node.child_by_field_name("value")?
    } else {
        node
    };
    let node = strip_parens(node);
    if node.kind() != "binary_expression" {
        return offsets::constant(facts, node, budget).map(|x| x != 0);
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    let op = node.child_by_field_name("operator")?.kind();
    match op {
        "&&" => Some(truth(facts, left, budget)? && truth(facts, right, budget)?),
        "||" => Some(truth(facts, left, budget)? || truth(facts, right, budget)?),
        _ => {
            // Both comparison operands must be representable regardless of
            // integral promotion. The shared folder proves nonnegative values.
            let a = offsets::constant(facts, left, budget)?;
            let b = offsets::constant(facts, right, budget)?;
            Some(match op {
                "<" => a < b,
                "<=" => a <= b,
                ">" => a > b,
                ">=" => a >= b,
                "==" => a == b,
                "!=" => a != b,
                _ => return None,
            })
        }
    }
}

fn reachable_write<'t>(facts: &BodyFacts<'_, 't, '_>, mut stmt: Node<'t>) -> bool {
    while let Some(parent) = stmt.parent() {
        if parent == facts.syn.body {
            return true;
        }
        match parent.kind() {
            "compound_statement" | "else_clause" => {}
            "if_statement" => {
                let Some(value) = parent
                    .child_by_field_name("condition")
                    .and_then(|c| truth(facts, c, &mut 32))
                else {
                    return false;
                };
                if parent.child_by_field_name(if value { "consequence" } else { "alternative" })
                    != Some(stmt)
                {
                    return false;
                }
            }
            _ => return false,
        }
        stmt = parent;
    }
    false
}

/// Return the proven value of the original C/C++ if condition.
fn branch_value(facts: &BodyFacts<'_, '_, '_>, cond: NodeIndex) -> Option<bool> {
    let (start, end) = facts.cfg.node_weight(cond)?.ast.span;
    let expr = facts.root.descendant_for_byte_range(start, end)?;
    if start >= end || (expr.start_byte(), expr.end_byte()) != (start, end) {
        return None;
    }
    let test = if expr.kind() == "if_statement" {
        expr.child_by_field_name("condition")?
    } else {
        let parent = expr.parent()?;
        if parent.kind() != "if_statement" || parent.child_by_field_name("condition") != Some(expr)
        {
            return None;
        }
        expr
    };
    truth(facts, test, &mut 32)
}

/// Branch folding can disconnect a whole chain of blocks from the entry.
pub(super) fn reachable_blocks(facts: &BodyFacts<'_, '_, '_>) -> Vec<bool> {
    let mut reachable = vec![false; facts.ssa.blocks.len()];
    let mut pending = vec![facts.ssa.entry];
    while let Some(block) = pending.pop() {
        let index = block.0 as usize;
        if !reachable[index] {
            reachable[index] = true;
            let current = &facts.ssa.blocks[index];
            if let Terminator::Branch {
                cond,
                true_blk,
                false_blk,
                ..
            } = current.terminator
                && let Some(taken) = branch_value(facts, cond)
            {
                pending.push(if taken { true_blk } else { false_blk });
            } else {
                pending.extend(current.succs.iter().copied());
            }
        }
    }
    reachable
}

pub(super) fn check<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    store: IndexedWrite<'t>,
    capacity: i64,
    reachable: &[bool],
) -> Option<CfgFinding> {
    let IndexedWrite {
        statement,
        index,
        array,
    } = store;
    let value = offsets::constant(facts, index, &mut 32)?;
    if value < capacity
        || !reachable_write(facts, statement)
        || facts
            .lengths
            .macro_can_precede(facts.root, facts.syn.body, statement)
    {
        return None;
    }
    let at = facts.node_covering(statement.named_child(0)?)?;
    let def = facts.ssa.cfg_node_map.get(&at)?;
    let block = facts.ssa.value_defs.get(def.0 as usize)?.block;
    if !reachable.get(block.0 as usize).copied()? {
        return None;
    }
    Some(finding(
        (statement.start_byte(), statement.end_byte()),
        at,
        Confidence::High,
        format!(
            "Index {value} is outside the {capacity}-element array `{}`",
            facts.syn.text(array)
        ),
    ))
}
