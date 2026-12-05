//! Direct element writes beyond the end of a fixed-size local array.
use super::*;

pub(super) struct IndexedWrite<'t> {
    statement: Node<'t>,
    pub(super) array: Node<'t>,
    index: Node<'t>,
}

impl IndexedWrite<'_> {
    pub(super) fn literal_index(&self, syn: &FnSyntax) -> Option<i64> {
        parse_c_int(syn.text(self.index))
    }
}

pub(super) fn indexed_assignment(statement: Node<'_>) -> Option<IndexedWrite<'_>> {
    let expr = strip_parens(statement.named_child(0)?);
    let dest = strip_parens(match expr.kind() {
        "assignment_expression" => expr.child_by_field_name("left")?,
        "update_expression" => expr.child_by_field_name("argument")?,
        _ => return None,
    });
    if dest.kind() != "subscript_expression" {
        return None;
    }
    let array = strip_parens(dest.child_by_field_name("argument")?);
    let index = strip_parens(subscript_index(dest)?);
    (array.kind() == "identifier").then_some(IndexedWrite {
        statement,
        array,
        index,
    })
}

fn truth<'t>(facts: &BodyFacts<'_, 't, '_>, node: Node<'t>, budget: &mut usize) -> Option<bool> {
    *budget = budget.checked_sub(1)?;
    let node = if node.kind() == "condition_clause" {
        let value = node.child_by_field_name("value")?;
        if let Some(init) = node.child_by_field_name("initializer") {
            let decl = init.named_child(0)?;
            if value.kind() == "identifier" {
                // The condition reads its new binding immediately after initialization.
                let dd = facts.syn.decl_declarator(decl, facts.syn.text(value))?;
                if decl
                    .children_by_field_name("declarator", &mut decl.walk())
                    .count()
                    != 1
                {
                    return None;
                }
                let binding = LocalDecl {
                    decl,
                    declarator: dd,
                };
                if facts.syn.is_static_or_extern(decl) {
                    return None;
                }
                let val = offsets::constant(facts, dd.child_by_field_name("value")?, budget)?;
                return offsets::converted(facts, offsets::integer_type(&facts.syn, binding)?, val)
                    .map(|v| v != 0);
            }
            if !matches!(value.kind(), "true" | "false" | "number_literal") {
                return None;
            }
        }
        value
    } else {
        node
    };
    let node = strip_parens(node);
    match node.kind() {
        "true" => return Some(true),
        "false" => return Some(false),
        "number_literal" => {
            return parse_c_int(facts.syn.text(node).trim_start_matches('-')).map(|v| v != 0);
        }
        "unary_expression" if node.child_by_field_name("operator")?.kind() == "!" => {
            return truth(facts, node.child_by_field_name("argument")?, budget).map(|v| !v);
        }
        "binary_expression" => {}
        _ => return offsets::constant(facts, node, budget).map(|x| x != 0),
    }
    let left = node.child_by_field_name("left")?;
    let right = node.child_by_field_name("right")?;
    let op = node.child_by_field_name("operator")?.kind();
    match op {
        "&&" | "||" => {
            let a = truth(facts, left, budget);
            let b = truth(facts, right, budget);
            let decisive = op == "||";
            // Either C++ operand can select an overloaded logical operator.
            if facts.hidden.lang == Lang::Cpp
                && ((a.is_none()
                    && !facts
                        .syn
                        .builtin_operand(left, facts.root, &facts.lengths, 0))
                    || (b.is_none()
                        && !facts
                            .syn
                            .builtin_operand(right, facts.root, &facts.lengths, 0)))
            {
                return None;
            }
            if a == Some(decisive) || b == Some(decisive) {
                Some(decisive)
            } else {
                Some(if op == "&&" { a? && b? } else { a? || b? })
            }
        }
        "<" | "<=" | ">" | ">=" | "==" | "!=" => {
            let a = offsets::constant(facts, left, budget)?;
            let b = offsets::constant(facts, right, budget)?;
            Some(match op {
                "<" => a < b,
                "<=" => a <= b,
                ">" => a > b,
                ">=" => a >= b,
                "==" => a == b,
                _ => a != b,
            })
        }
        _ => offsets::constant(facts, node, budget).map(|x| x != 0),
    }
}

/// Collect eligible statements and their possible normal, break and continue
/// exits in source order. This also handles short-circuit conditions whose
/// operands are split across several CFG blocks.
pub(super) fn reachable_writes(facts: &BodyFacts<'_, '_, '_>) -> HashSet<usize> {
    const NEXT: u8 = 1;
    const BREAK: u8 = 2;
    const CONTINUE: u8 = 4;

    fn visit<'t>(
        facts: &BodyFacts<'_, 't, '_>,
        node: Node<'t>,
        eligible: bool,
        depth: usize,
        out: &mut HashSet<usize>,
    ) -> u8 {
        if depth > 80 {
            return NEXT | BREAK | CONTINUE;
        }
        let mut child = |n, eligible| visit(facts, n, eligible, depth + 1, out);
        match node.kind() {
            "compound_statement" | "else_clause" => {
                let mut flow = NEXT;
                for stmt in node.named_children(&mut node.walk()) {
                    if flow & NEXT == 0 {
                        break;
                    }
                    flow = (flow & !NEXT) | child(stmt, eligible);
                }
                flow
            }
            "if_statement" => {
                let test = node
                    .child_by_field_name("condition")
                    .and_then(|n| truth(facts, n, &mut 32));
                let mut flow = 0;
                for (taken, field) in [(true, "consequence"), (false, "alternative")] {
                    if test.is_some_and(|v| v != taken) {
                        continue;
                    }
                    flow |= node
                        .child_by_field_name(field)
                        .map_or(NEXT, |arm| child(arm, eligible && test.is_some()));
                }
                flow
            }
            "while_statement" | "for_statement" | "do_statement" => {
                let test = node
                    .child_by_field_name("condition")
                    .map_or(Some(true), |n| truth(facts, n, &mut 32));
                let body = node
                    .child_by_field_name("body")
                    .map_or(NEXT | BREAK, |n| child(n, false));
                let may_test_false = test != Some(true)
                    && (node.kind() != "do_statement" || body & (NEXT | CONTINUE) != 0);
                if may_test_false || body & BREAK != 0 {
                    NEXT
                } else {
                    0
                }
            }
            "return_statement" | "throw_statement" => 0,
            "break_statement" => BREAK,
            "continue_statement" => CONTINUE,
            "expression_statement" => {
                if eligible {
                    out.insert(node.id());
                }
                NEXT
            }
            // An unmodelled control statement can contain a break or continue.
            kind if kind.ends_with("_statement") || kind.starts_with("preproc_") => {
                NEXT | BREAK | CONTINUE
            }
            _ => NEXT,
        }
    }

    let mut out = HashSet::new();
    visit(facts, facts.syn.body, true, 0, &mut out);
    out
}

pub(super) fn check<'t>(
    facts: &BodyFacts<'_, 't, '_>,
    store: IndexedWrite<'t>,
    capacity: i64,
    reachable: &HashSet<usize>,
) -> Option<CfgFinding> {
    let IndexedWrite {
        statement,
        index,
        array,
    } = store;
    if !reachable.contains(&statement.id()) {
        return None;
    }
    let value = offsets::constant(facts, index, &mut 32)?;
    if value < capacity
        || facts
            .lengths
            .macro_can_precede(facts.root, facts.syn.body, statement)
    {
        return None;
    }
    let at = facts.node_covering(strip_parens(statement.named_child(0)?))?;
    // Lowering drops blocks disconnected by a terminating call.
    facts.ssa.cfg_node_map.get(&at)?;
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
