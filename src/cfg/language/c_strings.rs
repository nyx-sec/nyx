use crate::cfg::*;

/// Follow only control statements and preprocessor alternatives. A macro
/// statement or a returned expression of unknown provenance ends the proof.
pub(in crate::cfg) fn returns_literal_text(function: Node) -> bool {
    if function.fkind() != "function_definition" {
        return false;
    }
    let Some(body) = function.child_by_field_name("body") else {
        return false;
    };
    let mut work = vec![body];
    let mut returned = false;
    while let Some(n) = work.pop() {
        match n.fkind() {
            "return_statement" => {
                let mut cursor = n.walk();
                let mut values = n.named_children(&mut cursor).filter(|c| !c.is_extra());
                let Some(value) = values.next() else {
                    return false;
                };
                if values.next().is_some()
                    || !(value.fkind() == "string_literal"
                        || value.fkind() == "concatenated_string" && {
                            let mut c = value.walk();
                            value
                                .named_children(&mut c)
                                .filter(|n| !n.is_extra())
                                .all(|n| n.fkind() == "string_literal")
                        })
                {
                    return false;
                }
                returned = true;
            }
            "break_statement" => {}
            "compound_statement" | "if_statement" | "else_clause" | "switch_statement"
            | "case_statement" | "preproc_if" | "preproc_ifdef" | "preproc_else"
            | "preproc_elif" => {
                let mut c = n.walk();
                if c.goto_first_child() {
                    loop {
                        let child = c.node();
                        if child.is_named()
                            && !child.is_extra()
                            && !matches!(c.field_name(), Some("condition" | "name" | "value"))
                        {
                            work.push(child);
                        }
                        if !c.goto_next_sibling() {
                            break;
                        }
                    }
                }
            }
            _ => return false,
        }
    }
    returned
}

/// A guarded append can be equivalent to its bounded sibling. On the arm
/// where src[n] is NUL, strcat(dst, src) copies the same bytes as
/// strncat(dst, src, n). Both are buffer construction here. The caller can
/// still consume the resulting bytes at an output sink.
pub(in crate::cfg) fn is_bounded_append(call: Node, code: &[u8]) -> bool {
    fn first_statement(mut n: Node<'_>) -> Option<Node<'_>> {
        loop {
            match n.fkind() {
                "else_clause" | "compound_statement" => {
                    let mut c = n.walk();
                    n = n.named_children(&mut c).find(|n| !n.is_extra())?;
                }
                "expression_statement" => return n.named_child(0),
                _ => return None,
            }
        }
    }
    fn args<'t>(call: Node<'t>, name: &str, code: &[u8]) -> Option<Vec<Node<'t>>> {
        let callee = call.child_by_field_name("function")?;
        if call.fkind() != "call_expression"
            || callee.fkind() != "identifier"
            || callee.utf8_text(code).ok()? != name
        {
            return None;
        }
        let a = call.child_by_field_name("arguments")?;
        let mut c = a.walk();
        Some(a.named_children(&mut c).filter(|n| !n.is_extra()).collect())
    }
    let Some(stmt) = call
        .parent()
        .filter(|n| n.fkind() == "expression_statement")
    else {
        return false;
    };
    let mut arm = stmt;
    while let Some(parent) = arm
        .parent()
        .filter(|n| matches!(n.fkind(), "compound_statement" | "else_clause"))
    {
        arm = parent;
    }
    let Some(branch) = arm.parent().filter(|n| n.fkind() == "if_statement") else {
        return false;
    };
    if first_statement(arm) != Some(call) {
        return false;
    }
    let Some(cond) = branch
        .child_by_field_name("condition")
        .and_then(|n| n.named_child(0))
    else {
        return false;
    };
    let in_true = branch.child_by_field_name("consequence") == Some(arm);
    let index = match cond.fkind() {
        "subscript_expression" if !in_true => Some(cond),
        "binary_expression" => {
            let left = cond.child_by_field_name("left");
            let right = cond.child_by_field_name("right");
            let op = cond.child_by_field_name("operator").map(|n| n.fkind());
            let is_zero = |n: Option<Node>| {
                n.and_then(|n| n.utf8_text(code).ok())
                    .is_some_and(|s| matches!(s, "0" | "'\\0'"))
            };
            match (in_true, op) {
                (true, Some("==")) | (false, Some("!=")) if is_zero(right) => left,
                (true, Some("==")) | (false, Some("!=")) if is_zero(left) => right,
                _ => None,
            }
        }
        _ => None,
    };
    let Some(index) = index.filter(|n| n.fkind() == "subscript_expression") else {
        return false;
    };
    let Some(source) = index
        .child_by_field_name("argument")
        .filter(|n| n.fkind() == "identifier")
    else {
        return false;
    };
    let Some(limit) = index
        .child_by_field_name("index")
        .filter(|n| matches!(n.fkind(), "identifier" | "number_literal"))
    else {
        return false;
    };
    let Some(other) = branch
        .child_by_field_name(if in_true {
            "alternative"
        } else {
            "consequence"
        })
        .and_then(first_statement)
    else {
        return false;
    };
    let Some(copy) = args(call, "strcat", code) else {
        return false;
    };
    let Some(bounded) = args(other, "strncat", code) else {
        return false;
    };
    matches!((&copy[..], &bounded[..]), ([dst, src], [dst2, src2, n])
        if dst.fkind() == "identifier"
        && code[dst.byte_range()] == code[dst2.byte_range()]
        && code[src.byte_range()] == code[source.byte_range()]
        && code[src.byte_range()] == code[src2.byte_range()]
        && code[limit.byte_range()] == code[n.byte_range()])
}
