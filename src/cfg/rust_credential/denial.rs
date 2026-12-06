use super::*;

/// Return the fixed decision only when an ordinary comparison is visibly
/// present. A literal branch used to select a build configuration is separate.
fn outcome<'a>(cond: Node<'a>, code: &[u8]) -> Option<(bool, Node<'a>)> {
    let cond = ungroup(cond)?;
    if cond.kind() != "binary_expression" {
        return None;
    }
    let op = node_str(cond.child_by_field_name("operator")?, code)?;
    let left = ungroup(cond.child_by_field_name("left")?)?;
    let right = ungroup(cond.child_by_field_name("right")?)?;
    for (value, test) in [(left, right), (right, left)] {
        let result = match (op, value.kind(), node_str(value, code)?) {
            ("||", "boolean_literal", "true") => true,
            ("&&", "boolean_literal", "false") => false,
            _ => continue,
        };
        if test.kind() == "binary_expression"
            && matches!(
                node_str(test.child_by_field_name("operator")?, code),
                Some("==" | "!=")
            )
            && ["left", "right"].iter().all(|field| {
                test.child_by_field_name(field)
                    .and_then(ungroup)
                    .is_some_and(|n| matches!(n.kind(), "identifier" | "field_expression"))
            })
        {
            return Some((result, value));
        }
    }
    None
}

fn ungroup(mut node: Node) -> Option<Node> {
    while node.kind() == "parenthesized_expression" {
        node = one(node)?;
    }
    Some(node)
}

/// Restrict responses to direct constructors with inert arguments. An inner
/// return or a macro in the argument could prevent that response from being made.
fn direct_response(tail: Node, function: Node, code: &[u8]) -> Option<StringAccessor> {
    let (arg, ctor) = super::super::rust_returned_text::returned_value(tail, function, code)?;
    let mut value = arg;
    while value.kind() == "field_expression" {
        value = value.child_by_field_name("value")?;
    }
    matches!(
        value.kind(),
        "identifier" | "string_literal" | "raw_string_literal"
    )
    .then_some(())?;
    ctor
}

fn branch_of(n: Node) -> Option<Node> {
    if n.kind() == "expression_statement" {
        if n.children(&mut n.walk()).any(|c| c.kind() == ";") {
            return None;
        }
        one(n)
    } else {
        Some(n)
    }
}

pub(super) fn candidate(
    function: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<Comparison> {
    if has_uncertain_attribute(function, code) {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let mut stmts: Vec<_> = body
        .named_children(&mut body.walk())
        .filter(|n| !n.is_extra())
        .collect();
    let end = stmts.pop()?;
    let end_expr = branch_of(end)?;
    let (branch, yes, no) = if end_expr.kind() == "if_expression" {
        (
            end_expr,
            one(end_expr.child_by_field_name("consequence")?)?,
            one(one(end_expr.child_by_field_name("alternative")?)?)?,
        )
    } else {
        let guard = branch_of(stmts.pop()?)?;
        if guard.kind() != "if_expression" || guard.child_by_field_name("alternative").is_some() {
            return None;
        }
        let then = one(guard.child_by_field_name("consequence")?)?;
        let expr = if then.kind() == "expression_statement" {
            one(then)?
        } else {
            then
        };
        if expr.kind() != "return_expression" {
            return None;
        }
        (guard, then, end)
    };
    let cond = branch.child_by_field_name("condition")?;
    let (selected, literal) = outcome(cond, code)?;
    if !stmts
        .iter()
        .all(|n| n.kind() == "let_declaration" && straight_line(*n, code, helpers))
    {
        return None;
    }
    let (accepted, denied) = if selected { (yes, no) } else { (no, yes) };
    let denied = direct_response(denied, function, code)?;
    let accepted = direct_response(accepted, function, code)?;
    if !super::super::rust_request::is_handler_response_type(function, &denied.receiver_type)
        || accepted.receiver_type != denied.receiver_type
    {
        return None;
    }
    Some(Comparison {
        source: literal.start_byte(),
        comparison: cond.start_byte(),
        uses_format: false,
        decision: Decision::UnreachableDenial,
        denied,
        accepted,
    })
}
