//! Keep fixed positions of a local Go function's multiple return values separate.
use super::*;

fn literal_positions(function: Node) -> Option<Vec<bool>> {
    let result = function.child_by_field_name("result")?;
    if result.fkind() != "parameter_list" {
        return None;
    }
    let mut fixed = Vec::new();
    for parameter in result
        .named_children(&mut result.walk())
        .filter(|p| !p.is_extra())
    {
        if parameter.fkind() != "parameter_declaration"
            || parameter.child_by_field_name("name").is_some()
        {
            // A named result can be changed after return by a deferred call.
            return None;
        }
        fixed.push(true);
    }
    if fixed.len() < 2 {
        return None;
    }
    let mut pending = vec![function.child_by_field_name("body")?];
    let mut has_return = false;
    while let Some(n) = pending.pop() {
        match n.fkind() {
            "func_literal" => {}
            "return_statement" => {
                let exprs = only_named_value(n)?;
                if exprs.fkind() != "expression_list" {
                    return None;
                }
                let mut cursor = exprs.walk();
                let mut values = exprs.named_children(&mut cursor).filter(|n| !n.is_extra());
                for slot in &mut fixed {
                    let mut v = values.next()?;
                    while v.fkind() == "parenthesized_expression" {
                        v = only_named_value(v)?;
                    }
                    *slot &= matches!(
                        v.fkind(),
                        "interpreted_string_literal"
                            | "raw_string_literal"
                            | "rune_literal"
                            | "int_literal"
                            | "float_literal"
                            | "imaginary_literal"
                    );
                }
                if values.next().is_some() || !fixed.contains(&true) {
                    return None;
                }
                has_return = true;
            }
            _ => pending.extend(n.named_children(&mut n.walk())),
        }
    }
    has_return.then_some(fixed)
}

fn assignment_targets<'c>(
    stmt: Node,
    code: &'c [u8],
    funcs: &HashMap<&str, Option<Vec<bool>>>,
) -> Option<Vec<&'c str>> {
    if !matches!(
        stmt.fkind(),
        "short_var_declaration" | "assignment_statement"
    ) {
        return None;
    }
    let call = only_named_value(stmt.child_by_field_name("right")?)?;
    let function = call.child_by_field_name("function")?;
    let name = node_str(function, code)?;
    let fixed = funcs.get(name)?.as_ref()?;
    if returned_function(call, code)? != name {
        return None;
    }
    let lhs = stmt.child_by_field_name("left")?;
    let mut seen = HashSet::new();
    let mut targets = Vec::new();
    let mut cursor = lhs.walk();
    let mut names = lhs.named_children(&mut cursor).filter(|n| !n.is_extra());
    for &fixed in fixed {
        let node = names.next()?;
        if node.fkind() != "identifier" {
            return None;
        }
        let text = node_str(node, code)?;
        if text == "_" {
            continue;
        }
        if !seen.insert(text) {
            return None;
        }
        if fixed {
            targets.push(text);
        }
    }
    names.next().is_none().then_some(targets)
}

pub(in crate::cfg) fn mark(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let mut functions = HashMap::new();
    for f in root
        .named_children(&mut root.walk())
        .filter(|n| n.fkind() == "function_declaration")
    {
        let Some(name) = f
            .child_by_field_name("name")
            .and_then(|n| node_str(n, code))
        else {
            continue;
        };
        functions
            .entry(name)
            .and_modify(|prior| *prior = None)
            .or_insert_with(|| literal_positions(f));
    }
    if !functions.values().any(Option::is_some) {
        return;
    }
    for body in bodies {
        let mut stores = Vec::new();
        for n in body.graph.node_indices() {
            let info = &body.graph[n];
            if info.taint.defines.is_none() {
                continue;
            }
            let (a, b) = info.ast.span;
            let Some(stmt) = root.descendant_for_byte_range(a, b) else {
                continue;
            };
            if stmt.byte_range() != (a..b) {
                continue;
            }
            let Some(targets) = assignment_targets(stmt, code, &functions) else {
                continue;
            };
            for name in targets {
                // Leave the call and its effects in place. Only the selected
                // binding acquires a literal value after the assignment.
                let mut store = NodeInfo {
                    ast: info.ast.clone(),
                    ..Default::default()
                };
                store.taint.defines = Some(name.to_owned());
                stores.push((n, store));
            }
        }
        for (n, store) in stores {
            body.insert_after(n, store);
        }
    }
}
