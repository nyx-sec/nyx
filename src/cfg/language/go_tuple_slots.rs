//! Keep fixed positions of a local Go function's multiple return values separate.
use super::*;

fn scalar_literal(node: Node) -> bool {
    matches!(
        node.fkind(),
        "interpreted_string_literal"
            | "raw_string_literal"
            | "rune_literal"
            | "int_literal"
            | "float_literal"
            | "imaginary_literal"
    )
}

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
                    *slot &= scalar_literal(v);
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

/// Only refine a local with one declaration, a known last write, and value reads.
/// SSA identifies Go locals by spelling. Another binding, an address, a method
/// receiver or a captured variable can refer to storage outside that SSA value.
#[derive(Default)]
struct Local {
    declared: bool,
    uncertain: bool,
    last_write: usize,
}

fn caller_locals<'c>(
    function: Node,
    statements: Node,
    code: &'c [u8],
) -> Option<HashMap<&'c str, Local>> {
    let mut locals: HashMap<_, Local> = HashMap::new();
    let mut pending = vec![(function, false)];
    while let Some((node, captured)) = pending.pop() {
        if node.fkind() == "goto_statement" {
            // A jump can skip an assignment whose CFG edge looks sequential.
            return None;
        }
        let captured = captured || node.fkind() == "func_literal";
        if node.fkind() != "identifier" {
            pending.extend(node.named_children(&mut node.walk()).map(|n| (n, captured)));
            continue;
        }
        let parent = node.parent()?;
        let owner = parent.parent()?;
        let name = node_str(node, code)?;
        if !captured {
            match parent.fkind() {
                "argument_list" | "binary_expression" => continue,
                "call_expression" if parent.child_by_field_name("function") == Some(node) => {
                    continue;
                }
                "expression_list"
                    // Multiple RHS values still share a reaching definition.
                    // Refining one can move the source of a copied sibling.
                    if parent.named_child_count() == 1
                        && (owner.fkind() == "return_statement"
                            || owner.child_by_field_name("right") == Some(parent)
                            || owner.child_by_field_name("value") == Some(parent)) =>
                {
                    continue;
                }
                _ => {}
            }
            let write = if parent.fkind() == "expression_list"
                && owner.child_by_field_name("left") == Some(parent)
                && owner.parent() == Some(statements)
                && matches!(
                    owner.fkind(),
                    "assignment_statement" | "short_var_declaration"
                ) {
                Some((owner.start_byte(), owner.fkind() == "short_var_declaration"))
            } else if parent.fkind() == "var_spec"
                && owner.fkind() == "var_declaration"
                && owner.parent() == Some(statements)
            {
                Some((owner.start_byte(), true))
            } else {
                None
            };
            if let Some((pos, declaration)) = write {
                let local = locals.entry(name).or_default();
                local.uncertain |= declaration && local.declared;
                local.declared |= declaration;
                local.last_write = local.last_write.max(pos);
                continue;
            }
        }
        locals.entry(name).or_default().uncertain = true;
    }
    Some(locals)
}

fn assignment_targets<'c>(
    stmt: Node,
    code: &'c [u8],
    funcs: &HashMap<&str, Option<Vec<bool>>>,
) -> Option<(&'c str, Vec<&'c str>)> {
    if !matches!(
        stmt.fkind(),
        "short_var_declaration" | "assignment_statement"
    ) {
        return None;
    }
    let call = only_named_value(stmt.child_by_field_name("right")?)?;
    let function = call.child_by_field_name("function")?;
    if call.fkind() != "call_expression" || function.fkind() != "identifier" {
        return None;
    }
    let name = node_str(function, code)?;
    let fixed = funcs.get(name)?.as_ref()?;
    // An effect in a nested argument call can be represented only by the
    // enclosing assignment. Preserve that flow until it has its own CFG node.
    let args = call.child_by_field_name("arguments")?;
    if args
        .named_children(&mut args.walk())
        .any(|arg| !arg.is_extra() && arg.fkind() != "identifier" && !scalar_literal(arg))
    {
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
    (names.next().is_none() && !targets.is_empty()).then_some((name, targets))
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
        let (start, end) = body.meta.span;
        let Some(function) = root.descendant_for_byte_range(start, end).filter(|f| {
            matches!(f.fkind(), "function_declaration" | "method_declaration")
                && f.byte_range() == (start..end)
        }) else {
            continue;
        };
        let Some(statements) = function.child_by_field_name("body").and_then(|block| {
            block
                .named_children(&mut block.walk())
                .find(|n| n.fkind() == "statement_list")
        }) else {
            continue;
        };
        let mut candidates: HashMap<_, _> = statements
            .named_children(&mut statements.walk())
            .filter_map(|stmt| {
                let targets = assignment_targets(stmt, code, &functions)?;
                Some(((stmt.start_byte(), stmt.end_byte()), targets))
            })
            .collect();
        if candidates.is_empty() {
            continue;
        }
        let Some(locals) = caller_locals(function, statements, code) else {
            continue;
        };
        let mut stores = Vec::new();
        for n in body.graph.node_indices() {
            let info = &body.graph[n];
            if info.taint.defines.is_none() {
                continue;
            }
            let Some((callee, targets)) = candidates.remove(&info.ast.span) else {
                continue;
            };
            if locals.contains_key(callee) {
                // A function-valued binding can shadow the package function.
                continue;
            }
            for name in targets {
                if !locals
                    .get(name)
                    .is_some_and(|v| v.declared && !v.uncertain && v.last_write == info.ast.span.0)
                {
                    continue;
                }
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
