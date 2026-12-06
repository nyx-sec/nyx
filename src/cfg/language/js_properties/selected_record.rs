//! A fixed field written through an unchecked property selected from an ordinary object.
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::node_str;
use crate::cfg::js_returned_records::const_binding;
use tree_sitter::Node;

fn previous(n: Node) -> Option<Node> {
    let mut n = n.prev_named_sibling()?;
    while n.is_extra() {
        n = n.prev_named_sibling()?;
    }
    Some(n)
}

fn ungroup(mut n: Node) -> Option<Node> {
    while n.fkind() == "parenthesized_expression" {
        n = n.named_child(0)?;
    }
    Some(n)
}

fn indexed<'a>(n: Node<'a>, code: &'a [u8]) -> Option<(&'a str, &'a str)> {
    let key = n.child_by_field_name("index")?;
    let obj = n.child_by_field_name("object")?;
    if n.fkind() != "subscript_expression"
        || key.fkind() != "identifier"
        || obj.fkind() != "identifier"
    {
        return None;
    }
    Some((node_str(obj, code)?, node_str(key, code)?))
}

fn selection<'a>(expr: Node<'a>, code: &'a [u8]) -> Option<(&'a str, &'a str)> {
    let expr = ungroup(expr)?;
    if let Some(read) = indexed(expr, code) {
        return Some(read);
    }
    if expr.fkind() != "binary_expression"
        || !matches!(
            node_str(expr.child_by_field_name("operator")?, code),
            Some("||" | "??")
        )
    {
        return None;
    }
    let lookup = indexed(ungroup(expr.child_by_field_name("left")?)?, code)?;
    let fallback = ungroup(expr.child_by_field_name("right")?)?;
    let value = fallback.child_by_field_name("right")?;
    if fallback.fkind() != "assignment_expression"
        || value.fkind() != "object"
        || value.named_child_count() != 0
    {
        return None;
    }
    (indexed(fallback.child_by_field_name("left")?, code)? == lookup).then_some(lookup)
}

fn ordinary_record(obj: Node, code: &[u8]) -> bool {
    obj.fkind() == "object"
        && obj
            .named_children(&mut obj.walk())
            .filter(|n| !n.is_extra())
            .all(|p| {
                p.fkind() == "pair"
                    && p.child_by_field_name("key").is_some_and(|k| {
                        k.fkind() == "property_identifier"
                            && node_str(k, code)
                                .is_some_and(|s| s != "__proto__" && !s.contains('\\'))
                    })
                    && p.child_by_field_name("value")
                        .is_some_and(|v| v.fkind() == "object" && v.named_child_count() == 0)
            })
}

/// The key is read directly from an unmodified URLSearchParams instance. A
/// lookup in a fixed table can also depend on input, but restrict its result
/// to the table's own set of property names.
fn query_read(call: Node, code: &[u8]) -> Option<()> {
    let method = call.child_by_field_name("function")?;
    let object = method.child_by_field_name("object")?;
    if method.fkind() != "member_expression"
        || node_str(method.child_by_field_name("property")?, code)? != "get"
        || object.fkind() != "identifier"
    {
        return None;
    }
    let name = node_str(object, code)?;
    let init = crate::cfg::literals::js_local_initializer(call, name, code)?;
    let ctor = init.child_by_field_name("constructor")?;
    let decl = init.parent()?;
    let statement = decl.parent()?;
    if init.fkind() != "new_expression"
        || node_str(ctor, code)? != "URLSearchParams"
        || !crate::cfg::js_host_guard::intrinsic_uses(
            ctor,
            "URLSearchParams",
            "new_expression",
            "constructor",
            code,
        )
        || const_binding(statement)?.1 != init
    {
        return None;
    }
    let block = statement.parent()?;
    let read_block = std::iter::successors(Some(call), |n| n.parent())
        .find(|n| n.fkind() == "statement_block")?;
    if block != read_block {
        return None;
    }
    let binding = decl.child_by_field_name("name")?;
    for use_site in crate::cfg::js_host_guard::descendants(block) {
        if !matches!(
            use_site.fkind(),
            "identifier" | "shorthand_property_identifier"
        ) || node_str(use_site, code) != Some(name)
            || use_site == binding
        {
            continue;
        }
        let field = use_site.parent()?;
        let invoke = field.parent()?;
        if field.fkind() != "member_expression"
            || field.child_by_field_name("object") != Some(use_site)
            || !matches!(
                field
                    .child_by_field_name("property")
                    .and_then(|p| node_str(p, code)),
                Some("has" | "get")
            )
            || invoke.fkind() != "call_expression"
            || invoke.child_by_field_name("function") != Some(field)
        {
            return None;
        }
    }
    Some(())
}

fn direct_key(n: Node, code: &[u8]) -> bool {
    let Some(n) = ungroup(n) else {
        return false;
    };
    match n.fkind() {
        "call_expression" => query_read(n, code).is_some(),
        "binary_expression" => {
            matches!(
                n.child_by_field_name("operator")
                    .and_then(|v| node_str(v, code)),
                Some("||" | "??")
            ) && n
                .child_by_field_name("right")
                .is_some_and(|r| r.fkind() == "string")
                && n.child_by_field_name("left")
                    .is_some_and(|l| direct_key(l, code))
        }
        _ => false,
    }
}

pub(in crate::cfg) fn selection_key<'a>(assign: Node<'a>, code: &'a [u8]) -> Option<&'a str> {
    if assign.fkind() != "assignment_expression" {
        return None;
    }
    let lhs = assign.child_by_field_name("left")?;
    let obj = lhs.child_by_field_name("object")?;
    if lhs.fkind() != "member_expression"
        || obj.fkind() != "identifier"
        || lhs.child_by_field_name("property")?.fkind() != "property_identifier"
    {
        return None;
    }
    let statement = assign.parent()?;
    let block = statement.parent()?;
    if statement.fkind() != "expression_statement"
        || block.fkind() != "statement_block"
        || !matches!(
            block.parent()?.fkind(),
            "function_declaration" | "function_expression" | "arrow_function" | "method_definition"
        )
    {
        return None;
    }
    let read = previous(statement)?;
    let (alias, expr) = const_binding(read)?;
    if node_str(alias, code)? != node_str(obj, code)? {
        return None;
    }
    let (record, key) = selection(expr, code)?;
    let definition = previous(read)?;
    let (binding, value) = const_binding(definition)?;
    if node_str(binding, code)? != record || !ordinary_record(value, code) {
        return None;
    }
    // In this straight-line prefix a guard cannot refine the chosen key, and
    // no intervening use can replace or validate the fresh receiver.
    let mut found = false;
    let mut earlier = previous(definition);
    while let Some(stmt) = earlier {
        let (name, init) = const_binding(stmt)?;
        if node_str(name, code)? == key {
            if found || !direct_key(init, code) {
                return None;
            }
            found = true;
        } else if crate::cfg::js_host_guard::descendants(init)
            .any(|n| n.fkind() == "identifier" && node_str(n, code) == Some(key))
        {
            return None;
        }
        earlier = previous(stmt);
    }
    found.then_some(key)
}
