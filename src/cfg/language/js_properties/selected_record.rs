//! A fixed field written through an unchecked property selected from an ordinary object.
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::node_str;
use crate::cfg::js_host_guard::{
    descendants, is_name as named, member, sole_argument as one_argument,
    stable_builtins_with_globals,
};
use crate::cfg::js_http_route_proof::h3::value_binding_region;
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

fn member_object<'t>(n: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    let (object, key) = member(n, code)?;
    (key == name).then_some(object)
}

fn prior_const<'t>(reference: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let name = node_str(reference, code)?;
    let value = crate::cfg::literals::js_local_initializer(reference, name, code)?;
    let decl = value.parent()?.parent()?;
    let block = std::iter::successors(reference.parent(), |n| n.parent())
        .find(|n| matches!(n.fkind(), "statement_block" | "program"))?;
    (value.end_byte() <= reference.start_byte()
        && const_binding(decl)?.1 == value
        && decl.parent() == Some(block))
    .then_some(value)
}

fn constant_argument(mut value: Node, code: &[u8]) -> bool {
    while value.fkind() == "identifier" {
        let Some(init) = prior_const(value, code) else {
            return false;
        };
        value = init;
    }
    value.fkind() == "string"
}

fn contains(region: Node, site: Node) -> bool {
    region.start_byte() <= site.start_byte() && site.end_byte() <= region.end_byte()
}

fn bindings<'t>(root: Node<'t>, name: &str, code: &[u8]) -> Vec<Node<'t>> {
    descendants(root)
        .filter(|&n| named(n, name, code))
        .filter_map(|n| value_binding_region(n, code))
        .collect()
}

// Establish the source of the selected value. A tainted constructor operand
// can still hold a fixed set of values, or put the input in an unrelated field.
fn query_hosts<'t>(
    expr: Node<'t>,
    code: &[u8],
    callers: bool,
    hosts: &mut Vec<Node<'t>>,
) -> Option<()> {
    let mut expr = ungroup(expr)?;
    while expr.fkind() == "identifier"
        && let Some(init) = prior_const(expr, code)
    {
        expr = ungroup(init)?;
    }
    if expr.fkind() == "identifier" {
        if !callers {
            return None;
        }
        // A module-local helper can receive the query from its callers. An
        // unknown call, escape or caller with derived data defeats that proof.
        let func = std::iter::successors(expr.parent(), |n| n.parent()).find(|&n| {
            crate::cfg::fast_kind::lookup_node("javascript", n) == crate::labels::Kind::Function
        })?;
        let root = func.parent()?;
        if func.fkind() != "function_declaration" || root.fkind() != "program" {
            return None;
        }
        let params = func.child_by_field_name("parameters")?;
        let name = node_str(expr, code)?;
        let (position, parameter) = params
            .named_children(&mut params.walk())
            .filter(|n| !n.is_extra())
            .enumerate()
            .find(|(_, n)| n.fkind() == "identifier" && node_str(*n, code) == Some(name))?;
        if descendants(func).any(|use_site| {
            use_site != parameter && use_site != expr && named(use_site, name, code)
        }) {
            return None;
        }
        let function_name = func.child_by_field_name("name")?;
        let name = node_str(function_name, code)?;
        let previous = hosts.len();
        for site in descendants(root).filter(|&n| n != function_name && named(n, name, code)) {
            let call = site.parent()?;
            if call.fkind() != "call_expression"
                || call.child_by_field_name("function") != Some(site)
            {
                return None;
            }
            let arguments = crate::cfg::js_host_guard::arguments(call)?;
            let arg = *arguments.get(position)?;
            if !constant_argument(arg, code) {
                query_hosts(arg, code, false, hosts)?;
            }
        }
        return (hosts.len() > previous).then_some(());
    }
    let location = ungroup(member_object(expr, "search", code)?)?;
    let host = if location.fkind() == "identifier" && node_str(location, code)? == "location" {
        location
    } else {
        let host = ungroup(member_object(location, "location", code)?)?;
        if host.fkind() != "identifier"
            || !matches!(
                node_str(host, code)?,
                "window" | "globalThis" | "self" | "document"
            )
        {
            return None;
        }
        host
    };
    hosts.push(host);
    Some(())
}

fn browser_query(init: Node, ctor: Node, code: &[u8]) -> Option<()> {
    let root = std::iter::successors(Some(init), |n| n.parent()).last()?;
    let mut hosts = Vec::new();
    query_hosts(one_argument(init)?, code, true, &mut hosts)?;
    let ctor_names = bindings(root, "URLSearchParams", code);
    if root.has_error()
        || ctor_names.iter().any(|&scope| contains(scope, ctor))
        || hosts.iter().any(|&host| {
            node_str(host, code).is_none_or(|name| {
                bindings(root, name, code)
                    .iter()
                    .any(|&scope| contains(scope, host))
            })
        })
        || !native_query_methods(root, code)
    {
        return None;
    }
    descendants(root)
        .all(|n| {
            if named(n, "URLSearchParams", code) {
                ctor_names.iter().any(|&scope| contains(scope, n))
                    || n.parent().is_some_and(|p| {
                        p.fkind() == "new_expression"
                            && p.child_by_field_name("constructor") == Some(n)
                    })
            } else {
                !(n.fkind() == "property_identifier"
                    && node_str(n, code) == Some("URLSearchParams"))
                    && crate::cfg::js_host_guard::string_literal(n, code) != Some("URLSearchParams")
            }
        })
        .then_some(())
}

// A simple prototype inspection cannot replace a getter. Check the native
// environment when the file can write a method or mutate a prototype.
fn native_query_methods(root: Node, code: &[u8]) -> bool {
    let can_mutate = descendants(root).any(|n| match n.fkind() {
        "with_statement" => true,
        "identifier" | "property_identifier" => node_str(n, code).is_some_and(|name| {
            name.contains('\\')
                || matches!(
                    name,
                    "eval"
                        | "Reflect"
                        | "defineProperty"
                        | "defineProperties"
                        | "setPrototypeOf"
                        | "__defineGetter__"
                        | "assign"
                )
        }),
        "assignment_expression"
        | "augmented_assignment_expression"
        | "update_expression"
        | "unary_expression" => {
            let lhs = n
                .child_by_field_name("left")
                .or_else(|| n.child_by_field_name("argument"));
            lhs.is_some_and(|lhs| {
                let computed = lhs.fkind() == "subscript_expression"
                    && !lhs.child_by_field_name("object").is_some_and(|object| {
                        object.fkind() == "identifier"
                            && prior_const(object, code)
                                .is_some_and(|init| ordinary_record(init, code))
                    });
                computed
                    || member(lhs, code).is_some_and(|(_, name)| {
                        matches!(name, "get" | "__proto__" | "prototype" | "URLSearchParams")
                    })
            })
        }
        _ => false,
    });
    !can_mutate
        || stable_builtins_with_globals(root, code, |_, n| {
            n.parent()
                .is_some_and(|p| member_object(p, "location", code) == Some(n))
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
    if !constant_argument(ungroup(one_argument(call)?)?, code) {
        return None;
    }
    let name = node_str(object, code)?;
    let init = crate::cfg::literals::js_local_initializer(call, name, code)?;
    let ctor = init.child_by_field_name("constructor")?;
    let decl = init.parent()?;
    let statement = decl.parent()?;
    if init.fkind() != "new_expression"
        || node_str(ctor, code)? != "URLSearchParams"
        || init.end_byte() > call.start_byte()
        || const_binding(statement)?.1 != init
    {
        return None;
    }
    browser_query(init, ctor, code)?;
    let block = statement.parent()?;
    let read_block = std::iter::successors(Some(call), |n| n.parent())
        .find(|n| n.fkind() == "statement_block")?;
    if block != read_block {
        return None;
    }
    let binding = decl.child_by_field_name("name")?;
    let shadows: Vec<_> = bindings(block, name, code)
        .into_iter()
        .filter(|&region| region != block)
        .collect();
    for use_site in descendants(block) {
        if use_site == binding
            || !named(use_site, name, code)
            || shadows.iter().any(|&scope| contains(scope, use_site))
        {
            continue;
        }
        // Only the instance state at the read matters. A nested function
        // declared later can still run before the read through a hoisted call.
        if use_site.start_byte() > call.end_byte()
            && std::iter::successors(use_site.parent(), |n| n.parent())
                .take_while(|&n| n != block)
                .all(|n| {
                    !matches!(
                        n.fkind(),
                        "function_declaration"
                            | "function_expression"
                            | "arrow_function"
                            | "method_definition"
                            | "generator_function"
                            | "generator_function_declaration"
                    )
                })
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

fn native_freeze(receiver: Node, code: &[u8]) -> bool {
    let Some(root) = std::iter::successors(Some(receiver), |n| n.parent()).last() else {
        return false;
    };
    descendants(root).all(|n| {
        if named(n, "Object", code) {
            return n.parent().is_some_and(|method| {
                member_object(method, "freeze", code) == Some(n)
                    && method.parent().is_some_and(|call| {
                        call.fkind() == "call_expression"
                            && call.child_by_field_name("function") == Some(method)
                    })
            });
        }
        !(n.fkind() == "property_identifier" && node_str(n, code) == Some("Object"))
            && crate::cfg::js_host_guard::string_literal(n, code) != Some("Object")
    }) && native_query_methods(root, code)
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
    // Freezing the selected object while evaluating the value prevents the write.
    let rhs = ungroup(assign.child_by_field_name("right")?)?;
    if rhs.fkind() == "call_expression"
        && one_argument(rhs).and_then(|arg| node_str(arg, code)) == node_str(obj, code)
        && rhs
            .child_by_field_name("function")
            .and_then(|callee| member(callee, code))
            .is_some_and(|(receiver, name)| {
                name == "freeze"
                    && node_str(receiver, code) == Some("Object")
                    && native_freeze(receiver, code)
            })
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
