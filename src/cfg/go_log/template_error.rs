//! A fixed template which only displays builtin string fields can write those
//! bytes to its destination. With a bytes.Buffer they cannot become a write
//! error. Other actions can call application methods or include data in an error.
use super::{args_of, fresh_local, inferred_initializer, member, node_str};
use crate::cfg::{go_builtins, go_import_at};
use tree_sitter::Node;

fn select_package(expr: Node<'_>, code: &[u8], package: &str, name: &str) -> bool {
    member(expr, code).is_some_and(|(pkg, method)| {
        method == name && go_import_at(pkg, code).is_some_and(|i| i.path == package)
    })
}

fn literal<'a>(expr: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let text = node_str(expr, code)?;
    match expr.kind() {
        "raw_string_literal" => text.strip_prefix('`')?.strip_suffix('`'),
        "interpreted_string_literal" if !text.contains('\\') => {
            text.strip_prefix('"')?.strip_suffix('"')
        }
        _ => None,
    }
}

fn buffer(writer: Node<'_>, code: &[u8]) -> bool {
    let writer = inferred_initializer(writer, code).unwrap_or(writer);
    let ty = if writer.kind() == "unary_expression"
        && writer.child(0).is_some_and(|op| op.kind() == "&")
    {
        writer
            .child_by_field_name("operand")
            .and_then(|v| v.child_by_field_name("type"))
    } else if writer
        .child_by_field_name("function")
        .is_some_and(|f| go_builtins::resolves(f, "new", code))
    {
        args_of(writer).first().copied()
    } else {
        None
    };
    ty.is_some_and(|ty| {
        ty.kind() == "qualified_type"
            && ty
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
                == Some("Buffer")
            && ty
                .child_by_field_name("package")
                .and_then(|p| go_import_at(p, code))
                .is_some_and(|i| i.path == "bytes")
    })
}

/// A writer interface passed by value preserves its dynamic type while its
/// binding is untouched. For a private function in a complete package, every
/// use of the function must be a direct call with a concrete buffer.
fn private_buffer_parameter(writer: Node<'_>, code: &[u8]) -> Option<()> {
    if writer.kind() != "identifier" || !go_builtins::complete_single_file() {
        return None;
    }
    let writer_name = node_str(writer, code)?;
    let binding = crate::labels::go_local_binding(writer, writer_name, code)?;
    let param = binding.parent()?;
    let params = param.parent()?;
    let func = params.parent()?;
    if func.kind() != "function_declaration"
        || func.child_by_field_name("parameters") != Some(params)
    {
        return None;
    }
    let func_id = func.child_by_field_name("name")?;
    let name = node_str(func_id, code)?;
    if !name.starts_with(char::is_lowercase) {
        return None;
    }
    let slot = params
        .named_children(&mut params.walk())
        .flat_map(|p| {
            p.children_by_field_name("name", &mut p.walk())
                .collect::<Vec<_>>()
        })
        .position(|id| id == binding)?;
    let root = func.parent()?;
    let mut callers = 0;
    visit_bounded(root, |n| {
        if n.kind() != "identifier" {
            return Some(());
        }
        let ident = node_str(n, code)?;
        if ident == name && n != func_id {
            let call = n.parent()?;
            if call.kind() != "call_expression"
                || call.child_by_field_name("function") != Some(n)
                || crate::labels::go_file_function(n, code) != Some(func)
                || !buffer(*args_of(call).get(slot)?, code)
            {
                return None;
            }
            callers += 1;
        } else if ident == writer_name
            && n != binding
            && n != writer
            && n.start_byte() >= func.start_byte()
            && n.end_byte() <= func.end_byte()
            && crate::labels::go_local_binding(n, writer_name, code) == Some(binding)
        {
            // An assignment, address escape, or closure can replace the
            // interface value. Only the execution argument is proven here.
            return None;
        }
        Some(())
    })?;
    (callers != 0).then_some(())
}

fn visit_bounded<'a>(root: Node<'a>, mut visit: impl FnMut(Node<'a>) -> Option<()>) -> Option<()> {
    let mut nodes = vec![root];
    let mut budget = 2048usize;
    while let Some(n) = nodes.pop() {
        budget = budget.checked_sub(1)?;
        if n.named_child_count() > budget {
            return None;
        }
        visit(n)?;
        nodes.extend(n.named_children(&mut n.walk()));
    }
    Some(())
}

fn sole_argument(call: Node<'_>) -> Option<Node<'_>> {
    match args_of(call).as_slice() {
        [arg] => Some(*arg),
        _ => None,
    }
}

/// A reference is read-only if it is used solely to execute the template.
/// Taking a method value or passing the template to other code is an escape.
fn executes(value: Node<'_>, code: &[u8]) -> bool {
    value
        .parent()
        .filter(|s| s.child_by_field_name("operand") == Some(value))
        .is_some_and(|s| {
            member(s, code).is_some_and(|(_, m)| matches!(m, "Execute" | "ExecuteTemplate"))
                && s.parent()
                    .is_some_and(|c| c.child_by_field_name("function") == Some(s))
        })
}

/// A private package template and its optional getter are stable if every
/// reference in the complete package either reads the cache or executes it.
fn cached_builder<'a>(value: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if !go_builtins::complete_single_file() {
        return None;
    }
    let (cache, getter) = match value.kind() {
        "identifier" => (value, None),
        "call_expression" => {
            let func =
                crate::labels::go_file_function(value.child_by_field_name("function")?, code)?;
            if func.child_by_field_name("parameters")?.named_child_count() != 0
                || !args_of(value).is_empty()
            {
                return None;
            }
            let stmts = func.child_by_field_name("body")?.named_child(0)?;
            if stmts.named_child_count() != 1 {
                return None;
            }
            (
                super::return_value(stmts.named_child(0)?)?,
                Some(func.child_by_field_name("name")?),
            )
        }
        _ => return None,
    };
    let name = node_str(cache, code)?;
    let getter_name = getter.and_then(|n| node_str(n, code));
    if cache.kind() != "identifier"
        || !name.starts_with(char::is_lowercase)
        || getter_name.is_some_and(|n| !n.starts_with(char::is_lowercase))
        || crate::labels::go_local_binding(cache, name, code).is_some()
    {
        return None;
    }
    let mut root = cache;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut builder = None;
    visit_bounded(root, |n| {
        if n.kind() == "identifier" {
            let text = node_str(n, code)?;
            if text == name && n != cache {
                let parent = n.parent()?;
                if parent.kind() == "var_spec"
                    && parent.child_by_field_name("name") == Some(n)
                    && parent
                        .children_by_field_name("name", &mut parent.walk())
                        .count()
                        == 1
                    && parent
                        .parent()
                        .is_some_and(|d| d.kind() == "var_declaration" && d.parent() == Some(root))
                {
                    if builder.replace(super::single_rhs(parent)?).is_some() {
                        return None;
                    }
                } else if !executes(n, code) {
                    return None;
                }
            } else if getter_name == Some(text) && Some(n) != getter {
                let call = n.parent()?;
                if call.child_by_field_name("function") != Some(n) || !executes(call, code) {
                    return None;
                }
            }
        }
        Some(())
    })?;
    builder
}

fn fixed_template<'a>(value: Node<'_>, code: &'a [u8]) -> Option<&'a str> {
    let builder = if let Some(init) = inferred_initializer(value, code) {
        let statement = init.parent()?.parent()?;
        fresh_local(value, statement, code, |_, _| false).then_some(init)?
    } else {
        cached_builder(value, code).unwrap_or(value)
    };
    let func = builder.child_by_field_name("function")?;
    let (pkg, "Must") = member(func, code)? else {
        return None;
    };
    let package = go_import_at(pkg, code)?.path;
    if !matches!(package.as_str(), "html/template" | "text/template") {
        return None;
    }
    let parse = sole_argument(builder)?;
    let (create, "Parse") = member(parse.child_by_field_name("function")?, code)? else {
        return None;
    };
    if !select_package(
        create.child_by_field_name("function")?,
        code,
        &package,
        "New",
    ) {
        return None;
    }
    literal(sole_argument(create)?, code)?;
    literal(sole_argument(parse)?, code)
}

fn string_field(value: Node<'_>, field: &str, code: &[u8]) -> bool {
    let mut value = inferred_initializer(value, code).unwrap_or(value);
    if value.kind() == "unary_expression" && value.child(0).is_some_and(|n| n.kind() == "&") {
        let Some(inner) = value.child_by_field_name("operand") else {
            return false;
        };
        value = inner;
    }
    let Some(fields) = value
        .child_by_field_name("type")
        .filter(|t| t.kind() == "struct_type")
        .and_then(|t| t.named_child(0))
    else {
        return false;
    };
    fields.named_children(&mut fields.walk()).any(|decl| {
        decl.children_by_field_name("name", &mut decl.walk())
            .any(|n| node_str(n, code) == Some(field))
            && decl
                .child_by_field_name("type")
                .is_some_and(|t| go_builtins::resolves(t, "string", code))
    })
}

pub(super) fn independent(call: Node<'_>, code: &[u8]) -> bool {
    let Some((template, method @ ("Execute" | "ExecuteTemplate"))) = call
        .child_by_field_name("function")
        .and_then(|f| member(f, code))
    else {
        return false;
    };
    let args = args_of(call);
    if template.kind() == "identifier"
        && let Some(name) = node_str(template, code)
        && args
            .iter()
            .any(|arg| super::references_name(*arg, name, code))
    {
        return false;
    }
    let (writer, data) = match (method, args.as_slice()) {
        ("Execute", [writer, data]) => (*writer, *data),
        ("ExecuteTemplate", [writer, name, data]) if literal(*name, code).is_some() => {
            (*writer, *data)
        }
        _ => return false,
    };
    let Some(mut text) = fixed_template(template, code) else {
        return false;
    };
    if !buffer(writer, code) && private_buffer_parameter(writer, code).is_none() {
        return false;
    }
    // Accept display actions only. A missing delimiter, an application call,
    // or a control action such as range requires a different error contract.
    if text.len() > 4096 {
        return false;
    }
    for _ in 0..16 {
        let Some((_, after)) = text.split_once("{{") else {
            return true;
        };
        let Some((action, tail)) = after.split_once("}}") else {
            return false;
        };
        let Some(field) = action.trim().strip_prefix('.') else {
            return false;
        };
        if !string_field(data, field, code) {
            return false;
        }
        text = tail;
    }
    !text.contains("{{")
}
