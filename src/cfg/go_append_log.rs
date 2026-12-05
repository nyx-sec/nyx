//! Raw request strings appended to a named Go log file.
use super::go_http::{only_child, selector_call, string_literal};
use super::go_import_at;
use crate::patterns::go_jwt::{Binding, descendants, sole_binding, sole_local_binding, unparen};
use tree_sitter::Node;

fn imported(node: Node, path: &str, code: &[u8]) -> bool {
    go_import_at(node, code).is_some_and(|import| import.path == path)
}

fn append_mode(flags: Node, code: &[u8]) -> Option<()> {
    let mut work = vec![flags];
    let (mut append, mut write, mut read_write) = (false, false, false);
    while let Some(flag) = work.pop() {
        let flag = unparen(flag);
        if flag.kind() == "binary_expression" && flag.child_by_field_name("operator")?.kind() == "|"
        {
            work.extend([
                flag.child_by_field_name("left")?,
                flag.child_by_field_name("right")?,
            ]);
        } else {
            if !imported(flag.child_by_field_name("operand")?, "os", code) {
                return None;
            }
            match flag.child_by_field_name("field")?.utf8_text(code).ok()? {
                "O_APPEND" => append = true,
                "O_WRONLY" => write = true,
                "O_RDWR" => read_write = true,
                "O_RDONLY" | "O_CREATE" | "O_EXCL" | "O_SYNC" | "O_TRUNC" => {}
                _ => return None,
            }
        }
    }
    (append && (write != read_write)).then_some(())
}

fn deferred_close(stmt: Node, name: &str, code: &[u8]) -> Option<()> {
    if stmt.kind() != "defer_statement" {
        return None;
    }
    let call = only_child(stmt)?;
    let (recv, "Close") = selector_call(call, code)? else {
        return None;
    };
    (recv.utf8_text(code).ok()? == name
        && call.child_by_field_name("arguments")?.named_child_count() == 0)
        .then_some(())
}

/// The open and write stay in one block. A close, reassignment or escape
/// between them prevents proving which writable file receives the record.
fn append_file(writer: Node, stmt: Node, code: &[u8]) -> Option<()> {
    let name = writer.utf8_text(code).ok()?;
    if writer.kind() != "identifier" {
        return None;
    }
    let Binding::Result(open, 0) = sole_binding(writer, name, writer, code)? else {
        return None;
    };
    let (os, "OpenFile") = selector_call(open, code)? else {
        return None;
    };
    if !imported(os, "os", code) {
        return None;
    }
    let args = open.child_by_field_name("arguments")?;
    let args: Vec<_> = args
        .named_children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .collect();
    let [path, flags, _] = args.as_slice() else {
        return None;
    };
    if !string_literal(*path, code)?.ends_with(".log") {
        return None;
    }
    append_mode(*flags, code)?;
    let decl = open.parent()?.parent()?;
    if decl.kind() != "short_var_declaration" || decl.parent()? != stmt.parent()? {
        return None;
    }
    let list = stmt.parent()?;
    let body = list.parent()?;
    if !body.parent().is_some_and(|f| {
        f.child_by_field_name("body") == Some(body)
            && matches!(
                f.kind(),
                "function_declaration" | "func_literal" | "method_declaration"
            )
    }) {
        return None;
    }
    let error = decl
        .child_by_field_name("left")?
        .named_child(1)?
        .utf8_text(code)
        .ok()?;
    // A condition on the incoming value may constrain the text written.
    // Follow only straight-line writes and simple open-error checks.
    for earlier in list
        .named_children(&mut list.walk())
        .take_while(|n| *n != stmt)
    {
        match earlier.kind() {
            "if_statement" => {
                let cond = unparen(earlier.child_by_field_name("condition")?);
                let left = cond.child_by_field_name("left")?.utf8_text(code).ok()?;
                let right = cond.child_by_field_name("right")?.utf8_text(code).ok()?;
                if earlier.start_byte() <= decl.end_byte()
                    || earlier.child_by_field_name("initializer").is_some()
                    || earlier.child_by_field_name("alternative").is_some()
                    || cond.child_by_field_name("operator")?.kind() != "!="
                    || !((left == error && right == "nil") || (left == "nil" && right == error))
                {
                    return None;
                }
            }
            "for_statement"
            | "expression_switch_statement"
            | "type_switch_statement"
            | "select_statement"
            | "labeled_statement"
            | "goto_statement"
            | "block" => return None,
            _ => {}
        }
    }
    if descendants(stmt)
        .any(|n| n != writer && n.kind() == "identifier" && n.utf8_text(code) == Ok(name))
    {
        return None;
    }
    for prev in std::iter::successors(stmt.prev_named_sibling(), |n| n.prev_named_sibling()) {
        if prev == decl {
            return Some(());
        }
        if deferred_close(prev, name, code).is_none()
            && descendants(prev).any(|n| {
                n.kind() == "labeled_statement"
                    || (n.kind() == "identifier" && n.utf8_text(code) == Ok(name))
            })
        {
            return None;
        }
    }
    None
}

fn form_receiver<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (r, method) = selector_call(call, code)?;
    (matches!(method, "FormValue" | "PostFormValue") && r.kind() == "identifier").then_some(r)
}

fn request_form(call: Node, code: &[u8]) -> Option<()> {
    let recv = form_receiver(call, code)?;
    let name = recv.utf8_text(code).ok()?;
    let Binding::Param(ptr) = sole_local_binding(recv, name, code)? else {
        return None;
    };
    if ptr.kind() != "pointer_type" {
        return None;
    }
    let ty = only_child(ptr)?;
    if ty.child_by_field_name("name")?.utf8_text(code).ok()? != "Request"
        || !imported(ty.child_by_field_name("package")?, "net/http", code)
    {
        return None;
    }
    let function = std::iter::successors(ptr.parent(), |n| n.parent()).find(|n| {
        matches!(
            n.kind(),
            "method_declaration" | "function_declaration" | "func_literal"
        )
    })?;
    // A request passed elsewhere can have its form replaced with fixed data.
    descendants(function.child_by_field_name("body")?)
        .filter(|n| n.kind() == "identifier" && n.utf8_text(code) == Ok(name))
        .all(|n| {
            n.parent()
                .and_then(|p| p.parent())
                .is_some_and(|p| form_receiver(p, code) == Some(n))
        })
        .then_some(())
}

/// Some(true) carries a raw form string. Some(false) is a fixed string.
/// An unmodeled call or conversion can escape the string or discard it.
fn raw_text(value: Node, code: &[u8], budget: &mut usize) -> Option<bool> {
    *budget = budget.checked_sub(1)?;
    let value = unparen(value);
    match value.kind() {
        "interpreted_string_literal" | "raw_string_literal" => Some(false),
        "identifier" => {
            let Binding::Value(init) =
                sole_binding(value, value.utf8_text(code).ok()?, value, code)?
            else {
                return None;
            };
            raw_text(init, code, budget)
        }
        "binary_expression" if value.child_by_field_name("operator")?.kind() == "+" => {
            let a = raw_text(value.child_by_field_name("left")?, code, budget)?;
            let b = raw_text(value.child_by_field_name("right")?, code, budget)?;
            Some(a || b)
        }
        _ => request_form(value, code).map(|()| true),
    }
}

/// Resolve simple sequential string verbs. Escaped percent signs consume no
/// argument. Unknown directives, including indexed operands, need a wider model.
fn format_slots(format: Node, code: &[u8]) -> Option<Vec<bool>> {
    if !matches!(
        format.kind(),
        "interpreted_string_literal" | "raw_string_literal"
    ) {
        return None;
    }
    let mut chars = format.utf8_text(code).ok()?.chars();
    let mut result = Vec::new();
    while let Some(c) = chars.next() {
        if c == '\\' && format.kind() == "interpreted_string_literal" {
            if !matches!(chars.next()?, 'n' | 'r' | 't' | '\\' | '"') {
                return None;
            }
        } else if c == '%' {
            match chars.next()? {
                '%' => {}
                's' | 'v' => result.push(true),
                'q' => result.push(false),
                _ => return None,
            }
        }
    }
    Some(result)
}

pub(super) fn payload(call: Node, code: &[u8]) -> Option<Vec<usize>> {
    let (package, method) = selector_call(call, code)?;
    let package_name = match method {
        "Fprint" | "Fprintln" | "Fprintf" => "fmt",
        "WriteString" => "io",
        _ => return None,
    };
    let stmt = call.parent()?;
    if stmt.kind() != "expression_statement" || !imported(package, package_name, code) {
        return None;
    }
    let arguments = call.child_by_field_name("arguments")?;
    let values: Vec<_> = arguments
        .named_children(&mut arguments.walk())
        .filter(|n| !n.is_extra())
        .collect();
    let (writer, args) = values.split_first()?;
    append_file(*writer, stmt, code)?;
    let mut start = 1;
    let mut slots = vec![true; args.len()];
    if method == "Fprintf" && args.len() > 1 {
        slots = format_slots(args[0], code)?;
        start = 2;
        if slots.len() != values.len() - start {
            return None;
        }
    }
    let raw: Vec<_> = slots
        .iter()
        .zip(&values[start..])
        .enumerate()
        .filter_map(|(i, (rendered, value))| {
            (*rendered && raw_text(*value, code, &mut 32) == Some(true)).then_some(start + i)
        })
        .collect();
    (!raw.is_empty()).then_some(raw)
}
