//! Raw request strings appended to a named Go log file.
use super::go_http::{only_child, selector_call, simple_return_arm, string_literal};
use super::go_import_at;
use crate::patterns::go_jwt::{Binding, descendants, sole_binding, sole_local_binding, unparen};
use std::collections::{HashMap, HashSet};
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
fn append_file<'t>(writer: Node<'t>, stmt: Node<'t>, code: &'t [u8]) -> Option<Node<'t>> {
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
    let function = body.parent()?;
    if function.child_by_field_name("body") != Some(body)
        || !matches!(
            function.kind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    {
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
                    || !simple_return_arm(earlier.child_by_field_name("consequence")?)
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
            | "block"
            | "return_statement" => return None,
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
            return Some(function);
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
    (matches!(method, "FormValue" | "PostFormValue")
        && r.kind() == "identifier"
        && string_literal(only_child(call.child_by_field_name("arguments")?)?, code).is_some())
    .then_some(r)
}

// Track copies of the request text along the straight-line path to the write.
// An opaque use may reject all values that contain a line break.
fn preserves_input(value: Node, request: &str, code: &[u8], budget: &mut u32) -> bool {
    let Some(next) = budget.checked_sub(1) else {
        return false;
    };
    *budget = next;
    let value = unparen(value);
    match value.kind() {
        "interpreted_string_literal" | "raw_string_literal" | "identifier" | "int_literal" => true,
        "binary_expression" => {
            value
                .child_by_field_name("operator")
                .is_some_and(|op| op.kind() == "+")
                && ["left", "right"].iter().all(|field| {
                    value
                        .child_by_field_name(field)
                        .is_some_and(|n| preserves_input(n, request, code, budget))
                })
        }
        _ => form_receiver(value, code).is_some_and(|r| r.utf8_text(code) == Ok(request)),
    }
}

fn raw_path(stmt: Node, args: &[Node], request: &str, code: &[u8], sites: &Sites) -> Option<()> {
    let list = stmt.parent()?;
    let mut names = HashSet::from([request]);
    let uses = |n: Node, names: &HashSet<&str>| {
        descendants(n).any(|v| {
            v.kind() == "identifier" && v.utf8_text(code).is_ok_and(|text| names.contains(text))
        })
    };
    for prev in list
        .named_children(&mut list.walk())
        .take_while(|p| *p != stmt)
    {
        if !uses(prev, &names)
            || prev.kind() == "if_statement"
            || only_child(prev).is_some_and(|call| sites.sinks.contains_key(&call.id()))
        {
            continue;
        }
        let (target, value) = match prev.kind() {
            "short_var_declaration" | "assignment_statement" => (
                only_child(prev.child_by_field_name("left")?)?,
                only_child(prev.child_by_field_name("right")?)?,
            ),
            "var_declaration" => {
                let spec = only_child(prev)?;
                if spec
                    .children_by_field_name("name", &mut spec.walk())
                    .count()
                    != 1
                {
                    return None;
                }
                (
                    spec.child_by_field_name("name")?,
                    only_child(spec.child_by_field_name("value")?)?,
                )
            }
            _ => return None,
        };
        if target.kind() != "identifier" || !preserves_input(value, request, code, &mut 64) {
            return None;
        }
        let target = target.utf8_text(code).ok()?;
        if target != "_" {
            // A store to an existing variable can publish a copy of the input.
            if prev.kind() == "assignment_statement" {
                return None;
            }
            names.insert(target);
        }
    }
    args.iter()
        .all(|arg| !uses(*arg, &names) || preserves_input(*arg, request, code, &mut 64))
        .then_some(())
}

fn http_type(ty: Node, expected: &str, code: &[u8]) -> bool {
    ty.kind() == "qualified_type"
        && ty
            .child_by_field_name("name")
            .is_some_and(|n| n.utf8_text(code) == Ok(expected))
        && ty
            .child_by_field_name("package")
            .is_some_and(|pkg| imported(pkg, "net/http", code))
}

// An exported library handler is a public HTTP entry point. A private
// callback needs a reference that binds it to a server's handler argument.
fn http_entry(function: Node, code: &[u8]) -> Option<()> {
    let root = std::iter::successors(function.parent(), |p| p.parent()).last()?;
    let package = super::go_mongo::pkg(root, code)?;
    let decl = function.child_by_field_name("name");
    let name = decl.and_then(|n| n.utf8_text(code).ok());
    if name.is_some_and(|s| s.starts_with(char::is_uppercase)) && package != "main" {
        return Some(());
    }
    let references = descendants(root).filter(|n| {
        *n == function
            || (n.kind() == "identifier" && n.utf8_text(code).ok() == name && Some(*n) != decl)
    });
    for reference in references {
        let Some(args) = reference
            .parent()
            .filter(|p| p.kind() == "argument_list" && only_child(*p) == Some(reference))
        else {
            continue;
        };
        let Some(cast) = args.parent() else {
            continue;
        };
        let Some((http, "HandlerFunc")) = selector_call(cast, code) else {
            continue;
        };
        let Some(server_args) = cast.parent().filter(|p| p.kind() == "argument_list") else {
            continue;
        };
        let Some((server, method)) = server_args.parent().and_then(|p| selector_call(p, code))
        else {
            continue;
        };
        let arity = match method {
            "ListenAndServe" | "Serve" => 2,
            "ListenAndServeTLS" | "ServeTLS" => 4,
            _ => continue,
        };
        if server_args.named_child_count() == arity
            && server_args.named_child(u32::try_from(arity - 1).ok()?) == Some(cast)
            && imported(http, "net/http", code)
            && imported(server, "net/http", code)
            && server_args
                .parent()
                .is_some_and(|call| starts_server(call, root, package, code).is_some())
            && name.is_none_or(|n| crate::labels::go_local_binding(reference, n, code).is_none())
        {
            return Some(());
        }
    }
    None
}

fn starts_server(call: Node, root: Node, package: &str, code: &[u8]) -> Option<()> {
    let parent = call.parent()?;
    let statement = match parent.kind() {
        "expression_statement" if only_child(parent)? == call => parent,
        "expression_list" if only_child(parent)? == call => {
            let assign = parent.parent()?;
            if assign.kind() != "assignment_statement"
                || assign.child_by_field_name("right") != Some(parent)
                || only_child(assign.child_by_field_name("left")?)?
                    .utf8_text(code)
                    .ok()?
                    != "_"
            {
                return None;
            }
            assign
        }
        _ => return None,
    };
    let list = statement.parent()?;
    let body = list.parent()?;
    let owner = body.parent()?;
    if owner.kind() != "function_declaration"
        || owner.parent() != Some(root)
        || owner.child_by_field_name("body") != Some(body)
        || list
            .named_children(&mut list.walk())
            .find(|n| !n.is_extra())?
            != statement
    {
        return None;
    }
    let name = owner.child_by_field_name("name")?.utf8_text(code).ok()?;
    ((package == "main" && name == "main")
        || (package != "main" && name.starts_with(char::is_uppercase)))
    .then_some(())
}

fn handler_request<'t>(function: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let params = function.child_by_field_name("parameters")?;
    let mut cursor = params.walk();
    let mut iter = params.named_children(&mut cursor).filter(|p| !p.is_extra());
    let writer = iter.next()?;
    let request = iter.next()?;
    if iter.next().is_some()
        || function.child_by_field_name("result").is_some()
        || writer
            .children_by_field_name("name", &mut writer.walk())
            .count()
            != 1
        || request
            .children_by_field_name("name", &mut request.walk())
            .count()
            != 1
        || !http_type(writer.child_by_field_name("type")?, "ResponseWriter", code)
    {
        return None;
    }
    http_entry(function, code)?;
    Some(request)
}

// A file-local call can also forward the untouched request as its handler's
// first statement. Other producers may construct an outbound or fixed request.
fn forwarded_request<'t>(function: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    if function.kind() != "function_declaration" {
        return None;
    }
    let param = only_child(function.child_by_field_name("parameters")?)?;
    let name = function.child_by_field_name("name")?.utf8_text(code).ok()?;
    let root = function.parent()?;
    for caller in root.named_children(&mut root.walk()) {
        let Some(first) = caller
            .child_by_field_name("body")
            .and_then(only_child)
            .and_then(|list| {
                list.named_children(&mut list.walk())
                    .find(|n| !n.is_extra())
            })
        else {
            continue;
        };
        let Some(call) = only_child(first)
            .filter(|n| n.kind() == "call_expression" && first.kind() == "expression_statement")
        else {
            continue;
        };
        let Some(callee) = call
            .child_by_field_name("function")
            .filter(|n| n.kind() == "identifier" && n.utf8_text(code) == Ok(name))
        else {
            continue;
        };
        if crate::labels::go_local_binding(callee, name, code).is_some() {
            continue;
        }
        let Some(actual) = call.child_by_field_name("arguments").and_then(only_child) else {
            continue;
        };
        let Some(input) = handler_request(caller, code) else {
            continue;
        };
        if input
            .child_by_field_name("name")
            .is_some_and(|id| id.utf8_text(code) == actual.utf8_text(code))
            && input
                .child_by_field_name("type")
                .filter(|p| p.kind() == "pointer_type")
                .and_then(only_child)
                .is_some_and(|ty| http_type(ty, "Request", code))
        {
            return Some(param);
        }
    }
    None
}

fn request_parameter<'c>(function: Node, code: &'c [u8]) -> Option<(&'c str, bool)> {
    let request = handler_request(function, code).or_else(|| forwarded_request(function, code))?;
    let ptr = request.child_by_field_name("type")?;
    let identifier = request.child_by_field_name("name")?;
    let name = identifier.utf8_text(code).ok()?;
    if request
        .children_by_field_name("name", &mut request.walk())
        .count()
        != 1
        || ptr.kind() != "pointer_type"
        || !http_type(only_child(ptr)?, "Request", code)
        || !matches!(sole_local_binding(identifier, name, code)?, Binding::Param(ty) if ty == ptr)
    {
        return None;
    }
    // A request passed elsewhere can have its form replaced with fixed data.
    descendants(function.child_by_field_name("body")?)
        .filter(|n| n.kind() == "identifier" && n.utf8_text(code) == Ok(name))
        .all(|n| {
            n.parent()
                .and_then(|p| p.parent())
                .is_some_and(|p| form_receiver(p, code) == Some(n))
        })
        .then_some((
            name,
            only_child(ptr)?
                .child_by_field_name("package")?
                .utf8_text(code)
                .ok()?
                != "http",
        ))
}

#[derive(Clone, Copy)]
enum Text<'t> {
    Fixed,
    Form(Node<'t>),
}

fn raw_text<'t>(
    value: Node<'t>,
    request: &str,
    code: &'t [u8],
    budget: &mut usize,
) -> Option<Text<'t>> {
    *budget = budget.checked_sub(1)?;
    let value = unparen(value);
    match value.kind() {
        "interpreted_string_literal" | "raw_string_literal" => Some(Text::Fixed),
        "identifier" => {
            let Binding::Value(init) =
                sole_binding(value, value.utf8_text(code).ok()?, value, code)?
            else {
                return None;
            };
            raw_text(init, request, code, budget)
        }
        "binary_expression" if value.child_by_field_name("operator")?.kind() == "+" => {
            let a = raw_text(value.child_by_field_name("left")?, request, code, budget)?;
            let b = raw_text(value.child_by_field_name("right")?, request, code, budget)?;
            Some(if matches!(a, Text::Fixed) { b } else { a })
        }
        _ => form_receiver(value, code)
            .filter(|r| r.utf8_text(code) == Ok(request))
            .map(|_| Text::Form(value)),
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

#[derive(Default)]
pub(super) struct Sites {
    pub(super) sinks: HashMap<usize, Vec<usize>>,
    pub(super) aliased_sources: HashMap<(usize, usize), (usize, usize)>,
}

// Only statements sharing a block with a named os.OpenFile result can write
// this log. Build the two lookups once for the file.
pub(super) fn sites(root: Node, code: &[u8], imports: &[super::imports::GoImport]) -> Sites {
    let mut sites = Sites::default();
    if !["os", "net/http"]
        .iter()
        .all(|path| imports.iter().any(|i| i.path == *path))
        || !imports
            .iter()
            .any(|i| matches!(i.path.as_str(), "fmt" | "io"))
        || !root
            .utf8_text(code)
            .is_ok_and(|text| text.contains(".log") && text.contains("OpenFile"))
    {
        return sites;
    }
    let mut scopes = HashMap::new();
    for decl in descendants(root).filter(|n| n.kind() == "short_var_declaration") {
        let Some(list) = decl.parent().filter(|n| n.kind() == "statement_list") else {
            continue;
        };
        let Some(open) = decl.child_by_field_name("right").and_then(only_child) else {
            continue;
        };
        let Some((pkg, "OpenFile")) = selector_call(open, code) else {
            continue;
        };
        let Some(name) = decl
            .child_by_field_name("left")
            .and_then(|lhs| lhs.named_child(0))
            .and_then(|n| n.utf8_text(code).ok())
        else {
            continue;
        };
        if imported(pkg, "os", code) {
            scopes
                .entry(list.id())
                .or_insert_with(|| (list, HashSet::new()))
                .1
                .insert(name);
        }
    }
    for (list, writers) in scopes.into_values() {
        for stmt in list
            .named_children(&mut list.walk())
            .filter(|n| n.kind() == "expression_statement")
        {
            if let Some(call) = only_child(stmt) {
                record(call, &writers, code, &mut sites);
            }
        }
    }
    sites
}

fn record<'t>(
    call: Node<'t>,
    writers: &HashSet<&str>,
    code: &'t [u8],
    sites: &mut Sites,
) -> Option<()> {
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
    if !writers.contains(writer.utf8_text(code).ok()?) {
        return None;
    }
    let function = append_file(*writer, stmt, code)?;
    let (request, aliased) = request_parameter(function, code)?;
    raw_path(stmt, args, request, code, sites)?;
    let mut start = 1;
    let mut slots = vec![true; args.len()];
    if method == "Fprintf" && args.len() > 1 {
        slots = format_slots(args[0], code)?;
        start = 2;
        if slots.len() != values.len() - start {
            return None;
        }
    }
    let mut raw = Vec::new();
    for (i, (rendered, arg)) in slots.iter().zip(&values[start..]).enumerate() {
        if *rendered && let Some(Text::Form(origin)) = raw_text(*arg, request, code, &mut 32) {
            let pos = start + i;
            raw.push(pos);
            if aliased {
                sites
                    .aliased_sources
                    .insert((call.id(), pos), (origin.start_byte(), origin.end_byte()));
            }
        }
    }
    if !raw.is_empty() {
        sites.sinks.insert(call.id(), raw);
    }
    Some(())
}
