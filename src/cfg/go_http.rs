//! Response headers and status codes in Go handlers.

use super::fast_kind::FastKind;
use super::go_import_at;
use crate::patterns::go_jwt::{Binding, sole_binding, sole_local_binding};
use tree_sitter::Node;

const MAX_DEPTH: usize = 8;

/// A response header method call on a named receiver with a literal key.
pub(super) fn header_write<'t, 'c>(
    call: Node<'t>,
    code: &'c [u8],
) -> Option<(Node<'t>, &'c str, Node<'t>)> {
    let (header, method) = selector_call(call, code)?;
    let (writer, "Header") = selector_call(header, code)? else {
        return None;
    };
    if !matches!(method, "Set" | "Add")
        || writer.fkind() != "identifier"
        || header.child_by_field_name("arguments")?.named_child_count() != 0
    {
        return None;
    }
    let [key, value] = two_children(call.child_by_field_name("arguments")?)?;
    Some((writer, string_literal(key, code)?, value))
}

/// The candidate is the only Location value on this response when its
/// first final WriteHeader sends a redirect. Header aliases share one map.
pub(super) fn redirects_response<'t>(call: Node<'t>, code: &'t [u8]) -> Option<()> {
    let (header, method @ ("Set" | "Add")) = selector_call(call, code)? else {
        return None;
    };
    let args = call.child_by_field_name("arguments")?;
    let [key, payload] = two_children(args)?;
    if !string_literal(key, code)?.eq_ignore_ascii_case("Location") {
        return None;
    }
    let statement = call
        .parent()
        .filter(|n| n.fkind() == "expression_statement")?;
    let mut path = Vec::new();
    let mut stop = statement;
    let parameters = loop {
        let list = stop.parent().filter(|n| n.fkind() == "statement_list")?;
        path.push((list, stop));
        let parent = list.parent()?.parent()?;
        if parent.fkind() != "if_statement" {
            break parent.child_by_field_name("parameters")?;
        }
        stop = parent;
    };

    let next = std::iter::successors(statement.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())?;
    expression_call(next)?;
    // Resolve a header map alias through its local bindings to the writer
    // whose Header method created it.
    let mut owner = header;
    let mut root = None;
    for _ in 0..MAX_DEPTH {
        if let Some((writer, "Header")) = selector_call(owner, code) {
            root = writer_parameter(writer, parameters, code);
            break;
        }
        if owner.fkind() != "identifier" {
            return None;
        }
        let Binding::Value(origin) = sole_binding(owner, owner.utf8_text(code).ok()?, owner, code)?
        else {
            return None;
        };
        owner = origin;
    }
    let root = root?;
    let mut response = Response {
        writers: vec![root],
        headers: Vec::new(),
        has_location: false,
        code,
    };
    for (list, stop) in path.into_iter().rev() {
        let mut cursor = list.walk();
        for prior in list
            .named_children(&mut cursor)
            .take_while(|n| n.start_byte() < stop.start_byte())
        {
            if !response.observe(prior, false) {
                return None;
            }
        }
        if stop != statement
            && ["initializer", "condition"]
                .into_iter()
                .filter_map(|f| stop.child_by_field_name(f))
                .any(|n| response.used(n))
        {
            return None;
        }
    }
    if !response.header(header)
        || response.used(payload)
        || (method == "Add" && response.has_location)
    {
        return None;
    }
    // Follow header edits and interim responses to this writer's first
    // final status. Unknown operations or control flow do not prove a commit.
    for next in
        std::iter::successors(Some(next), |n| n.next_named_sibling()).filter(|n| !n.is_extra())
    {
        let operation = expression_call(next)?;
        let (receiver, action) = selector_call(operation, code)?;
        if action == "WriteHeader" && response.writer(receiver) {
            let status = only_child(operation.child_by_field_name("arguments")?)?;
            if !informational(status, code) {
                return status_matches(
                    status,
                    code,
                    &["301", "302", "303", "307", "308"],
                    &[
                        "StatusMovedPermanently",
                        "StatusFound",
                        "StatusSeeOther",
                        "StatusTemporaryRedirect",
                        "StatusPermanentRedirect",
                    ],
                )
                .then_some(());
            }
        } else if !response.observe(next, true) {
            return None;
        }
    }
    None
}

fn expression_call(statement: Node) -> Option<Node> {
    (statement.fkind() == "expression_statement")
        .then(|| only_child(statement))
        .flatten()
}

struct Response<'a> {
    writers: Vec<&'a str>,
    headers: Vec<&'a str>,
    has_location: bool,
    code: &'a [u8],
}

impl<'a> Response<'a> {
    fn named(&self, node: Node, names: &[&str]) -> bool {
        node.fkind() == "identifier" && node.utf8_text(self.code).is_ok_and(|s| names.contains(&s))
    }

    fn writer(&self, node: Node) -> bool {
        self.named(node, &self.writers)
    }

    fn header(&self, node: Node) -> bool {
        self.named(node, &self.headers)
            || selector_call(node, self.code).is_some_and(|(r, m)| {
                m == "Header"
                    && self.writer(r)
                    && node
                        .child_by_field_name("arguments")
                        .is_some_and(|a| a.named_child_count() == 0)
            })
    }

    /// Record a known writer or header operation. After the candidate, fail
    /// closed on any change to Location, including duplicate values.
    fn observe(&mut self, stmt: Node, after: bool) -> bool {
        if stmt.fkind() == "short_var_declaration"
            && let Some(from) = stmt.child_by_field_name("right").and_then(only_child)
            && let Some(to) = stmt.child_by_field_name("left").and_then(only_child)
            && to.fkind() == "identifier"
            && !self.used(to)
            && let Ok(name) = to.utf8_text(self.code)
        {
            if self.writer(from) {
                self.writers.push(name);
                return true;
            }
            if self.header(from) {
                self.headers.push(name);
                return true;
            }
        }
        if let Some(call) = expression_call(stmt)
            && let Some((r, method)) = selector_call(call, self.code)
            && let Some(args) = call.child_by_field_name("arguments")
        {
            if method == "WriteHeader" && self.writer(r) {
                return only_child(args).is_some_and(|s| informational(s, self.code));
            }
            if self.header(r) && matches!(method, "Set" | "Add" | "Del") && !self.used(args) {
                let key = args
                    .named_child(0)
                    .and_then(|k| string_literal(k, self.code));
                if key.is_some_and(|s| !s.eq_ignore_ascii_case("Location")) {
                    return true;
                }
                if after {
                    return false;
                }
                if method != "Del" || key.is_some() {
                    self.has_location = method != "Del";
                }
                return true;
            }
        }
        !after && !matches!(stmt.fkind(), "return_statement" | "goto_statement") && !self.used(stmt)
    }

    fn used(&self, root: Node) -> bool {
        let mut stack = vec![root];
        while let Some(n) = stack.pop() {
            if self.writer(n) || self.named(n, &self.headers) {
                return true;
            }
            if let Some((r, "Get")) = selector_call(n, self.code)
                && self.header(r)
                && let Some(args) = n.child_by_field_name("arguments")
            {
                stack.push(args);
                continue;
            }
            // A straight-line if arm ending in return cannot reach the header.
            if n.parent() == Some(root) && simple_return_arm(n) {
                continue;
            }
            stack.extend(n.named_children(&mut n.walk()));
        }
        false
    }
}

pub(super) fn simple_return_arm(block: Node) -> bool {
    if block.fkind() != "block" || !block.parent().is_some_and(|p| p.fkind() == "if_statement") {
        return false;
    }
    let Some(list) = block
        .named_child(0)
        .filter(|n| n.fkind() == "statement_list")
    else {
        return false;
    };
    let mut cursor = list.walk();
    let mut stmts = list.named_children(&mut cursor).filter(|n| !n.is_extra());
    stmts
        .find(|s| s.fkind() != "expression_statement")
        .is_some_and(|s| s.fkind() == "return_statement")
        && stmts.next().is_none()
}

fn informational(status: Node, code: &[u8]) -> bool {
    // net/http commits 101 as the final response. Other 1xx responses
    // send the current headers and leave the header map open for the final status.
    status_is(
        status,
        code,
        |n| {
            n.len() == 3
                && n.starts_with('1')
                && n != "101"
                && n.bytes().all(|b| b.is_ascii_digit())
        },
        &["StatusContinue", "StatusProcessing", "StatusEarlyHints"],
    )
}

fn writer_parameter<'t>(mut name: Node<'t>, parameters: Node, code: &'t [u8]) -> Option<&'t str> {
    for _ in 0..MAX_DEPTH {
        let text = name.utf8_text(code).ok()?;
        match sole_local_binding(name, text, code)? {
            Binding::Param(ty) => {
                return (parameters.start_byte() <= ty.start_byte()
                    && ty.end_byte() <= parameters.end_byte()
                    && is_writer_type(ty, code).is_some())
                .then_some(text);
            }
            Binding::Value(alias)
                if alias.fkind() == "identifier" && alias.end_byte() < name.start_byte() =>
            {
                name = alias
            }
            _ => return None,
        }
    }
    None
}

fn is_writer_type<'t>(mut ty: Node<'t>, code: &'t [u8]) -> Option<()> {
    for _ in 0..MAX_DEPTH {
        match ty.fkind() {
            "qualified_type" => {
                return (ty.child_by_field_name("name")?.utf8_text(code) == Ok("ResponseWriter")
                    && go_import_at(ty.child_by_field_name("package")?, code)?.path == "net/http")
                    .then_some(());
            }
            "type_identifier" => {
                let name = ty.utf8_text(code).ok()?;
                // A type parameter or local declaration can shadow a file alias.
                if crate::labels::go_name_bound_locally(ty, name, code) {
                    return None;
                }
                ty = super::go_decode_target::file_type_decl(name, ty, code)?;
                if ty.parent()?.fkind() != "type_alias" {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

/// Resolve only a local's unique earlier binding. This keeps a status code
/// in another scope, a reassignment or an argument expression from counting.
pub(crate) fn status_matches<'t>(
    value: Node<'t>,
    bytes: &'t [u8],
    codes: &[&str],
    names: &[&str],
) -> bool {
    status_is(value, bytes, |n| codes.contains(&n), names)
}

fn status_is<'t>(
    mut value: Node<'t>,
    bytes: &'t [u8],
    number_matches: impl Fn(&str) -> bool,
    names: &[&str],
) -> bool {
    for _ in 0..MAX_DEPTH {
        value = crate::patterns::go_jwt::unparen(value);
        match value.kind() {
            "int_literal" => return value.utf8_text(bytes).is_ok_and(number_matches),
            "selector_expression" => {
                return value
                    .child_by_field_name("field")
                    .is_some_and(|field| field.utf8_text(bytes).is_ok_and(|s| names.contains(&s)))
                    && value
                        .child_by_field_name("operand")
                        .and_then(|pkg| go_import_at(pkg, bytes))
                        .is_some_and(|pkg| pkg.path == "net/http");
            }
            "identifier" => {
                let Some(Binding::Value(origin)) = sole_binding(
                    value,
                    value.utf8_text(bytes).unwrap_or_default(),
                    value,
                    bytes,
                ) else {
                    return false;
                };
                value = origin;
            }
            _ => return false,
        }
    }
    false
}

pub(super) fn is_read_all(call: Node, code: &[u8]) -> bool {
    selector_call(call, code).is_some_and(|(q, method)| {
        method == "ReadAll"
            && go_import_at(q, code).is_some_and(|i| matches!(i.path.as_str(), "io" | "io/ioutil"))
    })
}

pub(super) fn selector_call<'n, 'c>(call: Node<'n>, code: &'c [u8]) -> Option<(Node<'n>, &'c str)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let sel = call.child_by_field_name("function")?;
    if sel.fkind() != "selector_expression" {
        return None;
    }
    Some((
        sel.child_by_field_name("operand")?,
        sel.child_by_field_name("field")?.utf8_text(code).ok()?,
    ))
}

pub(super) fn string_literal<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let text = node.utf8_text(code).ok()?;
    let quote = match node.fkind() {
        "interpreted_string_literal" if !text.contains('\\') => '"',
        "raw_string_literal" => '`',
        _ => return None,
    };
    text.strip_prefix(quote)?.strip_suffix(quote)
}

pub(super) fn only_child(node: Node) -> Option<Node> {
    (node.named_child_count() == 1)
        .then(|| node.named_child(0))
        .flatten()
}

pub(super) fn two_children(node: Node) -> Option<[Node; 2]> {
    if node.named_child_count() != 2 {
        return None;
    }
    Some([node.named_child(0)?, node.named_child(1)?])
}
