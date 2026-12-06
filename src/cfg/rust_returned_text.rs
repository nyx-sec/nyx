//! Request text interpolated into SQL values or HTML response bodies.
use super::helpers::node_str;
use super::rust_format_dirs::{StringAccessor, method_key};
use super::rust_shell_words::literal;
use crate::ssa::type_facts::TypeKind;
use crate::summary::GlobalSummaries;
use tree_sitter::Node;

pub(crate) const SQL_RULE: &str = "rs.sql.request_text";

pub(crate) const REFRESH_RULE: &str = "rs.redirect.meta_refresh";

pub(crate) const MARKUP_RULE: &str = "rs.html.request_markup";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TemplateKind {
    Sql,
    Markup,
    Refresh,
}

impl TemplateKind {
    pub(crate) fn id(self) -> &'static str {
        match self {
            Self::Sql => SQL_RULE,
            Self::Markup => MARKUP_RULE,
            Self::Refresh => REFRESH_RULE,
        }
    }
    pub(crate) fn capability(self) -> crate::labels::Cap {
        match self {
            Self::Sql => crate::labels::Cap::SQL_QUERY,
            Self::Markup => crate::labels::Cap::HTML_ESCAPE,
            Self::Refresh => crate::labels::Cap::OPEN_REDIRECT,
        }
    }
    pub(crate) fn message(self) -> &'static str {
        match self {
            Self::Sql => "Request data is formatted into a SQL value in the returned text.",
            Self::Refresh => {
                "Request data determines the destination of a refresh in an HTML response."
            }
            Self::Markup => {
                "Request data is formatted into unescaped HTML text in the response body."
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReturnedRequestText {
    pub kind: TemplateKind,
    pub source: usize,
    pub construction: usize,
    accessor: StringAccessor,
    framework_string: bool,
    constructor: Option<StringAccessor>,
}

impl ReturnedRequestText {
    pub(crate) fn confirmed(&self, globals: Option<&GlobalSummaries>, namespace: &str) -> bool {
        let parameter_reaches_return = |method: &StringAccessor, receiver: bool| {
            let global = globals?;
            let key = method_key(method, global, namespace)?;
            // A responder implementation can serialize the body or choose a fixed
            // media type. An inherent constructor alone cannot prove its output.
            if self.kind == TemplateKind::Markup && !receiver {
                let owner = method.receiver_type.rsplit("::").next()?;
                if !global.direct_supertypes_of(key.lang, owner).is_empty() {
                    return Some(false);
                }
            }
            let declaration = global.get(key)?;
            let first = declaration.param_names.first()?;
            let body = global.get_body_shape(key)?;
            Some(
                (first == "self") == receiver
                    && (!receiver || global.get_ssa(key)?.return_type == Some(TypeKind::String))
                    && body.node_meta.get(&0).is_some_and(|entry| {
                        entry.info.rust_forwards_text
                            && (receiver
                                || self.kind == TemplateKind::Sql
                                || entry.info.rust_stores_response_body)
                    }),
            )
        };
        // A framework receiver can have an extension method with the same
        // name as another framework's accessor, even when its result is String.
        ((self.kind == TemplateKind::Sql && self.framework_string)
            || parameter_reaches_return(&self.accessor, true) == Some(true))
            && self
                .constructor
                .as_ref()
                .is_none_or(|ctor| parameter_reaches_return(ctor, false) == Some(true))
    }
}

/// Simple inherent getters copy a receiver field or an entry selected from it.
/// A response constructor must store the supplied string itself. A summary that
/// models general taint also connects lengths and boolean tests to their input.
pub(in crate::cfg) fn forwards_text(func: Node, code: &[u8], returns_string: bool) -> bool {
    let Some(body) = func.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    let mut stmts = body.named_children(&mut cursor).filter(|n| !n.is_extra());
    let Some(value) = stmts.next() else {
        return false;
    };
    if stmts.next().is_some() {
        return false;
    }
    if super::rust_std_names::collection_method_ambiguous() {
        return false;
    }
    if returns_string {
        let owner = func
            .parent()
            .and_then(|n| n.parent())
            .and_then(|n| n.child_by_field_name("type"))
            .and_then(|n| node_str(n, code));
        return owner
            .zip(request_field(value, code))
            .is_some_and(|(owner, field)| super::rust_request::has_string_field(owner, field));
    }
    let Some(ty) = func
        .child_by_field_name("return_type")
        .and_then(|n| node_str(n, code))
    else {
        return false;
    };
    if ty != "Self" {
        return false;
    }
    let Some(params) = func.child_by_field_name("parameters") else {
        return false;
    };
    let Some(param) = params
        .named_child(0)
        .filter(|_| params.named_child_count() == 1)
    else {
        return false;
    };
    let Some(name) = param
        .child_by_field_name("pattern")
        .and_then(|n| identifier(n, code))
    else {
        return false;
    };
    let Some(param_type) = param
        .child_by_field_name("type")
        .and_then(|n| node_str(n, code))
    else {
        return false;
    };
    if param_type != "&str" && !super::language::rust_returns::standard_string_type(param_type) {
        return false;
    }
    let stored = |mut node: Node| {
        if node.kind() == "call_expression" {
            let Some(receiver) = copy_receiver(node, code) else {
                return false;
            };
            node = receiver;
        }
        identifier(node, code) == Some(name)
    };
    match value.kind() {
        "call_expression"
            if value
                .child_by_field_name("function")
                .and_then(|n| node_str(n, code))
                == Some("Self") =>
        {
            value
                .child_by_field_name("arguments")
                .filter(|a| a.named_child_count() == 1)
                .and_then(|a| a.named_child(0))
                .is_some_and(stored)
        }
        "struct_expression"
            if value
                .child_by_field_name("name")
                .and_then(|n| node_str(n, code))
                == Some("Self") =>
        {
            let Some(fields) = value.child_by_field_name("body") else {
                return false;
            };
            let mut found = false;
            let mut cursor = fields.walk();
            for field in fields.named_children(&mut cursor).filter(|n| !n.is_extra()) {
                if field.kind() == "shorthand_field_initializer"
                    && node_str(field, code) == Some(name)
                {
                    found = true;
                } else if let Some(expr) = field.child_by_field_name("value") {
                    if stored(expr) {
                        found = true;
                    } else if !expr.kind().ends_with("_literal") {
                        return false;
                    }
                } else {
                    return false;
                }
            }
            found
        }
        _ => false,
    }
}

fn copy_receiver<'a>(node: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    let (receiver, member, args) = super::rust_format_dirs::method(node, code)?;
    (matches!(member, "clone" | "to_owned" | "to_string") && args.named_child_count() == 0)
        .then_some(receiver)
}

fn request_field<'a>(mut node: Node, code: &'a [u8]) -> Option<&'a str> {
    while node.kind() == "call_expression" {
        let (receiver, member, args) = super::rust_format_dirs::method(node, code)?;
        match member {
            "clone" | "cloned" | "unwrap_or_default" if args.named_child_count() == 0 => {}
            "get"
                if args.named_child_count() == 1
                    && args.named_child(0).is_some_and(|a| {
                        identifier(a, code).is_some() || literal(a, code).is_some()
                    }) => {}
            _ => return None,
        }
        node = receiver;
    }
    if node.kind() != "field_expression" || node.child_by_field_name("value")?.kind() != "self" {
        return None;
    }
    node_str(node.child_by_field_name("field")?, code)
}

/// Walk one straight-line binding from a request read to the returned
/// expression. An intervening guard, reassignment or call needs dataflow proof.
pub(super) fn returned_text(function: Node, code: &[u8]) -> Option<Box<ReturnedRequestText>> {
    if function.kind() != "function_item" || function.has_error() {
        return None;
    }
    let block = function.child_by_field_name("body")?;
    let mut cursor = block.walk();
    let mut statements = block.named_children(&mut cursor).filter(|n| !n.is_extra());
    let source_binding = statements.next()?;
    if source_binding.kind() != "let_declaration" {
        return None;
    }
    let second = statements.next()?;
    let (binding, tail) = if second.kind() == "let_declaration" {
        (Some(second), statements.next()?)
    } else {
        (None, second)
    };
    if statements.next().is_some() {
        return None;
    }
    let source_name = identifier(source_binding.child_by_field_name("pattern")?, code)?;
    let read = source_binding.child_by_field_name("value")?;
    let accessor = super::rust_format_dirs::accessor(read, code)?;
    let method = read.child_by_field_name("function")?;
    let receiver = identifier(method.child_by_field_name("value")?, code)?;
    let args = read.child_by_field_name("arguments")?;
    if !crate::labels::rust_request_text_source(&accessor.method)
        || !args
            .named_children(&mut args.walk())
            .filter(|n| !n.is_extra())
            .all(|n| literal(n, code).is_some())
    {
        return None;
    }
    let request_receiver = crate::labels::receiver_alias_prefix(receiver) == Some("Request");
    if let Some(body) = framework_html_body(tail, function, code)
        && (request_receiver
            || super::rust_request::is_handler_request_type(function, &accessor.receiver_type))
    {
        let mac = match binding {
            Some(binding) => binding
                .child_by_field_name("pattern")
                .and_then(|p| identifier(p, code))
                .filter(|&bound| identifier(body, code) == Some(bound))
                .and_then(|_| binding.child_by_field_name("value")),
            None => Some(body),
        };
        if let Some(mac) = mac
            && refresh_format(mac, code, source_name)
        {
            return Some(Box::new(ReturnedRequestText {
                kind: TemplateKind::Refresh,
                source: read.start_byte(),
                construction: mac.start_byte(),
                accessor,
                framework_string: false,
                constructor: None,
            }));
        }
    }
    if !request_receiver || !super::rust_request::has_handler_shape(function, code) {
        return None;
    }
    let framework_string =
        super::rust_request::is_server_request_type(&accessor.receiver_type, Some(function))
            && source_binding
                .child_by_field_name("type")
                .and_then(|t| node_str(t, code))
                .is_some_and(super::language::rust_returns::standard_string_type);

    let (value, constructor) = returned_value(tail, function, code)?;
    let mac = if let Some(binding) = binding {
        let result_name = identifier(binding.child_by_field_name("pattern")?, code)?;
        if identifier(value, code) != Some(result_name)
            && !format_parts(value, code).is_some_and(|(_, v, _)| v == result_name)
        {
            return None;
        }
        binding.child_by_field_name("value")?
    } else {
        value
    };
    let (left, operand, right) = format_parts(mac, code)?;
    if operand != source_name {
        return None;
    }
    let kind = if constructor.as_ref().is_some_and(|ctor| {
        super::rust_request::is_handler_response_type(function, &ctor.receiver_type)
            && (function.child_by_field_name("type_parameters").is_none()
                || ctor.receiver_type.contains("::"))
    }) && (binding.is_none() || identifier(value, code).is_some())
        && markup_text_position(left, right)
        && super::language::rust_returns::standard_name("format")
    {
        TemplateKind::Markup
    } else {
        let (left, right) = match (left.strip_suffix('\''), right.strip_prefix('\'')) {
            (Some(l), Some(r)) => (l, r),
            _ => (left, right),
        };
        if !crate::auth_analysis::sql_semantics::is_sql_value_at(
            &format!("{left}?{right}"),
            left.len(),
        ) {
            return None;
        }
        TemplateKind::Sql
    };
    Some(Box::new(ReturnedRequestText {
        kind,
        source: read.start_byte(),
        construction: mac.start_byte(),
        accessor,
        framework_string,
        constructor,
    }))
}

/// The returned value itself is a framework responder that sets text/html.
fn framework_html_body<'a>(mut tail: Node<'a>, function: Node, code: &[u8]) -> Option<Node<'a>> {
    if tail.kind() == "expression_statement" {
        tail = tail.named_child(0)?;
        if tail.kind() != "return_expression" {
            return None;
        }
    }
    if tail.kind() == "return_expression" {
        tail = tail.named_child(0)?;
    }
    let callee = tail.child_by_field_name("function")?;
    if tail.kind() != "call_expression"
        || !matches!(callee.kind(), "identifier" | "scoped_identifier")
        || !super::rust_request::html_responder(function, node_str(callee, code)?, code)
    {
        return None;
    }
    let args = tail.child_by_field_name("arguments")?;
    (args.named_child_count() == 1)
        .then(|| args.named_child(0))
        .flatten()
}

fn refresh_format(mac: Node, code: &[u8], source: &str) -> bool {
    let matches = || {
        if !super::rust_request::unshadowed_format(mac, code)
            || !super::language::rust_returns::standard_name("format")
        {
            return None;
        }
        let parts =
            super::expressions::numeric_values::split_format_macro_segments(mac.named_child(1)?);
        let [lit] = parts.first()?.as_slice() else {
            return None;
        };
        if !matches!(lit.kind(), "string_literal" | "raw_string_literal") {
            return None;
        }
        let text = super::literals::rust_literal_value(*lit, code)?;
        let (left, capture) = text.split_once('{')?;
        let (name, right) = capture.split_once('}')?;
        if left.contains('}') || right.contains(['{', '}']) {
            return None;
        }
        match parts.as_slice() {
            [_] if name == source => {}
            [_, arg] => match arg.as_slice() {
                [value] if matches!(name, "" | "0") && identifier(*value, code) == Some(source) => {
                }
                [alias, equals, value]
                    if identifier(*alias, code) == Some(name)
                        && equals.kind() == "="
                        && identifier(*value, code) == Some(source) => {}
                _ => return None,
            },
            _ => return None,
        }
        let hole = &text[left.len()..text.len() - right.len()];
        Some(super::rust_meta_refresh::destination(&text, hole))
    };
    matches() == Some(true)
}

fn identifier<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    (node.kind() == "identifier")
        .then(|| node_str(node, code))
        .flatten()
}

/// One plain Display substitution, either positional or an implicit capture.
fn format_parts<'a>(mac: Node, code: &'a [u8]) -> Option<(&'a str, &'a str, &'a str)> {
    if !super::rust_request::unshadowed_format(mac, code) {
        return None;
    }
    let parts =
        super::expressions::numeric_values::split_format_macro_segments(mac.named_child(1)?);
    let [template] = parts.first()?.as_slice() else {
        return None;
    };
    let template = literal(*template, code)?;
    let (left, hole) = template.split_once('{')?;
    let (capture, right) = hole.split_once('}')?;
    if left.contains('}') || right.contains(['{', '}']) {
        return None;
    }
    let operand = match parts.as_slice() {
        [_] if !capture.is_empty() => capture,
        [_, arg] if capture.is_empty() => {
            let [arg] = arg.as_slice() else { return None };
            identifier(*arg, code)?
        }
        _ => return None,
    };
    Some((left, operand, right))
}

pub(super) fn returned_value<'a>(
    mut tail: Node<'a>,
    function: Node,
    code: &[u8],
) -> Option<(Node<'a>, Option<StringAccessor>)> {
    if tail.kind() == "expression_statement" {
        tail = tail.named_child(0)?;
        if tail.kind() != "return_expression" {
            return None;
        }
    }
    if tail.kind() == "return_expression" {
        tail = tail.named_child(0)?;
    }
    let ty = node_str(function.child_by_field_name("return_type")?, code)?;
    if super::language::rust_returns::standard_string_type(ty) {
        return Some((tail, None));
    }
    let callee = tail.child_by_field_name("function")?;
    if tail.kind() != "call_expression"
        || callee.kind() != "scoped_identifier"
        || node_str(callee.child_by_field_name("path")?, code)? != ty
    {
        return None;
    }
    let method = node_str(callee.child_by_field_name("name")?, code)?;
    let args = tail.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args.named_children(&mut cursor).filter(|n| !n.is_extra());
    let mut value = args.next()?;
    if args.next().is_some() {
        return None;
    }
    if value.kind() == "reference_expression" {
        value = value.child_by_field_name("value")?;
    }
    Some((
        value,
        Some(StringAccessor {
            receiver_type: ty.to_owned(),
            method: method.to_owned(),
        }),
    ))
}

/// A sequence of ordinary open tags surrounds the hole, with the corresponding
/// closing tags on the other side. Raw-text and foreign content need separate
/// HTML, JavaScript or CSS context checks.
fn markup_text_position(mut before: &str, mut after: &str) -> bool {
    if before.len() + after.len() > 4096 {
        return false;
    }
    before = before.trim_start();
    after = after.trim_end();
    let mut opened = smallvec::SmallVec::<[&str; 4]>::new();
    while let Some(rest) = before.strip_prefix('<') {
        let Some((name, tail)) = rest.split_once('>') else {
            return false;
        };
        if opened.len() == 16
            || !matches!(
                name,
                "html"
                    | "body"
                    | "main"
                    | "article"
                    | "section"
                    | "div"
                    | "span"
                    | "p"
                    | "strong"
                    | "em"
                    | "label"
                    | "li"
                    | "ul"
                    | "ol"
                    | "h1"
                    | "h2"
                    | "h3"
                    | "h4"
                    | "h5"
                    | "h6"
                    | "pre"
                    | "code"
                    | "blockquote"
                    | "header"
                    | "footer"
                    | "aside"
                    | "nav"
            )
        {
            return false;
        }
        opened.push(name);
        before = tail.trim_start();
    }
    if opened.is_empty() || before.contains(['<', '>']) {
        return false;
    }
    // Consume the outer tags from the end, leaving only literal text after the hole.
    for name in opened {
        let Some((remaining, last)) = after.rsplit_once("</") else {
            return false;
        };
        if last.strip_suffix('>') != Some(name) {
            return false;
        }
        after = remaining.trim_end();
    }
    !after.contains(['<', '>'])
}

/// Restrict a response body's construction proof to an ordinary body field and
/// an optional literal HTTP status. Explicit media, encodings and other response
/// metadata require their own semantics.
pub(in crate::cfg) fn stores_response_body(function: Node, code: &[u8]) -> bool {
    let get = || {
        let params = function.child_by_field_name("parameters")?;
        let param = identifier(params.named_child(0)?.child_by_field_name("pattern")?, code)?;
        let body = function.child_by_field_name("body")?;
        let value = body.named_child(0)?;
        if value.kind() != "struct_expression" {
            return None;
        }
        let fields = value.child_by_field_name("body")?;
        let mut found = false;
        for field in fields
            .named_children(&mut fields.walk())
            .filter(|n| !n.is_extra())
        {
            if field.kind() == "shorthand_field_initializer" {
                if node_str(field, code)? != "body" || param != "body" {
                    return None;
                }
                found = true;
                continue;
            }
            let key = node_str(field.child_by_field_name("field")?, code)?;
            let value = field.child_by_field_name("value")?;
            match key {
                "body" => {
                    let stored = if value.kind() == "call_expression" {
                        copy_receiver(value, code)?
                    } else {
                        value
                    };
                    if identifier(stored, code)? != param {
                        return None;
                    }
                    found = true;
                }
                "status" => {
                    let status = node_str(value, code)?.parse::<u16>().ok()?;
                    if !(200..600).contains(&status) || matches!(status, 204 | 205 | 304) {
                        return None;
                    }
                }
                _ => return None,
            }
        }
        Some(found)
    };
    get() == Some(true)
}
