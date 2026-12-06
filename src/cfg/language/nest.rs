use crate::cfg::*;
use std::cell::Cell;

thread_local! {
    static DECORATOR_METADATA: Cell<bool> = const { Cell::new(false) };
}

pub(crate) struct DecoratorMetadataScope(bool);

impl DecoratorMetadataScope {
    pub(crate) fn enter(enabled: bool) -> Self {
        Self(DECORATOR_METADATA.replace(enabled))
    }
}

impl Drop for DecoratorMetadataScope {
    fn drop(&mut self) {
        DECORATOR_METADATA.set(self.0);
    }
}

const ROUTES: &[&str] = &[
    "Get", "Post", "Put", "Patch", "Delete", "Options", "Head", "All",
];
const REQUEST_PARAMS: &[&str] = &["Body", "Headers", "Param", "Query", "Req", "Request"];

type Imports<'a> = HashMap<&'a str, &'a str>;

struct NestRoute<'a, 't> {
    imports: Imports<'a>,
    decorators: Vec<(&'a str, Node<'t>)>,
    class: Node<'t>,
}

pub(in crate::cfg) fn named_imports<'a>(root: Node, code: &'a [u8], module: &str) -> Imports<'a> {
    let mut locals = HashMap::new();
    for statement in root.named_children(&mut root.walk()) {
        if statement.fkind() != "import_statement"
            || statement
                .children(&mut statement.walk())
                .any(|node| node.fkind() == "type")
            || !statement
                .child_by_field_name("source")
                .and_then(|source| source.utf8_text(code).ok())
                .is_some_and(|source| source.trim_matches(['\'', '"']) == module)
        {
            continue;
        }
        let Some(clause) = statement
            .named_children(&mut statement.walk())
            .find(|node| node.fkind() == "import_clause")
        else {
            continue;
        };
        let Some(named) = clause
            .named_children(&mut clause.walk())
            .find(|node| node.fkind() == "named_imports")
        else {
            continue;
        };
        for binding in named
            .named_children(&mut named.walk())
            .filter(|node| node.fkind() == "import_specifier")
        {
            if binding
                .children(&mut binding.walk())
                .any(|node| node.fkind() == "type")
            {
                continue;
            }
            if let Some(name) = binding
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(code).ok())
            {
                let local = binding
                    .child_by_field_name("alias")
                    .and_then(|alias| alias.utf8_text(code).ok())
                    .unwrap_or(name);
                locals.insert(local, name);
            }
        }
    }
    locals
}

mod project;
pub(in crate::cfg) use project::{NestControllers, NestFile, express_controllers, project_file};

fn decorator_call<'a, 't>(
    node: Node<'t>,
    code: &'a [u8],
    imports: &Imports<'a>,
) -> Option<(&'a str, Node<'t>)> {
    let call = node
        .named_child(0)
        .filter(|node| node.fkind() == "call_expression")?;
    let name = call.child_by_field_name("function")?.utf8_text(code).ok()?;
    Some((*imports.get(name)?, call))
}

fn controller_route<'a, 't>(method: Node<'t>, code: &'a [u8]) -> Option<NestRoute<'a, 't>> {
    if !crate::cfg::js_http_context::nest_common()
        || method.fkind() != "method_definition"
        || method
            .children(&mut method.walk())
            .any(|n| matches!(n.fkind(), "static" | "*" | "get" | "set"))
    {
        return None;
    }
    let class = method
        .parent()?
        .parent()
        .filter(|node| node.fkind() == "class_declaration")?;
    let owner = class.parent()?;
    let root = if owner.fkind() == "export_statement" {
        owner.parent()?
    } else {
        owner
    };
    if root.fkind() != "program" {
        return None;
    }
    // The TypeScript grammar stores method decorators as siblings in the class body.
    let decorators: Vec<_> = std::iter::successors(method.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .take_while(|node| matches!(node.fkind(), "decorator" | "comment"))
    .filter(|node| node.fkind() == "decorator")
    .collect();
    if decorators.is_empty() {
        return None;
    }
    let imports = named_imports(root, code, "@nestjs/common");
    let is_controller = [class, owner].into_iter().any(|declaration| {
        declaration
            .children_by_field_name("decorator", &mut declaration.walk())
            .any(|decorator| {
                decorator_call(decorator, code, &imports)
                    .is_some_and(|(name, _)| name == "Controller")
            })
    });
    if !is_controller {
        return None;
    }
    // TypeScript applies decorators from the method outward. A decorator
    // written first sets the final value of single-valued Nest metadata.
    let decorators: Vec<_> = decorators
        .into_iter()
        .rev()
        .filter_map(|node| decorator_call(node, code, &imports))
        .collect();
    decorators
        .iter()
        .any(|(name, _)| ROUTES.contains(name))
        .then_some(NestRoute {
            imports,
            decorators,
            class,
        })
}

pub(in crate::cfg) fn request_sources(
    method: Node,
    code: &[u8],
) -> Vec<(String, Cap, (usize, usize))> {
    let Some(route) = controller_route(method, code) else {
        return Vec::new();
    };
    let Some(params) = method.child_by_field_name("parameters") else {
        return Vec::new();
    };
    params
        .named_children(&mut params.walk())
        .filter_map(|parameter| {
            let binding = parameter
                .child_by_field_name("pattern")
                .or_else(|| parameter.child_by_field_name("name"))?;
            if binding.fkind() != "identifier" {
                return None;
            }
            // Optional pipes can change a value before it reaches the handler.
            let role = parameter
                .children_by_field_name("decorator", &mut parameter.walk())
                .find_map(|decorator| {
                    let (name, call) = decorator_call(decorator, code, &route.imports)?;
                    let args = call.child_by_field_name("arguments")?;
                    let mut cursor = args.walk();
                    let mut args = args
                        .named_children(&mut cursor)
                        .filter(|node| !node.is_extra());
                    (REQUEST_PARAMS.contains(&name)
                        && args
                            .next()
                            .is_none_or(|arg| arg.fkind() == "string" && args.next().is_none()))
                    .then_some(name)
                })?;
            let mut caps = Cap::HTML_ESCAPE;
            if matches!(role, "Body" | "Headers" | "Param" | "Query")
                && parameter
                    .children_by_field_name("decorator", &mut parameter.walk())
                    .take(2)
                    .count()
                    == 1
            {
                caps |= Cap::FILE_IO;
                if route.decorators.iter().any(|(name, _)| *name == "Redirect") {
                    caps |= Cap::OPEN_REDIRECT;
                }
            }
            let name = binding.utf8_text(code).ok()?;
            Some((
                name.into(),
                caps,
                (parameter.start_byte(), parameter.end_byte()),
            ))
        })
        .collect()
}

fn html_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
}

/// A missing value means the header is unset. Missing proof means a dynamic
/// header name or value, or more than one setting for the same header.
fn response_header(decorators: &[(&str, Node)], name: &str, code: &[u8]) -> Option<Option<String>> {
    let mut value = None;
    for (_, call) in decorators.iter().filter(|(name, _)| *name == "Header") {
        let args = extract_arg_string_literals(*call, code);
        let [Some(header), argument] = args.as_slice() else {
            return None;
        };
        if header.contains('\\') {
            return None;
        }
        if header.eq_ignore_ascii_case(name) {
            if value.is_some() {
                return None;
            }
            value = Some(argument.clone()?);
        }
    }
    Some(value)
}

fn reads_http_metadata(binding: Node, request: bool, code: &[u8]) -> bool {
    let Some(member) = binding.parent().filter(|node| {
        node.fkind() == "member_expression" && node.child_by_field_name("object") == Some(binding)
    }) else {
        return false;
    };
    let scalars: &[&str] = if request {
        &[
            "path",
            "url",
            "originalUrl",
            "baseUrl",
            "method",
            "protocol",
            "hostname",
            "ip",
            "secure",
            "xhr",
        ]
    } else {
        &[
            "statusCode",
            "statusMessage",
            "headersSent",
            "writableEnded",
        ]
    };
    member
        .child_by_field_name("property")
        .and_then(|key| node_str(key, code))
        .is_some_and(|property| scalars.contains(&property))
        && member.parent().is_some_and(|parent| {
            matches!(
                parent.fkind(),
                "template_substitution"
                    | "binary_expression"
                    | "ternary_expression"
                    | "arguments"
                    | "return_statement"
            )
        })
}

fn response_binding_is_passive(
    param: Node,
    params: Node,
    method: Node,
    request: bool,
    code: &[u8],
) -> bool {
    let (Some(binding), Some(body)) = (
        param.child_by_field_name("pattern"),
        method.child_by_field_name("body"),
    ) else {
        return false;
    };
    let mut cursor = params.walk();
    let defaults = params
        .named_children(&mut cursor)
        .filter_map(|p| p.child_by_field_name("value"));
    std::iter::once(body).chain(defaults).all(|scope| {
        literals::js_binding_reads_match(binding, scope, code, |node| {
            reads_http_metadata(node, request, code)
        })
    })
}

fn uses_managed_response(
    method: Node,
    route: &NestRoute<'_, '_>,
    check_headers: bool,
    implicit_body: bool,
    code: &[u8],
) -> bool {
    if route
        .decorators
        .iter()
        .any(|(name, _)| matches!(*name, "Render" | "Redirect"))
        || route
            .decorators
            .iter()
            .find(|(name, _)| ROUTES.contains(name))
            .is_some_and(|(name, _)| *name == "Head")
    {
        return false;
    }
    method
        .child_by_field_name("parameters")
        .is_none_or(|params| {
            !params.named_children(&mut params.walk()).any(|param| {
                param
                    .children_by_field_name("decorator", &mut param.walk())
                    .any(|decorator| {
                        decorator_call(decorator, code, &route.imports).is_some_and(
                            |(name, call)| {
                                if name == "Next" {
                                    return true;
                                }
                                let request = match name {
                                    "Res" | "Response" if !response_passthrough(call, code) => {
                                        return true;
                                    }
                                    "Req" | "Request" if implicit_body => true,
                                    "Res" | "Response" => false,
                                    _ => return false,
                                };
                                // These bindings expose the response and can change its headers.
                                check_headers
                                    && !response_binding_is_passive(
                                        param, params, method, request, code,
                                    )
                            },
                        )
                    })
            })
        })
}

fn response_passthrough(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut positional = args
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let Some(options) = positional.next().filter(|node| node.fkind() == "object") else {
        return false;
    };
    if positional.next().is_some() {
        return false;
    }
    let mut cursor = options.walk();
    let fields: Vec<_> = options
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra())
        .collect();
    let [field] = fields.as_slice() else {
        return false;
    };
    field.fkind() == "pair"
        && field
            .child_by_field_name("key")
            .and_then(|key| key.utf8_text(code).ok())
            == Some("passthrough")
        && field
            .child_by_field_name("value")
            .is_some_and(|value| value.fkind() == "true")
}

fn string_literal<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    if node.fkind() != "string" {
        return None;
    }
    let raw = node_str(node, code)?;
    raw.get(1..raw.len().checked_sub(1)?)
}

fn inline_disposition(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|kind| kind.trim().eq_ignore_ascii_case("inline"))
}

fn stream_html_options(
    options: Option<Node>,
    content_type: Option<&str>,
    disposition: Option<&str>,
    code: &[u8],
) -> bool {
    let mut options_html = None;
    let mut options_inline = None;
    if let Some(options) = options {
        if options.fkind() != "object" {
            return false;
        }
        for field in options
            .named_children(&mut options.walk())
            .filter(|node| !node.is_extra())
        {
            let Some(key) = field.child_by_field_name("key") else {
                return false;
            };
            let key = match key.fkind() {
                "property_identifier" => key.utf8_text(code).ok(),
                "string" => string_literal(key, code),
                _ => None,
            };
            let value = field
                .child_by_field_name("value")
                .and_then(|value| string_literal(value, code));
            match key {
                Some("type") if options_html.is_none() => {
                    options_html = Some(value.is_some_and(html_type));
                }
                Some("disposition") if options_inline.is_none() => {
                    options_inline = Some(value.is_some_and(inline_disposition));
                }
                Some("length") => {}
                _ => return false,
            }
        }
    }
    // Nest's adapters only apply stream options when the corresponding
    // response header has not already been set.
    content_type.map_or(options_html.unwrap_or(false), html_type)
        && disposition.map_or(options_inline.unwrap_or(true), inline_disposition)
}

fn stream_bindings_are_stable(root: Node, constructor: &str, code: &[u8]) -> bool {
    let mut pending = vec![root];
    while let Some(node) = pending.pop() {
        let kind = node.fkind();
        if kind == "with_statement" {
            return false;
        }
        if matches!(
            kind,
            "identifier"
                | "type_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) {
            let Some(name) = node_str(node, code) else {
                return false;
            };
            if name == "eval" || name.contains("\\u") {
                return false;
            }
            if name == constructor || name == "Buffer" {
                let Some(parent) = node.parent() else {
                    return false;
                };
                let stable = match (name == constructor, parent.fkind()) {
                    (_, _) if kind == "type_identifier" => !matches!(
                        parent.fkind(),
                        "class_declaration" | "abstract_class_declaration"
                    ),
                    (true, "import_specifier") => true,
                    (true, "new_expression") => {
                        parent.child_by_field_name("constructor") == Some(node)
                    }
                    (false, "import_specifier") => {
                        std::iter::successors(Some(parent), |n| n.parent())
                            .find(|n| n.fkind() == "import_statement")
                            .and_then(|import| import.child_by_field_name("source"))
                            .and_then(|source| string_literal(source, code))
                            .is_some_and(|module| matches!(module, "node:buffer" | "buffer"))
                            && parent.child_by_field_name("name") == Some(node)
                    }
                    (false, "member_expression") => {
                        parent.child_by_field_name("object") == Some(node)
                            && parent.parent().is_some_and(|call| {
                                call.fkind() == "call_expression"
                                    && call.child_by_field_name("function") == Some(parent)
                            })
                    }
                    _ => false,
                };
                if !stable {
                    return false;
                }
            }
        }
        pending.extend(node.named_children(&mut node.walk()));
    }
    true
}

fn stream_html_payload<'t>(
    expr: Node<'t>,
    route: &NestRoute<'_, '_>,
    content_type: Option<&str>,
    code: &[u8],
) -> Option<Node<'t>> {
    let constructor = expr.child_by_field_name("constructor")?;
    let name = constructor.utf8_text(code).ok()?;
    if route.imports.get(name) != Some(&"StreamableFile") {
        return None;
    }
    let args = expr.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let buffer = args
        .next()
        .filter(|node| node.fkind() == "call_expression")?;
    let options = args.next();
    if args.next().is_some() {
        return None;
    }
    let callee = buffer.child_by_field_name("function")?;
    if callee.fkind() != "member_expression"
        || callee.child_by_field_name("object")?.utf8_text(code).ok()? != "Buffer"
        || callee
            .child_by_field_name("property")?
            .utf8_text(code)
            .ok()?
            != "from"
    {
        return None;
    }
    let args = buffer.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let payload = args
        .next()
        .filter(|node| node.fkind() != "spread_element")?;
    if args
        .next()
        .is_some_and(|encoding| !matches!(string_literal(encoding, code), Some("utf8" | "utf-8")))
        || args.next().is_some()
    {
        return None;
    }
    let disposition = response_header(&route.decorators, "content-disposition", code)?;
    let root = std::iter::successors(Some(expr), |node| node.parent()).last()?;
    (stream_html_options(options, content_type, disposition.as_deref(), code)
        && stream_bindings_are_stable(root, name, code))
    .then_some(payload)
}

fn redirect_property<'t>(expr: Node<'t>, decorator: Node, code: &[u8]) -> Option<Node<'t>> {
    if expr.fkind() != "object" {
        return None;
    }
    let args = decorator.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let args: Vec<_> = args
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .collect();
    // Nest activates redirect metadata only for a string decorator URL.
    if args.len() > 2 || args.first().is_some_and(|n| n.fkind() != "string") {
        return None;
    }
    let mut url = None;
    let mut status = None;
    let mut unknown_status = false;
    for field in expr
        .named_children(&mut expr.walk())
        .filter(|n| !n.is_extra())
    {
        let (key, value) = match field.fkind() {
            "spread_element" => {
                url = None;
                status = None;
                unknown_status = true;
                continue;
            }
            "shorthand_property_identifier" => (node_str(field, code)?, field),
            "pair" => {
                let key = field.child_by_field_name("key")?;
                let name = match key.fkind() {
                    "property_identifier" => node_str(key, code)?,
                    "string" => string_literal(key, code).filter(|s| !s.contains('\\'))?,
                    _ => return None,
                };
                (name, field.child_by_field_name("value")?)
            }
            _ => return None,
        };
        match key {
            "url" => url = Some(value),
            "statusCode" => {
                status = Some(value);
                unknown_status = false;
            }
            "__proto__" => return None,
            _ => {}
        }
    }
    let fallback = |n: &Node| {
        matches!(
            node_str(*n, code),
            Some("0" | "null" | "false" | "''" | "\"\"")
        )
    };
    let effective = status
        .filter(|n| !fallback(n))
        .or_else(|| args.get(1).copied())
        .filter(|n| !fallback(n));
    if unknown_status
        || effective.is_some_and(|node| {
            !matches!(
                node_str(node, code),
                Some("300" | "301" | "302" | "303" | "307" | "308")
            )
        })
    {
        return None;
    }
    url
}

fn fixed_redirect_origin(expr: Node, code: &[u8]) -> bool {
    use crate::abstract_interp::string_domain::{
        prefix_is_host_preserving_reference, prefix_locks_origin,
    };
    let expr = conditions::unwrap_parens(expr);
    let fixed = |prefix: &str| {
        !prefix.contains('\\')
            && !prefix.chars().any(char::is_control)
            && (prefix_is_host_preserving_reference(prefix)
                || (prefix.starts_with("http://") || prefix.starts_with("https://"))
                    && prefix_locks_origin(prefix))
    };
    let mut pending = vec![expr];
    while let Some(expr) = pending.pop() {
        let expr = conditions::unwrap_parens(expr);
        match expr.fkind() {
            "ternary_expression" => {
                let (Some(yes), Some(no)) = (
                    expr.child_by_field_name("consequence"),
                    expr.child_by_field_name("alternative"),
                ) else {
                    return false;
                };
                pending.extend([yes, no]);
            }
            "binary_expression"
                if expr
                    .child_by_field_name("operator")
                    .is_some_and(|n| n.fkind() == "+") =>
            {
                let Some(left) = expr.child_by_field_name("left") else {
                    return false;
                };
                pending.push(left);
            }
            "string" if string_literal(expr, code).is_some_and(fixed) => {}
            _ if arg_prefix_of_expression(expr, "typescript", code)
                .as_deref()
                .is_some_and(fixed) => {}
            _ => return false,
        }
    }
    true
}

fn collect_redirect_uses(expr: Node, code: &[u8], out: &mut Vec<String>) {
    let expr = conditions::unwrap_parens(expr);
    if fixed_redirect_origin(expr, code) {
        return;
    }
    match expr.fkind() {
        "binary_expression"
            if expr
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.fkind(), "||" | "??")) =>
        {
            for field in ["left", "right"] {
                if let Some(value) = expr.child_by_field_name(field) {
                    collect_redirect_uses(value, code, out);
                }
            }
        }
        "ternary_expression" => {
            for field in ["consequence", "alternative"] {
                if let Some(value) = expr.child_by_field_name(field) {
                    collect_redirect_uses(value, code, out);
                }
            }
        }
        "identifier"
        | "shorthand_property_identifier"
        | "member_expression"
        | "binary_expression"
        | "template_string" => collect_html_uses(expr, code, out, false),
        _ => {}
    }
}

fn string_response(expr: Node, method: Node, code: &[u8]) -> bool {
    string_response_operand(expr)
        || (matches!(expr.fkind(), "identifier" | "member_expression")
            && method
                .child_by_field_name("return_type")
                .and_then(|ty| ty.named_child(0))
                .and_then(|ty| node_str(ty, code))
                .is_some_and(|ty| matches!(ty, "string" | "Promise<string>")))
}

fn string_response_operand(node: Node) -> bool {
    let node = conditions::unwrap_parens(node);
    matches!(node.fkind(), "string" | "template_string")
        || (node.fkind() == "ternary_expression"
            && ["consequence", "alternative"].iter().all(|field| {
                node.child_by_field_name(field)
                    .is_some_and(string_response_operand)
            }))
        || (node.fkind() == "binary_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| op.fkind() == "+")
            && ["left", "right"]
                .iter()
                .filter_map(|field| node.child_by_field_name(*field))
                .any(string_response_operand))
}

// A JSON response serializes the last value assigned to each key. A custom
// serializer or unknown key can replace that value or the object itself.
fn serialized_field(pair: Node, object: Node, code: &[u8]) -> bool {
    let key = |field: Node| match field.fkind() {
        "shorthand_property_identifier" => node_str(field, code).filter(|s| !s.contains('\\')),
        "pair" => field
            .child_by_field_name("key")
            .and_then(|key| crate::cfg::js_returned_records::property_name(key, code)),
        _ => None,
    };
    let Some(name) = key(pair) else { return false };
    object
        .named_children(&mut object.walk())
        .filter(|f| !f.is_extra())
        .all(|field| {
            key(field).is_some_and(|other| {
                !matches!(other, "toJSON" | "__proto__")
                    && (field.start_byte() <= pair.start_byte() || name != other)
            })
        })
}

// A fallback may make a response constant on the arm where its input is
// absent. Only project the input out of an unconditional, straight-line
// return where no other part of the expression reads or changes it.
fn html_fallback_input<'t>(expr: Node<'t>, code: &[u8], object_fields: bool) -> Option<Node<'t>> {
    let right = conditions::unwrap_parens(expr.child_by_field_name("right")?);
    if right.fkind() != "string" {
        return None;
    }
    let left = conditions::unwrap_parens(expr.child_by_field_name("left")?);
    let mut ret = expr;
    while ret.fkind() != "return_statement" {
        let parent = ret.parent()?;
        if parent.fkind() == "object" && !serialized_field(ret, parent, code) {
            return None;
        }
        ret = parent;
    }
    let body = ret.parent()?;
    let method = body.parent()?;
    let route = controller_route(method, code)?;
    if !route.decorators.iter().any(|(name, _)| *name == "Redirect")
        && !uses_managed_response(method, &route, true, true, code)
    {
        return None;
    }
    if !object_fields
        && input_binding(left, code).is_some_and(|(_, _, role, call)| {
            matches!(role, "Param" | "Headers" | "Query")
                && call
                    .child_by_field_name("arguments")
                    .is_some_and(|args| args.named_children(&mut args.walk()).all(|n| n.is_extra()))
        })
    {
        // Coercing the whole request record to text does not emit its fields.
        return None;
    }
    let params = method.child_by_field_name("parameters")?;
    let first = body
        .named_children(&mut body.walk())
        .find(|n| !n.is_extra());
    (first == Some(ret)
        && lower::sink_labels::runs_unconditionally(ret, expr)
        && params
            .named_children(&mut params.walk())
            .filter_map(|p| p.child_by_field_name("value"))
            .all(|value| literals::js_has_single_read(left, value, code))
        && literals::js_has_single_read(left, ret, code))
    .then_some(left)
}

fn collect_html_uses(expr: Node, code: &[u8], out: &mut Vec<String>, object_fields: bool) {
    match expr.fkind() {
        "identifier" | "shorthand_property_identifier" => out.extend(text_of(expr, code)),
        "member_expression" => out.extend(member_expr_text(expr, code)),
        "binary_expression"
            if expr
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.fkind(), "||" | "??")) =>
        {
            if let Some(input) = html_fallback_input(expr, code, object_fields) {
                out.extend(text_of(input, code));
            }
        }
        "binary_expression"
            if expr
                .child_by_field_name("operator")
                .is_some_and(|op| op.fkind() == "+") =>
        {
            for side in ["left", "right"] {
                if let Some(operand) = expr.child_by_field_name(side) {
                    collect_html_uses(operand, code, out, false);
                }
            }
        }
        "ternary_expression" => {
            for side in ["consequence", "alternative"] {
                if let Some(operand) = expr.child_by_field_name(side) {
                    collect_html_uses(operand, code, out, object_fields);
                }
            }
        }
        "parenthesized_expression"
        | "template_string"
        | "template_substitution"
        | "array"
        | "object"
            if expr.fkind() != "object" || object_fields =>
        {
            let object_fields = object_fields && expr.fkind() != "template_string";
            for child in expr.named_children(&mut expr.walk()) {
                collect_html_uses(child, code, out, object_fields);
            }
        }
        "pair" => {
            if let Some(value) = expr.child_by_field_name("value") {
                collect_html_uses(value, code, out, object_fields);
            }
        }
        // Unknown calls can sanitize their result.
        _ => {}
    }
}

fn html_response_payload<'t>(
    method: Node,
    expr: Node<'t>,
    route: &NestRoute<'_, '_>,
    code: &[u8],
) -> Option<(Node<'t>, bool)> {
    let content_type = response_header(&route.decorators, "content-type", code)?;
    let stream = expr.fkind() == "new_expression";
    if !uses_managed_response(
        method,
        route,
        stream || content_type.is_none(),
        !stream && content_type.is_none(),
        code,
    ) {
        return None;
    }
    let has_body = !route.decorators.iter().any(|(name, _)| *name == "Sse")
        && route
            .decorators
            .iter()
            .find(|(name, _)| *name == "HttpCode")
            .is_none_or(|(_, call)| {
                call.child_by_field_name("arguments")
                    .and_then(|args| args.named_child(0))
                    .and_then(|n| node_str(n, code))
                    .and_then(|s| s.parse::<u16>().ok())
                    .is_some_and(|s| (200..600).contains(&s) && !matches!(s, 204 | 205 | 304))
            });
    if !has_body || has_response_interceptor(route, code) {
        return None;
    }
    if stream {
        return stream_html_payload(expr, route, content_type.as_deref(), code).map(|p| (p, false));
    }
    if response_header(&route.decorators, "content-disposition", code)?
        .as_deref()
        .is_some_and(|value| !inline_disposition(value))
    {
        return None;
    }
    if let Some(content_type) = content_type {
        return html_type(&content_type).then_some((expr, true));
    }
    (crate::cfg::js_http_context::nest_express(route.class.start_byte())
        && string_response(expr, method, code))
    .then_some((expr, false))
}

fn has_response_interceptor(route: &NestRoute<'_, '_>, code: &[u8]) -> bool {
    route
        .decorators
        .iter()
        .any(|(name, _)| *name == "UseInterceptors")
        || [Some(route.class), route.class.parent()]
            .into_iter()
            .flatten()
            .any(|owner| {
                owner
                    .children_by_field_name("decorator", &mut owner.walk())
                    .any(|d| {
                        decorator_call(d, code, &route.imports)
                            .is_some_and(|(name, _)| name == "UseInterceptors")
                    })
            })
}

#[allow(clippy::too_many_arguments)]
pub(in crate::cfg) fn lower_html_return(
    ret: Node,
    preds: &[NodeIndex],
    graph: &mut Cfg,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
) -> Vec<NodeIndex> {
    let method = std::iter::successors(ret.parent(), |node| node.parent())
        .find(|node| lookup_node(lang, *node) == Kind::Function);
    let Some((method, route)) =
        method.and_then(|node| controller_route(node, code).map(|route| (node, route)))
    else {
        return preds.to_vec();
    };
    let Some(expr) = ret
        .named_children(&mut ret.walk())
        .find(|node| !node.is_extra())
    else {
        return preds.to_vec();
    };
    let expr = conditions::unwrap_parens(expr);
    let expr = if expr.fkind() == "await_expression" {
        let Some(inner) = expr
            .named_children(&mut expr.walk())
            .find(|n| !n.is_extra())
        else {
            return preds.to_vec();
        };
        conditions::unwrap_parens(inner)
    } else {
        expr
    };
    let mut uses = Vec::new();
    let (callee, cap) = if let Some((_, redirect)) = route
        .decorators
        .iter()
        .find(|(name, _)| *name == "Redirect")
    {
        if route.decorators.iter().any(|(name, _)| *name == "Render")
            || has_response_interceptor(&route, code)
        {
            return preds.to_vec();
        }
        if let Some(url) = redirect_property(expr, *redirect, code) {
            collect_redirect_uses(url, code, &mut uses);
        }
        ("__nest_redirect__", Cap::OPEN_REDIRECT)
    } else {
        let Some((payload, object_fields)) = html_response_payload(method, expr, &route, code)
        else {
            return preds.to_vec();
        };
        collect_html_uses(payload, code, &mut uses, object_fields);
        ("__nest_html_body__", Cap::HTML_ESCAPE)
    };
    if uses.is_empty() {
        return preds.to_vec();
    }
    let sink = graph.add_node(NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some(callee.into()),
            arg_uses: vec![uses.clone()],
            sink_payload_args: Some(vec![0]),
            call_ordinal: *call_ordinal,
            ..Default::default()
        },
        taint: TaintMeta {
            labels: smallvec::smallvec![DataLabel::Sink(cap)],
            uses,
            ..Default::default()
        },
        ast: AstMeta {
            span: (ret.start_byte(), ret.end_byte()),
            enclosing_func: enclosing_func.map(str::to_owned),
        },
        ..Default::default()
    });
    *call_ordinal += 1;
    connect_all(graph, preds, sink, EdgeKind::Seq);
    vec![sink]
}

/// String input from Node's normal header representation or from a DTO
/// property checked by Nest's default ValidationPipe at this route.
pub(in crate::cfg) fn is_string_input(value: Node, code: &[u8]) -> bool {
    let binding = if value.fkind() == "member_expression" {
        value.child_by_field_name("object").unwrap_or(value)
    } else {
        value
    };
    let Some((route, parameter, role, call)) = input_binding(binding, code) else {
        return false;
    };
    if role == "Headers" && value == binding {
        let args = extract_arg_string_literals(call, code);
        return matches!(args.as_slice(), [Some(name)] if !name.eq_ignore_ascii_case("set-cookie") && !name.contains('\\')
            && (matches!(name.as_str(), "referer" | "authorization") || name.contains('-')));
    }
    if role != "Body"
        || !has_no_arguments(call)
        || !DECORATOR_METADATA.get()
        || route.class.child_by_field_name("type_parameters").is_some()
        || parameter
            .parent()
            .and_then(|params| params.parent())
            .is_some_and(|method| method.child_by_field_name("type_parameters").is_some())
        || !has_default_validation_pipe(&route, code)
    {
        return false;
    }
    let Some(field) = value
        .child_by_field_name("property")
        .and_then(|node| node.utf8_text(code).ok())
    else {
        return false;
    };
    let Some(class_name) = parameter
        .child_by_field_name("type")
        .and_then(|node| node.named_child(0))
        .filter(|node| node.fkind() == "type_identifier")
        .and_then(|node| node.utf8_text(code).ok())
    else {
        return false;
    };
    let root = std::iter::successors(value.parent(), |node| node.parent()).last();
    root.is_some_and(|root| validated_string_field(root, class_name, field, code))
}

/// With the default HTTP parsers, query data and named body fields can
/// contain non-strings but cannot provide their own callable trim method.
pub(in crate::cfg) fn is_plain_request_input(value: Node, code: &[u8]) -> bool {
    let Some((route, parameter, role, call)) = input_binding(value, code) else {
        return false;
    };
    if role == "Body" {
        return is_plain_body_field(&route, parameter, call, code);
    }
    if role != "Query" {
        return false;
    }
    matches!(
        extract_arg_string_literals(call, code).as_slice(),
        [Some(_)]
    ) && !route.decorators.iter().any(|(name, _)| *name == "UsePipes")
        && ![Some(route.class), route.class.parent()]
            .into_iter()
            .flatten()
            .any(|node| {
                node.children_by_field_name("decorator", &mut node.walk())
                    .any(|decorator| {
                        decorator_call(decorator, code, &route.imports)
                            .is_some_and(|(name, _)| name == "UsePipes")
                    })
            })
}

fn is_plain_body_field(
    route: &NestRoute<'_, '_>,
    parameter: Node,
    call: Node,
    code: &[u8],
) -> bool {
    let Some((params, args)) = parameter
        .parent()
        .zip(call.child_by_field_name("arguments"))
    else {
        return false;
    };
    let mut cursor = args.walk();
    let mut arguments = args
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let Some(field) = arguments.next().and_then(|node| string_literal(node, code)) else {
        return false;
    };
    if arguments.next().is_some()
        || field.is_empty()
        || !field
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
        || matches!(field, "__proto__" | "prototype" | "constructor")
        || params
            .named_children(&mut params.walk())
            .filter(|param| !param.is_extra())
            .count()
            != 1
        || route
            .class
            .named_children(&mut route.class.walk())
            .any(|node| node.fkind() == "class_heritage")
    {
        return false;
    }

    let Some(method) = params.parent() else {
        return false;
    };
    let Some(root) = std::iter::successors(Some(route.class), |node| node.parent()).last() else {
        return false;
    };
    // Application-level configuration or request middleware can replace a
    // parsed field before this route receives it.
    let custom_pipeline = [
        "NestFactory",
        "APP_PIPE",
        "APP_GUARD",
        "APP_INTERCEPTOR",
        "MiddlewareConsumer",
        "useBodyParser",
        "useGlobalPipes",
        "useGlobalGuards",
        "useGlobalInterceptors",
    ];
    if !js_host_guard::stable_builtins_except(root, code, |_| false)
        || custom_pipeline
            .iter()
            .any(|name| code.windows(name.len()).any(|text| text == name.as_bytes()))
    {
        return false;
    }
    let standard_decorator = |decorator| {
        decorator_call(decorator, code, &route.imports).is_some_and(|(name, _)| {
            ROUTES.contains(&name) || matches!(name, "Controller" | "UseFilters")
        })
    };
    std::iter::successors(method.prev_named_sibling(), |node| {
        node.prev_named_sibling()
    })
    .take_while(|node| matches!(node.fkind(), "decorator" | "comment"))
    .filter(|node| node.fkind() == "decorator")
    .all(standard_decorator)
        && [Some(route.class), route.class.parent()]
            .into_iter()
            .flatten()
            .all(|node| {
                node.children_by_field_name("decorator", &mut node.walk())
                    .all(standard_decorator)
            })
}

type InputBinding<'a, 't> = (NestRoute<'a, 't>, Node<'t>, &'a str, Node<'t>);

fn input_binding<'a, 't>(binding: Node<'t>, code: &'a [u8]) -> Option<InputBinding<'a, 't>> {
    let method = std::iter::successors(binding.parent(), |node| node.parent())
        .find(|node| lookup_node("typescript", *node) == Kind::Function)?;
    if !literals::js_has_single_read(binding, method.child_by_field_name("body")?, code) {
        return None;
    }
    let route = controller_route(method, code)?;
    let name = binding.utf8_text(code).ok()?;
    let params = method.child_by_field_name("parameters")?;
    let parameter = params.named_children(&mut params.walk()).find(|param| {
        param
            .child_by_field_name("pattern")
            .filter(|node| node.fkind() == "identifier")
            .and_then(|pattern| pattern.utf8_text(code).ok())
            == Some(name)
    })?;
    if parameter.child_by_field_name("value").is_some() {
        return None;
    }
    let mut cursor = parameter.walk();
    let mut decorators = parameter.children_by_field_name("decorator", &mut cursor);
    let (role, call) = decorator_call(decorators.next()?, code, &route.imports)?;
    decorators
        .next()
        .is_none()
        .then_some((route, parameter, role, call))
}

fn has_default_validation_pipe(route: &NestRoute<'_, '_>, code: &[u8]) -> bool {
    let mut pipes = route
        .decorators
        .iter()
        .filter(|(name, _)| *name == "UsePipes");
    let Some((_, call)) = pipes.next() else {
        return false;
    };
    if pipes.next().is_some() {
        return false;
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut args = args
        .named_children(&mut cursor)
        .filter(|node| !node.is_extra());
    let Some(pipe) = args.next().filter(|pipe| pipe.fkind() == "new_expression") else {
        return false;
    };
    args.next().is_none()
        && pipe
            .child_by_field_name("constructor")
            .and_then(|ctor| ctor.utf8_text(code).ok())
            .and_then(|local| route.imports.get(local).copied())
            == Some("ValidationPipe")
        && has_no_arguments(pipe)
}

fn has_no_arguments(call: Node) -> bool {
    call.child_by_field_name("arguments").is_some_and(|args| {
        args.named_children(&mut args.walk())
            .all(|node| node.is_extra())
    })
}

fn validated_string_field(root: Node, class_name: &str, field_name: &str, code: &[u8]) -> bool {
    let imports = named_imports(root, code, "class-validator");
    if imports.is_empty() {
        return false;
    }
    for item in root.named_children(&mut root.walk()) {
        let item = if item.fkind() == "export_statement" {
            item.child_by_field_name("declaration").unwrap_or(item)
        } else {
            item
        };
        if item.fkind() != "class_declaration"
            || item
                .child_by_field_name("name")
                .and_then(|name| name.utf8_text(code).ok())
                != Some(class_name)
        {
            continue;
        }
        let Some(body) = item.child_by_field_name("body") else {
            return false;
        };
        if item
            .named_children(&mut item.walk())
            .any(|node| node.fkind() == "class_heritage")
            || body.named_children(&mut body.walk()).any(|member| {
                member.fkind() == "method_definition"
                    && member
                        .child_by_field_name("name")
                        .and_then(|name| name.utf8_text(code).ok())
                        == Some("constructor")
            })
        {
            return false;
        }
        return body.named_children(&mut body.walk()).any(|field| {
            if field.fkind() != "public_field_definition"
                || field
                    .children(&mut field.walk())
                    .any(|node| node.fkind() == "static")
                || field
                    .child_by_field_name("name")
                    .and_then(|name| name.utf8_text(code).ok())
                    != Some(field_name)
            {
                return false;
            }
            let mut cursor = field.walk();
            let mut decorators = field.children_by_field_name("decorator", &mut cursor);
            let Some(("IsString", call)) = decorators
                .next()
                .and_then(|node| decorator_call(node, code, &imports))
            else {
                return false;
            };
            decorators.next().is_none() && has_no_arguments(call)
        });
    }
    false
}
