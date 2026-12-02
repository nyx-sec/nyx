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

fn named_imports<'a>(root: Node, code: &'a [u8], module: &str) -> Imports<'a> {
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
    if method.fkind() != "method_definition" {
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
    let decorators: Vec<_> = decorators
        .into_iter()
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
            let is_source = parameter
                .children_by_field_name("decorator", &mut parameter.walk())
                .any(|decorator| {
                    let Some((name, call)) = decorator_call(decorator, code, &route.imports) else {
                        return false;
                    };
                    let Some(args) = call.child_by_field_name("arguments") else {
                        return false;
                    };
                    let mut cursor = args.walk();
                    let mut args = args
                        .named_children(&mut cursor)
                        .filter(|node| !node.is_extra());
                    REQUEST_PARAMS.contains(&name)
                        && args
                            .next()
                            .is_none_or(|arg| arg.fkind() == "string" && args.next().is_none())
                });
            let name = binding.utf8_text(code).ok()?;
            is_source.then(|| {
                (
                    name.into(),
                    Cap::HTML_ESCAPE,
                    (parameter.start_byte(), parameter.end_byte()),
                )
            })
        })
        .collect()
}

fn html_type(value: &str) -> bool {
    value
        .split(';')
        .next()
        .is_some_and(|mime| mime.trim().eq_ignore_ascii_case("text/html"))
}

fn html_header(decorators: &[(&str, Node)], code: &[u8]) -> bool {
    let mut html = false;
    for (_, call) in decorators.iter().filter(|(name, _)| *name == "Header") {
        let args = extract_arg_string_literals(*call, code);
        let [Some(header), content_type] = args.as_slice() else {
            return false;
        };
        if header.eq_ignore_ascii_case("content-type") {
            if html || !content_type.as_deref().is_some_and(html_type) {
                return false;
            }
            html = true;
        }
    }
    html
}

fn uses_managed_response(method: Node, route: &NestRoute<'_, '_>, code: &[u8]) -> bool {
    if route
        .decorators
        .iter()
        .any(|(name, _)| matches!(*name, "Render" | "Redirect" | "Head"))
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
                                name == "Next"
                                    || (matches!(name, "Res" | "Response")
                                        && !response_passthrough(call, code))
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

fn collect_html_uses(expr: Node, code: &[u8], out: &mut Vec<String>) {
    match expr.fkind() {
        "identifier" | "shorthand_property_identifier" => out.extend(text_of(expr, code)),
        "member_expression" => out.extend(member_expr_text(expr, code)),
        "binary_expression"
            if expr
                .child_by_field_name("operator")
                .is_some_and(|op| op.fkind() == "+") =>
        {
            for side in ["left", "right"] {
                if let Some(operand) = expr.child_by_field_name(side) {
                    collect_html_uses(operand, code, out);
                }
            }
        }
        "ternary_expression" => {
            for side in ["consequence", "alternative"] {
                if let Some(operand) = expr.child_by_field_name(side) {
                    collect_html_uses(operand, code, out);
                }
            }
        }
        "parenthesized_expression"
        | "template_string"
        | "template_substitution"
        | "object"
        | "array" => {
            for child in expr.named_children(&mut expr.walk()) {
                collect_html_uses(child, code, out);
            }
        }
        "pair" => {
            if let Some(value) = expr.child_by_field_name("value") {
                collect_html_uses(value, code, out);
            }
        }
        // Unknown calls can sanitize their result.
        _ => {}
    }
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
    if !html_header(&route.decorators, code) || !uses_managed_response(method, &route, code) {
        return preds.to_vec();
    }
    let mut uses = Vec::new();
    collect_html_uses(expr, code, &mut uses);
    if uses.is_empty() {
        return preds.to_vec();
    }
    let sink = graph.add_node(NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("__nest_html_body__".into()),
            arg_uses: vec![uses.clone()],
            sink_payload_args: Some(vec![0]),
            call_ordinal: *call_ordinal,
            ..Default::default()
        },
        taint: TaintMeta {
            labels: smallvec::smallvec![DataLabel::Sink(Cap::HTML_ESCAPE)],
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

/// Query values may be non-strings, but plain parsed query data cannot
/// supply a callable trim method. Only a successful string trim is used.
pub(in crate::cfg) fn is_plain_query_input(value: Node, code: &[u8]) -> bool {
    let Some((route, _, "Query", call)) = input_binding(value, code) else {
        return false;
    };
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
