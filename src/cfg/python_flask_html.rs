//! Flask treats strings returned from a view as HTML response bodies.

use super::fast_kind::FastKind;
use super::python_bindings::{BINDINGS, PythonBindings};
use super::{
    AstMeta, CallMeta, Cfg, EdgeKind, NodeInfo, StmtKind, TaintMeta, connect_all,
    first_member_label, first_member_text, member_expr_text, member_expr_text_full, unwrap_parens,
};
use crate::labels::{Cap, DataLabel, LangAnalysisRules, RuntimeLabelRule, classify_all};
use petgraph::graph::NodeIndex;
use tree_sitter::Node;

pub(super) fn named(node: Node) -> impl Iterator<Item = Node> {
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .collect::<smallvec::SmallVec<[Node; 6]>>()
        .into_iter()
}

fn written_name<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    node.utf8_text(code).ok()
}

fn call_target(expr: Node) -> Option<Node> {
    (expr.fkind() == "call")
        .then(|| expr.child_by_field_name("function"))
        .flatten()
}

fn is_flask_router_type(path: &str) -> bool {
    matches!(
        path,
        "flask.Flask" | "flask.app.Flask" | "flask.Blueprint" | "flask.blueprints.Blueprint"
    )
}

pub(super) fn route_receiver(
    receiver: Node,
    method: &str,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    if bindings
        .qualify_imported(receiver, code)
        .is_some_and(|path| {
            matches!(
                path.as_str(),
                "flask.current_app" | "flask.globals.current_app"
            )
        })
    {
        return true;
    }
    if receiver.fkind() != "identifier" {
        return false;
    }
    if let Some(value) = bindings.assigned_value(receiver, code) {
        return call_target(value)
            .and_then(|func| bindings.qualify_imported(func, code))
            .is_some_and(|path| is_flask_router_type(&path));
    }
    let Some(formal) = bindings.parameter(receiver, code) else {
        return false;
    };
    if let Some(annotation) = formal.child_by_field_name("type") {
        // The grammar wraps annotations in a type node.
        let type_expr = annotation.named_child(0).unwrap_or(annotation);
        return bindings
            .qualify_imported(type_expr, code)
            .is_some_and(|path| is_flask_router_type(&path));
    }
    // A registrar can accept a Flask app from its caller. Require the
    // Flask-specific decorator spelling when the parameter has no type.
    method == "route" && bindings.imports_module("flask")
}

fn is_flask_view(ret: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let mut scope = ret.parent();
    while let Some(node) = scope {
        if node.fkind() == "function_definition" {
            let Some(decorated) = node
                .parent()
                .filter(|p| p.fkind() == "decorated_definition")
            else {
                return false;
            };
            return named(decorated)
                .filter(|child| child.fkind() == "decorator")
                .filter_map(|decorator| decorator.named_child(0).and_then(call_target))
                .filter(|target| target.fkind() == "attribute")
                .any(|target| {
                    let Some(method) = target
                        .child_by_field_name("attribute")
                        .and_then(|attr| written_name(attr, code))
                    else {
                        return false;
                    };
                    if !matches!(
                        method,
                        "route" | "get" | "post" | "put" | "patch" | "delete"
                    ) {
                        return false;
                    }
                    let Some(receiver) = target.child_by_field_name("object") else {
                        return false;
                    };
                    route_receiver(receiver, method, code, bindings)
                });
        }
        scope = node.parent();
    }
    false
}

/// A fixed element read leaves the request taint on the container's other
/// elements. Only the value assigned by this statement loses HTML taint.
pub(super) fn assignment_reads_constant_element(ast: Node, code: &[u8]) -> bool {
    let Some(read) = super::python_literal_collections::assignment_read(ast) else {
        return false;
    };
    BINDINGS.with_borrow(|bindings| {
        bindings.as_ref().is_some_and(|bindings| {
            is_flask_view(ast, code, bindings)
                && super::python_literal_collections::is_constant_read(read, code, bindings)
        })
    })
}

fn non_html_headers(headers: Node, code: &[u8]) -> bool {
    let entries = unwrap_parens(headers);
    let mut content_type = None;
    for entry in named(entries) {
        let (key, value) = match (entries.fkind(), entry.fkind()) {
            ("dictionary", "pair") => (
                entry.child_by_field_name("key"),
                entry.child_by_field_name("value"),
            ),
            ("list" | "tuple", "list" | "tuple") if named(entry).count() == 2 => {
                (entry.named_child(0), entry.named_child(1))
            }
            _ => return false,
        };
        let Some(key) = key
            .filter(|n| n.fkind() == "string")
            .and_then(|n| written_name(n, code))
        else {
            return false;
        };
        if key
            .trim_matches(['"', '\''])
            .eq_ignore_ascii_case("content-type")
        {
            // Conflicting header declarations do not prove the media type.
            if content_type.is_some() {
                return false;
            }
            content_type = Some(
                value
                    .filter(|n| n.fkind() == "string")
                    .and_then(|n| written_name(n, code))
                    .is_some_and(super::python_shapes::response_content_type_is_non_html),
            );
        }
    }
    content_type == Some(true)
}

/// Only the first element of Flask's response tuple contributes body bytes.
fn response_tuple_body<'tree>(expr: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    let expr = unwrap_parens(expr);
    if !matches!(expr.fkind(), "expression_list" | "tuple") {
        return Some(expr);
    }
    let mut parts = named(expr);
    let body = parts.next()?;
    let status_or_headers = parts.next()?;
    let headers = parts.next().unwrap_or(status_or_headers);
    if parts.next().is_some() || non_html_headers(headers, code) {
        return None;
    }
    Some(unwrap_parens(body))
}

pub(super) fn make_response_tuple_body_uses(call: Node, code: &[u8]) -> Option<Vec<String>> {
    BINDINGS.with_borrow(|bindings| {
        let bindings = bindings.as_ref()?;
        let callee = bindings.qualify_imported_alias(call_target(call)?, code)?;
        if !matches!(
            callee.as_str(),
            "flask.make_response" | "flask.helpers.make_response"
        ) || bindings.attributes_may_be_written(&["make_response", "response_class"])
        {
            return None;
        }
        let args = call.child_by_field_name("arguments")?;
        if args.has_error() {
            return None;
        }
        let args = named(args)
            .map(unwrap_parens)
            .collect::<smallvec::SmallVec<[Node; 3]>>();
        let tuple_parts;
        let parts = if let [tuple] = args.as_slice() {
            if tuple.fkind() != "tuple" {
                return None;
            }
            tuple_parts = named(*tuple)
                .map(unwrap_parens)
                .collect::<smallvec::SmallVec<[Node; 3]>>();
            tuple_parts.as_slice()
        } else {
            args.as_slice()
        };
        let plain_string = |node: Node| {
            node.fkind() == "string" && !named(node).any(|n| n.fkind() == "interpolation")
        };
        let is_status = |node: Node| node.fkind() == "integer" || plain_string(node);
        let (body, headers) = match parts {
            [body, status] if is_status(*status) => (*body, None),
            [body, headers] => (*body, Some(*headers)),
            [body, status, headers] if is_status(*status) => (*body, Some(*headers)),
            _ => return None,
        };
        if headers.is_some_and(|headers| {
            !matches!(headers.fkind(), "dictionary" | "list" | "tuple")
                || !named(headers).all(|entry| {
                    let (key, value) = match (headers.fkind(), entry.fkind()) {
                        ("dictionary", "pair") => (
                            entry.child_by_field_name("key"),
                            entry.child_by_field_name("value"),
                        ),
                        ("list" | "tuple", "list" | "tuple") if named(entry).count() == 2 => {
                            (entry.named_child(0), entry.named_child(1))
                        }
                        _ => return false,
                    };
                    key.map(unwrap_parens).is_some_and(plain_string)
                        && value.map(unwrap_parens).is_some_and(|value| {
                            value.fkind() == "identifier" || plain_string(value)
                        })
                })
        }) {
            return None;
        }
        if headers.is_some_and(|headers| non_html_headers(headers, code)) {
            return Some(Vec::new());
        }
        match body.fkind() {
            "identifier" => Some(vec![written_name(body, code)?.to_owned()]),
            "string" if plain_string(body) => Some(Vec::new()),
            _ => None,
        }
    })
}

/// The preceding make_response already checked this response's body. An
/// intervening statement or cleanup can modify it before Flask sends it.
fn returns_checked_response(
    ret: Node,
    expr: Node,
    preds: &[NodeIndex],
    graph: &Cfg,
    code: &[u8],
) -> bool {
    let [pred] = preds else {
        return false;
    };
    let prior = &graph[*pred];
    if prior.call.flask_html_body_uses.is_none() {
        return false;
    }
    let has_cleanup = std::iter::successors(ret.parent(), |node| node.parent())
        .take_while(|node| node.fkind() != "function_definition")
        .any(|node| matches!(node.fkind(), "try_statement" | "with_statement"));
    if has_cleanup {
        return false;
    }
    let expr = unwrap_parens(expr);
    let span_contains =
        |node: Node| prior.ast.span.0 <= node.start_byte() && node.end_byte() <= prior.ast.span.1;
    if expr.fkind() == "call" {
        return span_contains(expr);
    }
    if expr.fkind() != "identifier" || prior.taint.defines.as_deref() != written_name(expr, code) {
        return false;
    }
    let previous =
        std::iter::successors(ret.prev_named_sibling(), |node| node.prev_named_sibling())
            .find(|node| !node.is_extra());
    previous.is_some_and(|stmt| {
        span_contains(stmt)
            && stmt.fkind() == "expression_statement"
            && stmt
                .named_child(0)
                .filter(|assignment| assignment.fkind() == "assignment")
                .and_then(|assignment| assignment.child_by_field_name("right"))
                .map(unwrap_parens)
                .is_some_and(|rhs| rhs.fkind() == "call")
    })
}

fn is_non_html_body(expr: Node, code: &[u8], bindings: &PythonBindings, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let expr = unwrap_parens(expr);
    match expr.fkind() {
        "dictionary" | "dictionary_comprehension" | "list" | "list_comprehension" => true,
        "identifier" => bindings
            .assigned_value(expr, code)
            .is_some_and(|value| is_non_html_body(value, code, bindings, depth - 1)),
        "call" => call_target(expr)
            .and_then(|func| bindings.qualify_imported(func, code))
            .is_some_and(|name| match name.as_str() {
                "flask.jsonify" | "flask.json.jsonify" => true,
                "flask.Response" | "flask.wrappers.Response" | "werkzeug.wrappers.Response" => {
                    let media_argument = if super::has_keyword_arg(expr, "content_type", code) {
                        "content_type"
                    } else {
                        "mimetype"
                    };
                    super::extract_const_keyword_arg(expr, media_argument, code).is_some_and(|ct| {
                        super::python_shapes::response_content_type_is_non_html(&ct)
                    })
                }
                _ => false,
            }),
        _ => false,
    }
}

fn html_escape_call(call: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let Some(path) = call_target(call).and_then(|func| bindings.qualify_imported(func, code))
    else {
        return false;
    };
    matches!(
        path.as_str(),
        "html.escape"
            | "markupsafe.escape"
            | "flask.escape"
            | "werkzeug.utils.escape"
            | "django.utils.html.escape"
            | "bleach.clean"
    )
}

fn format_specifier_chunks(node: Node) -> impl Iterator<Item = Node> {
    named(node).filter(|part| !matches!(part.fkind(), "type_conversion" | "string_content"))
}

/// Evaluate just the output fragments so a single escaped interpolation
/// cannot discharge an unescaped sibling.
fn safe_fragment(node: Node, code: &[u8], bindings: &PythonBindings, depth: u8) -> bool {
    if depth == 0 {
        return false;
    }
    let node = unwrap_parens(node);
    let safe = |child| safe_fragment(child, code, bindings, depth - 1);
    match node.fkind() {
        "string" | "format_specifier" => named(node)
            .filter(|part| matches!(part.fkind(), "interpolation" | "format_expression"))
            .all(safe),
        "interpolation" | "format_expression" => format_specifier_chunks(node).all(safe),
        "binary_operator" | "concatenated_string" | "tuple" | "dictionary" | "pair" => {
            named(node).all(safe)
        }
        "integer" | "float" | "true" | "false" | "none" => true,
        "identifier" => bindings.assigned_value(node, code).is_some_and(safe),
        "call" => html_escape_call(node, code, bindings),
        _ => false,
    }
}

/// Whether the legacy syntactic make_response finding has a provably safe
/// body. The first body argument alone determines whether the shape applies.
pub(crate) fn make_response_body_is_safe(
    call: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let args = named(args).collect::<smallvec::SmallVec<[Node; 3]>>();
    if args.iter().any(|arg| {
        matches!(
            arg.fkind(),
            "keyword_argument" | "list_splat" | "dictionary_splat"
        )
    }) {
        return false;
    }
    let first = match args.as_slice() {
        [body] => *body,
        [body, headers] | [body, _, headers] => {
            if non_html_headers(*headers, code) {
                return true;
            }
            *body
        }
        _ => return false,
    };
    let Some(body) = response_tuple_body(first, code) else {
        return true;
    };
    is_non_html_body(body, code, bindings, 8) || safe_fragment(body, code, bindings, 8)
}

pub(super) fn make_response_has_safe_body(call: Node, code: &[u8]) -> bool {
    BINDINGS.with_borrow(|bindings| {
        bindings
            .as_ref()
            .is_some_and(|bindings| make_response_body_is_safe(call, code, bindings))
    })
}

#[derive(Default)]
struct Payload<'tree> {
    uses: Vec<String>,
    sources: Vec<(Node<'tree>, Option<String>, Cap)>,
}

impl<'tree> Payload<'tree> {
    fn read_response(
        &mut self,
        body: Node<'tree>,
        code: &[u8],
        bindings: &PythonBindings,
        extra: Option<&[RuntimeLabelRule]>,
    ) {
        let Some(body) = response_tuple_body(body, code) else {
            return;
        };
        if body.fkind() == "conditional_expression" {
            for value in [body.named_child(0), body.named_child(2)]
                .into_iter()
                .flatten()
            {
                self.read_response(value, code, bindings, extra);
            }
        } else if !is_non_html_body(body, code, bindings, 8) {
            self.read(body, code, bindings, extra);
        }
    }

    fn read(
        &mut self,
        node: Node<'tree>,
        code: &[u8],
        bindings: &PythonBindings,
        extra: Option<&[RuntimeLabelRule]>,
    ) {
        let node = unwrap_parens(node);
        match node.fkind() {
            "call" => self.read_call(node, code, bindings, extra),
            "identifier" => self
                .uses
                .extend(written_name(node, code).map(str::to_owned)),
            "attribute" | "subscript" => {
                if let Some(DataLabel::Source(caps)) =
                    first_member_label(node, "python", code, extra)
                {
                    self.sources
                        .push((node, first_member_text(node, code, true), caps));
                } else if node.fkind() == "attribute" {
                    self.uses.extend(member_expr_text(node, code));
                } else if let Some(container) = node.child_by_field_name("value") {
                    self.read(container, code, bindings, extra);
                }
            }
            "conditional_expression" => {
                // In Python's a if condition else b, only a and b are payloads.
                for value in [node.named_child(0), node.named_child(2)]
                    .into_iter()
                    .flatten()
                {
                    self.read(value, code, bindings, extra);
                }
            }
            "keyword_argument" => {
                if let Some(value) = node.child_by_field_name("value") {
                    self.read(value, code, bindings, extra);
                }
            }
            "string"
            | "interpolation"
            | "format_expression"
            | "format_specifier"
            | "concatenated_string"
            | "binary_operator"
            | "boolean_operator"
            | "argument_list"
            | "tuple"
            | "list"
            | "dictionary"
            | "pair" => {
                for child in format_specifier_chunks(node) {
                    self.read(child, code, bindings, extra);
                }
            }
            _ => {}
        }
    }

    fn read_call(
        &mut self,
        call: Node<'tree>,
        code: &[u8],
        bindings: &PythonBindings,
        extra: Option<&[RuntimeLabelRule]>,
    ) {
        let Some(func) = call_target(call) else {
            return;
        };
        let Some(written) = member_expr_text_full(func, code) else {
            return;
        };
        let labels = classify_all("python", &written, extra);
        if html_escape_call(call, code, bindings)
            || labels
                .iter()
                .any(|label| matches!(label, DataLabel::Sanitizer(caps) if caps.contains(Cap::HTML_ESCAPE)))
        {
            return;
        }
        let source = labels
            .iter()
            .find_map(|label| match label {
                DataLabel::Source(caps) => Some(*caps),
                _ => None,
            })
            .or_else(|| match first_member_label(func, "python", code, extra) {
                Some(DataLabel::Source(caps)) => Some(caps),
                _ => None,
            });
        if let Some(caps) = source {
            if !super::python_shapes::source_value_is_coerced(call, code) {
                self.sources.push((call, Some(written), caps));
            }
            return;
        }
        let method = func
            .child_by_field_name("attribute")
            .and_then(|attr| written_name(attr, code));
        if matches!(
            method,
            Some(
                "format"
                    | "format_map"
                    | "join"
                    | "strip"
                    | "lstrip"
                    | "rstrip"
                    | "lower"
                    | "upper"
                    | "replace"
                    | "decode"
                    | "encode"
            )
        ) {
            if let Some(receiver) = func.child_by_field_name("object") {
                self.read(receiver, code, bindings, extra);
            }
        } else if !matches!(written.as_str(), "str" | "bytes" | "repr") {
            return;
        }
        if let Some(args) = call.child_by_field_name("arguments") {
            self.read(args, code, bindings, extra);
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn lower_return(
    ret: Node,
    preds: &[NodeIndex],
    graph: &mut Cfg,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
    analysis_rules: Option<&LangAnalysisRules>,
) -> Vec<NodeIndex> {
    let mut payload = Payload::default();
    BINDINGS.with_borrow(|bindings| {
        let Some(bindings) = bindings.as_ref() else {
            return;
        };
        if let Some(expr) = ret.named_child(0)
            && is_flask_view(ret, code, bindings)
            && !returns_checked_response(ret, expr, preds, graph, code)
        {
            #[cfg(not(feature = "dynamic"))]
            if super::python_flask_fields::returns_json_field(ret, expr, code, bindings) {
                return;
            }
            let extra = analysis_rules.map(|rules| rules.extra_labels.as_slice());
            payload.read_response(expr, code, bindings, extra);
        }
    });
    if payload.uses.is_empty() && payload.sources.is_empty() {
        return preds.to_vec();
    }

    let mut preds = preds.to_vec();
    let enclosing_func = enclosing_func.map(str::to_owned);
    for (expr, callee, caps) in payload.sources {
        // A source embedded in the returned string has no local variable.
        let name = format!("__nyx_src_{}_flask", graph.node_count());
        let source = graph.add_node(NodeInfo {
            kind: StmtKind::Seq,
            call: CallMeta {
                callee,
                ..Default::default()
            },
            taint: TaintMeta {
                defines: Some(name.clone()),
                labels: smallvec::smallvec![DataLabel::Source(caps)],
                ..Default::default()
            },
            ast: AstMeta {
                span: (expr.start_byte(), expr.end_byte()),
                enclosing_func: enclosing_func.clone(),
            },
            ..Default::default()
        });
        connect_all(graph, &preds, source, EdgeKind::Seq);
        preds.clear();
        preds.push(source);
        payload.uses.push(name);
    }

    let sink = graph.add_node(NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("__flask_html_body__".into()),
            arg_uses: vec![payload.uses.clone()],
            sink_payload_args: Some(vec![0]),
            call_ordinal: *call_ordinal,
            ..Default::default()
        },
        taint: TaintMeta {
            uses: payload.uses,
            labels: smallvec::smallvec![DataLabel::Sink(Cap::HTML_ESCAPE)],
            ..Default::default()
        },
        ast: AstMeta {
            span: (ret.start_byte(), ret.end_byte()),
            enclosing_func,
        },
        ..Default::default()
    });
    *call_ordinal += 1;
    connect_all(graph, &preds, sink, EdgeKind::Seq);
    vec![sink]
}
