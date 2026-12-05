//! HTML output from unescaped Go text templates.
use super::go_http::{header_write, only_child, selector_call, simple_return_arm, string_literal};
use super::{BodyCfg, Cap, DataLabel, find_call_node, go_imports};
use crate::patterns::go_jwt::{Binding, sole_binding, sole_local_binding};
use std::collections::HashMap;
use tree_sitter::Node;

fn name<'c>(node: Node, code: &'c [u8]) -> Option<&'c str> {
    node.utf8_text(code).ok()
}

fn argument(call: Node, index: usize) -> Option<Node> {
    call.child_by_field_name("arguments")?
        .named_child(u32::try_from(index).ok()?)
}

/// A single raw value action. Pipelines, template calls, and control
/// structures can transform or replace the data before writing it.
fn printed_field(body: &str) -> Option<&str> {
    let (_, after) = body.split_once("{{")?;
    let (action, tail) = after.split_once("}}")?;
    let field = action
        .trim_matches([' ', '\t', '\r', '\n'])
        .strip_prefix('.')?;
    if tail.contains("{{") || !field.chars().all(|c| c.is_alphanumeric() || c == '_') {
        return None;
    }
    Some(field)
}

struct Bindings<'t, 'i> {
    code: &'t [u8],
    uses: HashMap<&'t str, Vec<Node<'t>>>,
    template_pkg: &'i str,
    http_pkg: &'i str,
}

impl<'t> Bindings<'t, '_> {
    fn imported(&self, qualifier: Node, expected: &str) -> bool {
        name(qualifier, self.code) == Some(expected)
            && !crate::labels::go_name_bound_locally(qualifier, expected, self.code)
    }

    fn value(&self, ident: Node<'t>) -> Option<Node<'t>> {
        let text = name(ident, self.code)?;
        // Reject aliases, later mutations and any other use of the aggregate
        // or template. The binding and this read are the only two references.
        if ident.kind() != "identifier" || self.uses.get(text)?.len() != 2 {
            return None;
        }
        self.binding_value(ident)
    }

    fn binding_value(&self, ident: Node<'t>) -> Option<Node<'t>> {
        match sole_binding(ident, name(ident, self.code)?, ident, self.code)? {
            Binding::Value(value) | Binding::Result(value, 0) => Some(value),
            _ => None,
        }
    }

    fn template(&self, expr: Node<'t>) -> Option<(&'t str, &'t str)> {
        let parse = if expr.kind() == "identifier" {
            self.value(expr)?
        } else {
            expr
        };
        let parse = match selector_call(parse, self.code)? {
            (pkg, "Must") if self.imported(pkg, self.template_pkg) => argument(parse, 0)?,
            _ => parse,
        };
        let (new, "Parse") = selector_call(parse, self.code)? else {
            return None;
        };
        let (pkg, "New") = selector_call(new, self.code)? else {
            return None;
        };
        self.imported(pkg, self.template_pkg).then_some(())?;
        let template_name = string_literal(
            only_child(new.child_by_field_name("arguments")?)?,
            self.code,
        )?;
        let template_text = string_literal(
            only_child(parse.child_by_field_name("arguments")?)?,
            self.code,
        )?;
        Some((template_name, printed_field(template_text)?))
    }

    fn parameter(&self, function: Node<'t>, ty_name: &str, pointer: bool) -> Option<Node<'t>> {
        let parameters = function.child_by_field_name("parameters")?;
        let mut cursor = parameters.walk();
        let mut matching = parameters.named_children(&mut cursor).filter_map(|param| {
            let mut ty = param.child_by_field_name("type")?;
            if pointer {
                (ty.kind() == "pointer_type").then_some(())?;
                ty = only_child(ty)?;
            }
            if ty.kind() != "qualified_type"
                || name(ty.child_by_field_name("name")?, self.code)? != ty_name
                || !self.imported(ty.child_by_field_name("package")?, self.http_pkg)
            {
                return None;
            }
            param.child_by_field_name("name")
        });
        let id = matching.next()?;
        if matching.next().is_some() {
            return None;
        }
        matches!(
            sole_local_binding(id, name(id, self.code)?, self.code)?,
            Binding::Param(_)
        )
        .then_some(id)
    }

    /// Find the first use that can commit or expose the writer on a path
    /// reaching the following statements. A straight-line error arm exits.
    fn response_call(&self, function: Node<'t>) -> Option<Node<'t>> {
        let writer = self.parameter(function, "ResponseWriter", false)?;
        let list = only_child(function.child_by_field_name("body")?)?;
        let mut stack = vec![list];
        let owner = loop {
            let node = stack.pop()?;
            if node.kind() == "identifier" && name(node, self.code) == name(writer, self.code) {
                break node;
            }
            if node.kind() == "block"
                && node.parent().and_then(|p| p.parent()) == Some(list)
                && simple_return_arm(node)
            {
                continue;
            }
            let start = stack.len();
            stack.extend(node.named_children(&mut node.walk()));
            stack[start..].reverse();
        };
        let statement = std::iter::successors(owner.parent(), |n| n.parent())
            .find(|n| n.parent() == Some(list))?;
        if statement.kind() != "expression_statement" {
            return None;
        }
        let header = only_child(statement)?;
        let (receiver, key, value) = header_write(header, self.code)?;
        let mime = string_literal(value, self.code)?
            .split(';')
            .next()?
            .trim_matches([' ', '\t']);
        if owner != receiver
            || selector_call(header, self.code)?.1 != "Set"
            || !key.eq_ignore_ascii_case("content-type")
            || !["text/html", "application/xhtml+xml"]
                .iter()
                .any(|s| s.eq_ignore_ascii_case(mime))
        {
            return None;
        }
        let next =
            std::iter::successors(statement.next_named_sibling(), |n| n.next_named_sibling())
                .find(|n| !n.is_extra())?;
        let call = only_child(next)?;
        (next.kind() == "expression_statement"
            && name(argument(call, 0)?, self.code) == name(writer, self.code))
        .then_some(call)
    }

    fn rendered_value(&self, data: Node<'t>, field: &str) -> Option<Node<'t>> {
        let value = if data.kind() == "identifier" {
            let value = self.binding_value(data)?;
            if value.kind() != "composite_literal" {
                return field.is_empty().then_some(data);
            }
            (self.uses.get(name(data, self.code)?)?.len() == 2).then_some(())?;
            value
        } else {
            data
        };
        if value.kind() != "composite_literal" {
            return field.is_empty().then_some(value);
        }
        let ty = value.child_by_field_name("type")?;
        if ty.kind() != "struct_type" {
            return None;
        }
        let decl = only_child(only_child(ty)?)?;
        let member = name(decl.child_by_field_name("name")?, self.code)?;
        if member == "_"
            || decl
                .children_by_field_name("name", &mut decl.walk())
                .count()
                != 1
            || (!field.is_empty() && (field != member || !field.chars().next()?.is_uppercase()))
        {
            return None;
        }
        let elem = only_child(value.child_by_field_name("body")?)?;
        match elem.kind() {
            "literal_element" => only_child(elem),
            "keyed_element" if name(elem.child_by_field_name("key")?, self.code)? == member => {
                only_child(elem.child_by_field_name("value")?)
            }
            _ => None,
        }
    }

    /// The selected runtime value must carry the request string itself.
    /// Aggregate taint can also come from a lookup key or a conversion.
    fn request_text(&self, mut value: Node<'t>, request: Node<'t>) -> Option<()> {
        for _ in 0..8 {
            value = crate::patterns::go_jwt::unparen(value);
            match value.kind() {
                "identifier" => value = self.binding_value(value)?,
                "binary_expression" if value.child_by_field_name("operator")?.kind() == "+" => {
                    let left = value.child_by_field_name("left")?;
                    let right = value.child_by_field_name("right")?;
                    value = if string_literal(left, self.code).is_some() {
                        right
                    } else if string_literal(right, self.code).is_some() {
                        left
                    } else {
                        return None;
                    };
                }
                _ => break,
            }
        }
        let base = self.request_receiver(value)?;
        let id = name(request, self.code)?;
        if base.kind() != "identifier" || name(base, self.code)? != id {
            return None;
        }
        // A helper or a write through a request alias may have replaced its data.
        self.uses
            .get(id)?
            .iter()
            .filter(|site| {
                site.start_byte() > request.end_byte() && site.start_byte() < base.start_byte()
            })
            .all(|site| {
                site.parent().is_some_and(|p| {
                    p.kind() == "selector_expression"
                        && p.child_by_field_name("field")
                            .and_then(|f| name(f, self.code))
                            == Some("Method")
                }) || std::iter::successors(site.parent(), |n| n.parent())
                    .take(7)
                    .any(|n| self.request_receiver(n) == Some(*site))
            })
            .then_some(())
    }
    /// Unknown uses of Method can restrict execution to HEAD, whose response
    /// never carries a body. A top-level early return must leave a body method.
    fn permits_body(&self, request: Node, call: Node) -> bool {
        let Some(uses) = name(request, self.code).and_then(|id| self.uses.get(id)) else {
            return false;
        };
        let list = call.parent().and_then(|s| s.parent());
        uses.iter()
            .filter(|n| n.start_byte() < call.start_byte())
            .all(|id| {
                let Some(method) = id.parent().filter(|p| {
                    p.kind() == "selector_expression"
                        && p.child_by_field_name("field")
                            .and_then(|f| name(f, self.code))
                            == Some("Method")
                }) else {
                    return true;
                };
                let Some(test) = method.parent().filter(|p| p.kind() == "binary_expression") else {
                    return false;
                };
                if !test.parent().is_some_and(|p| {
                    p.kind() == "if_statement"
                        && p.parent() == list
                        && p.child_by_field_name("condition") == Some(test)
                        && p.child_by_field_name("alternative").is_none()
                }) || test.child_by_field_name("left") != Some(method)
                {
                    return false;
                }
                let Some(other) = test.child_by_field_name("right") else {
                    return false;
                };
                match test.child_by_field_name("operator").map(|o| o.kind()) {
                    Some("==") => {
                        string_literal(other, self.code).is_some()
                            || (other
                                .child_by_field_name("operand")
                                .is_some_and(|o| self.imported(o, self.http_pkg))
                                && other
                                    .child_by_field_name("field")
                                    .and_then(|f| name(f, self.code))
                                    == Some("MethodHead"))
                    }
                    Some("!=") => string_literal(other, self.code).is_some_and(|s| s != "HEAD"),
                    _ => false,
                }
            })
    }

    fn request_receiver(&self, value: Node<'t>) -> Option<Node<'t>> {
        let (receiver, method) = selector_call(value, self.code)?;
        string_literal(
            only_child(value.child_by_field_name("arguments")?)?,
            self.code,
        )?;
        let base = match method {
            "FormValue" | "PostFormValue" | "PathValue" => receiver,
            "Get" => {
                let map = if let Some((url, "Query")) = selector_call(receiver, self.code) {
                    (receiver
                        .child_by_field_name("arguments")?
                        .named_child_count()
                        == 0
                        && name(url.child_by_field_name("field")?, self.code)? == "URL")
                        .then_some(())?;
                    url
                } else {
                    matches!(
                        name(receiver.child_by_field_name("field")?, self.code)?,
                        "Header" | "Form" | "PostForm"
                    )
                    .then_some(())?;
                    receiver
                };
                map.child_by_field_name("operand")?
            }
            _ => return None,
        };
        Some(base)
    }
}

pub(super) fn mark(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let imports = go_imports(root, code);
    let unique = |path: &str| {
        let aliases: Vec<_> = imports.iter().filter(|p| p.path == path).collect();
        let [alias] = aliases.as_slice() else {
            return None;
        };
        (imports.iter().filter(|p| p.name == alias.name).count() == 1)
            .then_some(alias.name.as_str())
    };
    let (Some(template_pkg), Some(http_pkg)) = (unique("text/template"), unique("net/http")) else {
        return;
    };
    for body in bodies {
        if !body.graph.node_weights().any(|n| {
            n.call.callee.as_deref().is_some_and(|name| {
                name.ends_with(".Execute") || name.ends_with(".ExecuteTemplate")
            })
        }) {
            continue;
        }
        let (start, end) = body.meta.span;
        let Some(function) = root.descendant_for_byte_range(start, end) else {
            continue;
        };
        if function.child_by_field_name("parameters").is_none() {
            continue;
        }
        let mut facts = Bindings {
            code,
            uses: HashMap::new(),
            template_pkg,
            http_pkg,
        };
        let mut has_jump = false;
        for node in crate::patterns::go_jwt::descendants(function) {
            has_jump |= node.kind() == "goto_statement";
            if node.kind() == "identifier"
                && let Some(text) = name(node, code)
            {
                facts.uses.entry(text).or_default().push(node);
            }
        }
        if has_jump {
            continue;
        }
        let Some(response) = facts.response_call(function) else {
            continue;
        };
        let Some(request) = facts.parameter(function, "Request", true) else {
            continue;
        };
        if !facts.permits_body(request, response) {
            continue;
        }
        for info in body.graph.node_weights_mut() {
            let Some(callee) = info.call.callee.as_deref() else {
                continue;
            };
            if !(callee.ends_with(".Execute") || callee.ends_with(".ExecuteTemplate"))
                || info.call.sink_payload_args.is_some()
            {
                continue;
            }
            let (start, end) = info.ast.span;
            if start > response.start_byte() || end < response.end_byte() {
                continue;
            }
            let Some(call) = root
                .descendant_for_byte_range(start, end)
                .and_then(|n| find_call_node(n, "go"))
            else {
                continue;
            };
            if response != call {
                continue;
            }
            let Some((receiver, method)) = selector_call(call, code) else {
                continue;
            };
            let Some((template_name, field)) = facts.template(receiver) else {
                continue;
            };
            let payload = match method {
                "Execute" => 1,
                "ExecuteTemplate"
                    if argument(call, 1).and_then(|n| string_literal(n, code))
                        == Some(template_name) =>
                {
                    2
                }
                _ => continue,
            };
            let Some(args) = call.child_by_field_name("arguments") else {
                continue;
            };
            if args.named_child_count() != payload + 1
                || argument(call, payload)
                    .and_then(|d| facts.rendered_value(d, field))
                    .and_then(|value| facts.request_text(value, request))
                    .is_none()
            {
                continue;
            }
            info.taint.labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
            info.call.sink_payload_args = Some(vec![payload]);
        }
    }
}
