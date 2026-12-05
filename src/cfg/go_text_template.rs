//! HTML output from unescaped Go text templates.
use super::go_http::{header_write, only_child, selector_call, string_literal};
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
    let field = action.trim().strip_prefix('.')?;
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
        match sole_binding(ident, text, ident, self.code)? {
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

    fn data_matches(&self, data: Node<'t>, field: &str) -> Option<()> {
        let code = self.code;
        if field.is_empty()
            && data.kind() == "identifier"
            && let Some(Binding::Param(ty) | Binding::Declared(ty)) =
                sole_local_binding(data, name(data, code)?, code)
            && ty.kind() == "type_identifier"
            && name(ty, code) == Some("string")
        {
            return Some(());
        }
        let value = if data.kind() == "identifier" {
            self.value(data)?
        } else {
            data
        };
        let ty = value.child_by_field_name("type")?;
        if value.kind() != "composite_literal" || ty.kind() != "struct_type" {
            return None;
        }
        let decl = only_child(only_child(ty)?)?;
        let first = decl.child_by_field_name("name")?;
        let mut fields = decl.walk();
        if decl.children_by_field_name("name", &mut fields).count() != 1
            || decl.child_by_field_name("type")?.kind() != "type_identifier"
            || name(decl.child_by_field_name("type")?, code) != Some("string")
        {
            return None;
        }
        (field.is_empty()
            || (name(first, code) == Some(field) && field.chars().next()?.is_uppercase()))
        .then_some(())
    }

    fn serves_html(&self, writer: Node, call: Node) -> Option<()> {
        let code = self.code;
        let id = name(writer, code)?;
        let Binding::Param(ty) = sole_local_binding(writer, id, code)? else {
            return None;
        };
        if ty.kind() != "qualified_type"
            || name(ty.child_by_field_name("name")?, code) != Some("ResponseWriter")
            || !self.imported(ty.child_by_field_name("package")?, self.http_pkg)
        {
            return None;
        }
        let statement = call.parent()?;
        if statement.kind() != "expression_statement" {
            return None;
        }
        let prior =
            std::iter::successors(statement.prev_named_sibling(), |n| n.prev_named_sibling())
                .find(|n| !n.is_extra())?;
        let header = only_child(prior)?;
        let (owner, key, content) = header_write(header, code)?;
        let mime = string_literal(content, code)?.split(';').next()?.trim();
        if selector_call(header, code)?.1 != "Set"
            || name(owner, code) != Some(id)
            || !key.eq_ignore_ascii_case("content-type")
            || !["text/html", "application/xhtml+xml"]
                .iter()
                .any(|s| s.eq_ignore_ascii_case(mime))
        {
            return None;
        }
        // A response can already have committed its headers. A prior use of
        // this writer is harmless here only in a branch that exits the handler.
        for site in self.uses.get(id)? {
            if site.start_byte() >= owner.start_byte() || site.end_byte() <= ty.start_byte() {
                continue;
            }
            let mut n = *site;
            loop {
                let parent = n.parent()?;
                if matches!(
                    parent.kind(),
                    "func_literal" | "function_declaration" | "method_declaration"
                ) {
                    return None;
                }
                if parent.kind() == "block"
                    && parent.end_byte() <= prior.start_byte()
                    && parent.parent().is_some_and(|p| p.kind() == "if_statement")
                    && only_child(parent)
                        .and_then(|list| {
                            list.named_children(&mut list.walk())
                                .filter(|node| !node.is_extra())
                                .last()
                        })
                        .is_some_and(|last| last.kind() == "return_statement")
                {
                    break;
                }
                n = parent;
            }
        }
        Some(())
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
        let mut facts = Bindings {
            code,
            uses: HashMap::new(),
            template_pkg,
            http_pkg,
        };
        let mut nodes = vec![function];
        while let Some(node) = nodes.pop() {
            if node.kind() == "identifier"
                && let Some(text) = name(node, code)
            {
                facts.uses.entry(text).or_default().push(node);
            }
            nodes.extend(node.named_children(&mut node.walk()));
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
            let Some(call) = root
                .descendant_for_byte_range(start, end)
                .and_then(|n| find_call_node(n, "go"))
            else {
                continue;
            };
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
                || !argument(call, 0).is_some_and(|w| facts.serves_html(w, call).is_some())
                || !argument(call, payload).is_some_and(|d| facts.data_matches(d, field).is_some())
            {
                continue;
            }
            info.taint.labels.push(DataLabel::Sink(Cap::HTML_ESCAPE));
            info.call.sink_payload_args = Some(vec![payload]);
        }
    }
}
