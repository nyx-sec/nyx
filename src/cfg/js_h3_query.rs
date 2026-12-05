//! Query values read from the request event of an exported h3 handler.
use super::{
    arguments, children, descendants, formal_parameters, has_token, node_str, string_literal,
};
use crate::cfg::helpers::unwrap_ts_expression_wrappers;
use std::{cell::RefCell, collections::HashMap};
use tree_sitter::Node;

pub(crate) const SOURCE: &str = "h3.getQuery";

type Span = (usize, usize);
type Reads = HashMap<usize, Span>;

thread_local! {
    static QUERIES: RefCell<Reads> = RefCell::default();
}

pub(in crate::cfg) struct FileScope(Reads);
impl FileScope {
    pub(in crate::cfg) fn enter(root: Node, code: &[u8]) -> Self {
        Self(QUERIES.replace(collect(root, code)))
    }
}
impl Drop for FileScope {
    fn drop(&mut self) {
        QUERIES.replace(std::mem::take(&mut self.0));
    }
}
pub(in crate::cfg) fn source_for(value: Node) -> Option<Span> {
    QUERIES.with_borrow(|reads| reads.get(&value.id()).copied())
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Value<'t> {
    Handler,
    Query,
    Namespace,
    Parameter(Node<'t>),
    Constant(Node<'t>),
    Other,
}

fn function(node: Node) -> bool {
    matches!(
        node.kind(),
        "function_expression"
            | "function_declaration"
            | "arrow_function"
            | "method_definition"
            | "generator_function"
            | "generator_function_declaration"
    )
}

fn ancestors(node: Node) -> impl Iterator<Item = Node> {
    std::iter::successors(Some(node), |n| n.parent())
}

fn binding_scope(node: Node, var: bool) -> Option<Node> {
    ancestors(node).find(|&scope| {
        function(scope)
            || scope.kind() == "program"
            || scope.kind() == "class_static_block"
            || !var
                && matches!(
                    scope.kind(),
                    "statement_block"
                        | "switch_body"
                        | "for_statement"
                        | "for_in_statement"
                        | "catch_clause"
                        | "class_body"
                )
    })
}

fn export_value(name: &str) -> Value<'static> {
    match name {
        "defineEventHandler" => Value::Handler,
        "getQuery" => Value::Query,
        _ => Value::Other,
    }
}

/// The region where a JS value binding shadows an outer name. Computed keys,
/// default initializers and type annotations are expressions, not bindings.
fn declaration<'t>(site: Node<'t>, code: &[u8]) -> Option<(Node<'t>, Value<'t>)> {
    let mut pat = site;
    loop {
        let p = pat.parent()?;
        match p.kind() {
            "object_pattern" | "array_pattern" | "rest_pattern" | "formal_parameters" => {}
            "required_parameter" | "optional_parameter"
                if p.child_by_field_name("pattern") == Some(pat) => {}
            "assignment_pattern" | "object_assignment_pattern"
                if p.child_by_field_name("left") == Some(pat) => {}
            "pair_pattern" if p.child_by_field_name("value") == Some(pat) => {}
            "variable_declarator" if p.child_by_field_name("name") == Some(pat) => {
                let decl = p.parent()?;
                let value = (site == pat && has_token(decl, "const"))
                    .then(|| p.child_by_field_name("value"))
                    .flatten()
                    .map_or(Value::Other, Value::Constant);
                return Some((
                    binding_scope(decl, decl.kind() == "variable_declaration")?,
                    value,
                ));
            }
            "for_in_statement" if p.child_by_field_name("left") == Some(pat) => {
                let kind = p.child_by_field_name("kind")?;
                return Some((binding_scope(p, kind.kind() == "var")?, Value::Other));
            }
            "catch_clause" if p.child_by_field_name("parameter") == Some(pat) => {
                return Some((p, Value::Other));
            }
            _ if function(p)
                && (p.child_by_field_name("parameters") == Some(pat)
                    || p.child_by_field_name("parameter") == Some(pat)) =>
            {
                return Some((p, Value::Parameter(site)));
            }
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "enum_declaration"
            | "internal_module"
                if p.child_by_field_name("name") == Some(pat) =>
            {
                return Some((binding_scope(p.parent()?, false)?, Value::Other));
            }
            "function_expression" | "generator_function" | "class"
                if p.child_by_field_name("name") == Some(pat) =>
            {
                return Some((p, Value::Other));
            }
            "import_clause" | "namespace_import" | "import_specifier" => {
                let statement = ancestors(p).find(|n| n.kind() == "import_statement")?;
                if has_token(statement, "type") || has_token(p, "type") {
                    return None;
                }
                let local = p
                    .child_by_field_name("alias")
                    .or_else(|| p.child_by_field_name("name"));
                if p.kind() == "import_specifier" && local != Some(site) {
                    return None;
                }
                let from_h3 = statement
                    .child_by_field_name("source")
                    .and_then(|n| string_literal(n, code))
                    == Some("h3");
                let value = match p.kind() {
                    "namespace_import" if from_h3 => Value::Namespace,
                    "import_specifier" if from_h3 => {
                        export_value(node_str(p.child_by_field_name("name")?, code)?)
                    }
                    _ => Value::Other,
                };
                return Some((statement.parent()?, value));
            }
            _ => return None,
        }
        pat = p;
    }
}

struct Bindings<'t, 'c> {
    names: HashMap<(usize, &'c str), Value<'t>>,
    code: &'c [u8],
}
impl<'t> Bindings<'t, '_> {
    fn value(&self, node: Node<'t>, limit: u8) -> Value<'t> {
        let Some(limit) = limit.checked_sub(1) else {
            return Value::Other;
        };
        let node = unwrap_ts_expression_wrappers(node);
        if let Some(name) = super::reference(node, self.code) {
            let value = ancestors(node)
                .find_map(|scope| self.names.get(&(scope.id(), name)))
                .copied();
            return match value {
                Some(Value::Constant(init)) if init.end_byte() <= node.start_byte() => {
                    self.value(init, limit)
                }
                Some(Value::Constant(_)) | None => Value::Other,
                Some(value) => value,
            };
        }
        let Some(object) = node.child_by_field_name("object") else {
            return Value::Other;
        };
        let member = match node.kind() {
            "member_expression" => node
                .child_by_field_name("property")
                .and_then(|n| node_str(n, self.code)),
            "subscript_expression" => node
                .child_by_field_name("index")
                .and_then(|n| string_literal(n, self.code)),
            _ => None,
        };
        match member {
            Some(name) if self.value(object, limit) == Value::Namespace => export_value(name),
            _ => Value::Other,
        }
    }

    fn calls(&self, node: Node<'t>, value: Value<'t>) -> bool {
        node.kind() == "call_expression"
            && node
                .child_by_field_name("function")
                .is_some_and(|callee| self.value(callee, 16) == value)
    }
}

fn write_target(mut target: Node) -> bool {
    while let Some(parent) = target.parent() {
        match parent.kind() {
            "parenthesized_expression" | "object_pattern" | "array_pattern" | "rest_pattern" => {}
            "pair_pattern" if parent.child_by_field_name("value") == Some(target) => {}
            "assignment_pattern" | "object_assignment_pattern"
                if parent.child_by_field_name("left") == Some(target) => {}
            "assignment_expression" | "augmented_assignment_expression" | "for_in_statement" => {
                return parent.child_by_field_name("left") == Some(target);
            }
            "update_expression" => return true,
            "unary_expression" => return has_token(parent, "delete"),
            _ => return false,
        }
        target = parent;
    }
    false
}

fn wrapped(mut value: Node) -> Node {
    while let Some(parent) = value.parent().filter(|&parent| {
        unwrap_ts_expression_wrappers(parent) == unwrap_ts_expression_wrappers(value)
    }) {
        value = parent;
    }
    value
}

fn source_owners(mut node: Node, span: Span, reads: &mut Reads) {
    loop {
        reads.insert(node.id(), span);
        let Some(p) = node.parent() else { return };
        let carries = match p.kind() {
            "member_expression" | "subscript_expression" => {
                p.child_by_field_name("object") == Some(node)
            }
            "as_expression"
            | "type_assertion"
            | "satisfies_expression"
            | "non_null_expression"
            | "parenthesized_expression" => {
                unwrap_ts_expression_wrappers(p) == unwrap_ts_expression_wrappers(node)
            }
            "assignment_expression" => p.child_by_field_name("right") == Some(node),
            "variable_declarator" => p.child_by_field_name("value") == Some(node),
            "variable_declaration"
            | "lexical_declaration"
            | "return_statement"
            | "expression_statement" => children(p).as_slice() == [node],
            _ => false,
        };
        if !carries {
            return;
        }
        node = p;
    }
}

fn read_of_scalar_event_field(value: Node, code: &[u8]) -> bool {
    let Some(member) = value.parent().filter(|n| {
        n.kind() == "member_expression" && n.child_by_field_name("object") == Some(value)
    }) else {
        return false;
    };
    if write_target(member) {
        return false;
    }
    member
        .child_by_field_name("property")
        .and_then(|n| node_str(n, code))
        .is_some_and(|p| matches!(p, "method" | "path"))
}

fn const_alias(value: Node) -> bool {
    value.parent().is_some_and(|decl| {
        decl.kind() == "variable_declarator"
            && decl.child_by_field_name("value") == Some(value)
            && decl
                .child_by_field_name("name")
                .is_some_and(|n| n.kind() == "identifier")
            && decl.parent().is_some_and(|p| has_token(p, "const"))
    })
}

fn handler_reads<'t>(
    handler: Node<'t>,
    event: Node<'t>,
    bindings: &Bindings<'t, '_>,
    reads: &mut Reads,
) {
    let Some(body) = handler.child_by_field_name("body") else {
        return;
    };
    let mut candidates = Vec::new();
    let mut hazards = Vec::new();
    for reference in descendants(body) {
        // Non-arrow callbacks can also expose the event through arguments[0].
        if handler.kind() == "function_expression"
            && super::identifier(reference, bindings.code) == Some("arguments")
            && ancestors(reference).find(|&n| function(n) && n.kind() != "arrow_function")
                == Some(handler)
        {
            hazards.push(reference);
        }
        if !matches!(
            reference.kind(),
            "identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        ) || bindings.value(reference, 16) != Value::Parameter(event)
            || declaration(reference, bindings.code).is_some()
        {
            continue;
        }
        let value = wrapped(reference);
        if let Some(call) = value
            .parent()
            .filter(|n| n.kind() == "arguments")
            .and_then(|args| args.parent())
            && bindings.calls(call, Value::Query)
            && arguments(call).is_some_and(|args| args.as_slice() == [value])
        {
            candidates.push(call);
        } else if !const_alias(value) && !read_of_scalar_event_field(value, bindings.code) {
            hazards.push(value);
        }
    }
    // Later straight-line assignments cannot change an earlier read. A callback
    // or loop may execute out of source order, so retain no such ordering there.
    let straight_line = |node| {
        !ancestors(node).take_while(|n| *n != handler).any(|n| {
            function(n)
                || matches!(
                    n.kind(),
                    "for_statement" | "for_in_statement" | "while_statement" | "do_statement"
                )
        })
    };
    let mut first_hazard = usize::MAX;
    for hazard in hazards {
        if !straight_line(hazard) {
            return;
        }
        first_hazard = first_hazard.min(hazard.start_byte());
    }
    for query in candidates {
        if first_hazard == usize::MAX || straight_line(query) && query.end_byte() <= first_hazard {
            source_owners(query, (query.start_byte(), query.end_byte()), reads);
        }
    }
}

fn collect(root: Node, code: &[u8]) -> Reads {
    let mut reads = Reads::new();
    if root.has_error()
        || !code.windows(2).any(|part| part == b"h3")
        || !children(root).into_iter().any(|n| {
            n.kind() == "import_statement"
                && n.child_by_field_name("source")
                    .and_then(|s| string_literal(s, code))
                    == Some("h3")
        })
    {
        return reads;
    }
    let mut bindings = Bindings {
        names: HashMap::new(),
        code,
    };
    for node in descendants(root) {
        if node.kind() == "call_expression"
            && node.child_by_field_name("function").is_some_and(|callee| {
                callee.kind() == "import" || super::identifier(callee, code) == Some("require")
            })
            && arguments(node).is_some_and(
                |args| matches!(args.as_slice(), [spec] if string_literal(*spec,code)==Some("h3")),
            )
        {
            // A CommonJS or dynamic module view can replace the named exports.
            return reads;
        }
        if node.kind() == "with_statement" {
            return reads;
        }
        if !matches!(
            node.kind(),
            "identifier" | "type_identifier" | "shorthand_property_identifier_pattern"
        ) {
            continue;
        }
        let Some(name) = node_str(node, code) else {
            continue;
        };
        if name.contains('\\') || name == "eval" {
            return reads;
        }
        if let Some((scope, value)) = declaration(node, code) {
            let key = (scope.id(), name);
            bindings
                .names
                .entry(key)
                .and_modify(|v| *v = Value::Other)
                .or_insert(value);
        }
    }
    for node in descendants(root) {
        if !matches!(
            node.kind(),
            "identifier"
                | "shorthand_property_identifier_pattern"
                | "shorthand_property_identifier"
        ) || declaration(node, code).is_some()
        {
            continue;
        }
        let symbol = bindings.value(node, 16);
        if matches!(symbol, Value::Handler | Value::Query) && write_target(node) {
            return reads;
        }
        if symbol == Value::Namespace {
            let value = wrapped(node);
            if const_alias(value) {
                continue;
            }
            let Some(member) = value.parent().filter(|p| {
                matches!(p.kind(), "member_expression" | "subscript_expression")
                    && p.child_by_field_name("object") == Some(value)
            }) else {
                return reads;
            };
            if !const_alias(member)
                && !member.parent().is_some_and(|p| {
                    p.kind() == "call_expression"
                        && p.child_by_field_name("function") == Some(member)
                })
            {
                return reads;
            }
        }
    }
    for export in children(root) {
        if export.kind() != "export_statement" || !has_token(export, "default") {
            continue;
        }
        let Some(factory) = export
            .child_by_field_name("value")
            .map(unwrap_ts_expression_wrappers)
        else {
            continue;
        };
        if !bindings.calls(factory, Value::Handler) {
            continue;
        }
        let Some(args) = arguments(factory) else {
            continue;
        };
        let [handler] = args.as_slice() else { continue };
        let handler = unwrap_ts_expression_wrappers(*handler);
        if !matches!(handler.kind(), "arrow_function" | "function_expression") {
            continue;
        }
        let Some(params) = formal_parameters(handler) else {
            continue;
        };
        if let [event] = params.as_slice() {
            handler_reads(handler, *event, &bindings, &mut reads);
        }
    }
    if !reads.is_empty()
        && descendants(root).any(|n| {
            n.kind() == "pair"
                && n.child_by_field_name("value")
                    .is_some_and(|value| reads.contains_key(&value.id()))
        })
    {
        crate::cfg::js_object_projection::for_each_projection(root, code, |member, value| {
            if let Some(&span) = reads.get(&value.id()) {
                source_owners(member, span, &mut reads);
            }
        });
    }
    reads
}
