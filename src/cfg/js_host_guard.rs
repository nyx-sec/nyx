//! Discharge SSRF at an outbound call that consumes a checked destination.
//! Keep the proof at the sink: a different use of the same input may change
//! the destination or use a client with different redirect behavior.

use super::conditions::comparison_parts;
use super::fast_kind::{FastKind, lookup_node};
use super::helpers::node_str;
use super::literals::{find_call_node, is_unshadowed_string, js_known_string_receiver};
use super::lower::sink_labels::SinkSlots;
use super::{BodyCfg, CalleeNesting, conditions::unwrap_parens};
use crate::labels::{Cap, DataLabel, Kind};
use crate::resolve::RawJsImport;
use smallvec::SmallVec;
use tree_sitter::{Node, Tree};

pub(super) fn suppress_checked_destinations(
    bodies: &mut [BodyCfg],
    tree: &Tree,
    lang: &str,
    code: &[u8],
) {
    let root = tree.root_node();
    if !code.windows(8).any(|s| s == b"hostname")
        || root.has_error()
        || !stable_builtins(root, code)
    {
        return;
    }
    let imports = crate::resolve::walk_js_top_level_imports(tree, code);
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            if info.call.callee_nesting != CalleeNesting::Own
                || !info
                    .taint
                    .labels
                    .iter()
                    .any(|label| matches!(label, DataLabel::Sink(caps) if caps.contains(Cap::SSRF)))
            {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(call) = root
                .descendant_for_byte_range(start, end)
                .and_then(|node| find_call_node(node, lang))
                .filter(|call| {
                    info.call
                        .callee_span
                        .is_none_or(|span| span == (call.start_byte(), call.end_byte()))
                })
            else {
                continue;
            };
            if checked_destination(call, &imports, code).is_some() {
                SinkSlots {
                    labels: &mut info.taint.labels,
                    payload_args: &mut info.call.sink_payload_args,
                    gate_filters: &mut info.call.gate_filters,
                    destination_uses: &mut info.call.destination_uses,
                    reaching_uses: &mut info.call.sink_reaching_uses,
                }
                .strip_sink_cap(Cap::SSRF);
            }
        }
    }
}

#[derive(Clone, Copy)]
enum Client {
    NodeHttp,
    Axios,
    Socket,
}

fn checked_destination(call: Node, imports: &[RawJsImport], code: &[u8]) -> Option<()> {
    let site = local_statement(call)?;
    let client = client(call, imports, code)?;
    let args = arguments(call)?;
    let destination = match (client, args.as_slice()) {
        (Client::NodeHttp, [url]) => *url,
        (Client::Axios, [options]) => {
            let options = data_object(
                *options,
                code,
                &["url", "maxRedirects", "method", "timeout", "data", "params"],
            )?;
            if options
                .iter()
                .find(|(k, _)| *k == "maxRedirects")
                .and_then(|(_, n)| node_str(*n, code))
                != Some("0")
            {
                return None;
            }
            options.iter().find(|(k, _)| *k == "url")?.1
        }
        (Client::Socket, [port, hostname] | [port, hostname, _]) if port.fkind() == "number" => {
            *hostname
        }
        (Client::Socket, [options] | [options, _]) => {
            let options = data_object(*options, code, &["host", "port"])?;
            if options.iter().find(|(k, _)| *k == "port")?.1.fkind() != "number" {
                return None;
            }
            options.iter().find(|(k, _)| *k == "host")?.1
        }
        _ => return None,
    };

    let same_destination = |test, successful| {
        let hostname = allowlist_operand(test, successful, code)?;
        let checked = hostname_input(hostname, test, imports, code)?;
        let destination = match client {
            Client::Socket => hostname_input(destination, test, imports, code)?,
            Client::NodeHttp | Client::Axios => string_origin(destination, imports, code)?,
        };
        (checked == destination).then_some(())
    };

    // Walk up through ordinary blocks only. A function, exception handler or
    // another independently entered scope cannot inherit a surrounding guard.
    let mut statement = site;
    loop {
        if previous_statements(statement)
            .filter(|n| n.fkind() == "if_statement")
            .filter(|n| n.child_by_field_name("alternative").is_none())
            .filter(|n| n.child_by_field_name("consequence").is_some_and(exits))
            .any(|test| same_destination(test, false).is_some())
        {
            return Some(());
        }
        let block = statement.parent()?;
        let parent = block.parent()?;
        match parent.fkind() {
            "if_statement" if parent.child_by_field_name("consequence") == Some(block) => {
                if same_destination(parent, true).is_some() {
                    return Some(());
                }
                statement = local_statement(parent)?;
            }
            "statement_block" => statement = block,
            _ => return None,
        }
    }
}

pub(super) fn module_function<'c>(
    call: Node,
    imports: &'c [RawJsImport],
    code: &'c [u8],
) -> Option<(&'c str, &'c str, Option<&'c str>)> {
    let callee = call.child_by_field_name("function")?;
    let (base, member) = if let Some((object, member)) = member(callee, code) {
        (object, Some(member))
    } else {
        (callee, None)
    };
    let required = |node: Node| {
        let require = node.child_by_field_name("function")?;
        if identifier(require, code)? != "require"
            || !intrinsic_uses(require, "require", "call_expression", "function", code)
        {
            return None;
        }
        string_literal(sole_argument(node)?, code)
    };
    let root = file_root(call)?;
    let (module, exported) = if let Some(name) = identifier(base, code) {
        if let Some(binding) =
            lexical_binding(base, code, true).or_else(|| declaration_in(root, name, code))
        {
            if !is_const(binding) || !namespace_uses_are_calls(binding, name, code) {
                return None;
            }
            let import = binding.parent()?.child_by_field_name("value")?;
            (required(import)?, "default")
        } else {
            let import = imports.iter().find(|import| import.local == name)?;
            // CommonJS bindings are handled by the const branch above.
            // Match the one ES import declaration for this name and rule out
            // local shadows, namespace mutations and escapes.
            let binding = descendants(root).find(|node| {
                identifier(*node, code) == Some(name)
                    && std::iter::successors(node.parent(), |n| n.parent())
                        .take(4)
                        .any(|ancestor| ancestor.fkind() == "import_statement")
            })?;
            if std::iter::successors(binding.parent(), |node| node.parent())
                .take(4)
                .any(|node| {
                    matches!(node.fkind(), "import_statement" | "import_specifier")
                        && node
                            .children(&mut node.walk())
                            .any(|child| child.fkind() == "type")
                })
                || !namespace_uses_are_calls(binding, name, code)
            {
                return None;
            }
            (import.source_spec.as_str(), import.exported.as_str())
        }
    } else {
        (required(base)?, "default")
    };

    Some((
        module.strip_prefix("node:").unwrap_or(module),
        exported,
        member,
    ))
}

fn client(call: Node, imports: &[RawJsImport], code: &[u8]) -> Option<Client> {
    match module_function(call, imports, code)? {
        ("http" | "https", "default" | "*", Some("get" | "request"))
        | ("http" | "https", "get" | "request", None) => Some(Client::NodeHttp),
        ("axios", "default" | "*", None | Some("request")) | ("axios", "request", None) => {
            Some(Client::Axios)
        }
        ("net", "default" | "*", Some("connect" | "createConnection"))
        | ("net", "connect" | "createConnection", None) => Some(Client::Socket),
        _ => None,
    }
}

fn namespace_uses_are_calls(binding: Node, name: &str, code: &[u8]) -> bool {
    file_root(binding).is_some_and(|root| {
        descendants(root).all(|node| {
            if !is_name(node, name, code) || node == binding {
                return true;
            }
            let Some(mut callee) = node.parent() else {
                return false;
            };
            if callee.fkind() == "member_expression"
                && callee.child_by_field_name("object") == Some(node)
            {
                callee = callee.parent().unwrap_or(callee);
                return callee.fkind() == "call_expression"
                    && callee
                        .child_by_field_name("function")
                        .and_then(|member| member.child_by_field_name("object"))
                        == Some(node);
            }
            callee.fkind() == "call_expression"
                && callee.child_by_field_name("function") == Some(node)
        })
    })
}

fn allowlist_operand<'t>(test: Node<'t>, successful: bool, code: &[u8]) -> Option<Node<'t>> {
    let mut condition = unwrap_parens(test.child_by_field_name("condition")?);
    let mut positive = true;
    if condition.fkind() == "unary_expression"
        && condition.child_by_field_name("operator")?.fkind() == "!"
    {
        condition = unwrap_parens(condition.child_by_field_name("argument")?);
        positive = false;
    }
    if let Some((left, op, right)) = comparison_parts(condition, code) {
        let equal = match op.as_str() {
            "===" => true,
            "!==" => false,
            _ => return None,
        };
        if (positive == equal) != successful {
            return None;
        }
        for (literal, candidate) in [(left, right), (right, left)] {
            if string_literal(literal, code).is_some_and(dns_name) {
                return Some(candidate);
            }
        }
        return None;
    }
    if positive != successful || condition.fkind() != "call_expression" {
        return None;
    }
    let (regex, "test") = member(condition.child_by_field_name("function")?, code)? else {
        return None;
    };
    if regex.fkind() != "regex" || regex.child_by_field_name("flags").is_some() {
        return None;
    }
    let body = node_str(regex.child_by_field_name("pattern")?, code)?
        .strip_prefix('^')?
        .strip_suffix('$')?;
    let hosts = body
        .strip_prefix("(?:")
        .or_else(|| body.strip_prefix('('))
        .and_then(|group| group.strip_suffix(')'));
    let exact_host = |pattern: &str| {
        let host = pattern.replace("\\.", ".");
        dns_name(&host) && host.replace('.', "\\.") == pattern
    };
    if !exact_host(body) && !hosts.is_some_and(|group| group.split('|').all(exact_host)) {
        return None;
    }
    sole_argument(condition)
}

fn dns_name(host: &str) -> bool {
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn hostname_input<'t>(
    expression: Node<'t>,
    guard: Node<'t>,
    imports: &[RawJsImport],
    code: &[u8],
) -> Option<Node<'t>> {
    let mut expression = unwrap_parens(expression);
    for _ in 0..12 {
        if let Some((url, "hostname")) = member(expression, code) {
            let url = unwrap_parens(url);
            let constructor = if let Some(name) = identifier(url, code) {
                let binding = lexical_binding(url, code, true)?;
                let scope = binding.parent()?.parent()?.parent()?;
                // The fresh URL object exposes only this one read of the
                // hostname, so no property write or object escape intervenes.
                if !only_named_uses(scope, name, &[binding, url], code) {
                    return None;
                }
                binding.parent()?.child_by_field_name("value")?
            } else {
                url
            };
            return string_origin(url_input(constructor, code)?, imports, code);
        }
        let name = match expression.fkind() {
            "identifier" | "shorthand_property_identifier" => node_str(expression, code)?,
            _ => return None,
        };
        let binding = lexical_binding(expression, code, false)?;
        if is_const(binding) {
            expression = unwrap_parens(binding.parent()?.child_by_field_name("value")?);
        } else {
            expression = hostname_try_assignment(guard, expression, binding, name, code)?;
        }
    }
    None
}

fn hostname_try_assignment<'t>(
    guard: Node<'t>,
    read: Node<'t>,
    binding: Node<'t>,
    name: &str,
    code: &[u8],
) -> Option<Node<'t>> {
    let tried = previous_statements(guard).next()?;
    if tried.fkind() != "try_statement" || tried.child_by_field_name("finalizer").is_some() {
        return None;
    }
    let handler = tried.child_by_field_name("handler")?;
    if !exits(handler.child_by_field_name("body")?) {
        return None;
    }
    let statements = children(tried.child_by_field_name("body")?);
    let [statement] = statements.as_slice() else {
        return None;
    };
    if statement.fkind() != "expression_statement" {
        return None;
    }
    let assignment = statement.named_child(0)?;
    if assignment.fkind() != "assignment_expression" {
        return None;
    }
    let written = assignment.child_by_field_name("left")?;
    if lexical_binding(written, code, false) != Some(binding)
        || !only_named_uses(
            binding.parent()?.parent()?.parent()?,
            name,
            &[binding, written, read],
            code,
        )
    {
        return None;
    }
    assignment.child_by_field_name("right").map(unwrap_parens)
}

fn url_input<'t>(constructor: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let constructor = unwrap_parens(constructor);
    if constructor.fkind() != "new_expression" {
        return None;
    }
    let name = constructor.child_by_field_name("constructor")?;
    if identifier(name, code) != Some("URL") {
        return None;
    }
    if !intrinsic_uses(name, "URL", "new_expression", "constructor", code) {
        return None;
    }
    sole_argument(constructor)
}

fn string_origin<'t>(
    expression: Node<'t>,
    imports: &[RawJsImport],
    code: &[u8],
) -> Option<Node<'t>> {
    let mut expression = unwrap_parens(expression);
    let mut coercion = false;
    for _ in 0..12 {
        if matches!(
            expression.fkind(),
            "identifier" | "shorthand_property_identifier"
        ) {
            let binding = lexical_binding(expression, code, true)?;
            if binding.fkind() == "array_pattern" {
                return split_string(binding.parent()?.child_by_field_name("value")?, code)
                    .then_some(binding);
            }
            let initializer = unwrap_parens(binding.parent()?.child_by_field_name("value")?);
            // A conversion stored in an immutable binding is evaluated just
            // once, even when its input is an arbitrary object.
            if initializer.fkind() == "identifier" {
                expression = initializer;
                continue;
            }
            return primitive_string(initializer, imports, code).then_some(binding);
        }
        if !coercion
            && expression.fkind() == "call_expression"
            && let Some(callee) = expression.child_by_field_name("function")
            && identifier(callee, code) == Some("String")
            && is_unshadowed_string(callee, code)
        {
            expression = unwrap_parens(sole_argument(expression)?);
            coercion = true;
            continue;
        }
        return None;
    }
    None
}

fn primitive_string(value: Node, imports: &[RawJsImport], code: &[u8]) -> bool {
    if js_known_string_receiver(value, code)
        || local_getter_value(value, code)
            .is_some_and(|value| js_known_string_receiver(value, code))
    {
        return true;
    }
    if value.fkind() != "call_expression" {
        return false;
    }
    let Some((receiver, method)) = value
        .child_by_field_name("function")
        .and_then(|callee| member(callee, code))
    else {
        return false;
    };
    match method {
        "replace" => arguments(value).is_some_and(|args| match args.as_slice() {
            [pattern, replacement] => {
                matches!(pattern.fkind(), "regex" | "string")
                    && replacement.fkind() == "string"
                    && js_known_string_receiver(receiver, code)
            }
            _ => false,
        }),
        "normalize" => sole_argument(value).is_some_and(|argument| {
            matches!(
                string_literal(argument, code),
                Some("NFC" | "NFD" | "NFKC" | "NFKD")
            ) && js_known_string_receiver(receiver, code)
        }),
        "format" => matches!(
            module_function(value, imports, code),
            Some(("util", "default" | "*", Some("format")))
        ),
        _ => false,
    }
}

fn local_getter_value<'t>(read: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (object, property) = member(read, code)?;
    let name = identifier(object, code)?;
    let binding = lexical_binding(object, code, true)?;
    if !only_named_uses(
        binding.parent()?.parent()?.parent()?,
        name,
        &[binding, object],
        code,
    ) {
        return None;
    }
    let literal = unwrap_parens(binding.parent()?.child_by_field_name("value")?);
    if literal.fkind() != "object" {
        return None;
    }
    let entries = children(literal);
    let [getter] = entries.as_slice() else {
        return None;
    };
    if getter.fkind() != "method_definition"
        || !getter
            .children(&mut getter.walk())
            .any(|child| child.fkind() == "get")
        || !children(getter.child_by_field_name("parameters")?).is_empty()
        || getter.child_by_field_name("name").is_none_or(|key| {
            key.fkind() != "property_identifier" || node_str(key, code) != Some(property)
        })
    {
        return None;
    }
    let body = children(getter.child_by_field_name("body")?);
    let [statement] = body.as_slice() else {
        return None;
    };
    if statement.fkind() != "return_statement" {
        return None;
    }
    let returned = unwrap_parens(statement.named_child(0)?);
    let name = identifier(returned, code)?;
    // A getter with no parameters or locals resolves its one reference in
    // the surrounding block. Require a private object and immutable value.
    let origin = lexical_binding_at(name, literal, code, true)?;
    if origin.fkind() != "identifier" {
        return None;
    }
    origin.parent()?.child_by_field_name("value")
}

fn split_string(value: Node, code: &[u8]) -> bool {
    value.fkind() == "call_expression"
        && value
            .child_by_field_name("function")
            .and_then(|fn_node| member(fn_node, code))
            .is_some_and(|(receiver, method)| {
                method == "split" && js_known_string_receiver(receiver, code)
            })
        && sole_argument(value)
            .and_then(|separator| string_literal(separator, code))
            .is_some_and(|separator| !separator.is_empty())
}

fn data_object<'t, 'c>(
    expression: Node<'t>,
    code: &'c [u8],
    names: &[&str],
) -> Option<SmallVec<[(&'c str, Node<'t>); 6]>> {
    let mut object = unwrap_parens(expression);
    if let Some(name) = identifier(object, code) {
        let binding = lexical_binding(object, code, true)?;
        if !only_named_uses(
            binding.parent()?.parent()?.parent()?,
            name,
            &[binding, object],
            code,
        ) {
            return None;
        }
        object = unwrap_parens(binding.parent()?.child_by_field_name("value")?);
    }
    if object.fkind() != "object" {
        return None;
    }
    let mut fields = SmallVec::new();
    for field in children(object) {
        let (key, value) = match field.fkind() {
            "pair" => (
                field.child_by_field_name("key")?,
                field.child_by_field_name("value")?,
            ),
            "shorthand_property_identifier" => (field, field),
            _ => return None,
        };
        let key = if matches!(
            key.fkind(),
            "property_identifier" | "shorthand_property_identifier"
        ) {
            node_str(key, code)?
        } else {
            string_literal(key, code)?
        };
        if !names.contains(&key) || fields.iter().any(|(name, _)| *name == key) {
            return None;
        }
        fields.push((key, unwrap_parens(value)));
    }
    Some(fields)
}

fn lexical_binding<'t>(reference: Node<'t>, code: &[u8], constant: bool) -> Option<Node<'t>> {
    let name = node_str(reference, code)?;
    lexical_binding_at(name, reference, code, constant)
}

fn lexical_binding_at<'t>(
    name: &str,
    site: Node<'t>,
    code: &[u8],
    constant: bool,
) -> Option<Node<'t>> {
    let mut statement = local_statement(site)?;
    loop {
        let scope = statement.parent()?;
        if let Some(binding) = declaration_in(scope, name, code) {
            let value = binding.parent()?.child_by_field_name("value")?;
            if value.end_byte() > site.start_byte() || (constant && !is_const(binding)) {
                return None;
            }
            // Destructuring is supported only for a single leading element.
            // A different pattern shadows the outer binding but proves no value.
            return match binding.fkind() {
                "identifier" => Some(binding),
                "array_pattern"
                    if children(binding)
                        .as_slice()
                        .first()
                        .is_some_and(|element| identifier(*element, code) == Some(name))
                        && binding.children(&mut binding.walk()).all(|node| {
                            node.is_extra() || matches!(node.fkind(), "[" | "]" | "identifier")
                        }) =>
                {
                    Some(binding)
                }
                _ => None,
            };
        }
        let parent = scope.parent()?;
        statement = match parent.fkind() {
            "statement_block" => scope,
            "try_statement" | "if_statement" => local_statement(parent)?,
            _ => return None,
        };
    }
}

fn declaration_in<'t>(scope: Node<'t>, name: &str, code: &[u8]) -> Option<Node<'t>> {
    children(scope)
        .into_iter()
        .filter(|node| matches!(node.fkind(), "lexical_declaration" | "variable_declaration"))
        .flat_map(children)
        .filter_map(|node| node.child_by_field_name("name"))
        .find(|binding| descendants(*binding).any(|node| is_name(node, name, code)))
}

fn is_const(binding: Node) -> bool {
    binding
        .parent()
        .and_then(|node| node.parent())
        .and_then(|node| node.child_by_field_name("kind"))
        .is_some_and(|kind| kind.fkind() == "const")
}

fn exits(node: Node) -> bool {
    let statement = if node.fkind() == "statement_block" {
        children(node).last().copied().unwrap_or(node)
    } else {
        node
    };
    matches!(statement.fkind(), "return_statement" | "throw_statement")
}

fn previous_statements(node: Node) -> impl Iterator<Item = Node> {
    std::iter::successors(node.prev_named_sibling(), |n| n.prev_named_sibling())
        .filter(|n| !n.is_extra())
}

fn children(node: Node) -> SmallVec<[Node; 8]> {
    node.named_children(&mut node.walk())
        .filter(|child| !child.is_extra())
        .collect()
}

fn descendants(root: Node) -> impl Iterator<Item = Node> {
    let mut pending = vec![root];
    std::iter::from_fn(move || {
        let node = pending.pop()?;
        pending.extend(node.named_children(&mut node.walk()));
        Some(node)
    })
}

fn file_root(node: Node) -> Option<Node> {
    std::iter::successors(Some(node), |n| n.parent()).last()
}

fn stable_builtins(root: Node, code: &[u8]) -> bool {
    stable_builtins_except(root, code, |_| false)
}

pub(super) fn stable_builtins_except<'t>(
    root: Node<'t>,
    code: &[u8],
    benign_global: impl Fn(Node<'t>) -> bool,
) -> bool {
    // Dynamic scope and prototype/global mutation defeat a proof based on
    // the standard URL constructor, regex test, and string/array primitives.
    descendants(root).all(|node| match node.fkind() {
        "with_statement" => false,
        "identifier"
        | "property_identifier"
        | "shorthand_property_identifier"
        | "shorthand_property_identifier_pattern" => node_str(node, code).is_some_and(|name| {
            !name.contains("\\u")
                && !matches!(
                    name,
                    "eval"
                        | "prototype"
                        | "__proto__"
                        | "setPrototypeOf"
                        | "getPrototypeOf"
                        | "defineProperty"
                        | "defineProperties"
                        | "Reflect"
                        | "window"
                        | "global"
                        | "Symbol"
                )
                && (name != "globalThis" || benign_global(node))
                && !(name == "constructor"
                    && node
                        .parent()
                        .is_some_and(|p| p.fkind() == "member_expression"))
        }),
        "string" | "template_string" => !matches!(
            string_literal(node, code),
            Some("constructor" | "prototype" | "__proto__" | "URL" | "RegExp")
        ),
        _ => true,
    })
}

fn intrinsic_uses(node: Node, name: &str, kind: &str, field: &str, code: &[u8]) -> bool {
    file_root(node).is_some_and(|root| {
        descendants(root).all(|node| {
            if is_name(node, name, code) {
                return node.parent().is_some_and(|parent| {
                    parent.fkind() == kind && parent.child_by_field_name(field) == Some(node)
                });
            }
            !(node.fkind() == "property_identifier" && node_str(node, code) == Some(name))
                && string_literal(node, code) != Some(name)
        })
    })
}

fn local_statement(node: Node) -> Option<Node> {
    std::iter::successors(Some(node), |n| n.parent())
        .take_while(|n| {
            !matches!(n.fkind(), "switch_statement" | "with_statement")
                && lookup_node("typescript", *n) != Kind::Function
        })
        .find(|n| {
            n.parent()
                .is_some_and(|p| matches!(p.fkind(), "statement_block" | "program"))
        })
}

fn is_name(node: Node, name: &str, code: &[u8]) -> bool {
    matches!(
        node.fkind(),
        "identifier"
            | "type_identifier"
            | "shorthand_property_identifier"
            | "shorthand_property_identifier_pattern"
    ) && node_str(node, code) == Some(name)
}

fn only_named_uses(scope: Node, name: &str, allowed: &[Node], code: &[u8]) -> bool {
    descendants(scope).all(|node| !is_name(node, name, code) || allowed.contains(&node))
}

fn identifier<'c>(node: Node, code: &'c [u8]) -> Option<&'c str> {
    (node.fkind() == "identifier")
        .then(|| node_str(node, code))
        .flatten()
}

fn string_literal<'c>(node: Node, code: &'c [u8]) -> Option<&'c str> {
    let text = node_str(node, code)?;
    (node.fkind() == "string" && !text.contains('\\')).then(|| &text[1..text.len() - 1])
}

fn arguments(call: Node) -> Option<SmallVec<[Node; 8]>> {
    if call.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let args = children(call.child_by_field_name("arguments")?);
    args.iter()
        .all(|n| n.fkind() != "spread_element")
        .then_some(args)
}

fn sole_argument(node: Node) -> Option<Node> {
    match arguments(node)?.as_slice() {
        [argument] => Some(*argument),
        _ => None,
    }
}

fn member<'t, 'c>(node: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str)> {
    if node.fkind() != "member_expression" || node.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    Some((
        node.child_by_field_name("object")?,
        node_str(node.child_by_field_name("property")?, code)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checked_socket_options_use_the_hostname_binding() {
        let source = br"
            import * as socket from 'node:net';
            function handler(input) {
                const raw = String(input);
                const host = new URL(raw).hostname;
                if (!/^docs\.example\.invalid$/.test(host)) return;
                socket.connect({host, port: 443});
                socket.connect({host, port: input});
            }
        ";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let imports = crate::resolve::walk_js_top_level_imports(&tree, source);
        let calls: Vec<_> = descendants(tree.root_node())
            .filter(|node| {
                node.fkind() == "call_expression"
                    && node
                        .child_by_field_name("function")
                        .and_then(|callee| node_str(callee, source))
                        == Some("socket.connect")
            })
            .collect();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls
                .iter()
                .filter(|call| checked_destination(**call, &imports, source).is_some())
                .count(),
            1
        );
    }
}
