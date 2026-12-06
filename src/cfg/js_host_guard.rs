//! Discharge SSRF at an outbound call that consumes a checked destination.
//! Keep the proof at the sink: a different use of the same input may change
//! the destination or use a client with different redirect behavior.

use super::conditions::comparison_parts;
use super::fast_kind::{FastKind, lookup_node};
use super::helpers::{node_str, unwrap_ts_expression_wrappers};
use super::literals::{find_call_node, is_unshadowed_string, js_known_string_receiver};
use super::lower::sink_labels::SinkSlots;
use super::{BodyCfg, CalleeNesting, conditions::unwrap_parens};
use crate::labels::{Cap, DataLabel, Kind};
use crate::resolve::RawJsImport;
use smallvec::SmallVec;
use tree_sitter::{Node, Tree};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum RequestData {
    /// A scalar string, possibly missing. A missing value cannot pass the
    /// absolute URL check.
    String,
    /// Parser-produced data with inert coercion. The provenance checker
    /// excludes other request reads that could share mutable references.
    Plain,
}

struct HostProof<'a> {
    imports: &'a [RawJsImport],
    code: &'a [u8],
    request_data: &'a dyn for<'t> Fn(Node<'t>) -> Option<RequestData>,
}

pub(super) fn suppress_checked_destinations(
    bodies: &mut [BodyCfg],
    tree: &Tree,
    lang: &str,
    code: &[u8],
    request_data: impl for<'t> Fn(Node<'t>) -> Option<RequestData>,
) {
    let root = tree.root_node();
    if !code.windows(8).any(|s| s == b"hostname")
        || root.has_error()
        || !stable_builtins(root, code)
    {
        return;
    }
    let imports = crate::resolve::walk_js_top_level_imports(tree, code);
    let proof = HostProof {
        imports: &imports,
        code,
        request_data: &request_data,
    };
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
            if checked_destination(call, &proof).is_some() {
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

fn checked_destination(call: Node, proof: &HostProof) -> Option<()> {
    let code = proof.code;
    let site = local_statement(call)?;
    let client = client(call, proof.imports, code)?;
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
        let checked = hostname_input(hostname, test, proof)?;
        let destination = match client {
            Client::Socket => hostname_input(destination, test, proof)?,
            Client::NodeHttp | Client::Axios => string_origin(destination, false, proof)?,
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
    proof: &HostProof,
) -> Option<Node<'t>> {
    let code = proof.code;
    let mut expression = unwrap_ts_expression_wrappers(expression);
    for _ in 0..12 {
        if let Some((url, "hostname")) = member(expression, code) {
            let url = unwrap_parens(url);
            let constructor = if let Some(name) = identifier(url, code) {
                let binding = lexical_binding(url, code, true)?;
                let scope = binding_scope(binding)?;
                // The fresh URL object exposes only this one read of the
                // hostname, so no property write or object escape intervenes.
                if !only_named_uses(scope, name, &[binding, url], code) {
                    return None;
                }
                binding.parent()?.child_by_field_name("value")?
            } else {
                url
            };
            return string_origin(url_input(constructor, code)?, true, proof);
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
    let assignment = block_assignment(tried.child_by_field_name("body")?)?;
    let written = assignment.child_by_field_name("left")?;
    if lexical_binding(written, code, false) != Some(binding)
        || !only_named_uses(
            binding_scope(binding)?,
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
    coerces_to_string: bool,
    proof: &HostProof,
) -> Option<Node<'t>> {
    let code = proof.code;
    let mut expression = unwrap_ts_expression_wrappers(expression);
    let mut explicit_string_call = false;
    for _ in 0..12 {
        if matches!(
            expression.fkind(),
            "identifier" | "shorthand_property_identifier"
        ) {
            let binding = lexical_binding(expression, code, false)?;
            if !is_const(binding) {
                if !coerces_to_string && !explicit_string_call {
                    return None;
                }
                parsed_or_fallback(binding, proof)?;
                return Some(binding);
            }
            if binding.fkind() == "array_pattern" {
                return split_string(binding.parent()?.child_by_field_name("value")?, code)
                    .then_some(binding);
            }
            let initializer =
                unwrap_ts_expression_wrappers(binding.parent()?.child_by_field_name("value")?);
            if initializer.fkind() == "identifier" {
                expression = initializer;
                continue;
            }
            return match value_kind(initializer, proof, 12)? {
                RequestData::String => Some(binding),
                // HTTP clients also accept non-string values. Require the
                // eventual client input to undergo the same string conversion.
                RequestData::Plain if coerces_to_string || explicit_string_call => {
                    plain_binding_uses(binding, &[], 0, code, 12).then_some(binding)
                }
                _ => None,
            };
        }
        if !explicit_string_call && let Some(argument) = intrinsic_string_input(expression, code) {
            expression = unwrap_ts_expression_wrappers(argument);
            explicit_string_call = true;
            continue;
        }
        return None;
    }
    None
}

fn intrinsic_string_input<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let callee = call.child_by_field_name("function")?;
    if call.fkind() != "call_expression"
        || identifier(callee, code) != Some("String")
        || !is_unshadowed_string(callee, code)
    {
        return None;
    }
    sole_argument(call)
}

fn value_kind(node: Node, proof: &HostProof, depth: u8) -> Option<RequestData> {
    let depth = depth.checked_sub(1)?;
    let code = proof.code;
    let node = unwrap_ts_expression_wrappers(node);
    if primitive_string(node, proof.imports, code) {
        return Some(RequestData::String);
    }
    if let Some(kind) = (proof.request_data)(node) {
        return Some(kind);
    }
    match node.fkind() {
        "binary_expression"
            if matches!(
                node.child_by_field_name("operator")?.fkind(),
                "||" | "??" | "&&"
            ) =>
        {
            let left = value_kind(node.child_by_field_name("left")?, proof, depth)?;
            let right = value_kind(node.child_by_field_name("right")?, proof, depth)?;
            Some(
                if left == RequestData::String && right == RequestData::String {
                    RequestData::String
                } else {
                    RequestData::Plain
                },
            )
        }
        "identifier" | "shorthand_property_identifier" => {
            let binding = lexical_binding(node, code, true)?;
            let origin = binding.parent()?.child_by_field_name("value")?;
            let kind = value_kind(origin, proof, depth)?;
            (kind == RequestData::String
                || only_named_uses(
                    binding_scope(binding)?,
                    node_str(node, code)?,
                    &[binding, node],
                    code,
                ))
            .then_some(kind)
        }
        "member_expression" => {
            if let Some(origin) = local_getter_value(node, code) {
                return value_kind(origin, proof, depth)
                    .filter(|kind| *kind == RequestData::String);
            }
            value_kind(frozen_property_value(node, code)?, proof, depth)
        }
        "call_expression" => {
            if local_join(node, code).is_none() {
                let (input, coerced) = string_transform_input(node, code)?;
                if !coerced {
                    value_kind(input, proof, depth)?;
                }
            }
            Some(RequestData::String)
        }
        _ => None,
    }
}

fn frozen_property_value<'t>(read: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let (object, property) = member(read, code)?;
    let name = identifier(object, code)?;
    let binding = lexical_binding(object, code, true)?;
    if !only_named_uses(binding_scope(binding)?, name, &[binding, object], code) {
        return None;
    }
    // Freeze is shallow. The selected field must itself be a proved
    // string or plain value and its aliases must stay confined.
    let freeze = unwrap_ts_expression_wrappers(binding.parent()?.child_by_field_name("value")?);
    let literal = intrinsic_method_input(freeze, "Object", "freeze", code)?;
    let fields = data_object(literal, code, &[property])?;
    Some(fields.first()?.1)
}

pub(super) fn intrinsic_method_input<'t>(
    call: Node<'t>,
    builtin: &str,
    method: &str,
    code: &[u8],
) -> Option<Node<'t>> {
    let (receiver, callee_method) = member(call.child_by_field_name("function")?, code)?;
    if call.fkind() != "call_expression"
        || callee_method != method
        || identifier(receiver, code) != Some(builtin)
        || !descendants(file_root(call)?).all(|node| {
            if !is_name(node, builtin, code) {
                return !(node.fkind() == "property_identifier"
                    && node_str(node, code) == Some(builtin))
                    && string_literal(node, code) != Some(builtin);
            }
            let Some(callee) = node.parent() else {
                return false;
            };
            member(callee, code) == Some((node, method))
                && callee.parent().is_some_and(|call| {
                    call.fkind() == "call_expression"
                        && call.child_by_field_name("function") == Some(callee)
                })
        })
    {
        return None;
    }
    sole_argument(call)
}

fn string_transform_input<'t>(call: Node<'t>, code: &[u8]) -> Option<(Node<'t>, bool)> {
    if let Some(receiver) = string_transform_receiver(call, code) {
        return Some((receiver, false));
    }
    let callee = call.child_by_field_name("function")?;
    let name = identifier(callee, code)?;
    let scope = local_statement(call)?.parent()?;
    let (helper, body) = if let Some(binding) = lexical_binding(callee, code, true) {
        if binding_scope(binding)? != scope {
            return None;
        }
        let arrow = unwrap_ts_expression_wrappers(binding.parent()?.child_by_field_name("value")?);
        (arrow, sync_arrow_body(arrow)?)
    } else {
        let function = children(scope).into_iter().find(|candidate| {
            candidate.fkind() == "function_declaration"
                && candidate
                    .child_by_field_name("name")
                    .and_then(|name| identifier(name, code))
                    == Some(name)
        })?;
        if !only_named_uses(
            scope,
            name,
            &[function.child_by_field_name("name")?, callee],
            code,
        ) || function
            .children(&mut function.walk())
            .any(|node| node.fkind() == "async")
        {
            return None;
        }
        let statements = children(function.child_by_field_name("body")?);
        let [returned] = statements.as_slice() else {
            return None;
        };
        if returned.fkind() != "return_statement" {
            return None;
        }
        (function, returned.named_child(0)?)
    };
    let parameter = sole_parameter(helper)?;
    let receiver = string_transform_receiver(unwrap_parens(body), code)?;
    let converted = intrinsic_string_input(receiver, code);
    (identifier(unwrap_parens(converted.unwrap_or(receiver)), code)?
        == identifier(parameter, code)?)
    .then_some((sole_argument(call)?, converted.is_some()))
}

fn string_transform_receiver<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let (receiver, method) = member(call.child_by_field_name("function")?, code)?;
    let args = arguments(call)?;
    match (method, args.as_slice()) {
        ("trim", []) => Some(receiver),
        ("normalize", [form])
            if matches!(
                string_literal(*form, code),
                Some("NFC" | "NFD" | "NFKC" | "NFKD")
            ) =>
        {
            Some(receiver)
        }
        _ => None,
    }
}

fn sync_arrow_body(arrow: Node) -> Option<Node> {
    (arrow.fkind() == "arrow_function"
        && !arrow
            .children(&mut arrow.walk())
            .any(|node| node.fkind() == "async"))
    .then(|| arrow.child_by_field_name("body"))
    .flatten()
}

fn sole_parameter(function: Node) -> Option<Node> {
    if let Some(parameter) = function.child_by_field_name("parameter") {
        return Some(parameter);
    }
    let params = children(function.child_by_field_name("parameters")?);
    let [parameter] = params.as_slice() else {
        return None;
    };
    if parameter.child_by_field_name("value").is_some() {
        return None;
    }
    Some(
        parameter
            .child_by_field_name("pattern")
            .unwrap_or(*parameter),
    )
}

fn local_join(call: Node, code: &[u8]) -> Option<()> {
    let (receiver, "join") = member(call.child_by_field_name("function")?, code)? else {
        return None;
    };
    match arguments(call)?.as_slice() {
        [] => {}
        [separator] if separator.fkind() == "string" => {}
        _ => return None,
    }
    let name = identifier(receiver, code)?;
    let binding = lexical_binding(receiver, code, true)?;
    let initializer =
        unwrap_ts_expression_wrappers(binding.parent()?.child_by_field_name("value")?);
    if initializer.fkind() == "array"
        && initializer
            .children(&mut initializer.walk())
            .all(|node| node.is_extra() || matches!(node.fkind(), "[" | "]"))
    {
        return joined_drained_split(call, receiver, binding, code);
    }
    joined_filtered_split(initializer, code)?;
    only_named_uses(binding_scope(binding)?, name, &[binding, receiver], code).then_some(())
}

fn joined_filtered_split(initializer: Node, code: &[u8]) -> Option<()> {
    let (split, "filter") = member(initializer.child_by_field_name("function")?, code)? else {
        return None;
    };
    let arrow = sole_argument(initializer)?;
    let parameter = sole_parameter(arrow)?;
    let body = unwrap_parens(sync_arrow_body(arrow)?);
    let (operand, operator, limit) = comparison_parts(body, code)?;
    let (token, "length") = member(operand, code)? else {
        return None;
    };
    (operator == ">"
        && limit.fkind() == "number"
        && node_str(limit, code) == Some("0")
        && identifier(token, code)? == identifier(parameter, code)?
        && split_string(split, code))
    .then_some(())
}

fn joined_drained_split(call: Node, receiver: Node, binding: Node, code: &[u8]) -> Option<()> {
    let statement = local_statement(call)?;
    let loop_statement = previous_statements(statement).next()?;
    if loop_statement.fkind() != "while_statement" {
        return None;
    }
    let (pending, "length") = member(
        unwrap_parens(loop_statement.child_by_field_name("condition")?),
        code,
    )?
    else {
        return None;
    };
    let pending_name = identifier(pending, code)?;
    let pending_binding = lexical_binding(pending, code, true)?;
    let split = pending_binding.parent()?.child_by_field_name("value")?;
    if !split_string(split, code) {
        return None;
    }

    let statements = children(loop_statement.child_by_field_name("body")?);
    let [pushed] = statements.as_slice() else {
        return None;
    };
    if pushed.fkind() != "expression_statement" {
        return None;
    }
    let push = pushed.named_child(0)?;
    let (collected, "push") = member(push.child_by_field_name("function")?, code)? else {
        return None;
    };
    let name = identifier(receiver, code)?;
    if identifier(collected, code) != Some(name) {
        return None;
    }
    let mut shift = unwrap_parens(sole_argument(push)?);
    if shift.fkind() == "binary_expression" {
        if shift.child_by_field_name("operator")?.fkind() != "??"
            || string_literal(shift.child_by_field_name("right")?, code) != Some("")
        {
            return None;
        }
        shift = unwrap_parens(shift.child_by_field_name("left")?);
    }
    let (shifted, "shift") = member(shift.child_by_field_name("function")?, code)? else {
        return None;
    };
    (identifier(shifted, code) == Some(pending_name)
        && arguments(shift)?.is_empty()
        && binding.end_byte() < loop_statement.start_byte()
        && only_named_uses(
            binding_scope(binding)?,
            name,
            &[binding, receiver, collected],
            code,
        )
        && only_named_uses(
            binding_scope(pending_binding)?,
            pending_name,
            &[pending_binding, pending, shifted],
            code,
        ))
    .then_some(())
}

fn plain_binding_uses(
    binding: Node,
    writes: &[Node],
    initialized_at: usize,
    code: &[u8],
    depth: u8,
) -> bool {
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    let Some(name) = identifier(binding, code) else {
        return false;
    };
    let Some(scope) = binding_scope(binding) else {
        return false;
    };
    descendants(scope).all(|node| {
        if !is_name(node, name, code) || node == binding || writes.contains(&node) {
            return true;
        }
        if node.start_byte() < initialized_at {
            return false;
        }
        let Some((expression, parent)) = outer_expression(node) else {
            return false;
        };
        if parent.fkind() == "variable_declarator" {
            return parent.child_by_field_name("value") == Some(expression)
                && parent.child_by_field_name("name").is_some_and(|alias| {
                    is_const(alias) && plain_binding_uses(alias, &[], 0, code, depth)
                });
        }
        parent.fkind() == "arguments"
            && parent.parent().is_some_and(|consumer| {
                intrinsic_string_input(consumer, code) == Some(expression)
                    || url_input(consumer, code) == Some(expression)
            })
    })
}

fn outer_expression(node: Node) -> Option<(Node, Node)> {
    let mut expression = node;
    loop {
        let parent = expression.parent()?;
        if unwrap_ts_expression_wrappers(parent) != node {
            return Some((expression, parent));
        }
        expression = parent;
    }
}

fn parsed_or_fallback(binding: Node, proof: &HostProof) -> Option<()> {
    let code = proof.code;
    let declaration = binding.parent()?.parent()?;
    if declaration.child_by_field_name("kind")?.fkind() != "let"
        || binding.parent()?.child_by_field_name("value").is_some()
    {
        return None;
    }
    let tried = std::iter::successors(declaration.next_named_sibling(), |n| n.next_named_sibling())
        .find(|n| !n.is_extra())?;
    if tried.fkind() != "try_statement" || tried.child_by_field_name("finalizer").is_some() {
        return None;
    }
    let normal = block_assignment(tried.child_by_field_name("body")?)?;
    let caught = block_assignment(
        tried
            .child_by_field_name("handler")?
            .child_by_field_name("body")?,
    )?;
    let written = [
        normal.child_by_field_name("left")?,
        caught.child_by_field_name("left")?,
    ];
    let name = identifier(binding, code)?;
    if !written.iter().all(|n| identifier(*n, code) == Some(name)) {
        return None;
    }

    let fallback = unwrap_ts_expression_wrappers(caught.child_by_field_name("right")?);
    let result = unwrap_ts_expression_wrappers(normal.child_by_field_name("right")?);
    if result.fkind() != "binary_expression"
        || result.child_by_field_name("operator")?.fkind() != "||"
    {
        return None;
    }
    let (parsed, "value") = member(unwrap_parens(result.child_by_field_name("left")?), code)?
    else {
        return None;
    };
    let arg = unwrap_ts_expression_wrappers(intrinsic_method_input(parsed, "JSON", "parse", code)?);
    let alternate = unwrap_ts_expression_wrappers(result.child_by_field_name("right")?);
    let input = identifier(arg, code)?;
    if identifier(fallback, code) != Some(input) || identifier(alternate, code) != Some(input) {
        return None;
    }
    let input_binding = lexical_binding_at(input, tried, code, true)?;
    if !only_named_uses(
        binding_scope(input_binding)?,
        input,
        &[input_binding, arg, alternate, fallback],
        code,
    ) {
        return None;
    }
    value_kind(
        input_binding.parent()?.child_by_field_name("value")?,
        proof,
        12,
    )?;
    plain_binding_uses(binding, &written, tried.end_byte(), code, 12).then_some(())
}

fn block_assignment(block: Node) -> Option<Node> {
    let statements = children(block);
    let [statement] = statements.as_slice() else {
        return None;
    };
    if statement.fkind() != "expression_statement" {
        return None;
    }
    let assignment = statement.named_child(0)?;
    (assignment.fkind() == "assignment_expression").then_some(assignment)
}

fn primitive_string(value: Node, imports: &[RawJsImport], code: &[u8]) -> bool {
    if js_known_string_receiver(value, code) {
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
    if !only_named_uses(binding_scope(binding)?, name, &[binding, object], code) {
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
        if !only_named_uses(binding_scope(binding)?, name, &[binding, object], code) {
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
            let value = binding.parent()?.child_by_field_name("value");
            if value.unwrap_or(binding).end_byte() > site.start_byte()
                || (constant && (!is_const(binding) || value.is_none()))
            {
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
        .flat_map(|node| match node.fkind() {
            "lexical_declaration" | "variable_declaration" => children(node),
            "function_declaration"
            | "generator_function_declaration"
            | "class_declaration"
            | "abstract_class_declaration"
            | "enum_declaration"
            | "internal_module" => smallvec::smallvec![node],
            _ => SmallVec::new(),
        })
        .filter_map(|node| node.child_by_field_name("name"))
        .find(|binding| descendants(*binding).any(|node| is_name(node, name, code)))
}

fn binding_scope(binding: Node) -> Option<Node> {
    binding.parent()?.parent()?.parent()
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

pub(super) fn descendants(root: Node) -> impl Iterator<Item = Node> {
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
    stable_builtins_with_globals(root, code, |name, node| {
        name == "globalThis" && benign_global(node)
    })
}

pub(super) fn stable_builtins_with_globals<'t>(
    root: Node<'t>,
    code: &[u8],
    benign_global: impl Fn(&str, Node<'t>) -> bool,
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
                        | "global"
                        | "Symbol"
                )
                && (!matches!(name, "globalThis" | "window") || benign_global(name, node))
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
            !matches!(
                n.fkind(),
                "for_statement" | "for_in_statement" | "switch_statement" | "with_statement"
            ) && lookup_node("typescript", *n) != Kind::Function
        })
        .find(|n| {
            n.parent()
                .is_some_and(|p| matches!(p.fkind(), "statement_block" | "program"))
        })
}

pub(super) fn is_name(node: Node, name: &str, code: &[u8]) -> bool {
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

pub(super) fn string_literal<'c>(node: Node, code: &'c [u8]) -> Option<&'c str> {
    let text = node_str(node, code)?;
    (node.fkind() == "string" && !text.contains('\\')).then(|| &text[1..text.len() - 1])
}

pub(super) fn arguments(call: Node) -> Option<SmallVec<[Node; 8]>> {
    if call.child_by_field_name("optional_chain").is_some() {
        return None;
    }
    let args = children(call.child_by_field_name("arguments")?);
    args.iter()
        .all(|n| n.fkind() != "spread_element")
        .then_some(args)
}

pub(super) fn sole_argument(node: Node) -> Option<Node> {
    match arguments(node)?.as_slice() {
        [argument] => Some(*argument),
        _ => None,
    }
}

pub(super) fn member<'t, 'c>(node: Node<'t>, code: &'c [u8]) -> Option<(Node<'t>, &'c str)> {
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

    fn assert_host_proofs(
        source: &[u8],
        request_data: impl for<'t> Fn(Node<'t>) -> Option<RequestData>,
        expected: &[bool],
    ) {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_javascript::LANGUAGE.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        assert!(!tree.root_node().has_error());
        let imports = crate::resolve::walk_js_top_level_imports(&tree, source);
        let proof = HostProof {
            imports: &imports,
            code: source,
            request_data: &request_data,
        };
        let mut calls: Vec<_> = descendants(tree.root_node())
            .filter(|node| {
                node.fkind() == "call_expression"
                    && matches!(
                        node.child_by_field_name("function")
                            .and_then(|callee| node_str(callee, source)),
                        Some("socket.connect" | "http.get")
                    )
            })
            .collect();
        calls.sort_unstable_by_key(Node::start_byte);
        let actual: Vec<_> = calls
            .iter()
            .map(|call| checked_destination(*call, &proof).is_some())
            .collect();
        assert_eq!(actual, expected);
    }

    #[test]
    fn checked_socket_options_use_the_hostname_binding() {
        assert_host_proofs(
            br"
            import * as socket from 'node:net';
            function handler(input) {
                const raw = String(input);
                const host = new URL(raw).hostname;
                if (!/^docs\.example\.invalid$/.test(host)) return;
                socket.connect({host, port: 443});
                socket.connect({host, port: input});
            }
            ",
            |_| None,
            &[true, false],
        );
    }

    #[test]
    fn parser_data_requires_provenance_and_actual_coercion() {
        for (initialization, plain, coercion, expected) in [
            ("const data = input;", true, true, true),
            ("const data = input;", true, false, false),
            (
                "const record = Object.freeze({payload: input}); const data = record.payload;",
                true,
                true,
                true,
            ),
            (
                "const record = Object.freeze({payload: input}); const data = record.payload;",
                false,
                true,
                false,
            ),
            (
                "const record = Object.freeze({payload: input}); inspect(record); const data = record.payload;",
                true,
                true,
                false,
            ),
            (
                "const record = Object.freeze({payload: input}); inspect(input); const data = record.payload;",
                true,
                true,
                false,
            ),
            (
                "const trim = (value) => value.trim(); const data = trim(input);",
                true,
                false,
                true,
            ),
            (
                "const trim = (value) => value.trim(); const data = trim(input);",
                false,
                false,
                false,
            ),
            (
                "const trim = (value) => value.trim(); inspect(input); const data = trim(input);",
                true,
                false,
                false,
            ),
        ] {
            let destination = if coercion { "String(target)" } else { "target" };
            let source = format!(
                r"
                import * as http from 'node:http';
                function handler(request) {{
                    const input = (request.body && request.body.url) || '';
                    {initialization}
                    const host = new URL(String(data)).hostname;
                    if (host !== 'docs.example.invalid') return;
                    const target = data;
                    http.get({destination});
                }}
                "
            );
            assert_host_proofs(
                source.as_bytes(),
                |node| {
                    (plain
                        && matches!(
                            node_str(node, source.as_bytes()),
                            Some("request.body" | "request.body.url")
                        ))
                    .then_some(RequestData::Plain)
                },
                &[expected],
            );
        }
    }

    #[test]
    fn json_fallback_requires_two_confined_plain_assignments() {
        for (parse, fallback, extra, expected) in [
            ("JSON.parse(input).value || input", "input", "", true),
            (
                "JSON.parse(input, restore).value || input",
                "input",
                "",
                false,
            ),
            ("JSON.parse(input).value || input", "other", "", false),
            (
                "JSON.parse(input).value || input",
                "input",
                "inspect(data);",
                false,
            ),
            (
                "JSON.parse(input).value || input",
                "input",
                "data = other;",
                false,
            ),
        ] {
            let source = format!(
                r"
                import * as socket from 'node:net';
                function handler(request, other) {{
                    const input = request.body.url || '';
                    let data;
                    try {{ data = {parse}; }}
                    catch {{ data = {fallback}; }}
                    let host = '';
                    try {{ host = new URL(String(data)).hostname; }}
                    catch {{ return; }}
                    if (host !== 'docs.example.invalid') return;
                    {extra}
                    const target = data;
                    socket.connect(443, new URL(String(target)).hostname);
                }}
                "
            );
            assert_host_proofs(
                source.as_bytes(),
                |node| {
                    (node_str(node, source.as_bytes()) == Some("request.body.url"))
                        .then_some(RequestData::Plain)
                },
                &[expected],
            );
        }
    }
    #[test]
    fn a_shadow_cannot_inherit_the_outer_value_proof() {
        assert_host_proofs(
            br"
            import * as http from 'node:http';
            function handler(input, candidates) {
                const normalize = (value) => String(value).trim();
                {
                    function normalize(value) { return value; }
                    const url = normalize(input);
                    if (new URL(String(url)).hostname !== 'docs.example.invalid') return;
                    http.get(url);
                }

                const url = String(input);
                if (new URL(url).hostname !== 'docs.example.invalid') return;
                for (const url of candidates) http.get(url);
            }
            ",
            |_| None,
            &[false, false],
        );
    }
}
