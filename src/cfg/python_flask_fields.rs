//! Request fields passed as named arguments by a Flask parser decorator.

use super::python_bindings::{BINDINGS, PythonBindings};
use super::python_flask_html::{named, route_receiver};
use super::python_literal_collections::string_key;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

mod hooks;
mod project;
pub(super) use hooks::ParserHooks;
pub(crate) use project::FlaskRegistrationScope;
pub use project::FlaskRegistrations;

fn call_path(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<String> {
    let path = bindings.imported_callable(call.child_by_field_name("function")?, code)?;
    if !project::external(&path)
        || path
            .split('.')
            .skip(1)
            .any(|part| bindings.attributes_may_be_written(&[part]))
    {
        return None;
    }
    Some(path)
}

fn input_field(field: Node, code: &[u8], bindings: &PythonBindings) -> Option<bool> {
    let path = call_path(field, code, bindings)?;
    let (module, kind) = path.rsplit_once('.')?;
    if !matches!(module, "marshmallow.fields" | "webargs.fields") {
        return None;
    }
    if ParserHooks::get(field, code, bindings).field_changed(kind) {
        return None;
    }
    let mut args = named(field.child_by_field_name("arguments")?);
    let mut loaded = match kind {
        "String" | "Str" | "Email" | "Url" | "URL" => true,
        "Integer" | "Int" => false, // Numeric fields need a typed source.
        "Constant" => {
            args.next()?;
            false
        }
        _ => return None,
    };
    for arg in args {
        let name = arg.child_by_field_name("name")?.utf8_text(code).ok()?;
        let value = arg.child_by_field_name("value")?.kind();
        match (name, value) {
            ("dump_only", "true") => loaded = false,
            ("dump_only", "false")
            | ("required" | "load_only" | "allow_none", "true" | "false") => {}
            _ => return None,
        }
    }
    Some(loaded)
}

fn route<'t>(call: Node<'t>, code: &[u8], bindings: &PythonBindings) -> Option<Node<'t>> {
    let target = call.child_by_field_name("function")?;
    let method = target
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    if !matches!(
        method,
        "route" | "get" | "post" | "put" | "patch" | "delete"
    ) || bindings.attributes_may_be_written(&[method, "Flask", "Blueprint", "current_app"])
    {
        return None;
    }
    let receiver = target.child_by_field_name("object")?;
    if !project::external("flask") || !route_receiver(receiver, method, code, bindings) {
        return None;
    }
    let mut args = named(call.child_by_field_name("arguments")?);
    if !string_key(args.next()?, code)?.starts_with('/') {
        return None;
    }
    args.all(|arg| {
        method == "route"
            && arg
                .child_by_field_name("name")
                .is_some_and(|n| n.utf8_text(code) == Ok("methods"))
    })
    .then_some(receiver)
}

fn decorators<'a>(
    func: Node<'a>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<(Node<'a>, String, Node<'a>)> {
    let decorated = func.parent()?;
    if decorated.kind() != "decorated_definition" || decorated.parent()?.kind() != "module" {
        return None;
    }
    // Decorators apply bottom up. Flask must register the wrapped function.
    let mut decorators = named(decorated).filter(|n| n.kind() == "decorator");
    let register = decorators.next()?.named_child(0)?;
    let parser = decorators.next()?.named_child(0)?;
    if decorators.next().is_some() || parser.has_error() {
        return None;
    }
    let path = call_path(parser, code, bindings)?;
    Some((parser, path, route(register, code, bindings)?))
}

fn request_fields<'a>(
    func: Node,
    code: &'a [u8],
    bindings: &PythonBindings,
) -> Option<(HashSet<&'a str>, bool)> {
    let (parser, path, receiver) = decorators(func, code, bindings)?;
    let mut passes_keywords = match path.as_str() {
        "flask_apispec.use_kwargs"
        | "flask_apispec.annotations.use_kwargs"
        | "webargs.flaskparser.use_kwargs" => true,
        "webargs.flaskparser.use_args" => false,
        _ => return None,
    };
    let mut location = None;
    let mut args = named(parser.child_by_field_name("arguments")?);
    let schema = args.next()?;
    if schema.kind() != "dictionary" {
        return None;
    }
    // Custom loaders, explicit request objects and disabled parsing change the source.
    for arg in args {
        let name = arg.child_by_field_name("name")?.utf8_text(code).ok()?;
        let value = arg.child_by_field_name("value")?;
        match name {
            "as_kwargs" if path == "webargs.flaskparser.use_args" && value.kind() == "true" => {
                passes_keywords = true
            }
            "location" if path.starts_with("webargs.flaskparser.") => {
                let name = string_key(value, code)?;
                if !matches!(
                    name,
                    "query"
                        | "querystring"
                        | "json"
                        | "form"
                        | "json_or_form"
                        | "headers"
                        | "cookies"
                ) {
                    return None;
                }
                location = Some(name);
            }
            _ => return None,
        }
    }
    let hooks = ParserHooks::get(func, code, bindings);
    let mut app = hooks.app(receiver, code, bindings);
    if let Ok(name) = receiver.utf8_text(code) {
        let registered = project::settings(name);
        app.parser |= registered.parser;
        app.formatter |= registered.formatter;
    }
    let apispec = path.starts_with("flask_apispec.");
    if !passes_keywords || hooks.overrides_input(location) || (apispec && app.parser) {
        return None;
    }
    let mut fields = HashMap::new();
    for pair in named(schema) {
        let key = string_key(pair.child_by_field_name("key")?, code)?;
        let loaded = input_field(pair.child_by_field_name("value")?, code, bindings)?;
        if fields.insert(key, loaded).is_some() {
            return None;
        }
    }
    let mut names = HashSet::new();
    for param in named(func.child_by_field_name("parameters")?) {
        let name = match param.kind() {
            "positional_separator" => {
                names.clear();
                continue;
            }
            "identifier" => Some(param),
            "typed_parameter" => param.named_child(0),
            "default_parameter" | "typed_default_parameter" => param.child_by_field_name("name"),
            _ => None,
        };
        if let Some(name) = name.filter(|n| n.kind() == "identifier") {
            let name = name.utf8_text(code).ok()?;
            if fields.get(name) == Some(&true) {
                names.insert(name);
            }
        }
    }
    Some((names, apispec && !app.formatter))
}

pub(super) fn mark_bound_formals(func: Node, code: &[u8], names: &[String], flags: &mut [bool]) {
    BINDINGS.with_borrow(|bindings| {
        if let Some((fields, _)) = bindings
            .as_ref()
            .and_then(|bindings| request_fields(func, code, bindings))
        {
            for (name, flag) in names.iter().zip(flags) {
                *flag |= fields.contains(&name.as_str());
            }
        }
    });
}

/// The default flask-apispec formatter JSON-encodes ordinary return values.
/// Response objects bypass it and explicit response headers can change the media type.
pub(super) fn returns_json_field(
    ret: Node,
    value: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    let Some(func) = std::iter::successors(ret.parent(), |node| node.parent())
        .find(|node| node.kind() == "function_definition")
    else {
        return false;
    };
    let Some((fields, true)) = request_fields(func, code, bindings) else {
        return false;
    };
    let mut value = super::unwrap_parens(value);
    if matches!(value.kind(), "tuple" | "expression_list") {
        let mut parts = named(value);
        let Some(body) = parts.next() else {
            return false;
        };
        if !parts
            .next()
            .is_some_and(|status| status.kind() == "integer")
            || parts.next().is_some()
        {
            return false;
        }
        value = super::unwrap_parens(body);
    }
    encoded_request_text(value, code, bindings, &fields, 8) == Some(true)
}

// Only refine returns made from these request fields. Unrelated values can be
// Response objects, and explicit response objects bypass the formatter.
fn encoded_request_text(
    value: Node,
    code: &[u8],
    bindings: &PythonBindings,
    fields: &HashSet<&str>,
    depth: u8,
) -> Option<bool> {
    if depth == 0 {
        return None;
    }
    let value = super::unwrap_parens(value);
    let read = |child| encoded_request_text(child, code, bindings, fields, depth - 1);
    match value.kind() {
        "identifier" if bindings.parameter(value, code).is_some() => {
            fields.contains(value.utf8_text(code).ok()?).then_some(true)
        }
        "identifier" => read(bindings.constant_candidate(value, code)?),
        "string" | "concatenated_string" | "interpolation" | "binary_operator" => {
            let mut field = false;
            for child in named(value) {
                match child.kind() {
                    "string_start" | "string_end" | "string_content" | "type_conversion" => {}
                    _ => field |= read(child)?,
                }
            }
            Some(field)
        }
        _ => None,
    }
}
