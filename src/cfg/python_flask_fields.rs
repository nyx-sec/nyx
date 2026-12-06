//! Request fields passed as named arguments by a Flask parser decorator.

use super::python_bindings::{BINDINGS, PythonBindings};
use super::python_flask_html::{named, route_receiver};
use super::python_literal_collections::string_key;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

fn call_path(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<String> {
    let path = bindings.imported_callable(call.child_by_field_name("function")?, code)?;
    if path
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

fn route(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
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
    if !route_receiver(receiver, method, code, bindings) {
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
    .then_some(())
}

fn request_fields<'a>(
    func: Node,
    code: &'a [u8],
    bindings: &PythonBindings,
) -> Option<HashSet<&'a str>> {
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
    let mut passes_keywords = match path.as_str() {
        "flask_apispec.use_kwargs"
        | "flask_apispec.annotations.use_kwargs"
        | "webargs.flaskparser.use_kwargs" => true,
        "webargs.flaskparser.use_args" => false,
        _ => return None,
    };
    route(register, code, bindings)?;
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
            "location"
                if path.starts_with("webargs.flaskparser.")
                    && matches!(
                        string_key(value, code)?,
                        "query"
                            | "querystring"
                            | "json"
                            | "form"
                            | "json_or_form"
                            | "headers"
                            | "cookies"
                    ) => {}
            _ => return None,
        }
    }
    if !passes_keywords {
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
    Some(names)
}

pub(super) fn mark_bound_formals(func: Node, code: &[u8], names: &[String], flags: &mut [bool]) {
    BINDINGS.with_borrow(|bindings| {
        if let Some(fields) = bindings
            .as_ref()
            .and_then(|bindings| request_fields(func, code, bindings))
        {
            for (name, flag) in names.iter().zip(flags) {
                *flag |= fields.contains(&name.as_str());
            }
        }
    });
}
