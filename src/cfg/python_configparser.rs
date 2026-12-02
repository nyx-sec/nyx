use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use super::python_literal_collections::string_key;
use super::{PythonConfigAccess, PythonConfigKey};
use smallvec::SmallVec;
use tree_sitter::Node;

fn arguments(call: Node) -> Option<SmallVec<[Node; 3]>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    Some(
        args.named_children(&mut cursor)
            .filter(|arg| !arg.is_extra())
            .collect(),
    )
}

/// Whether a recognized parser uses the standard interpolation behavior.
fn parser_receiver(receiver: Node, code: &[u8], bindings: &PythonBindings) -> Option<bool> {
    let mut value = unparen(receiver);
    for _ in 0..8 {
        if value.kind() == "call" {
            if !arguments(value)?.is_empty() {
                return None;
            }
            let target = value.child_by_field_name("function")?;
            return match bindings.qualify_imported_alias(target, code)?.as_str() {
                "configparser.ConfigParser" => Some(true),
                "configparser.RawConfigParser" => Some(false),
                _ => None,
            };
        }
        value = unparen(bindings.constant_candidate(value, code)?);
    }
    None
}

fn bound_string<'a>(expr: Node, code: &'a [u8], bindings: &PythonBindings) -> Option<&'a str> {
    let mut value = unparen(expr);
    for _ in 0..8 {
        if value.kind() == "string" {
            return string_key(value, code);
        }
        value = unparen(bindings.constant_candidate(value, code)?);
    }
    None
}

/// Match the outer call so a nested read is never mistaken for a wrapper's result.
pub(super) fn access(ast: Node, outer: Node, code: &[u8]) -> Option<PythonConfigAccess> {
    let mut expr = ast;
    if matches!(expr.kind(), "expression_statement" | "return_statement") {
        expr = expr.named_child(0)?;
    }
    if expr.kind() == "assignment" {
        expr = expr.child_by_field_name("right")?;
    }
    if unparen(expr).id() != outer.id() {
        return None;
    }
    let function = outer.child_by_field_name("function")?;
    let method = function
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?;
    if !matches!(
        method,
        "get" | "set" | "remove_option" | "remove_section" | "clear"
    ) {
        return None;
    }
    let receiver = function.child_by_field_name("object")?;
    let args = arguments(outer)?;
    BINDINGS.with_borrow(|active| {
        let bindings = active
            .as_ref()
            .filter(|b| b.imports_module("configparser"))?;
        let customizes =
            |attribute: &[u8]| code.windows(attribute.len()).any(|part| part == attribute);
        if customizes(b"optionxform") || customizes(b"default_section") {
            return None;
        }
        let interpolate = parser_receiver(receiver, code, bindings)?;
        let key = |section, option| {
            let section = bound_string(section, code, bindings)?;
            let option = bound_string(option, code, bindings)?;
            // ASCII lowercasing matches the default option normalization.
            option.is_ascii().then(|| PythonConfigKey {
                section: section.into(),
                option: option.to_ascii_lowercase().into_boxed_str(),
            })
        };
        match (method, args.as_slice()) {
            ("get", [section, option, keywords @ ..]) => {
                let mut interpolate = interpolate;
                for keyword in keywords {
                    if keyword.kind() != "keyword_argument" {
                        return None;
                    }
                    let name = keyword.child_by_field_name("name")?.utf8_text(code).ok()?;
                    let value = keyword.child_by_field_name("value")?;
                    match name {
                        "raw" if value.kind() == "true" => interpolate = false,
                        "raw" if value.kind() == "false" => {}
                        "fallback" if bound_string(value, code, bindings).is_some() => {}
                        _ => return None,
                    }
                }
                Some(PythonConfigAccess::Get {
                    key: key(*section, *option)?,
                    interpolate,
                })
            }
            ("set", [section, option, value])
                if matches!(unparen(*value).kind(), "identifier" | "string") =>
            {
                let may_interpolate = interpolate
                    && !bound_string(*value, code, bindings)
                        .is_some_and(|text| !text.contains('%'));
                Some(PythonConfigAccess::Set {
                    key: key(*section, *option)?,
                    may_interpolate,
                })
            }
            ("remove_option", [section, option]) => {
                Some(PythonConfigAccess::RemoveOption(key(*section, *option)?))
            }
            ("remove_section", [section]) => Some(PythonConfigAccess::RemoveSection(
                bound_string(*section, code, bindings)?.into(),
            )),
            ("clear", []) => Some(PythonConfigAccess::Clear),
            _ => None,
        }
    })
}
