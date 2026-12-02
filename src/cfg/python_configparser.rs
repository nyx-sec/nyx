use super::python_bindings::{BINDINGS, PythonBindings, unparen};
use super::python_literal_collections::string_key;
use super::{PythonConfigAccess, PythonConfigInterpolation, PythonConfigKey};
use smallvec::SmallVec;
use std::collections::BTreeSet;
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

/// The default interpolation joins a successful lookup into a built-in str.
/// A missing option raises unless the caller supplies a fallback.
pub(super) fn native_string_get(
    call: Node,
    code: &[u8],
    bindings: &PythonBindings,
    mut proves_native_value: impl FnMut(Node) -> bool,
) -> Option<()> {
    let function = unparen(call.child_by_field_name("function")?);
    if function
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?
        != "get"
        || !bindings.imports_module("configparser")
        || bindings.attributes_may_be_written(&[
            "ConfigParser",
            "RawConfigParser",
            "__new__",
            "__init__",
            "__bases__",
            "__class__",
            "__getattribute__",
            "__getattr__",
            "_DEFAULT_INTERPOLATION",
            "_interpolation",
            "before_get",
            "before_set",
            "_allow_no_value",
            "_unify_values",
            "_validate_value_types",
            "_dict",
            "_sections",
            "_defaults",
            "optionxform",
            "add_section",
            "set",
            "get",
        ])
        || code
            .windows(b"__dict__".len())
            .any(|part| part == b"__dict__")
    {
        return None;
    }
    let args = arguments(call)?;
    let [section, option, keywords @ ..] = args.as_slice() else {
        return None;
    };
    string_key(*section, code)?;
    string_key(*option, code)?;
    match keywords {
        [] => {}
        [keyword] if keyword.kind() == "keyword_argument" => {
            if keyword.child_by_field_name("name")?.utf8_text(code).ok()? != "fallback" {
                return None;
            }
            string_key(keyword.child_by_field_name("value")?, code)?;
        }
        _ => return None,
    }

    let receiver = unparen(function.child_by_field_name("object")?);
    let init = unparen(bindings.constant_candidate(receiver, code)?);
    if init.kind() != "call" || parser_receiver(init, code, bindings) != Some(true) {
        return None;
    }
    let name = receiver.utf8_text(code).ok()?;
    let start = assignment_statement(init)?;
    let end = assignment_statement(call)?;
    if start.parent()?.id() != end.parent()?.id()
        || start.start_byte() >= end.start_byte()
        || std::iter::successors(start.parent(), |node| node.parent())
            .find(|node| {
                matches!(
                    node.kind(),
                    "function_definition" | "class_definition" | "module"
                )
            })
            .is_none_or(|scope| scope.kind() != "function_definition")
    {
        return None;
    }
    // Between construction and lookup the receiver stays local. Section
    // creation and validated writes preserve the default interpolation.
    let between =
        std::iter::successors(start.next_named_sibling(), |node| node.next_named_sibling());
    for statement in between.filter(|node| !node.is_extra()).take(16) {
        if statement.id() == end.id() {
            return Some(());
        }
        let write = statement
            .named_child(0)
            .filter(|node| node.kind() == "call")?;
        let method = write.child_by_field_name("function")?;
        let target = unparen(method.child_by_field_name("object")?);
        let attribute = method
            .child_by_field_name("attribute")?
            .utf8_text(code)
            .ok()?;
        if statement.kind() != "expression_statement"
            || statement.has_error()
            || target.kind() != "identifier"
            || target.utf8_text(code).ok()? != name
        {
            return None;
        }
        let args = arguments(write)?;
        match (attribute, args.as_slice()) {
            ("add_section", [section]) => {
                string_key(*section, code)?;
            }
            ("set", [section, option, value]) => {
                string_key(*section, code)?;
                string_key(*option, code)?;
                if !proves_native_value(*value) {
                    return None;
                }
            }
            _ => return None,
        }
    }
    None
}

fn assignment_statement(mut value: Node) -> Option<Node> {
    let mut assignment = value.parent()?;
    while assignment.kind() == "parenthesized_expression" {
        value = assignment;
        assignment = assignment.parent()?;
    }
    if assignment.kind() != "assignment"
        || assignment.has_error()
        || assignment.child_by_field_name("type").is_some()
        || assignment.child_by_field_name("right")?.id() != value.id()
        || assignment.child_by_field_name("left")?.kind() != "identifier"
    {
        return None;
    }
    assignment
        .parent()
        .filter(|statement| statement.kind() == "expression_statement")
}

fn interpolation_references(mut text: &str) -> Option<BTreeSet<Box<str>>> {
    let mut options = BTreeSet::new();
    while let Some((_, after_percent)) = text.split_once('%') {
        if let Some(rest) = after_percent.strip_prefix('%') {
            text = rest;
        } else {
            let (name, rest) = after_percent.strip_prefix('(')?.split_once(')')?;
            text = rest.strip_prefix('s')?;
            if name.is_empty() {
                return None;
            }
            options.insert(name.to_lowercase().into_boxed_str());
        }
    }
    Some(options)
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
        "get" | "set" | "add_section" | "remove_option" | "remove_section" | "clear"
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
                let interpolation = if interpolate {
                    bound_string(*value, code, bindings)
                        .and_then(interpolation_references)
                        .map_or(
                            PythonConfigInterpolation::Unknown,
                            PythonConfigInterpolation::References,
                        )
                } else {
                    PythonConfigInterpolation::References(BTreeSet::new())
                };
                Some(PythonConfigAccess::Set {
                    key: key(*section, *option)?,
                    interpolation,
                })
            }
            ("add_section", [section]) => Some(PythonConfigAccess::AddSection(
                bound_string(*section, code, bindings)?.into(),
            )),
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
