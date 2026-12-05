use crate::cfg::*;

/// How deep [`holds_text`] and [`constant_format`] look through parentheses,
/// conditionals and wrapper calls.
const MAX_FORMAT_DEPTH: u8 = 8;

pub(in crate::cfg) struct PrintfFormat {
    pub position: usize,
    pub constant: bool,
    pub propagates_va_args: bool,
}

/// Resolve the payload and whether its value is a proven constant.
pub(in crate::cfg) fn printf_format_arg(
    call: Node,
    callee: &str,
    format: usize,
    code: &[u8],
) -> Option<PrintfFormat> {
    let mut args: SmallVec<[Node; 8]> = SmallVec::new();
    if let Some(list) = call.child_by_field_name("arguments") {
        let mut cursor = list.walk();
        args.extend(
            list.named_children(&mut cursor)
                .filter(|arg| !arg.is_extra()),
        );
    }
    let string_literal_at = |pos: usize| args.get(pos).is_some_and(|arg| is_string_literal(*arg));
    let text_at = |pos: usize| {
        args.get(pos)
            .is_some_and(|arg| holds_text(*arg, code, MAX_FORMAT_DEPTH))
    };
    let leaf = callee.rsplit([':', '.', '>']).next()?;
    let gate = crate::labels::va_format_gate(leaf);
    let position = if let Some(gate) = gate {
        if !c_library_callee(call, leaf, code) {
            return None;
        }
        crate::labels::va_format_position(gate, args.len())?
    } else {
        crate::labels::printf_format_arg(callee, format, args.len(), string_literal_at, text_at)?
    };
    let format = *args.get(position)?;
    let propagates_va_args = gate.is_some_and(|gate| {
        let capacity = (position == 2 && args[1].fkind() == "number_literal")
            .then(|| {
                args[1]
                    .utf8_text(code)
                    .ok()
                    .and_then(crate::cfg_analysis::buffers::parse_c_int)
            })
            .flatten();
        // A size-one C99 vsnprintf can only store the terminating NUL.
        capacity != Some(0)
            && !(gate.callee_matcher == "vsnprintf" && capacity == Some(1))
            && !literal_without_conversions(format, code)
    });
    Some(PrintfFormat {
        position,
        constant: constant_format(format, code, MAX_FORMAT_DEPTH),
        propagates_va_args,
    })
}

/// The identifier of a plain, global or standard namespace C library spelling.
pub(crate) fn c_library_identifier<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let func = call.child_by_field_name("function")?;
    match func.fkind() {
        "identifier" => Some(func),
        "qualified_identifier" => {
            let mut ident = func.child_by_field_name("name")?;
            let mut scope = func.child_by_field_name("scope");
            // ::std::name is a global qualifier around std::name.
            if ident.fkind() == "qualified_identifier" && scope.is_none() {
                scope = ident.child_by_field_name("scope");
                ident = ident.child_by_field_name("name")?;
            }
            (ident.fkind() == "identifier" && scope.is_none_or(|s| s.utf8_text(code) == Ok("std")))
                .then_some(ident)
        }
        _ => None,
    }
}

/// Recognize library calls before suffix matching can discard the scope or receiver.
pub(crate) fn c_library_callee(call: Node, expected: &str, code: &[u8]) -> bool {
    let Some(ident) = c_library_identifier(call, code) else {
        return false;
    };
    let Ok(name) = ident.utf8_text(code) else {
        return false;
    };
    if !name.eq_ignore_ascii_case(expected) {
        return false;
    }
    let binding = match ident.parent() {
        Some(p) if p.fkind() == "qualified_identifier" => {
            if let Some(scope) = p.child_by_field_name("scope") {
                let global_std = p
                    .parent()
                    .is_some_and(|parent| parent.fkind() == "qualified_identifier");
                return global_std
                    || !nearest_declaration(scope, code).is_some_and(|d| d.shadows_function);
            }
            // ::name bypasses local bindings, but can still name a file definition.
            let mut root = p;
            while let Some(parent) = root.parent() {
                root = parent;
            }
            declared_among(root, name, code, ident.start_byte())
        }
        _ => nearest_declaration(ident, code),
    };
    !binding.is_some_and(|decl| decl.shadows_function)
}

/// Plain text and escaped percent signs consume no va_list argument.
fn literal_without_conversions(arg: Node, code: &[u8]) -> bool {
    arg.fkind() == "string_literal"
        && arg.utf8_text(code).is_ok_and(|text| {
            !text.contains('\\')
                && !text.contains("??/")
                && text.split("%%").all(|part| !part.contains('%'))
        })
}

fn is_string_literal(arg: Node) -> bool {
    matches!(
        arg.fkind(),
        "string_literal" | "concatenated_string" | "raw_string_literal"
    )
}

/// The one argument of `call`, skipping comments.
fn single_argument(call: Node) -> Option<Node> {
    let list = call.child_by_field_name("arguments")?;
    let mut cursor = list.walk();
    let mut args = list
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let first = args.next()?;
    args.next().is_none().then_some(first)
}

/// The expression inside a parenthesized expression.
fn parenthesized_inner(expr: Node) -> Option<Node> {
    let mut cursor = expr.walk();
    expr.named_children(&mut cursor)
        .find(|child| !child.is_extra())
}

/// Whether the format `arg` is a constant: a string literal, literals
/// pasted together, a choice between constants, or an element of an
/// immutable table of string literals (`formats[i]`, where the table is
/// `static const char *const formats[] = {"%s", "<%s>"}`).  An index read
/// from input picks one of the table's formats; it does not write one.
fn constant_format(arg: Node, code: &[u8], depth: u8) -> bool {
    if is_string_literal(arg) {
        return true;
    }
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    match arg.fkind() {
        "parenthesized_expression" => {
            parenthesized_inner(arg).is_some_and(|inner| constant_format(inner, code, depth))
        }
        "conditional_expression" => ["consequence", "alternative"].iter().all(|field| {
            arg.child_by_field_name(field)
                .is_some_and(|branch| constant_format(branch, code, depth))
        }),
        "subscript_expression" => arg
            .child_by_field_name("argument")
            .filter(|table| table.fkind() == "identifier")
            .and_then(|table| nearest_declaration(table, code))
            .is_some_and(|decl| decl.literal_table),
        _ => false,
    }
}

/// Whether `arg` is text rather than a number: a string literal, a call that
/// wraps one literal (`_T("%s")`, `_("%s")`), `s.c_str()`, a choice with
/// such a branch, or a name declared in the file as a pointer, an array or a
/// macro that expands to a string literal.  A size or a count is none of
/// these.
fn holds_text(arg: Node, code: &[u8], depth: u8) -> bool {
    if is_string_literal(arg) {
        return true;
    }
    let Some(depth) = depth.checked_sub(1) else {
        return false;
    };
    match arg.fkind() {
        "parenthesized_expression" => {
            parenthesized_inner(arg).is_some_and(|inner| holds_text(inner, code, depth))
        }
        "conditional_expression" => ["consequence", "alternative"].iter().any(|field| {
            arg.child_by_field_name(field)
                .is_some_and(|branch| holds_text(branch, code, depth))
        }),
        "call_expression" => match arg.child_by_field_name("function") {
            Some(function) if function.fkind() == "identifier" => {
                // An arbitrary call on a literal can return a size, e.g. strlen("abc").
                let wrapper = function.utf8_text(code).ok();
                matches!(
                    wrapper,
                    Some("_T" | "TEXT" | "_TEXT" | "_" | "N_" | "gettext")
                ) && single_argument(arg).is_some_and(|inner| holds_text(inner, code, depth))
            }
            Some(function) if function.fkind() == "field_expression" => {
                function
                    .child_by_field_name("field")
                    .and_then(|field| field.utf8_text(code).ok())
                    == Some("c_str")
            }
            _ => false,
        },
        "identifier" => nearest_declaration(arg, code).is_some_and(|decl| decl.text),
        _ => false,
    }
}

/// What a declaration says about a name.
#[derive(Clone, Copy)]
struct Declared {
    /// A pointer, an array, a Windows string pointer type, or a macro that
    /// expands to a string literal.
    text: bool,
    /// An immutable array of string literals.
    literal_table: bool,
    /// A local binding, definition or class member with the library name.
    shadows_function: bool,
}

impl Declared {
    const SHADOW: Self = Self {
        text: false,
        literal_table: false,
        shadows_function: true,
    };
}

/// The declaration of the identifier `ident` that is nearest to it: a local
/// of an enclosing block, a parameter of the enclosing function, a member of
/// the enclosing class, or a declaration or macro of the file.  `None` when
/// the file does not declare the name (a macro or a global of a header).
fn nearest_declaration(ident: Node, code: &[u8]) -> Option<Declared> {
    let name = ident.utf8_text(code).ok()?;
    let use_offset = ident.start_byte();
    let mut scope = ident.parent();
    while let Some(node) = scope {
        let found = match node.fkind() {
            "function_definition" => function_parameter(node, name, code)
                .or_else(|| out_of_line_member(node, name, code)),
            "catch_clause" => node
                .child_by_field_name("parameters")
                .and_then(|params| parameter_named(params, name, code)),
            // Inside a C++ class all members are visible. Ordinary block and
            // namespace declarations are visible only after their declaration.
            "field_declaration_list" => declared_among(node, name, code, usize::MAX),
            "compound_statement" | "translation_unit" | "declaration_list" | "for_statement"
            | "if_statement" | "switch_statement" | "preproc_if" | "preproc_ifdef"
            | "preproc_else" | "preproc_elif" => declared_among(node, name, code, use_offset),
            _ => None,
        };
        if found.is_some() {
            return found;
        }
        scope = node.parent();
    }
    None
}

/// A parameter `name` of `function`.
fn function_parameter(function: Node, name: &str, code: &[u8]) -> Option<Declared> {
    let mut declarator = function.child_by_field_name("declarator")?;
    while declarator.fkind() != "function_declarator" {
        declarator = declarator.child_by_field_name("declarator")?;
    }
    parameter_named(declarator.child_by_field_name("parameters")?, name, code)
}

fn parameter_named(params: Node, name: &str, code: &[u8]) -> Option<Declared> {
    let mut cursor = params.walk();
    params
        .named_children(&mut cursor)
        .filter(|param| {
            matches!(
                param.fkind(),
                "parameter_declaration" | "optional_parameter_declaration"
            )
        })
        .find_map(|param| declaration_of(param, name, code))
}

/// A member used by an out-of-line C++ method is visible from its class body.
fn out_of_line_member(function: Node, name: &str, code: &[u8]) -> Option<Declared> {
    let mut declarator = function.child_by_field_name("declarator")?;
    while declarator.fkind() != "function_declarator" {
        declarator = declarator.child_by_field_name("declarator")?;
    }
    let mut method = declarator.child_by_field_name("declarator")?;
    let mut owners = Vec::new();
    let absolute =
        method.fkind() == "qualified_identifier" && method.child_by_field_name("scope").is_none();
    while method.fkind() == "qualified_identifier" {
        if let Some(scope) = method.child_by_field_name("scope") {
            owners.push(scope.utf8_text(code).ok()?);
        }
        method = method.child_by_field_name("name")?;
    }
    if owners.is_empty() {
        return None;
    }
    let mut enclosing = function.parent();
    while let Some(scope) = enclosing {
        enclosing = scope.parent();
        if scope.fkind() != "translation_unit" && (absolute || scope.fkind() != "declaration_list")
        {
            continue;
        }
        let mut stack = vec![(scope, owners.as_slice())];
        while let Some((node, path)) = stack.pop() {
            let remaining = match node.fkind() {
                "class_specifier" | "struct_specifier" | "namespace_definition" => {
                    let (first, rest) = path.split_first()?;
                    if node
                        .child_by_field_name("name")
                        .and_then(|n| n.utf8_text(code).ok())
                        != Some(*first)
                    {
                        continue;
                    }
                    let Some(body) = node.child_by_field_name("body") else {
                        continue;
                    };
                    if rest.is_empty() {
                        // Class members are visible throughout the class. A namespace
                        // can be reopened, so keep looking through its other blocks.
                        if let Some(member) =
                            declared_among(body, name, code, function.start_byte())
                        {
                            return Some(member);
                        }
                        if node.fkind() != "namespace_definition" {
                            return None;
                        }
                        continue;
                    }
                    stack.push((body, rest));
                    continue;
                }
                "translation_unit"
                | "declaration_list"
                | "field_declaration_list"
                | "declaration"
                | "field_declaration"
                | "preproc_if"
                | "preproc_ifdef"
                | "preproc_else"
                | "preproc_elif" => path,
                _ => continue,
            };
            stack.extend(
                node.named_children(&mut node.walk())
                    .map(|n| (n, remaining)),
            );
        }
    }
    None
}

/// Look only at declarations visible at the use. A conditional declaration
/// outside the use's preprocessor arm cannot prove a format immutable.
fn declared_among(scope: Node, name: &str, code: &[u8], use_offset: usize) -> Option<Declared> {
    if scope
        .child_by_field_name("alternative")
        .is_some_and(|arm| arm.start_byte() <= use_offset && use_offset < arm.end_byte())
        && matches!(
            scope.fkind(),
            "preproc_if" | "preproc_ifdef" | "preproc_elif"
        )
    {
        // The parent arm's declarations are mutually exclusive with this arm.
        return None;
    }
    let mut cursor = scope.walk();
    let mut visible = None;
    let mut macro_binding = None;
    for child in scope.named_children(&mut cursor) {
        if child.start_byte() >= use_offset {
            break;
        }
        let found = match child.fkind() {
            "namespace_alias_definition"
            | "alias_declaration"
            | "class_specifier"
            | "struct_specifier"
                if child
                    .child_by_field_name("name")
                    .is_some_and(|n| n.utf8_text(code) == Ok(name)) =>
            {
                Some(Declared::SHADOW)
            }
            "namespace_definition"
                if scope.fkind() != "translation_unit"
                    && child
                        .child_by_field_name("name")
                        .is_some_and(|n| n.utf8_text(code) == Ok(name)) =>
            {
                Some(Declared::SHADOW)
            }
            "declaration" | "field_declaration" | "function_definition" => {
                declaration_of(child, name, code)
            }
            "using_declaration" => {
                let mut cursor = child.walk();
                child
                    .named_children(&mut cursor)
                    .find(|item| {
                        item.fkind() == "qualified_identifier"
                            && item
                                .child_by_field_name("name")
                                .and_then(|n| n.utf8_text(code).ok())
                                == Some(name)
                    })
                    .map(|item| Declared {
                        text: false,
                        literal_table: false,
                        shadows_function: item
                            .child_by_field_name("scope")
                            .is_some_and(|scope| scope.utf8_text(code) != Ok("std")),
                    })
            }
            "preproc_def" => {
                if let Some(found) = macro_definition(child, name, code) {
                    macro_binding = Some(found);
                }
                None
            }
            "preproc_call"
                if child
                    .child_by_field_name("directive")
                    .is_some_and(|n| n.utf8_text(code) == Ok("#undef"))
                    && child
                        .child_by_field_name("argument")
                        .is_some_and(|n| n.utf8_text(code).is_ok_and(|s| s.trim() == name)) =>
            {
                macro_binding = None;
                None
            }
            "preproc_if" | "preproc_ifdef" | "preproc_else" | "preproc_elif"
                if child.end_byte() < use_offset =>
            {
                conditional_declaration(child, name, code, 4)
            }
            _ => None,
        };
        if found.is_some() {
            visible = found;
        }
    }
    macro_binding.or(visible)
}

fn conditional_declaration(scope: Node, name: &str, code: &[u8], depth: u8) -> Option<Declared> {
    let Some(depth) = depth.checked_sub(1) else {
        return Some(Declared::SHADOW);
    };
    let mut cursor = scope.walk();
    let mut found = None;
    for child in scope.named_children(&mut cursor) {
        let binding = match child.fkind() {
            "declaration" | "field_declaration" | "function_definition" => {
                declaration_of(child, name, code)
            }
            "preproc_def" => macro_definition(child, name, code),
            "preproc_if" | "preproc_ifdef" | "preproc_else" | "preproc_elif" => {
                conditional_declaration(child, name, code, depth)
            }
            _ => None,
        };
        if let Some(decl) = binding {
            if decl.shadows_function {
                return Some(Declared::SHADOW);
            }
            found = Some(Declared {
                text: false,
                literal_table: false,
                shadows_function: false,
            });
        }
    }
    found
}

/// `#define name value`: text when the value starts with a string literal,
/// directly or as the argument of a wrapper macro (`_T("%s")`).
fn macro_definition(def: Node, name: &str, code: &[u8]) -> Option<Declared> {
    let defined = def.child_by_field_name("name")?.utf8_text(code).ok()?;
    if defined != name {
        return None;
    }
    let value = def
        .child_by_field_name("value")
        .and_then(|value| value.utf8_text(code).ok())
        .unwrap_or("")
        .trim();
    let unwrapped = value
        .find('(')
        .filter(|&open| {
            value[..open]
                .trim_end()
                .bytes()
                .all(|b| b == b'_' || b.is_ascii_alphanumeric())
        })
        .map_or(value, |open| value[open + 1..].trim_start());
    let literal = unwrapped
        .trim_start_matches(['L', 'u', 'U', '8', 'R'])
        .starts_with('"');
    Some(Declared {
        text: literal,
        literal_table: false,
        shadows_function: !value.eq_ignore_ascii_case(name),
    })
}

/// The declaration of `name` by `decl`, a declaration, a member or a
/// parameter: one of its declarators names it.
fn declaration_of(decl: Node, name: &str, code: &[u8]) -> Option<Declared> {
    let windows_string_type = decl
        .child_by_field_name("type")
        .and_then(|ty| ty.utf8_text(code).ok())
        .is_some_and(|ty| {
            matches!(
                ty,
                "LPSTR"
                    | "LPCSTR"
                    | "LPWSTR"
                    | "LPCWSTR"
                    | "LPTSTR"
                    | "LPCTSTR"
                    | "PSTR"
                    | "PCSTR"
                    | "PWSTR"
                    | "PCWSTR"
                    | "PTSTR"
                    | "PCTSTR"
            )
        });
    let const_type = {
        let mut cursor = decl.walk();
        decl.children(&mut cursor).any(|child| {
            child.fkind() == "type_qualifier"
                && matches!(child.utf8_text(code), Ok("const" | "constexpr"))
        })
    };
    let mut cursor = decl.walk();
    for declarator in decl.children_by_field_name("declarator", &mut cursor) {
        let mut node = declarator;
        let mut initializer = None;
        let mut indirect = false;
        let mut prototype = false;
        // Every pointer level of an immutable table is itself const.
        let mut mutable_pointer = false;
        let mut array = false;
        loop {
            match node.fkind() {
                "identifier" | "field_identifier" => break,
                "init_declarator" => {
                    initializer = node.child_by_field_name("value");
                    match node.child_by_field_name("declarator") {
                        Some(inner) => node = inner,
                        None => break,
                    }
                }
                "function_declarator" => {
                    let Some(inner) = node.child_by_field_name("declarator") else {
                        break;
                    };
                    prototype = matches!(inner.fkind(), "identifier" | "field_identifier");
                    node = inner;
                }
                "pointer_declarator" | "array_declarator" => {
                    indirect = true;
                    if node.fkind() == "array_declarator" {
                        array = true;
                    } else {
                        let mut qualifiers = node.walk();
                        mutable_pointer |= !node.children(&mut qualifiers).any(|child| {
                            child.fkind() == "type_qualifier"
                                && child.utf8_text(code) == Ok("const")
                        });
                    }
                    match node.child_by_field_name("declarator") {
                        Some(inner) => node = inner,
                        None => break,
                    }
                }
                "reference_declarator" | "parenthesized_declarator" => {
                    match parenthesized_inner(node) {
                        Some(inner) => node = inner,
                        None => break,
                    }
                }
                _ => break,
            }
        }
        if !matches!(node.fkind(), "identifier" | "field_identifier")
            || node.utf8_text(code) != Ok(name)
        {
            continue;
        }
        let literal_table = array
            && const_type
            && !mutable_pointer
            && initializer.is_some_and(|init| {
                let mut items = init.walk();
                init.fkind() == "initializer_list"
                    && init
                        .named_children(&mut items)
                        .filter(|item| !item.is_extra())
                        .all(is_string_literal)
            });
        return Some(Declared {
            text: indirect || windows_string_type,
            literal_table,
            shadows_function: !prototype
                || matches!(
                    decl.fkind(),
                    "function_definition" | "field_declaration" | "parameter_declaration"
                )
                || decl.parent().is_some_and(|scope| {
                    scope.fkind() == "declaration_list"
                        && scope
                            .parent()
                            .is_some_and(|p| p.fkind() == "namespace_definition")
                }),
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{MAX_FORMAT_DEPTH, constant_format};

    #[test]
    fn printf_format_literal_table_follows_the_preprocessor_arm() {
        let before = "extern const char **routes;\nvoid show(int row) {\n";
        let table = "const char *const routes[] = {\"%s\", \"<%s>\"};\n";
        let read = "consume(routes[row]);\n";
        for (arms, expected) in [
            (format!("#if ENABLED\n{table}{read}#endif\n"), true),
            (format!("#if ENABLED\n{table}#else\n{read}#endif\n"), false),
            (format!("#if ENABLED\n{table}#endif\n{read}"), false),
        ] {
            let source = format!("{before}{arms}}}\n");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_c::LANGUAGE.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(!tree.root_node().has_error());
            let start = source.find("routes[row]").unwrap();
            let subscript = tree
                .root_node()
                .named_descendant_for_byte_range(start, start + "routes[row]".len())
                .unwrap();
            assert_eq!(
                constant_format(subscript, source.as_bytes(), MAX_FORMAT_DEPTH),
                expected,
                "{source}"
            );
        }
    }
}
