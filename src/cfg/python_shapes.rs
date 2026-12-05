//! Python call shapes whose flat sink label does not apply at a given call
//! site.
//!
//! `make_response`, `HttpResponse` and `yaml.load` are static sinks, but
//! their idiomatic safe spellings are common enough to drown the real
//! findings: an autoescaped template or a JSON body in the response, and
//! `yaml.load(f, Loader=yaml.SafeLoader)`. Likewise `request.args.get(k,
//! type=int)` is a request accessor that returns a number, and a SQLAlchemy
//! statement built from `select(..).where(Col == value)` binds `value` as a
//! parameter. The label table
//! cannot see an argument, so the shape is recognised here from the call's AST
//! and the node gets a same-node `Sanitizer` for the sink's own cap (all caps,
//! for the accessor). That clears the taint finding and, because a node
//! dominates itself, the structural `cfg-unguarded-sink` one too, while the
//! unsafe spellings keep their label.

use super::python_bindings::{BINDINGS, LocalValue, PythonBindings, unparen};
use super::{PythonLdapSearch, PythonValue, extract_const_keyword_arg, has_keyword_arg, text_of};
use crate::cfg::fast_kind::FastKind;
use crate::labels::{Cap, DataLabel, RuntimeLabelRule, classify_all};
use tree_sitter::Node;

/// A Flask request's form and query field names are user input.
pub(super) fn flask_request_key_source(iterable: Node, code: &[u8]) -> Option<&'static str> {
    let collection = flask_key_collection(iterable, code)?;
    BINDINGS.with_borrow(|bindings| {
        let bindings = bindings.as_ref()?;
        let qualified = bindings.qualify_imported_alias(collection, code);
        let (field, request_attribute) =
            match qualified.as_deref().and_then(|path| path.rsplit_once('.')) {
                Some(("flask.request" | "flask.globals.request", field)) => (field, "request"),
                _ => {
                    let collection = follow_assigned_aliases(collection, code, bindings)?;
                    let receiver = collection.child_by_field_name("object")?;
                    let receiver = follow_assigned_aliases(receiver, code, bindings)?;
                    let formal = bindings.parameter(receiver, code)?;
                    let annotation = formal.child_by_field_name("type")?;
                    let annotation = annotation.named_child(0).unwrap_or(annotation);
                    if !matches!(
                        bindings.qualify_imported_alias(annotation, code).as_deref(),
                        Some("flask.Request" | "flask.wrappers.Request")
                    ) {
                        return None;
                    }
                    let field = collection
                        .child_by_field_name("attribute")?
                        .utf8_text(code)
                        .ok()?;
                    (field, "Request")
                }
            };
        if bindings.attributes_may_be_written(&[request_attribute, field, "keys"]) {
            return None;
        }
        flask_request_collection_source(field)
    })
}

fn flask_key_collection<'tree>(iterable: Node<'tree>, code: &[u8]) -> Option<Node<'tree>> {
    let call = unparen(iterable);
    if call.fkind() != "call" || call.has_error() {
        return None;
    }
    let method = unparen(call.child_by_field_name("function")?);
    if method.fkind() != "attribute"
        || method
            .child_by_field_name("attribute")?
            .utf8_text(code)
            .ok()?
            != "keys"
    {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    if args.fkind() != "argument_list"
        || args
            .named_children(&mut args.walk())
            .any(|arg| !arg.is_extra())
    {
        return None;
    }

    Some(unparen(method.child_by_field_name("object")?))
}

fn imported_flask_request_collection(
    collection: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<&'static str> {
    let path = bindings.qualify_imported_alias(collection, code)?;
    let ("flask.request" | "flask.globals.request", field) = path.rsplit_once('.')? else {
        return None;
    };
    flask_request_collection_source(field)
}

fn flask_request_collection_source(field: &str) -> Option<&'static str> {
    match field {
        "form" => Some("flask.request.form"),
        "args" => Some("flask.request.args"),
        "values" => Some("flask.request.values"),
        _ => None,
    }
}

fn follow_assigned_aliases<'t>(
    expression: Node<'t>,
    code: &[u8],
    bindings: &PythonBindings,
) -> Option<Node<'t>> {
    let mut expression = unparen(expression);
    for _ in 0..8 {
        let Some(value) = bindings.constant_candidate(expression, code) else {
            return Some(expression);
        };
        expression = unparen(value);
    }
    None
}

pub(in crate::cfg) fn elementpath_selector_gate(
    call: Node,
    code: &[u8],
) -> Option<crate::labels::GateMatch> {
    let function = call.child_by_field_name("function")?;
    BINDINGS.with(|active| {
        let active = active.borrow();
        let bindings = active.as_ref()?;
        if !bindings.imports_module("elementpath") {
            return None;
        }
        let callee = bindings.qualify_imported_alias(function, code)?;
        let gate = crate::labels::imported_elementpath_selector(&callee)?;
        let Some(args) = positional_args(call)
            .filter(|args| args.len() <= 3 && !has_keyword_arg(call, "parser", code))
        else {
            return Some(gate);
        };
        let Some(expression) = args
            .get(1)
            .copied()
            .or_else(|| keyword_arg_value(call, "path", code))
        else {
            return Some(gate);
        };
        let safe = !bindings.attributes_may_be_written(&["select"])
            && (xpath_value_has_native_replacement(expression, code, bindings)
                || xpath_value_is_guarded(expression, code, bindings));
        (!safe).then_some(gate)
    })
}

/// In a simple XPath attribute comparison, replacing the surrounding
/// quote keeps a string substitution within its predicate value. Require
/// the delimiter on both sides and no other dynamic parts. The caller can
/// inspect the receiver to establish that `replace` is Python's string method.
fn xpath_value_has_native_replacement(
    expression: Node,
    code: &[u8],
    bindings: &PythonBindings,
) -> bool {
    (|| {
        let (quote, call) = xpath_quoted_interpolation(expression, code)?;
        let function = call.child_by_field_name("function")?;
        if call.fkind() != "call"
            || function.fkind() != "attribute"
            || call_leaf(call, code) != Some("replace")
        {
            return None;
        }
        let args = positional_args(call)?;
        let [pattern, replacement] = args.as_slice() else {
            return None;
        };
        if call.child_by_field_name("arguments")?.named_child_count() != 2 {
            return None;
        }
        let entity = if quote == '\'' { "&apos;" } else { "&quot;" };
        let pattern = plain_string_body(*pattern, code)?;
        let replacement = plain_string_body(*replacement, code)?;
        if !quote_body_matches(pattern, quote) || !(replacement == entity || replacement.is_empty())
        {
            return None;
        }
        let receiver = function.child_by_field_name("object")?;
        // A missing request field can return None. Its method lookup raises
        // before the f-string can reach the query evaluator.
        is_native_xpath_string(receiver, code, bindings, &mut 64, true).then_some(())
    })()
    .is_some()
}

fn plain_string_body<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let node = unparen(node);
    if node.fkind() != "string" || node.has_error() {
        return None;
    }
    let text = node.utf8_text(code).ok()?;
    let outer = text.chars().next()?;
    if !matches!(outer, '\'' | '"') {
        return None;
    }
    text.strip_prefix(outer)?.strip_suffix(outer)
}

fn quote_body_matches(text: &str, quote: char) -> bool {
    let text = text.strip_prefix('\\').unwrap_or(text);
    text.len() == 1 && text.starts_with(quote)
}

fn xpath_quoted_interpolation<'tree>(
    expression: Node<'tree>,
    code: &[u8],
) -> Option<(char, Node<'tree>)> {
    let expression = unparen(expression);
    if expression.fkind() != "string" || expression.has_error() {
        return None;
    }
    let mut cursor = expression.walk();
    let pieces: smallvec::SmallVec<[Node; 5]> = expression.named_children(&mut cursor).collect();
    let [start, left, field, right, _] = pieces.as_slice() else {
        return None;
    };
    if !matches!(start.utf8_text(code), Ok("f\"" | "f'" | "F\"" | "F'"))
        || left.fkind() != "string_content"
        || right.fkind() != "string_content"
        || field.fkind() != "interpolation"
        || field.child_count() != 3
    {
        return None;
    }
    let (Ok(left), Ok(right), Some(value)) = (
        left.utf8_text(code),
        right.utf8_text(code),
        field.child_by_field_name("expression"),
    ) else {
        return None;
    };
    let Some(quote @ ('\'' | '"')) = left.chars().last() else {
        return None;
    };
    let left = &left[..left.len() - 1];
    let left = left.strip_suffix('\\').unwrap_or(left);
    let right = right
        .strip_prefix('\\')
        .unwrap_or(right)
        .strip_prefix(quote)?;
    let (path, attribute) = left.strip_suffix('=')?.rsplit_once("[@")?;
    // Restrict this to a plain path and attribute name. XPath comments,
    // additional operators and string expressions can change the context.
    let is_name_char = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b':' | b'.');
    if path.is_empty()
        || attribute.is_empty()
        || !path
            .bytes()
            .all(|b| is_name_char(b) || matches!(b, b'/' | b'*'))
        || !attribute.bytes().all(is_name_char)
        || right != "]"
    {
        return None;
    }
    Some((quote, unparen(value)))
}

/// A preceding statement of an enclosing suite dominates the interpolation.
/// The true branch of the exact quote check must return, and a later write to
/// the subject invalidates the check. Skip queries within loops, where writes
/// later in the source can reach the next iteration.
fn xpath_value_is_guarded(expression: Node, code: &[u8], bindings: &PythonBindings) -> bool {
    let expression = bindings
        .assigned_value(expression, code)
        .unwrap_or(expression);
    let Some((quote, value)) = xpath_quoted_interpolation(expression, code) else {
        return false;
    };
    if value.fkind() != "identifier"
        || !is_native_xpath_string(value, code, bindings, &mut 64, false)
    {
        return false;
    }
    let value_name = value.utf8_text(code).ok();
    let mut guard_found = false;
    let mut statements_left = 64;
    for statement in std::iter::successors(Some(expression), |node| node.parent()) {
        let Some(parent) = statement.parent() else {
            break;
        };
        match parent.fkind() {
            "function_definition" => return guard_found,
            "while_statement" | "for_statement" | "lambda" | "class_definition" => return false,
            "block" if !guard_found => {}
            _ => continue,
        }
        let previous = std::iter::successors(statement.prev_named_sibling(), |node| {
            node.prev_named_sibling()
        });
        for candidate in previous {
            if statements_left == 0 {
                return false;
            }
            statements_left -= 1;
            if quote_rejection_returns(candidate, quote, value_name, code)
                && bindings.local_unchanged_since(value, candidate.start_byte(), code)
            {
                guard_found = true;
                break;
            }
        }
    }
    false
}

fn quote_rejection_returns(statement: Node, quote: char, name: Option<&str>, code: &[u8]) -> bool {
    (|| {
        if statement.fkind() != "if_statement"
            || statement.child_by_field_name("alternative").is_some()
        {
            return None;
        }
        let condition = unparen(statement.child_by_field_name("condition")?);
        if condition.fkind() != "comparison_operator"
            || condition.has_error()
            || condition.child_by_field_name("operators")?.fkind() != "in"
        {
            return None;
        }
        let mut cursor = condition.walk();
        let mut operands = condition
            .named_children(&mut cursor)
            .filter(|node| !node.is_extra());
        let needle = unparen(operands.next()?);
        let subject = unparen(operands.next()?);
        if operands.next().is_some()
            || !quote_body_matches(plain_string_body(needle, code)?, quote)
            || subject.fkind() != "identifier"
            || subject.utf8_text(code).ok() != name
        {
            return None;
        }
        let body = statement.child_by_field_name("consequence")?;
        body.named_children(&mut body.walk())
            .filter(|node| !node.is_extra())
            .last()
            .is_some_and(|last| last.fkind() == "return_statement")
            .then_some(())
    })()
    .is_some()
}

/// lxml consumes raw XPath 1.0, so an encoded delimiter stays inside the
/// literal. Prove the parser, expression slot, and native string replacement
/// independently. A method named `xpath` or `replace` alone proves nothing.
pub(super) fn lxml_xpath_uses_quoted_value(call: Node, code: &[u8]) -> bool {
    fn prove(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
        if !bindings.imports_module("lxml")
            || bindings.attributes_may_be_written(&[
                "etree",
                "parse",
                "xpath",
                "request",
                "request_class",
                "parameter_storage_class",
                "form",
                "args",
                "values",
                "keys",
            ])
        {
            return None;
        }
        let function = call.child_by_field_name("function")?;
        let tree = unparen(function.child_by_field_name("object")?);
        let parser = unparen(bindings.assigned_value(tree, code).unwrap_or(tree));
        if parser.fkind() != "call"
            || parser.child_by_field_name("arguments")?.named_child_count() != 1
            || positional_args(parser)?.len() != 1
            || bindings
                .qualify_imported_alias(parser.child_by_field_name("function")?, code)
                .as_deref()
                != Some("lxml.etree.parse")
        {
            return None;
        }
        let args = positional_args(call)?;
        let expression = match (args.as_slice(), keyword_arg_value(call, "_path", code)) {
            ([expression], None) => *expression,
            ([], Some(expression)) => expression,
            _ => return None,
        };
        let expression = bindings
            .assigned_value(expression, code)
            .unwrap_or(expression);
        (xpath_value_has_native_replacement(expression, code, bindings)
            || xpath_value_is_guarded(expression, code, bindings))
        .then_some(())
    }

    call_leaf(call, code) == Some("xpath")
        && BINDINGS.with_borrow(|bindings| {
            bindings
                .as_ref()
                .is_some_and(|bindings| prove(call, code, bindings).is_some())
        })
}

fn is_native_xpath_string(
    value: Node,
    code: &[u8],
    bindings: &PythonBindings,
    remaining: &mut u8,
    allow_none: bool,
) -> bool {
    let Some(budget) = remaining.checked_sub(1) else {
        return false;
    };
    *remaining = budget;
    let value = unparen(value);
    if value.has_error() {
        return false;
    }
    match value.fkind() {
        "string" => value.named_child(0).is_some_and(|start| {
            matches!(start.utf8_text(code), Ok("'" | "\"" | "'''" | "\"\"\""))
        }),
        "none" => allow_none,
        "identifier" => bindings.all_local_values(value, code, |origin| match origin {
            LocalValue::Assignment(value) => {
                is_native_xpath_string(value, code, bindings, remaining, allow_none)
            }
            LocalValue::Iteration(iterable) => {
                !bindings.attributes_may_be_written(FLASK_STRING_ATTRIBUTES)
                    && flask_key_collection(iterable, code).is_some_and(|collection| {
                        imported_flask_request_collection(collection, code, bindings).is_some()
                    })
            }
        }),
        "conditional_expression" => {
            let mut cursor = value.walk();
            let mut parts = value
                .named_children(&mut cursor)
                .filter(|part| !part.is_extra());
            matches!(
                (parts.next(), parts.next(), parts.next(), parts.next()),
                (Some(consequence), Some(_), Some(alternative), None)
                    if is_native_xpath_string(consequence, code, bindings, remaining, allow_none)
                        && is_native_xpath_string(alternative, code, bindings, remaining, allow_none)
            )
        }
        "call" => native_xpath_string_call(value, code, bindings, remaining, allow_none).is_some(),
        "subscript" => {
            native_flask_list_item(value, code, bindings).is_some()
                || native_flask_split_item(value, code, bindings).is_some()
                || super::python_literal_collections::assigned_selected_value(value, code, bindings)
                    .is_some_and(|stored| {
                        is_native_xpath_string(stored, code, bindings, remaining, allow_none)
                    })
        }
        _ => false,
    }
}

const FLASK_STRING_ATTRIBUTES: &[&str] = &[
    "request",
    "request_class",
    "parameter_storage_class",
    "dict_storage_class",
    "form_data_parser_class",
    "make_form_data_parser",
    "form",
    "args",
    "values",
    "cookies",
    "keys",
    "get",
    "getlist",
];

fn native_xpath_string_call(
    call: Node,
    code: &[u8],
    bindings: &PythonBindings,
    remaining: &mut u8,
    allow_none: bool,
) -> Option<()> {
    if super::python_configparser::native_string_get(call, code, bindings, |value| {
        is_native_xpath_string(value, code, bindings, remaining, true)
    })
    .is_some()
    {
        return Some(());
    }
    let function = call.child_by_field_name("function")?;
    let args = positional_args(call)?;
    if args.len() != call.child_by_field_name("arguments")?.named_child_count() {
        return None;
    }
    let qualified = bindings.qualify_imported_alias(function, code);
    match (qualified.as_deref(), args.as_slice()) {
        (Some("urllib.parse.unquote_plus"), [value])
            if !bindings.attributes_may_be_written(&["parse", "unquote_plus", "unquote"]) =>
        {
            is_native_xpath_string(*value, code, bindings, remaining, false).then_some(())
        }
        (
            Some(
                "flask.request.args.get"
                | "flask.request.cookies.get"
                | "flask.request.form.get"
                | "flask.globals.request.args.get"
                | "flask.globals.request.cookies.get"
                | "flask.globals.request.form.get",
            ),
            [_key, default @ ..],
        ) if !bindings.attributes_may_be_written(FLASK_STRING_ATTRIBUTES) => match default {
            [] => allow_none.then_some(()),
            [default] => is_native_xpath_string(*default, code, bindings, remaining, allow_none)
                .then_some(()),
            _ => None,
        },
        (_, [encoding]) if call_leaf(call, code) == Some("decode") => {
            // The stock decoder returns built-in bytes, whose UTF-8 decoder
            // returns an ordinary str. Other methods called decode prove little.
            if !matches!(plain_string_body(*encoding, code), Some("utf-8" | "utf8"))
                || bindings.attributes_may_be_written(&["b64decode", "a2b_base64", "binascii"])
            {
                return None;
            }
            let decoder = unparen(function.child_by_field_name("object")?);
            let name = decoder.child_by_field_name("function")?;
            (bindings.qualify_imported_alias(name, code).as_deref() == Some("base64.b64decode"))
                .then_some(())
        }
        _ => None,
    }
}

/// The first read on the truthy branch of a fresh MultiDict.getlist result
/// still sees an original string. Require the list to stay local between the
/// call and read, with only independent literal assignments in between.
fn native_flask_list_item(value: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
    if bindings.attributes_may_be_written(FLASK_STRING_ATTRIBUTES)
        || value.named_child_count() != 2
        || value
            .child_by_field_name("subscript")?
            .utf8_text(code)
            .ok()?
            != "0"
    {
        return None;
    }
    let list = value.child_by_field_name("value")?;
    let name = list.utf8_text(code).ok()?;
    let init = bindings.assigned_value(list, code)?;
    let method = init.child_by_field_name("function")?;
    let collection = method.child_by_field_name("object")?;
    if call_leaf(init, code) != Some("getlist")
        || positional_args(init)?.len() != 1
        || init.child_by_field_name("arguments")?.named_child_count() != 1
        || imported_flask_request_collection(collection, code, bindings).is_none()
    {
        return None;
    }
    let assignment = init.parent()?;
    let init_statement = assignment.parent()?;
    let read = value.parent()?;
    let read_statement = read.parent()?;
    let suite = read_statement.parent()?;
    let test = suite.parent()?;
    if assignment.fkind() != "assignment"
        || init_statement.fkind() != "expression_statement"
        || read.fkind() != "assignment"
        || read.child_by_field_name("right")?.id() != value.id()
        || read_statement.fkind() != "expression_statement"
        || suite.fkind() != "block"
        || suite
            .named_children(&mut suite.walk())
            .find(|node| !node.is_extra())?
            .id()
            != read_statement.id()
        || test.fkind() != "if_statement"
        || test.child_by_field_name("consequence")?.id() != suite.id()
        || test
            .child_by_field_name("condition")?
            .utf8_text(code)
            .ok()?
            != name
        || init_statement.parent()?.id() != test.parent()?.id()
    {
        return None;
    }
    let between = std::iter::successors(init_statement.next_named_sibling(), |node| {
        node.next_named_sibling()
    });
    for statement in between.filter(|node| !node.is_extra()).take(8) {
        if statement.id() == test.id() {
            return Some(());
        }
        let assignment = statement.named_child(0)?;
        let target = assignment.child_by_field_name("left")?;
        let initializer = assignment.child_by_field_name("right")?;
        if statement.fkind() != "expression_statement"
            || assignment.fkind() != "assignment"
            || target.fkind() != "identifier"
            || target.utf8_text(code).ok()? == name
            || !initializer
                .named_child(0)
                .is_some_and(|start| matches!(start.utf8_text(code), Ok("'" | "\"")))
            || initializer.fkind() != "string"
        {
            return None;
        }
    }
    None
}

/// A stock Flask request path is a string, and its split creates a fresh
/// list of strings. For a named list, require the read immediately after
/// creation so no call, alias or write can replace one of its elements.
fn native_flask_split_item(value: Node, code: &[u8], bindings: &PythonBindings) -> Option<()> {
    if bindings.attributes_may_be_written(FLASK_STRING_ATTRIBUTES)
        || bindings.attributes_may_be_written(&["path", "split"])
        || !value
            .child_by_field_name("subscript")
            .is_some_and(|index| index.kind() == "integer")
        || value
            .children_by_field_name("subscript", &mut value.walk())
            .count()
            != 1
    {
        return None;
    }
    let list = unparen(value.child_by_field_name("value")?);
    let split = if list.kind() == "identifier" {
        let initializer = bindings.constant_candidate(list, code)?;
        let assignment = initializer.parent().filter(|n| n.kind() == "assignment")?;
        let init_statement = assignment
            .parent()
            .filter(|n| n.kind() == "expression_statement")?;
        let read = value.parent().filter(|n| n.kind() == "assignment")?;
        if read.child_by_field_name("right") != Some(value) {
            return None;
        }
        let read_statement = read
            .parent()
            .filter(|n| n.kind() == "expression_statement")?;
        let next_statement = std::iter::successors(init_statement.next_named_sibling(), |n| {
            n.next_named_sibling()
        })
        .find(|n| !n.is_extra())?;
        if next_statement != read_statement {
            return None;
        }
        initializer
    } else {
        list
    };
    let function = split.child_by_field_name("function")?;
    if !matches!(
        bindings.qualify_imported_alias(function, code).as_deref(),
        Some("flask.request.path.split" | "flask.globals.request.path.split")
    ) {
        return None;
    }
    let args = split.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut arguments = args
        .named_children(&mut cursor)
        .filter(|arg| !arg.is_extra());
    let separator = arguments.next()?;
    (arguments.next().is_none() && plain_string_body(separator, code).is_some()).then_some(())
}

pub(in crate::cfg) fn xpath_expression_keyword(call: Node, code: &[u8]) -> Option<&'static str> {
    let function = call.child_by_field_name("function")?;
    let leaf = function
        .child_by_field_name("attribute")
        .unwrap_or(function);
    if leaf.utf8_text(code).ok() == Some("xpath") {
        return Some("_path");
    }
    elementpath_selector_gate(call, code)?
        .object_destination_fields
        .first()
        .copied()
}

#[derive(Clone, Copy)]
pub(super) enum XPathKeywordArgument<'tree> {
    Value(Node<'tree>),
    Unresolved,
    Absent,
}

/// Resolve an explicit XPath keyword or an unpacked dictionary with literal keys.
pub(super) fn xpath_keyword_argument<'tree>(
    call: Node<'tree>,
    keyword: &str,
    code: &[u8],
) -> XPathKeywordArgument<'tree> {
    if let Some(value) = keyword_arg_value(call, keyword, code) {
        return XPathKeywordArgument::Value(value);
    }
    let Some(args) = call.child_by_field_name("arguments") else {
        return XPathKeywordArgument::Absent;
    };
    let mut result = XPathKeywordArgument::Absent;
    for splat in args
        .named_children(&mut args.walk())
        .filter(|arg| arg.fkind() == "dictionary_splat")
    {
        let literal_value = (|| {
            let dictionary = unparen(
                splat
                    .named_children(&mut splat.walk())
                    .find(|child| !child.is_extra())?,
            );
            if dictionary.fkind() != "dictionary" {
                return None;
            }
            let mut value = None;
            for pair in dictionary
                .named_children(&mut dictionary.walk())
                .filter(|child| !child.is_extra())
            {
                let key = super::python_literal_collections::string_key(
                    pair.child_by_field_name("key")?,
                    code,
                )?;
                if key == keyword {
                    value = Some(pair.child_by_field_name("value")?);
                }
            }
            Some(value)
        })();
        match literal_value {
            Some(Some(value)) => return XPathKeywordArgument::Value(value),
            Some(None) => {}
            None => result = XPathKeywordArgument::Unresolved,
        }
    }
    result
}

// Match the call whose operands will be retained when the node is lowered.
pub(in crate::cfg) fn xpath_source_call<'t>(
    ast: Node<'t>,
    outer: Node<'t>,
    code: &'t [u8],
    extra: Option<&[RuntimeLabelRule]>,
) -> Option<Node<'t>> {
    if xpath_expression_keyword(outer, code).is_some() {
        return Some(outer);
    }
    if !ast.utf8_text(code).ok()?.contains("xpath")
        && !BINDINGS.with(|active| {
            active
                .borrow()
                .as_ref()
                .is_some_and(|bindings| bindings.imports_module("elementpath"))
        })
    {
        return None;
    }
    if let Some((inner, _)) = super::find_chained_gated_sink_call(outer, "python", code)
        && xpath_expression_keyword(inner, code).is_some()
    {
        return Some(inner);
    }
    let function = outer
        .child_by_field_name("function")?
        .utf8_text(code)
        .ok()?;
    if classify_all("python", function, extra)
        .iter()
        .any(|label| matches!(label, DataLabel::Sink(_)))
    {
        return None;
    }
    let (_, label, inner) = super::find_inner_sink_call(ast, "python", code, extra)?;
    (label == DataLabel::Sink(Cap::XPATH_INJECTION)
        && xpath_expression_keyword(inner, code).is_some())
    .then_some(inner)
}

pub(super) fn ldap_value_shape(ast: Node, code: &[u8]) -> Option<PythonValue> {
    BINDINGS.with_borrow(|bindings| {
        let bindings = bindings
            .as_ref()
            .filter(|bindings| bindings.track_ldap_values)?;
        Some(value_shape(ast, code, bindings))
    })
}

fn value_shape(mut ast: Node, code: &[u8], bindings: &PythonBindings) -> PythonValue {
    let coroutine_return = ast.kind() == "return_statement"
        && std::iter::successors(ast.parent(), |node| node.parent())
            .find(|node| node.kind() == "function_definition")
            .is_some_and(|function| {
                function
                    .child(0)
                    .is_some_and(|child| child.kind() == "async")
            });
    if matches!(ast.kind(), "expression_statement" | "return_statement") {
        let Some(child) = ast.named_child(0) else {
            return PythonValue::Other;
        };
        ast = child;
    }
    if ast.kind() == "assignment" {
        let Some(value) = ast.child_by_field_name("right") else {
            return PythonValue::Other;
        };
        if !ast
            .child_by_field_name("left")
            .is_some_and(|n| n.kind() == "identifier")
        {
            return PythonValue::Other;
        }
        ast = value;
    }
    let ast = unparen(ast);
    match ast.kind() {
        "identifier" if !coroutine_return => PythonValue::Name,
        "call" => ldap_search(ast, code, bindings)
            .map(|search| PythonValue::LdapSearch(Box::new(search)))
            .or_else(|| {
                (!coroutine_return)
                    .then(|| factory_shape(ast, code, bindings))
                    .flatten()
            })
            .unwrap_or(PythonValue::Other),
        _ => PythonValue::Other,
    }
}

fn factory_shape(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<PythonValue> {
    let target = call.child_by_field_name("function")?;
    if let Some(path) = bindings.qualify_imported_alias(target, code) {
        return Some(match path.as_str() {
            "ldap.initialize" => PythonValue::LdapConstructor,
            "ldap3.Connection" | "ldap3.core.connection.Connection" => {
                PythonValue::Ldap3Constructor
            }
            _ => PythonValue::ImportedCall(path.into_boxed_str()),
        });
    }
    let local = bindings.qualify_module_function(target, code)?;
    Some(PythonValue::LocalCall(local.into()))
}

fn ldap_search(call: Node, code: &[u8], bindings: &PythonBindings) -> Option<PythonLdapSearch> {
    let target = call.child_by_field_name("function")?;
    if target
        .child_by_field_name("attribute")?
        .utf8_text(code)
        .ok()?
        != "search"
    {
        return None;
    }
    let receiver = unparen(target.child_by_field_name("object")?);
    let factory = factory_shape(receiver, code, bindings);
    let arity = positional_args(receiver).map(|args| args.len());
    let positional = super::python_positional_arity(call);
    let keyword = ldap_filter_keyword(call, code).map(|(name, _)| name);
    let filter_arg = |name, index| {
        if keyword == Some(name) {
            Some(positional.unwrap_or(0))
        } else {
            let positional = positional?;
            (index < positional).then_some(index)
        }
    };
    Some(PythonLdapSearch {
        factory,
        arity,
        ldap3_filter_arg: filter_arg("search_filter", 1),
        python_ldap_filter_arg: filter_arg("filterstr", 2),
        arguments_unknown: positional.is_none()
            || call.child_by_field_name("arguments").is_some_and(|args| {
                args.named_children(&mut args.walk())
                    .any(|arg| arg.kind() == "dictionary_splat")
            }),
    })
}

/// Positional arguments of a Python call: every named child of the argument
/// list except keyword arguments and comments. `None` when a `*args` or
/// `**kwargs` splat is present, since positions are no longer reliable.
pub(super) fn positional_args(call: Node) -> Option<Vec<Node>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let mut out = Vec::new();
    for child in args.named_children(&mut cursor) {
        match child.fkind() {
            "comment" | "keyword_argument" => {}
            "list_splat" | "dictionary_splat" => return None,
            _ => out.push(child),
        }
    }
    Some(out)
}

/// Give an explicit filter keyword its own argument slot.
pub(super) fn ldap_filter_keyword<'t>(
    call: Node<'t>,
    code: &[u8],
) -> Option<(&'static str, Node<'t>)> {
    if !call
        .child_by_field_name("function")
        .and_then(|target| target.child_by_field_name("attribute"))
        .is_some_and(|name| name.utf8_text(code) == Ok("search"))
    {
        return None;
    }
    ["search_filter", "filterstr"]
        .into_iter()
        .find_map(|name| Some((name, keyword_arg_value(call, name, code)?)))
}

/// Value node of the keyword argument `name`.
pub(in crate::cfg) fn keyword_arg_value<'a>(
    call: Node<'a>,
    name: &str,
    code: &[u8],
) -> Option<Node<'a>> {
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    for child in args.named_children(&mut cursor) {
        if child.fkind() != "keyword_argument" {
            continue;
        }
        let key = child
            .child_by_field_name("name")
            .and_then(|n| text_of(n, code))?;
        if key == name {
            return child.child_by_field_name("value");
        }
    }
    None
}

/// True when `call` is `yaml.load(stream, Loader=<safe loader>)`, with the
/// loader given by keyword or as the second positional argument. Only the
/// loaders that never construct arbitrary Python objects count: `FullLoader`,
/// `Loader`, `UnsafeLoader`, a missing loader and any computed loader are all
/// treated as unsafe.
pub(crate) fn yaml_loader_is_safe(call: Node, code: &[u8]) -> bool {
    let loader = keyword_arg_value(call, "Loader", code)
        .or_else(|| positional_args(call).and_then(|a| a.get(1).copied()));
    let Some(loader) = loader else {
        return false;
    };
    if !matches!(loader.fkind(), "identifier" | "attribute") {
        return false;
    }
    let Some(text) = text_of(loader, code) else {
        return false;
    };
    matches!(
        text.rsplit('.').next().unwrap_or(""),
        "SafeLoader" | "CSafeLoader" | "BaseLoader" | "CBaseLoader"
    )
}

/// True when the source text of a string literal (`"application/json"`,
/// `b'text/plain; charset=utf-8'`) names a media type a browser does not
/// render as HTML.
pub(crate) fn response_content_type_is_non_html(raw: &str) -> bool {
    let body = raw.trim_start_matches(|c: char| c.is_ascii_alphabetic());
    let Some(value) = ["\"\"\"", "'''", "\"", "'"]
        .iter()
        .find_map(|q| body.strip_prefix(q)?.strip_suffix(q))
    else {
        return false;
    };
    let media = value
        .split(';')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_lowercase();
    matches!(
        media.as_str(),
        "application/json" | "text/plain" | "text/csv" | "application/octet-stream"
    ) || (media.starts_with("application/")
        && media.ends_with("+json")
        && !media.contains(['{', '}']))
}

/// True when the body argument of a `make_response` / `HttpResponse` call
/// cannot carry markup: it is a `jsonify(..)` result or the output of an
/// HTML-escaping call (`render_template`, `render_to_string`,
/// `html.escape`), or the response declares a non-HTML content type.
fn response_body_is_safe(
    leaf: &str,
    call: Node,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
) -> bool {
    if leaf == "make_response" && super::python_flask_html::make_response_has_safe_body(call, code)
    {
        return true;
    }
    if let Some(body) = positional_args(call).and_then(|a| a.first().copied()) {
        let mut body = body;
        while body.fkind() == "parenthesized_expression"
            && let Some(inner) = body.named_child(0)
        {
            body = inner;
        }
        if body.fkind() == "call"
            && let Some(callee) = body
                .child_by_field_name("function")
                .and_then(|f| text_of(f, code))
        {
            let callee: String = callee.chars().filter(|c| !c.is_whitespace()).collect();
            if callee.rsplit('.').next() == Some("jsonify") {
                return true;
            }
            if classify_all("python", &callee, extra)
                .iter()
                .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(Cap::HTML_ESCAPE)))
            {
                return true;
            }
        }
    }
    response_content_type(leaf, call, code).is_some_and(|ct| response_content_type_is_non_html(&ct))
}

fn response_content_type(leaf: &str, call: Node, code: &[u8]) -> Option<String> {
    ["content_type", "mimetype"]
        .iter()
        .find_map(|kw| extract_const_keyword_arg(call, kw, code))
        .or_else(|| {
            // Django's `HttpResponse(content, content_type)`.
            if leaf != "HttpResponse" {
                return None;
            }
            let second = positional_args(call)?.get(1).copied()?;
            (second.fkind() == "string")
                .then(|| text_of(second, code))
                .flatten()
        })
}

/// Django's response stream writes append to the response body.
pub(super) fn django_html_write_payload<'t>(call: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let method = call.child_by_field_name("function")?;
    if method.child_by_field_name("attribute")?.utf8_text(code) != Ok("write") {
        return None;
    }
    let receiver = method.child_by_field_name("object")?;
    BINDINGS.with_borrow(|active| {
        let bindings = active.as_ref()?;
        let ctor = follow_assigned_aliases(receiver, code, bindings)?;
        if ctor.fkind() != "call"
            || !matches!(
                bindings
                    .qualify_imported_alias(ctor.child_by_field_name("function")?, code)
                    .as_deref(),
                Some("django.http.HttpResponse" | "django.http.response.HttpResponse")
            )
            || bindings.attributes_may_be_written(&["HttpResponse", "write"])
        {
            return None;
        }
        if response_content_type("HttpResponse", ctor, code)
            .is_some_and(|ct| response_content_type_is_non_html(&ct))
            && !has_keyword_arg(ctor, "headers", code)
            && positional_args(ctor).is_some_and(|args| args.len() < 6)
            && !bindings.instance_attributes_may_be_written(ctor, code)
            && !bindings.instance_items_may_be_written(ctor, code)
        {
            return None;
        }
        let payload = match positional_args(call)?.as_slice() {
            [] => keyword_arg_value(call, "content", code),
            [value] => Some(*value),
            _ => None,
        }?;
        (!super::python_html_tokens::django_write_checks_tokens(call, payload, code, bindings))
            .then_some(payload)
    })
}

/// Calls that start a SQLAlchemy statement.
const STATEMENT_ROOTS: &[&str] = &["select", "insert", "update", "delete", "exists"];

/// Methods that add a clause to a statement. Values given to them are bound
/// as parameters, conditions are built from column expressions.
const STATEMENT_METHODS: &[&str] = &[
    "where",
    "filter",
    "filter_by",
    "having",
    "order_by",
    "group_by",
    "limit",
    "offset",
    "distinct",
    "values",
    "returning",
    "options",
    "select_from",
    "join",
    "outerjoin",
    "with_for_update",
];

/// The clause methods that can continue a statement held in a variable
/// (`stmt = stmt.where(..)`). `join`, `values` and the rest are left out
/// because `" ".join(parts)` and `dict.values()` are not statements.
const VARIABLE_STATEMENT_METHODS: &[&str] = &[
    "where",
    "filter",
    "filter_by",
    "having",
    "order_by",
    "group_by",
    "limit",
    "offset",
];

/// Column methods whose arguments are bound values (`User.name.like(q)`).
const VALUE_METHODS: &[&str] = &[
    "like",
    "ilike",
    "notlike",
    "notilike",
    "contains",
    "startswith",
    "endswith",
    "in_",
    "not_in",
    "notin_",
    "is_",
    "is_not",
    "isnot",
    "between",
];

/// SQLAlchemy constructors that build a column expression from column
/// expressions (`and_(a == 1, b == 2)`, `desc(User.id)`).  Any other call is
/// an arbitrary function whose result is not known to be a bound expression.
/// `func.<name>(..)` is also accepted, see [`is_column_expression`].
const COLUMN_EXPRESSION_CALLS: &[&str] = &[
    "and_",
    "or_",
    "not_",
    "desc",
    "asc",
    "nulls_first",
    "nulls_last",
    "nullsfirst",
    "nullslast",
    "cast",
    "coalesce",
    "any_",
    "all_",
    "tuple_",
    "distinct",
    "case",
];

/// Calls that splice their argument into the SQL text.
const RAW_SQL_CALLS: &[&str] = &["text", "literal_column", "sql_text"];

/// Execution methods whose first argument can be a statement object.
const EXECUTE_METHODS: &[&str] = &["execute", "scalar", "scalars", "exec", "stream"];

/// Last segment of a call's callee: `select` for `select(..)`, `where` for
/// `stmt.where(..)`.
fn call_leaf<'a>(call: Node, code: &'a [u8]) -> Option<&'a str> {
    let func = call.child_by_field_name("function")?;
    let leaf = match func.fkind() {
        "identifier" => func,
        "attribute" => func.child_by_field_name("attribute")?,
        _ => return None,
    };
    std::str::from_utf8(&code[leaf.byte_range()]).ok()
}

/// True when no call under `node` splices text into SQL (`text(f"..")`).
fn has_no_raw_sql_call(node: Node, code: &[u8]) -> bool {
    if node.fkind() == "call" && call_leaf(node, code).is_some_and(|l| RAW_SQL_CALLS.contains(&l)) {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .all(|c| has_no_raw_sql_call(c, code))
}

/// True for a column source or a dotted name that reads one of its columns:
/// a model class (`User`, `User.id`, `models.User.name`), a Core table's
/// column collection (`users.c.name`, `t.columns.id`) or a name bound only to
/// a Core `Table(..)` (`users`). Every segment is an identifier. Any other
/// lowercase-only chain (`form.sort`, `request.args`) can hold a string,
/// which a clause method would splice into SQL text.
fn is_column_reference(node: Node, code: &[u8]) -> bool {
    let mut has_class = false;
    let mut cur = node;
    loop {
        match cur.fkind() {
            "attribute" => {
                let (Some(obj), Some(attr)) = (
                    cur.child_by_field_name("object"),
                    cur.child_by_field_name("attribute"),
                ) else {
                    return false;
                };
                let attr_text = &code[attr.byte_range()];
                has_class |= attr_text.first().is_some_and(u8::is_ascii_uppercase);
                // `table.c.<col>`: the column collection of a Core table.
                has_class |= cur != node && matches!(attr_text, b"c" | b"columns");
                cur = obj;
            }
            "identifier" => {
                has_class |= code[cur.byte_range()]
                    .first()
                    .is_some_and(u8::is_ascii_uppercase);
                return has_class || name_holds_core_table(cur, code);
            }
            _ => return false,
        }
    }
}

/// True when `ident` names a SQLAlchemy Core table: every binding of the name
/// in its function, or failing any there, at module level, is
/// `name = Table(..)` (`sa.Table`, `sqlalchemy.Table`). Any other binding (a
/// parameter, a loop target, a string) leaves it unknown.
fn name_holds_core_table(ident: Node, code: &[u8]) -> bool {
    let name = &code[ident.byte_range()];
    let scope = enclosing_scope(ident);
    let mut root = scope;
    while let Some(parent) = root.parent() {
        root = parent;
    }
    let mut scopes = vec![scope];
    if root != scope {
        scopes.push(root);
    }
    for scope in scopes {
        match core_table_bindings(scope, name, code) {
            Some(only_tables) => return only_tables,
            None => continue,
        }
    }
    false
}

/// `None` when nothing under `scope` binds `name`; otherwise whether every
/// binding is a `Table(..)` call.
fn core_table_bindings(scope: Node, name: &[u8], code: &[u8]) -> Option<bool> {
    let mut found = false;
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
        match n.fkind() {
            "assignment" => {
                let Some(left) = n.child_by_field_name("left") else {
                    continue;
                };
                if left.fkind() == "identifier" && &code[left.byte_range()] == name {
                    let is_table = n.child_by_field_name("right").is_some_and(|r| {
                        r.fkind() == "call" && call_leaf(r, code) == Some("Table")
                    });
                    if !is_table {
                        return Some(false);
                    }
                    found = true;
                } else if binds_name(left, name, code) {
                    return Some(false);
                }
            }
            "augmented_assignment" | "named_expression" | "for_statement" | "for_in_clause" => {
                let target = n
                    .child_by_field_name("left")
                    .or_else(|| n.child_by_field_name("name"));
                if target.is_some_and(|t| binds_name(t, name, code)) {
                    return Some(false);
                }
            }
            "parameters"
            | "lambda_parameters"
            | "as_pattern"
            | "global_statement"
            | "nonlocal_statement"
            | "import_statement"
            | "import_from_statement"
            | "delete_statement"
                if binds_name(n, name, code) =>
            {
                return Some(false);
            }
            _ => {}
        }
    }
    found.then_some(true)
}

/// True for an argument of a statement clause that is a column expression:
/// comparisons (their operands are bound values), boolean combinations,
/// model column references and calls over those. A bare string, or a bare
/// variable that may hold one, is raw SQL text (`order_by(sort)`,
/// `where(cond)`), so it is not one.
fn is_column_expression(node: Node, code: &[u8]) -> bool {
    match node.fkind() {
        "attribute" | "identifier" => is_column_reference(node, code),
        "integer" | "float" | "true" | "false" | "none" => true,
        "comparison_operator" => has_no_raw_sql_call(node, code),
        "parenthesized_expression"
        | "not_operator"
        | "unary_operator"
        | "boolean_operator"
        | "list"
        | "tuple" => {
            let mut cursor = node.walk();
            node.named_children(&mut cursor)
                .all(|c| is_column_expression(c, code))
        }
        // `User.id + 1`, `User.score * weight`: arithmetic on a column
        // binds the other operand. `%` is excluded because `tmpl % value` is
        // string formatting, and an expression with no column operand is not
        // known to be SQL at all.
        "binary_operator" => {
            let is_mod = node
                .child_by_field_name("operator")
                .is_some_and(|o| &code[o.byte_range()] == b"%");
            let mut cursor = node.walk();
            let operands: Vec<Node> = node.named_children(&mut cursor).collect();
            !is_mod
                && operands.iter().any(|c| is_column_expression(*c, code))
                && operands.iter().all(|c| {
                    c.fkind() != "string"
                        && c.fkind() != "concatenated_string"
                        && has_no_raw_sql_call(*c, code)
                })
        }
        "call" => {
            let Some(leaf) = call_leaf(node, code) else {
                return false;
            };
            if RAW_SQL_CALLS.contains(&leaf) {
                return false;
            }
            let on_column = node
                .child_by_field_name("function")
                .is_some_and(|f| f.fkind() == "attribute");
            if on_column && VALUE_METHODS.contains(&leaf) {
                return has_no_raw_sql_call(node, code);
            }
            if is_statement_call(node, code, false) {
                return true;
            }
            let func = node.child_by_field_name("function");
            let is_expression_call = COLUMN_EXPRESSION_CALLS.contains(&leaf)
                || func.is_some_and(|f| {
                    f.fkind() == "attribute"
                        && f.child_by_field_name("object")
                            .is_some_and(|o| &code[o.byte_range()] == b"func")
                });
            is_expression_call && call_args_are_column_expressions(node, code)
        }
        _ => false,
    }
}

fn call_args_are_column_expressions(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    args.named_children(&mut cursor).all(|a| match a.fkind() {
        "comment" => true,
        // `filter_by(name=name)`, `values(x=value)`: the value is bound.
        "keyword_argument" => has_no_raw_sql_call(a, code),
        _ => is_column_expression(a, code),
    })
}

/// True when `call` is a SQLAlchemy statement (or a clause added to one)
/// whose arguments are column expressions, so every value in it reaches the
/// database as a bound parameter. A clause method counts when its receiver is
/// such a statement, or, with `variable_receiver`, a plain variable and one of
/// [`VARIABLE_STATEMENT_METHODS`].
fn is_statement_call(call: Node, code: &[u8], variable_receiver: bool) -> bool {
    if call.fkind() != "call" {
        return false;
    }
    let Some(leaf) = call_leaf(call, code) else {
        return false;
    };
    let Some(func) = call.child_by_field_name("function") else {
        return false;
    };
    let rooted = match func.fkind() {
        // `from sqlalchemy import select`; a bare `delete(..)` or `update(..)`
        // from anywhere else is an ordinary function.
        "identifier" => {
            STATEMENT_ROOTS.contains(&leaf)
                && crate::ssa::type_facts::file_import_path(leaf)
                    .is_some_and(|p| p.starts_with("sqlalchemy") || p.starts_with("sqlmodel"))
        }
        "attribute" => {
            let Some(object) = func.child_by_field_name("object") else {
                return false;
            };
            if STATEMENT_ROOTS.contains(&leaf) {
                // `sa.select(..)`, `sqlalchemy.update(..)`.
                matches!(
                    std::str::from_utf8(&code[object.byte_range()]),
                    Ok("sa" | "sqlalchemy" | "sql")
                )
            } else if STATEMENT_METHODS.contains(&leaf) {
                match object.fkind() {
                    "call" => is_statement_call(object, code, variable_receiver),
                    "identifier" => {
                        variable_receiver
                            && VARIABLE_STATEMENT_METHODS.contains(&leaf)
                            && variable_holds_bound_statement(object, code)
                    }
                    _ => false,
                }
            } else {
                false
            }
        }
        _ => false,
    };
    rooted && clause_args_are_bound(call, code)
}

/// True when every argument of a statement or clause call is bound by the
/// driver rather than spliced into the SQL text.
fn clause_args_are_bound(call: Node, code: &[u8]) -> bool {
    if matches!(call_leaf(call, code), Some("limit" | "offset")) {
        // SQLAlchemy turns the argument into a bound integer parameter.
        has_no_raw_sql_call(call, code)
    } else {
        call_args_are_column_expressions(call, code)
    }
}

/// The scope a variable is looked up in: the nearest enclosing function, or
/// the module.
fn enclosing_scope(node: Node) -> Node {
    let mut cur = node;
    while let Some(parent) = cur.parent() {
        if parent.fkind() == "function_definition" {
            return parent;
        }
        cur = parent;
    }
    cur
}

/// True when `ident` is a name read as a statement and every binding of that
/// name in its scope is a bound statement: at least one plain assignment from
/// a rooted statement call (`stmt = select(User)`), the others continuing it
/// (`stmt = stmt.where(..)`).
///
/// A clause added to a statement keeps whatever the statement already holds,
/// so the clause only gets a sanitizer when nothing raw can have reached the
/// variable. Any other binding (a parameter, a loop target, `+=`, an
/// unpacking, a statement that splices `text(..)`) leaves the variable
/// unknown and the clause unsanitised.
fn variable_holds_bound_statement(ident: Node, code: &[u8]) -> bool {
    let name = &code[ident.byte_range()];
    let scope = enclosing_scope(ident);
    let mut has_root = false;
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        let mut cursor = n.walk();
        for c in n.named_children(&mut cursor) {
            stack.push(c);
        }
        match n.fkind() {
            "assignment" => {
                let Some(left) = n.child_by_field_name("left") else {
                    continue;
                };
                if left.fkind() == "identifier" && &code[left.byte_range()] == name {
                    let Some(right) = n.child_by_field_name("right") else {
                        return false;
                    };
                    if !is_statement_call(right, code, false) {
                        // `stmt = stmt.where(..)`: the receiver is the same
                        // variable, which this loop is already checking.
                        let continues_self = chain_continues_variable(right, name, code);
                        if !continues_self {
                            return false;
                        }
                    } else {
                        has_root = true;
                    }
                } else if binds_name(left, name, code) {
                    return false;
                }
            }
            "augmented_assignment" | "named_expression" | "for_statement" | "for_in_clause" => {
                let target = n
                    .child_by_field_name("left")
                    .or_else(|| n.child_by_field_name("name"));
                if target.is_some_and(|t| binds_name(t, name, code)) {
                    return false;
                }
            }
            "parameters"
            | "lambda_parameters"
            | "as_pattern"
            | "global_statement"
            | "nonlocal_statement"
            | "import_statement"
            | "import_from_statement"
            | "delete_statement"
                if binds_name(n, name, code) =>
            {
                return false;
            }
            _ => {}
        }
    }
    has_root
}

/// True when `call` is a chain of clause calls whose innermost receiver is
/// the variable `name` and whose arguments are all bound
/// (`stmt.where(..).limit(n)`).
fn chain_continues_variable(call: Node, name: &[u8], code: &[u8]) -> bool {
    let mut cur = call;
    loop {
        if cur.fkind() != "call"
            || !call_leaf(cur, code).is_some_and(|l| VARIABLE_STATEMENT_METHODS.contains(&l))
            || !clause_args_are_bound(cur, code)
        {
            return false;
        }
        let Some(object) = cur
            .child_by_field_name("function")
            .and_then(|f| f.child_by_field_name("object"))
        else {
            return false;
        };
        match object.fkind() {
            "identifier" => return &code[object.byte_range()] == name,
            "call" => cur = object,
            _ => return false,
        }
    }
}

/// True when an identifier equal to `name` occurs anywhere under `node`.
fn binds_name(node: Node, name: &[u8], code: &[u8]) -> bool {
    if node.fkind() == "identifier" && &code[node.byte_range()] == name {
        return true;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|c| binds_name(c, name, code))
}

/// The first positional argument of `call`, unwrapping nothing.
fn first_positional(call: Node) -> Option<Node> {
    positional_args(call).and_then(|a| a.first().copied())
}

/// The same-node sanitizer a Python call node should carry because its call
/// shape neutralises the sink it matched, or `None` to leave the labels as
/// they are.
///
/// `text` is the callee text the node was classified under and `call` the
/// call node it was read from; `labels` are the labels classification gave
/// the node.
pub(super) fn safe_shape_sanitizer(
    text: &str,
    call: Node,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
    labels: &[DataLabel],
) -> Option<DataLabel> {
    let has_sink = |cap: Cap| {
        labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(cap)))
    };
    let has_sanitizer = |cap: Cap| {
        labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(cap)))
    };
    let html = has_sink(Cap::HTML_ESCAPE) && !has_sanitizer(Cap::HTML_ESCAPE);
    let deser = has_sink(Cap::DESERIALIZE) && !has_sanitizer(Cap::DESERIALIZE);
    let source = labels.iter().any(|l| matches!(l, DataLabel::Source(_)))
        && !labels.iter().any(|l| matches!(l, DataLabel::Sanitizer(_)));
    let sql = !has_sanitizer(Cap::SQL_QUERY);
    let sql_sink = sql && has_sink(Cap::SQL_QUERY);
    // A statement-building call is cheap to rule out from its name alone.
    let written_leaf = text.rsplit('.').next().unwrap_or(text);
    let written_leaf = written_leaf.split('(').next().unwrap_or(written_leaf);
    let statement_node = sql
        && (STATEMENT_METHODS.contains(&written_leaf) || STATEMENT_ROOTS.contains(&written_leaf));
    if !html && !deser && !source && !sql_sink && !statement_node {
        return None;
    }
    // `text` can name an inner call the node was rebound to; the shape below
    // is only read off the call that `text` is the callee of.
    let call_callee = call
        .child_by_field_name("function")
        .and_then(|f| text_of(f, code))?;
    let call_callee: String = call_callee.chars().filter(|c| !c.is_whitespace()).collect();
    if call_callee.rsplit('.').next() != Some(written_leaf) {
        return None;
    }
    if source && source_value_is_coerced(call, code) {
        return Some(DataLabel::Sanitizer(Cap::all()));
    }
    // `session.execute(select(User).where(User.name == name))`: the statement
    // binds `name`. The statement held in a variable gets the same treatment
    // on the line that builds it.
    if sql_sink
        && EXECUTE_METHODS.contains(&written_leaf)
        && first_positional(call).is_some_and(|a| is_statement_call(a, code, false))
    {
        return Some(DataLabel::Sanitizer(Cap::SQL_QUERY));
    }
    if statement_node && is_statement_call(call, code, true) {
        return Some(DataLabel::Sanitizer(Cap::SQL_QUERY));
    }
    let qualified = crate::labels::python_import_qualified(text);
    let callee = qualified.as_deref().unwrap_or(text);
    let leaf = callee.rsplit('.').next().unwrap_or(callee);
    if html
        && matches!(leaf, "make_response" | "HttpResponse")
        && response_body_is_safe(leaf, call, code, extra)
    {
        return Some(DataLabel::Sanitizer(Cap::HTML_ESCAPE));
    }
    if deser
        && (callee == "yaml.load" || callee.ends_with(".yaml.load"))
        && yaml_loader_is_safe(call, code)
    {
        return Some(DataLabel::Sanitizer(Cap::DESERIALIZE));
    }
    None
}

/// True for a request accessor that converts what it returns with a numeric
/// `type=`, as werkzeug's `MultiDict.get(key, default, type=int)` does
/// (`request.args.get("page", 1, type=int)`). The value is a number or the
/// literal default, the same as the result of `int(..)`.
pub(super) fn source_value_is_coerced(call: Node, code: &[u8]) -> bool {
    keyword_arg_value(call, "type", code)
        .filter(|v| v.fkind() == "identifier")
        .and_then(|v| text_of(v, code))
        .is_some_and(|t| matches!(t.as_str(), "int" | "float" | "bool"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tree_sitter::{Parser, Tree};

    fn parse(src: &str) -> Tree {
        let mut parser = Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        parser.parse(src, None).unwrap()
    }

    /// The first `call` node in the source.
    fn first_call(tree: &Tree) -> Node<'_> {
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.fkind() == "call" {
                return n;
            }
            let mut c = n.walk();
            let mut kids: Vec<_> = n.named_children(&mut c).collect();
            kids.reverse();
            stack.extend(kids);
        }
        panic!("no call in source");
    }

    fn yaml_safe(src: &str) -> bool {
        let tree = parse(src);
        yaml_loader_is_safe(first_call(&tree), src.as_bytes())
    }

    #[test]
    fn yaml_safe_loaders_by_keyword_and_position() {
        assert!(yaml_safe("yaml.load(f, Loader=yaml.SafeLoader)"));
        assert!(yaml_safe("yaml.load(f, Loader=SafeLoader)"));
        assert!(yaml_safe("yaml.load(f, Loader=yaml.CSafeLoader)"));
        assert!(yaml_safe("yaml.load(f, yaml.SafeLoader)"));
        assert!(yaml_safe("yaml.load(stream=f, Loader=yaml.BaseLoader)"));
    }

    #[test]
    fn yaml_unsafe_or_unknown_loaders_are_not_safe() {
        assert!(!yaml_safe("yaml.load(f)"));
        assert!(!yaml_safe("yaml.load(f, Loader=yaml.Loader)"));
        assert!(!yaml_safe("yaml.load(f, Loader=yaml.FullLoader)"));
        assert!(!yaml_safe("yaml.load(f, Loader=yaml.UnsafeLoader)"));
        assert!(!yaml_safe("yaml.load(f, Loader=getattr(yaml, name))"));
        assert!(!yaml_safe("yaml.load(f, Loader=loader_cls)"));
        assert!(!yaml_safe("yaml.load(*args)"));
    }

    #[test]
    fn non_html_content_types() {
        assert!(response_content_type_is_non_html("\"application/json\""));
        assert!(response_content_type_is_non_html(
            "'text/plain; charset=utf-8'"
        ));
        assert!(response_content_type_is_non_html("b\"text/csv\""));
        assert!(response_content_type_is_non_html(
            "\"application/vnd.api+json\""
        ));
        assert!(!response_content_type_is_non_html("\"text/html\""));
        assert!(!response_content_type_is_non_html(
            "\"text/html; charset=utf-8\""
        ));
        assert!(!response_content_type_is_non_html("\"image/svg+xml\""));
        assert!(!response_content_type_is_non_html(
            "\"application/xhtml+xml\""
        ));
        assert!(!response_content_type_is_non_html("content_type_var"));
        assert!(!response_content_type_is_non_html("\"\""));
    }

    fn body_safe(src: &str, leaf: &str) -> bool {
        let tree = parse(src);
        response_body_is_safe(leaf, first_call(&tree), src.as_bytes(), None)
    }

    #[test]
    fn response_body_shapes() {
        assert!(body_safe(
            "make_response(render_template('x.html', q=q))",
            "make_response"
        ));
        assert!(body_safe(
            "make_response(jsonify({'q': q}), 200)",
            "make_response"
        ));
        assert!(body_safe(
            "HttpResponse(render_to_string('x.html', {'q': q}))",
            "HttpResponse"
        ));
        assert!(body_safe(
            "HttpResponse(html.escape(q), status=200)",
            "HttpResponse"
        ));
        assert!(body_safe(
            "HttpResponse(json.dumps({'q': q}), content_type='application/json')",
            "HttpResponse"
        ));
        assert!(body_safe("HttpResponse(q, 'text/plain')", "HttpResponse"));
        // Not safe: default text/html, an explicit HTML type, a computed
        // type, a concatenation around an escape call, a plain value.
        assert!(!body_safe(
            "HttpResponse(json.dumps({'q': q}))",
            "HttpResponse"
        ));
        assert!(!body_safe(
            "HttpResponse(q, content_type='text/html')",
            "HttpResponse"
        ));
        assert!(!body_safe(
            "HttpResponse(q, content_type=ct)",
            "HttpResponse"
        ));
        assert!(!body_safe(
            "make_response('<p>' + html.escape(q) + tail)",
            "make_response"
        ));
        assert!(!body_safe("make_response(q)", "make_response"));
        assert!(!body_safe(
            "make_response(render_template_string(q))",
            "make_response"
        ));
        // Flask's `make_response` has no positional content type.
        assert!(!body_safe(
            "make_response(q, 'text/plain')",
            "make_response"
        ));
    }
}

#[cfg(test)]
mod cfg_tests {
    use crate::labels::{Cap, DataLabel};

    /// Labels of every CFG node whose callee ends in `leaf`, one entry per node.
    fn labels_of(src: &str, leaf: &str) -> Vec<Vec<DataLabel>> {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let file = crate::cfg::build_cfg(&tree, src.as_bytes(), "python", "t.py", None);
        let mut out = Vec::new();
        for body in &file.bodies {
            for idx in body.graph.node_indices() {
                let node = &body.graph[idx];
                if node
                    .call
                    .callee
                    .as_deref()
                    .is_some_and(|c| c.rsplit('.').next() == Some(leaf))
                {
                    out.push(node.taint.labels.to_vec());
                }
            }
        }
        assert!(!out.is_empty(), "no `{leaf}` node in:\n{src}");
        out
    }

    /// True when no CFG node of `src` carries a sanitizer for `cap`.  Used
    /// when the statement is not a node of its own (a raw-text call nested in
    /// it is the node's callee).
    fn no_node_sanitizes(src: &str, cap: Cap) -> bool {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let file = crate::cfg::build_cfg(&tree, src.as_bytes(), "python", "t.py", None);
        file.bodies
            .iter()
            .flat_map(|b| b.graph.node_weights())
            .all(|n| !sanitizes(&n.taint.labels, cap))
    }

    fn sanitizes(labels: &[DataLabel], cap: Cap) -> bool {
        labels
            .iter()
            .any(|l| matches!(l, DataLabel::Sanitizer(c) if c.contains(cap)))
    }

    fn all_sanitize(src: &str, leaf: &str, cap: Cap) -> bool {
        labels_of(src, leaf).iter().all(|l| sanitizes(l, cap))
    }

    fn none_sanitize(src: &str, leaf: &str, cap: Cap) -> bool {
        labels_of(src, leaf).iter().all(|l| !sanitizes(l, cap))
    }

    #[test]
    fn response_sinks_with_safe_bodies_carry_a_sanitizer() {
        for src in [
            "def f(q):\n    return make_response(render_template('x.html', q=q))\n",
            "def f(q):\n    return make_response(jsonify({'q': q}), 200)\n",
            "def f(q):\n    return HttpResponse(json.dumps({'q': q}), content_type='application/json')\n",
            "def f(q):\n    return HttpResponse(render_to_string('x.html', {'q': q}))\n",
            "def f(q):\n    return HttpResponse(q, content_type='text/plain; charset=utf-8')\n",
            "def f(q):\n    return HttpResponse(html.escape(q), status=200)\n",
        ] {
            let leaf = if src.contains("make_response") {
                "make_response"
            } else {
                "HttpResponse"
            };
            assert!(all_sanitize(src, leaf, Cap::HTML_ESCAPE), "{src}");
        }
    }

    #[test]
    fn response_sinks_with_unsafe_bodies_keep_their_sink_alone() {
        for src in [
            "def f(q):\n    return HttpResponse(json.dumps({'q': q}))\n",
            "def f(q):\n    return HttpResponse(q, content_type='text/html')\n",
            "def f(q):\n    return HttpResponse(q, content_type=ct)\n",
            "def f(q):\n    return HttpResponse('<p>' + html.escape(q) + tail)\n",
        ] {
            assert!(
                none_sanitize(src, "HttpResponse", Cap::HTML_ESCAPE),
                "{src}"
            );
        }
        for src in [
            "def f(q):\n    return make_response('<h1>' + q + '</h1>')\n",
            "def f(q):\n    return make_response(render_template_string(q))\n",
        ] {
            assert!(
                none_sanitize(src, "make_response", Cap::HTML_ESCAPE),
                "{src}"
            );
        }
    }

    #[test]
    fn yaml_load_with_safe_loader_carries_a_sanitizer() {
        for src in [
            "def f(b):\n    return yaml.load(b, Loader=yaml.SafeLoader)\n",
            "def f(b):\n    return yaml.load(b, yaml.CSafeLoader)\n",
            "from yaml import load\ndef f(b):\n    return load(b, Loader=SafeLoader)\n",
        ] {
            assert!(all_sanitize(src, "load", Cap::DESERIALIZE), "{src}");
        }
        for src in [
            "def f(b):\n    return yaml.load(b)\n",
            "def f(b):\n    return yaml.load(b, Loader=yaml.Loader)\n",
            "def f(b):\n    return yaml.load(b, Loader=yaml.FullLoader)\n",
        ] {
            assert!(none_sanitize(src, "load", Cap::DESERIALIZE), "{src}");
        }
    }

    #[test]
    fn numeric_type_coerced_request_accessor_is_neutralised() {
        for src in [
            "def f():\n    page = request.args.get('page', 1, type=int)\n    return page\n",
            "def f():\n    p = request.args.get('p', type=float)\n    return p\n",
        ] {
            assert!(all_sanitize(src, "get", Cap::all()), "{src}");
        }
        for src in [
            "def f():\n    p = request.args.get('p', type=str)\n    return p\n",
            "def f():\n    p = request.args.get('p')\n    return p\n",
            "def f():\n    p = request.args.get('p', type=parse_page)\n    return p\n",
        ] {
            assert!(none_sanitize(src, "get", Cap::all()), "{src}");
        }
    }

    #[test]
    fn from_imported_callees_carry_the_qualified_labels() {
        let src = "from subprocess import check_output\nfrom html import escape\n\
                   def f(d):\n    safe = escape(d)\n    return check_output(safe, shell=True)\n";
        assert!(
            labels_of(src, "check_output")
                .iter()
                .all(|l| l.contains(&DataLabel::Sink(Cap::SHELL_ESCAPE)))
        );
        assert!(all_sanitize(src, "escape", Cap::HTML_ESCAPE));
        // The same name without an import binding classifies as nothing.
        let unbound = "def f(d):\n    return check_output(d, shell=True)\n";
        assert!(
            labels_of(unbound, "check_output")
                .iter()
                .all(|l| !l.contains(&DataLabel::Sink(Cap::SHELL_ESCAPE)))
        );
    }

    #[test]
    fn chained_sql_execute_is_rebound_to_the_execute_call() {
        let src = "def f(conn, uid):\n    rows = conn.execute('SELECT * FROM t WHERE id = ?', (uid,)).fetchall()\n    return rows\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let file = crate::cfg::build_cfg(&tree, src.as_bytes(), "python", "t.py", None);
        let node = file.bodies[1]
            .graph
            .node_indices()
            .map(|i| &file.bodies[1].graph[i])
            .find(|n| n.call.callee.as_deref() == Some("conn.execute"))
            .expect("the sink node is named after the execute call, not the whole chain");
        assert_eq!(node.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
        assert!(node.parameterized_query);
        assert!(node.call.outer_callee.is_some());
    }

    #[test]
    fn inline_source_beside_a_keyword_argument_binds_to_its_position() {
        let src = "def f():\n    return check_output('ls ' + request.args.get('d'), shell=True)\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        let file = crate::cfg::build_cfg(&tree, src.as_bytes(), "python", "t.py", None);
        let body = &file.bodies[1];
        let has_synth_source = body.graph.node_indices().any(|i| {
            let n = &body.graph[i];
            n.taint
                .defines
                .as_deref()
                .is_some_and(|d| d.starts_with("__nyx_src_"))
                && n.taint
                    .labels
                    .iter()
                    .any(|l| matches!(l, DataLabel::Source(_)))
        });
        assert!(has_synth_source);
    }

    #[test]
    fn bound_statement_builders_carry_a_sql_sanitizer() {
        let imports = "from sqlalchemy import select, update, text\n";
        for (body, leaf) in [
            ("stmt = select(User).where(User.name == name)", "where"),
            (
                "stmt = select(User).where(User.name == name).order_by(User.id).limit(10)",
                "limit",
            ),
            (
                "stmt = select(User)\n    stmt = stmt.where(User.age > limit)",
                "where",
            ),
            (
                "stmt = select(User)\n    stmt = stmt.filter_by(name=name)",
                "filter_by",
            ),
            (
                "stmt = select(User).order_by(User.id)\n    stmt = stmt.limit(limit).offset(uid)",
                "offset",
            ),
            ("stmt = select(User).where(User.score + limit > 1)", "where"),
            (
                "stmt = update(User).where(User.id == uid).values(name=name)",
                "values",
            ),
            (
                "stmt = select(User).where(User.name.like(f'%{q}%'))",
                "where",
            ),
            (
                "stmt = select(User).where(and_(User.a == a, User.b.in_(bs)))",
                "where",
            ),
        ] {
            let src =
                format!("{imports}def f(name, limit, uid, q):\n    {body}\n    return stmt\n");
            assert!(all_sanitize(&src, leaf, Cap::SQL_QUERY), "{body}");
        }
    }

    #[test]
    fn statements_with_raw_sql_text_are_left_alone() {
        let imports = "from sqlalchemy import select, text\n";
        for body in [
            "stmt = select(User).where(text(f\"n = '{name}'\"))",
            "stmt = select(User).where(\"n = '%s'\" % name)",
            "stmt = select(User).where(\"n = 1\")",
            "stmt = select(User).order_by(text(sort))",
            "stmt = select(User).where(User.id == text(name))",
            "stmt = select(User).order_by(request.args.get('sort'))",
            // An arbitrary function may return SQL text.
            "stmt = select(User).where(build_condition(name))",
            // A variable that may hold a string is SQL text as a whole clause.
            "stmt = select(User).order_by(sort)",
            "stmt = select(User).group_by(sort)",
            "stmt = select(User).where(cond)",
            "stmt = select(User).where(cond % name)",
            "stmt = select(User).where(sort + name)",
            // Not a statement: `join` on a string, no receiver chain.
            "stmt = ', '.join(parts)",
        ] {
            let src = format!(
                "{imports}def f(name, sort, parts, cond, stmt):\n    {body}\n    return stmt\n"
            );
            assert!(no_node_sanitizes(&src, Cap::SQL_QUERY), "{body}");
        }
    }

    #[test]
    fn core_tables_are_column_sources() {
        let header = "from sqlalchemy import Table, select\nusers = Table('users', meta)\n";
        for (body, leaf) in [
            (
                "stmt = select(users).where(users.c.id == uid).order_by(users.c.name)",
                "order_by",
            ),
            (
                "stmt = select(users.c.id, users.c.name).where(users.c.id == uid)",
                "where",
            ),
            (
                "stmt = select(users).order_by(users.columns.name)",
                "order_by",
            ),
        ] {
            let src = format!("{header}def f(uid):\n    {body}\n    return stmt\n");
            assert!(!labels_of(&src, leaf).is_empty(), "{body}");
            assert!(all_sanitize(&src, leaf, Cap::SQL_QUERY), "{body}");
        }
        // A name that is a parameter, or is also bound to something else, is
        // not known to be a table.
        for (header, params) in [
            ("from sqlalchemy import Table, select\n", "uid, users"),
            (
                "from sqlalchemy import Table, select\nusers = Table('users', meta)\nusers = 'users'\n",
                "uid",
            ),
        ] {
            let src = format!(
                "{header}def f({params}):\n    stmt = select(User).order_by(users)\n    return stmt\n"
            );
            assert!(no_node_sanitizes(&src, Cap::SQL_QUERY), "{header} {params}");
        }
    }

    #[test]
    fn clause_on_a_statement_variable_needs_a_bound_history() {
        let imports = "from sqlalchemy import select, text\n";
        // The clause is only neutralised when every binding of the variable is
        // a bound statement; anything else may already hold raw SQL.
        for body in [
            // A parameter.
            "stmt = stmt.where(User.id == name)",
            // A raw splice earlier in the chain.
            "stmt = select(User).where(text(f\"n = '{name}'\"))\n    stmt = stmt.where(User.id == 1)",
            // Rebound to text.
            "stmt = select(User)\n    stmt = text(name)\n    stmt = stmt.where(User.id == 1)",
            "stmt = select(User)\n    stmt += text(name)\n    stmt = stmt.where(User.id == 1)",
            // A loop target.
            "stmt = select(User)\n    for stmt in parts:\n        stmt = stmt.where(User.id == 1)",
        ] {
            let src = format!("{imports}def f(name, parts, stmt):\n    {body}\n    return stmt\n");
            assert!(none_sanitize(&src, "where", Cap::SQL_QUERY), "{body}");
        }
    }

    #[test]
    fn statement_roots_need_a_sqlalchemy_import() {
        let src = "def f(url):\n    r = delete(url)\n    return r\n";
        assert!(none_sanitize(src, "delete", Cap::SQL_QUERY));
        let src =
            "from sqlalchemy import delete\ndef f(uid):\n    r = delete(User)\n    return r\n";
        assert!(all_sanitize(src, "delete", Cap::SQL_QUERY));
        let src = "from requests import delete\ndef f(url):\n    r = delete(url)\n    return r\n";
        assert!(none_sanitize(src, "delete", Cap::SQL_QUERY));
    }

    #[test]
    fn executing_a_bound_statement_is_neutralised_but_raw_text_is_not() {
        let imports = "from sqlalchemy import select, text\n";
        for body in [
            "return session.execute(select(User).where(User.name == name))",
            "return session.execute(select(User).where(User.name == name), {'x': 1})",
            "return session.execute(select(User).where(User.name == name).order_by(User.id))",
        ] {
            let src = format!("{imports}def f(session, name):\n    {body}\n");
            assert!(all_sanitize(&src, "execute", Cap::SQL_QUERY), "{body}");
        }
        for body in [
            "return session.execute(select(User).where(text(f\"n = '{name}'\")))",
            "return session.execute(text(f\"select 1 where n = '{name}'\"))",
            "return session.execute(f\"select 1 where n = '{name}'\")",
            "return session.execute(stmt)",
        ] {
            let src = format!("{imports}def f(session, name, stmt):\n    {body}\n");
            assert!(none_sanitize(&src, "execute", Cap::SQL_QUERY), "{body}");
        }
    }
}
