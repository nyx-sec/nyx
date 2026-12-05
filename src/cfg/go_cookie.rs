//! The input confined to the Value field of a Go Set-Cookie write.

use super::fast_kind::FastKind;
use super::go_import_binding;
use super::nested_calls::GoCookieValue;
use tree_sitter::Node;

/// Identify the input confined to the cookie value when its output is the entire
/// payload, possibly with a fixed attribute suffix. The immediately preceding
/// declaration creates the cookie, leaving no intervening mutation or escape.
pub(super) fn serialized_value(sink: Node, code: &[u8]) -> Option<GoCookieValue> {
    let (header, method) = selector_call(sink, code)?;
    if !matches!(method, "Set" | "Add") {
        return None;
    }
    let (writer, "Header") = selector_call(header, code)? else {
        return None;
    };
    let [key, payload] = two_children(sink.child_by_field_name("arguments")?)?;
    if header.child_by_field_name("arguments")?.named_child_count() != 0
        || !string_literal(key, code)?.eq_ignore_ascii_case("Set-Cookie")
        || writer.fkind() != "identifier"
    {
        return None;
    }
    let statement = sink.parent()?;
    if statement.fkind() != "expression_statement"
        || !writer_is_http_formal(statement, writer, code)
    {
        return None;
    }
    let serialized = serialized_payload(payload, code)?;
    let (cookie, "String") = selector_call(serialized, code)? else {
        return None;
    };
    if cookie.fkind() != "identifier"
        || serialized
            .child_by_field_name("arguments")?
            .named_child_count()
            != 0
    {
        return None;
    }
    let mut previous = statement.prev_named_sibling()?;
    while previous.is_extra() {
        previous = previous.prev_named_sibling()?;
    }
    if previous.fkind() != "short_var_declaration" {
        return None;
    }
    let binding = only_child(previous.child_by_field_name("left")?)?;
    if binding.fkind() != "identifier"
        || binding.utf8_text(code).ok()? != cookie.utf8_text(code).ok()?
    {
        return None;
    }
    let mut literal = only_child(previous.child_by_field_name("right")?)?;
    if literal.fkind() == "unary_expression"
        && literal.child_by_field_name("operator")?.fkind() == "&"
    {
        literal = literal.child_by_field_name("operand")?;
    }
    if literal.fkind() != "composite_literal"
        || !http_type(literal.child_by_field_name("type")?, "Cookie", code)
    {
        return None;
    }
    let body = literal.child_by_field_name("body")?;
    let mut cursor = body.walk();
    let mut named = false;
    let mut value_field = None;
    let mut fixed_metadata = true;
    for field in body.named_children(&mut cursor).filter(|n| !n.is_extra()) {
        if field.fkind() != "keyed_element" {
            return None;
        }
        let key = field.child_by_field_name("key")?.utf8_text(code).ok()?;
        let value = only_child(field.child_by_field_name("value")?)?;
        match key {
            "Value" if value_field.is_none() => value_field = Some(value),
            "Name" if !named => {
                if let Some(name) = string_literal(value, code) {
                    if name.is_empty()
                        || !name
                            .bytes()
                            .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
                    {
                        return None;
                    }
                } else {
                    fixed_metadata = false;
                }
                named = true;
            }
            "Domain" | "Path" if string_literal(value, code).is_some() => {}
            "MaxAge" if value.fkind() == "int_literal" => {}
            "HttpOnly" | "Secure" | "Partitioned"
                if matches!(value.fkind(), "true" | "false")
                    && !crate::labels::go_name_bound_locally(value, value.fkind(), code) => {}
            "Domain" | "Path" | "MaxAge" | "HttpOnly" | "Secure" | "Partitioned" | "SameSite" => {
                fixed_metadata = false;
            }
            _ => return None,
        }
    }
    let value = value_field.filter(|_| named)?;
    if fixed_metadata {
        return Some(GoCookieValue::EntirePayload);
    }
    // Metadata has independent inputs. A by-value string parameter used
    // nowhere outside this Value expression cannot flow into those fields.
    let input = if value.fkind() == "identifier" {
        value
    } else {
        let (package, "QueryEscape") = selector_call(value, code)? else {
            return None;
        };
        if package.fkind() != "identifier"
            || go_import_binding(package.utf8_text(code).ok()?)?.path != "net/url"
        {
            return None;
        }
        only_child(value.child_by_field_name("arguments")?)?
    };
    let name = input.utf8_text(code).ok()?;
    let list = statement.parent()?;
    let parameters = list.parent()?.parent()?.child_by_field_name("parameters")?;
    let mut cursor = parameters.walk();
    if input.fkind() != "identifier"
        || !parameters.named_children(&mut cursor).any(|p| {
            p.child_by_field_name("type").is_some_and(|t| {
                t.fkind() == "type_identifier" && t.utf8_text(code) == Ok("string")
            }) && p
                .children_by_field_name("name", &mut p.walk())
                .any(|n| n.utf8_text(code) == Ok(name))
        })
    {
        return None;
    }
    // Bound work per candidate. Any other read, write, alias or closure
    // capture of this parameter leaves its complete sink summary intact.
    let mut stack = vec![list];
    let mut remaining = 1024usize;
    while let Some(node) = stack.pop() {
        remaining = remaining.checked_sub(1)?;
        if node.id() != input.id()
            && node.fkind() == "identifier"
            && node.utf8_text(code) == Ok(name)
        {
            return None;
        }
        stack.extend(node.named_children(&mut node.walk()));
    }
    Some(GoCookieValue::SummaryParameter(name.into()))
}

/// Require the receiver to be a formal of the surrounding function. A nested
/// scope could shadow it with a different type that also has a Header method.
fn writer_is_http_formal(statement: Node, writer: Node, code: &[u8]) -> bool {
    let Some(list) = statement.parent().filter(|n| n.fkind() == "statement_list") else {
        return false;
    };
    let Some(block) = list.parent().filter(|n| n.fkind() == "block") else {
        return false;
    };
    let Some(function) = block.parent().filter(|n| {
        matches!(
            n.fkind(),
            "function_declaration" | "method_declaration" | "func_literal"
        )
    }) else {
        return false;
    };
    let Some(parameters) = function.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = parameters.walk();
    parameters.named_children(&mut cursor).any(|p| {
        p.child_by_field_name("type")
            .is_some_and(|t| http_type(t, "ResponseWriter", code))
            && p.children_by_field_name("name", &mut p.walk())
                .any(|n| n.utf8_text(code) == writer.utf8_text(code))
    })
}

fn http_type(ty: Node, name: &str, code: &[u8]) -> bool {
    ty.fkind() == "qualified_type"
        && ty
            .child_by_field_name("name")
            .is_some_and(|n| n.utf8_text(code) == Ok(name))
        && ty
            .child_by_field_name("package")
            .and_then(|n| n.utf8_text(code).ok())
            .and_then(go_import_binding)
            .is_some_and(|i| i.path == "net/http")
}

fn serialized_payload<'n>(expr: Node<'n>, code: &[u8]) -> Option<Node<'n>> {
    let (recv, method) = selector_call(expr, code)?;
    if method == "String" {
        return Some(expr);
    }
    if recv.fkind() != "identifier" || go_import_binding(recv.utf8_text(code).ok()?)?.path != "fmt"
    {
        return None;
    }
    let args = expr.child_by_field_name("arguments")?;
    match method {
        "Sprint" => only_child(args),
        "Sprintf" => {
            let [format, value] = two_children(args)?;
            let suffix = string_literal(format, code)?.strip_prefix("%s")?;
            (suffix.is_empty()
                || (suffix.starts_with(';')
                    && suffix
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"; =_-".contains(&b))))
            .then_some(value)
        }
        _ => None,
    }
}

fn selector_call<'n, 'c>(call: Node<'n>, code: &'c [u8]) -> Option<(Node<'n>, &'c str)> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let sel = call.child_by_field_name("function")?;
    if sel.fkind() != "selector_expression" {
        return None;
    }
    Some((
        sel.child_by_field_name("operand")?,
        sel.child_by_field_name("field")?.utf8_text(code).ok()?,
    ))
}

fn string_literal<'a>(node: Node, code: &'a [u8]) -> Option<&'a str> {
    let text = node.utf8_text(code).ok()?;
    let quote = match node.fkind() {
        "interpreted_string_literal" if !text.contains('\\') => '"',
        "raw_string_literal" => '`',
        _ => return None,
    };
    text.strip_prefix(quote)?.strip_suffix(quote)
}

fn only_child(node: Node) -> Option<Node> {
    (node.named_child_count() == 1)
        .then(|| node.named_child(0))
        .flatten()
}

fn two_children(node: Node) -> Option<[Node; 2]> {
    if node.named_child_count() != 2 {
        return None;
    }
    Some([node.named_child(0)?, node.named_child(1)?])
}
