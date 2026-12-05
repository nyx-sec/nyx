//! Literal origin prefixes tested against an immutable standard string.
use super::{helpers::node_str, rust_shell_words, rust_std_names};
use tree_sitter::Node;

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct OriginGuard {
    pub(crate) subject: String,
    pub(crate) negated: bool,
}

pub(super) fn origin_guard(ast: Node, code: &[u8]) -> Option<Box<OriginGuard>> {
    if ast.kind() != "if_expression" || !rust_std_names::match_methods_available() {
        return None;
    }
    let mut condition = ast.child_by_field_name("condition")?;
    let mut negated = false;
    for _ in 0..8 {
        match condition.kind() {
            "parenthesized_expression" => condition = condition.named_child(0)?,
            "unary_expression" if condition.child(0)?.kind() == "!" => {
                negated = !negated;
                condition = condition.named_child(0)?;
            }
            _ => break,
        }
    }
    if condition.kind() != "call_expression" {
        return None;
    }
    let method = condition.child_by_field_name("function")?;
    if method.kind() != "field_expression"
        || node_str(method.child_by_field_name("field")?, code)? != "starts_with"
    {
        return None;
    }
    let receiver = method.child_by_field_name("value")?;
    if receiver.kind() != "identifier" {
        return None;
    }
    let args = condition.child_by_field_name("arguments")?;
    let mut children = args
        .named_children(&mut args.walk())
        .filter(|v| !v.is_extra())
        .collect::<smallvec::SmallVec<[_; 2]>>();
    let prefix = rust_shell_words::literal(children.pop()?, code)?;
    if !children.is_empty() || !absolute_origin_prefix(prefix) {
        return None;
    }
    let subject = node_str(receiver, code)?;
    let declaration = rust_shell_words::immutable_local(condition, subject, code)?.parent()?;
    let ty = node_str(declaration.child_by_field_name("type")?, code)?;
    matches!(
        ty,
        "String" | "std::string::String" | "::std::string::String" | "&str"
    )
    .then(|| {
        Box::new(OriginGuard {
            subject: subject.to_owned(),
            negated,
        })
    })
}

fn absolute_origin_prefix(prefix: &str) -> bool {
    let Some(authority) = prefix
        .strip_prefix("https://")
        .or_else(|| prefix.strip_prefix("http://"))
        .and_then(|rest| rest.strip_suffix('/'))
    else {
        return false;
    };
    let host = if let Some((host, port)) = authority.rsplit_once(':') {
        if port.is_empty()
            || !port.bytes().all(|b| b.is_ascii_digit())
            || port.parse::<u16>().is_err()
        {
            return false;
        }
        host
    } else {
        authority
    };
    host.len() <= 253
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}
