//! A direct request getter in the one Display slot of a format string.
use super::helpers::node_str;
use super::rust_format_dirs::{StringAccessor, formal_accessor};
use super::rust_shell_words::literal;
use tree_sitter::Node;

#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct FormatInput {
    pub(crate) accessor: StringAccessor,
    pub(crate) callee: String,
    pub(crate) span: (usize, usize),
}

pub(super) fn candidate(decl: Node, code: &[u8]) -> Option<Box<FormatInput>> {
    if decl.kind() != "let_declaration"
        || decl.child_by_field_name("pattern")?.kind() != "identifier"
    {
        return None;
    }
    let mac = decl.child_by_field_name("value")?;
    if !super::rust_request::unshadowed_format(mac, code)
        || super::rust_std_names::map_block_macros()
        || super::rust_std_names::collection_method_ambiguous()
    {
        return None;
    }
    let tokens = mac.named_child(1)?;
    let parts: Vec<_> = tokens
        .children(&mut tokens.walk())
        .filter(|n| !n.is_extra())
        .collect();
    let [
        open,
        template,
        comma,
        receiver,
        dot,
        member,
        args,
        rest @ ..,
    ] = parts.as_slice()
    else {
        return None;
    };
    if open.kind() != "("
        || comma.kind() != ","
        || receiver.kind() != "identifier"
        || dot.kind() != "."
        || member.kind() != "identifier"
        || args.kind() != "token_tree"
        || !(matches!(rest, [close] if close.kind() == ")")
            || matches!(rest, [comma, close] if comma.kind() == "," && close.kind() == ")"))
    {
        return None;
    }
    let (head, tail) = literal(*template, code)?.split_once("{}")?;
    let args: Vec<_> = args
        .children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .collect();
    if head.contains(['{', '}'])
        || tail.contains(['{', '}'])
        || !matches!(args.as_slice(), [left, arg, right] if left.kind() == "(" && literal(*arg, code).is_some() && right.kind() == ")")
    {
        return None;
    }
    let name = node_str(*receiver, code)?;
    let method = node_str(*member, code)?;
    if crate::labels::receiver_alias_prefix(name) != Some("Request")
        || !crate::labels::rust_request_text_source(method)
        || std::iter::successors(decl.prev_named_sibling(), |n| n.prev_named_sibling())
            .any(|n| !n.is_extra())
        || !super::rust_request::has_handler_shape(decl.parent()?.parent()?, code)
    {
        return None;
    }
    let accessor = formal_accessor(decl, *receiver, method, code)?;
    Some(Box::new(FormatInput {
        accessor,
        callee: format!("{name}.{method}"),
        span: (receiver.start_byte(), args.last()?.end_byte()),
    }))
}
