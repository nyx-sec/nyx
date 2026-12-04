//! Rust local maps and vectors: the call shapes the points-to pass reads to
//! prove that a collection is only touched through calls it models (see
//! `ssa::rust_collections`), and the element read `let x = &v[k];`, lowered
//! as a synthetic `__index_get__` call so the read names the element it takes.

use super::{
    AstMeta, CallMeta, Cfg, EdgeKind, NodeIndex, NodeInfo, RustCollectionCall, StmtKind, TaintMeta,
    connect_all, text_of,
};
use crate::cfg::fast_kind::FastKind;
use tree_sitter::Node;

/// What the call `call` does to a Rust collection: a method called directly
/// on a plain identifier, or a `vec![..]` literal of known length.
///
/// `call` must be the call whose arguments the node records.  A string
/// argument with an escape is recorded without its escapes, so two spellings
/// of one key could read as different keys; such calls get no shape and the
/// collection keeps the coarse model.
pub(in crate::cfg) fn rust_collection_call(call: Node, code: &[u8]) -> Option<RustCollectionCall> {
    match call.fkind() {
        "macro_invocation" => vec_literal_len(call, code).map(RustCollectionCall::VecLiteral),
        "call_expression" => {
            let function = call.child_by_field_name("function")?;
            if function.fkind() != "field_expression"
                || function.child_by_field_name("value")?.fkind() != "identifier"
            {
                return None;
            }
            let args = call.child_by_field_name("arguments")?;
            let mut cursor = args.walk();
            if args
                .named_children(&mut cursor)
                .any(|a| a.fkind() == "string_literal" && has_escape(a))
            {
                return None;
            }
            let method = text_of(function.child_by_field_name("field")?, code)?;
            Some(RustCollectionCall::Method(method.into_boxed_str()))
        }
        _ => None,
    }
}

fn has_escape(lit: Node) -> bool {
    let mut cursor = lit.walk();
    lit.named_children(&mut cursor)
        .any(|c| c.fkind() == "escape_sequence")
}

/// Element count of `vec![a, b, ..]`.  `None` for `vec![x; n]` and for any
/// other macro.
fn vec_literal_len(mac: Node, code: &[u8]) -> Option<u32> {
    let name = text_of(mac.child_by_field_name("macro")?, code)?;
    if !matches!(name.as_str(), "vec" | "std::vec" | "alloc::vec") {
        return None;
    }
    let mut cursor = mac.walk();
    let tt = mac
        .children(&mut cursor)
        .find(|c| c.fkind() == "token_tree")?;
    let mut count = 0u32;
    let mut in_element = false;
    let mut cursor = tt.walk();
    let children: Vec<Node> = tt.children(&mut cursor).collect();
    // The first and last children are the delimiters.
    for child in children
        .iter()
        .skip(1)
        .take(children.len().saturating_sub(2))
    {
        match child.fkind() {
            // `;` is the `vec![x; n]` form; `<` and `|` start generic
            // arguments and closures, whose commas do not separate elements.
            ";" | "<" | "|" => return None,
            "," => in_element = false,
            _ => {
                if !in_element {
                    count += 1;
                    in_element = true;
                }
            }
        }
    }
    Some(count)
}

/// Literal index or key of `v[k]`: decimal digits or an escape-free string.
fn literal_index(idx: Node, code: &[u8]) -> Option<String> {
    match idx.fkind() {
        "integer_literal" => {
            let text = text_of(idx, code)?;
            text.bytes().all(|b| b.is_ascii_digit()).then_some(text)
        }
        "string_literal" if !has_escape(idx) => {
            let mut cursor = idx.walk();
            let content = idx
                .named_children(&mut cursor)
                .find(|c| c.fkind() == "string_content");
            match content {
                Some(c) => text_of(c, code),
                None => Some(String::new()),
            }
        }
        _ => None,
    }
}

/// Lower `let x = &v[k];` (also `&mut v[k]` and `v[k]`) with a literal `k`
/// and plain identifiers `x` and `v` as a synthetic `__index_get__` call that
/// defines `x`.  As a plain copy of `v` the read would carry the whole
/// collection, and copy propagation would put `v` itself at every later use
/// of `x`.  Returns `None` for any other statement.
pub(in crate::cfg) fn try_lower_rust_index_read(
    ast: Node,
    preds: &[NodeIndex],
    g: &mut Cfg,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
) -> Option<NodeIndex> {
    if ast.fkind() != "let_declaration" {
        return None;
    }
    let pattern = ast.child_by_field_name("pattern")?;
    if pattern.fkind() != "identifier" {
        return None;
    }
    let mut value = ast.child_by_field_name("value")?;
    while matches!(
        value.fkind(),
        "reference_expression" | "parenthesized_expression"
    ) {
        value = value
            .child_by_field_name("value")
            .or_else(|| value.named_child(0))?;
    }
    if value.fkind() != "index_expression" {
        return None;
    }
    let base = value.named_child(0)?;
    let idx = value.named_child(1)?;
    if base.fkind() != "identifier" {
        return None;
    }
    let key = literal_index(idx, code)?;
    let base = text_of(base, code)?;
    let name = text_of(pattern, code)?;
    if name == base {
        return None;
    }
    let ord = *call_ordinal;
    *call_ordinal += 1;
    let n = g.add_node(NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("__index_get__".to_string()),
            receiver: Some(base.clone()),
            arg_uses: vec![Vec::new()],
            arg_string_literals: vec![Some(key)],
            call_ordinal: ord,
            rust_collection: Some(RustCollectionCall::Method("__index_get__".into())),
            ..Default::default()
        },
        taint: TaintMeta {
            defines: Some(name),
            uses: vec![base],
            ..Default::default()
        },
        ast: AstMeta {
            span: (ast.start_byte(), ast.end_byte()),
            enclosing_func: enclosing_func.map(|s| s.to_string()),
        },
        ..Default::default()
    });
    connect_all(g, preds, n, EdgeKind::Seq);
    Some(n)
}
