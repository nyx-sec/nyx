//! Rust local maps and vectors: the call shapes the points-to pass reads to
//! prove that a collection is only touched through calls it models (see
//! `ssa::rust_collections`), and the element read `let x = &v[k];`, lowered
//! as a synthetic `__index_get__` call so the read names the element it takes.

use super::{
    AstMeta, CallMeta, Cfg, EdgeKind, NodeIndex, NodeInfo, RustCollectionCall, StmtKind, TaintMeta,
    collect_idents, connect_all, text_of,
};
use crate::cfg::fast_kind::FastKind;
use crate::cfg::lower::calls::peel_rust_result_unwrap;
use tree_sitter::Node;

/// Methods that read a map or vector without changing it.
const READ_ONLY_METHODS: &[&str] = &[
    "len",
    "is_empty",
    "contains",
    "contains_key",
    "get",
    "first",
    "last",
    "iter",
    "keys",
    "values",
];

/// Shape of `call` for the statement `ast` when the call is the statement's
/// whole value: `m.insert(k, v);`, `let x = m.get(k).unwrap();`,
/// `let n = *v.first()?;`.  A call that is only part of the value
/// (`v.len() + v.remove(0).len()`) gets none: the other calls of the
/// statement would not be seen.
pub(in crate::cfg) fn statement_collection_call(
    ast: Node,
    call: Node,
    code: &[u8],
) -> Option<RustCollectionCall> {
    if statement_value(ast, code)? != call {
        return None;
    }
    rust_collection_call(call, code)
}

pub(in crate::cfg) fn statement_value<'t>(ast: Node<'t>, code: &[u8]) -> Option<Node<'t>> {
    let mut value = match ast.fkind() {
        "let_declaration" => ast.child_by_field_name("value")?,
        "expression_statement" | "return_expression" => ast.named_child(0)?,
        _ => ast,
    };
    loop {
        value = match value.fkind() {
            "assignment_expression" => value.child_by_field_name("right")?,
            "reference_expression" | "type_cast_expression" => {
                value.child_by_field_name("value")?
            }
            "parenthesized_expression"
            | "try_expression"
            | "unary_expression"
            | "await_expression" => value.named_child(0)?,
            _ => break,
        };
    }
    Some(peel_rust_result_unwrap(value, code).unwrap_or(value))
}

/// Locals that the condition or iterable `expr` of a branch or loop header
/// (also a condition operand or a match guard) may change.  Such a header
/// lowers to no SSA instruction of its own, so `ssa::rust_collections`
/// would not see a call in it.  Listed are the receivers of methods outside
/// [`READ_ONLY_METHODS`], the operands of `&mut`, and every identifier
/// inside a macro, closure, block or assignment.  An empty list still marks
/// the header as examined.
pub(in crate::cfg) fn header_writes(expr: Node, code: &[u8]) -> RustCollectionCall {
    let mut names: Vec<String> = Vec::new();
    let mut stack = vec![expr];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "macro_invocation"
            | "closure_expression"
            | "block"
            | "unsafe_block"
            | "async_block"
            | "assignment_expression"
            | "compound_assignment_expr" => {
                collect_idents(n, code, &mut names);
                continue;
            }
            "reference_expression" => {
                let mut cursor = n.walk();
                if n.children(&mut cursor)
                    .any(|c| c.fkind() == "mutable_specifier")
                {
                    collect_idents(n, code, &mut names);
                    continue;
                }
            }
            "call_expression" => {
                if let Some(function) = n.child_by_field_name("function")
                    && function.fkind() == "field_expression"
                    && let Some(method) = function.child_by_field_name("field")
                    && let Some(method) = text_of(method, code)
                    && !READ_ONLY_METHODS.contains(&method.as_str())
                    && let Some(root) = function
                        .child_by_field_name("value")
                        .and_then(|recv| receiver_root(recv, code))
                {
                    names.push(root);
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    names.sort_unstable();
    names.dedup();
    RustCollectionCall::HeaderWrites(names.into_iter().map(String::into_boxed_str).collect())
}

/// The local a method receiver such as `v`, `v[0]`, `(*v).items` belongs
/// to.  `None` for a call result, whose own call is examined on its own.
fn receiver_root(mut recv: Node, code: &[u8]) -> Option<String> {
    loop {
        recv = match recv.fkind() {
            "identifier" => return text_of(recv, code),
            "field_expression" => recv.child_by_field_name("value")?,
            "reference_expression" => recv.child_by_field_name("value")?,
            "index_expression"
            | "parenthesized_expression"
            | "unary_expression"
            | "try_expression" => recv.named_child(0)?,
            _ => return None,
        };
    }
}

/// What the call `call` does to a Rust collection: a method called directly
/// on a plain identifier, or a `vec![..]` literal of known length.
///
/// `call` must be the call whose arguments the node records.  A string
/// argument with an escape is recorded without its escapes, so two spellings
/// of one key could read as different keys; such calls get no shape and the
/// collection keeps the coarse model.
fn rust_collection_call(call: Node, code: &[u8]) -> Option<RustCollectionCall> {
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

/// Lower `let x = &v[k];` (also `v[k]`) with a literal `k` and plain
/// identifiers `x` and `v` as a synthetic `__index_get__` call that defines
/// `x`.  As a plain copy of `v` the read would carry the whole collection,
/// and copy propagation would put `v` itself at every later use of `x`.
/// `&mut v[k]` keeps the copy: writes through `x` change `v`.  Returns
/// `None` for any other statement.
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
        let mut cursor = value.walk();
        if value
            .children(&mut cursor)
            .any(|c| c.fkind() == "mutable_specifier")
        {
            return None;
        }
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
