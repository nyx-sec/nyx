//! Write back the new value of a local owned String after a mutating method.
use super::fast_kind::FastKind;
use super::helpers::node_str;
use super::language::rust_returns::standard_string_type;
use super::{BinOp, NodeInfo, StmtKind, TaintMeta, rust_std_names};
use tree_sitter::Node;

pub(super) fn writeback(stmt: Node, code: &[u8]) -> Option<NodeInfo> {
    if stmt.fkind() != "expression_statement" {
        return None;
    }
    let call = stmt
        .named_child(0)
        .filter(|n| n.fkind() == "call_expression")?;
    let selector = call
        .child_by_field_name("function")
        .filter(|n| n.fkind() == "field_expression")?;
    let method = node_str(selector.child_by_field_name("field")?, code)?;
    if !matches!(method, "push_str" | "push" | "clear") {
        return None;
    }
    let receiver = selector
        .child_by_field_name("value")
        .filter(|n| n.fkind() == "identifier")?;
    let name = node_str(receiver, code)?;
    if !rust_std_names::redirect_methods_available() || !local_string(stmt, name, code) {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let append = method != "clear";
    let mut uses = Vec::new();
    if append {
        if args.named_child_count() != 1 {
            return None;
        }
        uses.push(name.to_owned());
        let mut arg = args.named_child(0)?;
        if arg.fkind() == "reference_expression" {
            arg = arg.child_by_field_name("value")?;
        }
        match arg.fkind() {
            "identifier" => uses.push(node_str(arg, code)?.to_owned()),
            "string_literal" | "raw_string_literal" | "char_literal" => {}
            _ => return None,
        }
    } else if args.named_child_count() != 0 {
        return None;
    }
    Some(NodeInfo {
        kind: StmtKind::Seq,
        taint: TaintMeta {
            defines: Some(name.to_owned()),
            uses,
            const_text: (!append).then(|| "\"\"".to_owned()),
            ..Default::default()
        },
        bin_op: append.then_some(BinOp::Add),
        rmw_assign: append,
        ..Default::default()
    })
}

/// Resolve a directly preceding declaration in the same lexical block.
/// A destructuring declaration may shadow the receiver.
fn local_string(stmt: Node, name: &str, code: &[u8]) -> bool {
    for prev in
        std::iter::successors(stmt.prev_named_sibling(), |n| n.prev_named_sibling()).take(48)
    {
        if prev.fkind() != "let_declaration" {
            continue;
        }
        let Some(pattern) = prev.child_by_field_name("pattern") else {
            return false;
        };
        if pattern.fkind() != "identifier" {
            return false;
        }
        let Some(local) = node_str(pattern, code) else {
            return false;
        };
        if local.trim_start_matches("r#") != name.trim_start_matches("r#") {
            continue;
        }
        if let Some(ty) = prev.child_by_field_name("type") {
            return node_str(ty, code).is_some_and(standard_string_type);
        }
        return prev
            .child_by_field_name("value")
            .is_some_and(|v| string_initializer(v, code));
    }
    false
}

fn string_initializer(value: Node, code: &[u8]) -> bool {
    if value.fkind() == "macro_invocation" {
        return value
            .child_by_field_name("macro")
            .and_then(|n| node_str(n, code))
            .is_some_and(rust_std_names::format_macro);
    }
    if value.fkind() != "call_expression" {
        return false;
    }
    let Some(f) = value
        .child_by_field_name("function")
        .filter(|n| n.fkind() == "scoped_identifier")
    else {
        return false;
    };
    let ty = f
        .child_by_field_name("path")
        .and_then(|n| node_str(n, code));
    let method = f
        .child_by_field_name("name")
        .and_then(|n| node_str(n, code));
    ty.is_some_and(standard_string_type) && matches!(method, Some("new" | "from" | "with_capacity"))
}
