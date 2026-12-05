use crate::cfg::*;

/// True when the writer argument (arg 0) of a Go `fmt.Fprint*` /
/// `io.WriteString` call is never an `http.ResponseWriter`: a stdlib stream
/// such as `os.Stderr` ([`crate::ssa::type_facts::is_go_non_response_writer`]),
/// or a formal of the enclosing function declared as a byte writer
/// (`out io.Writer`, `buf *bytes.Buffer`, `f *os.File`), passed directly or
/// by address.  Formals are read from the receiver-alias frame, so only the
/// declared type counts, never the name.
pub(in crate::cfg) fn go_writer_arg_is_non_response(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(mut writer) = args.named_children(&mut cursor).next() else {
        return false;
    };
    if writer.fkind() == "unary_expression" {
        match writer.child_by_field_name("operand") {
            Some(operand) => writer = operand,
            None => return false,
        }
    }
    let Some(writer_text) = text_of(writer, code) else {
        return false;
    };
    if crate::ssa::type_facts::is_go_non_response_writer(&writer_text) {
        return true;
    }
    let file_handle = crate::ssa::type_facts::TypeKind::FileHandle.label_prefix();
    writer.fkind() == "identifier"
        && crate::labels::receiver_alias_prefix(&writer_text) == file_handle
}

/// First concrete expression inside an `expression_list` (or the node itself
/// when it is already a single expression).  Returns `None` for
/// multi-value RHS lists (`a, b := f()`), where the binding target's type is
/// ambiguous.
pub(in crate::cfg) fn first_go_expr(n: Node) -> Option<Node> {
    if n.fkind() == "expression_list" {
        let mut cursor = n.walk();
        let exprs: Vec<Node> = n.children(&mut cursor).filter(|c| c.is_named()).collect();
        if exprs.len() == 1 {
            Some(exprs[0])
        } else {
            None
        }
    } else {
        Some(n)
    }
}

/// Read the constructed type's text from a Go constructor expression:
/// `new(T)` → `T`, `&T{}` / `T{}` (composite literals, possibly under a
/// `&` unary) → `T`.  Returns `None` for any other expression shape.
pub(in crate::cfg) fn go_constructor_type_text(expr: Node, code: &[u8]) -> Option<String> {
    match expr.fkind() {
        "call_expression" => {
            let func = expr.child_by_field_name("function")?;
            if text_of(func, code)?.trim() != "new" {
                return None;
            }
            let args = expr.child_by_field_name("arguments")?;
            let mut cursor = args.walk();
            let first = args.children(&mut cursor).find(|c| c.is_named())?;
            text_of(first, code)
        }
        // `&T{}` — the address-of a composite literal.
        "unary_expression" => {
            let operand = expr.child_by_field_name("operand")?;
            go_constructor_type_text(operand, code)
        }
        // `T{}` composite literal.
        "composite_literal" => {
            let ty = expr.child_by_field_name("type")?;
            text_of(ty, code)
        }
        _ => None,
    }
}
