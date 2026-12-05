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

/// Gorilla `sessions.Session.Values[key] = value`: appends a synthetic
/// `__go_session_store__` sink after the assignment node `n`.  The store
/// stays an ordinary map write; the sink reads the key identifiers and the
/// map path the assignment just defined, so it sees exactly the stored
/// value and the key, never the session itself as an operand.
///
/// The receiver must be bound to the `GorillaSession` prefix by the Go
/// receiver-alias frame ([`crate::cfg::go_peer_values`]), which only binds
/// values proven to be a session by a declared type or a session-store
/// call, so a `Values` field on any other type never matches.
#[inline(never)]
pub(in crate::cfg) fn append_go_session_store_sink(
    g: &mut Cfg,
    n: NodeIndex,
    ast: Node,
    lang: &str,
    code: &[u8],
    enclosing_func: Option<&str>,
    call_ordinal: &mut u32,
) -> NodeIndex {
    if lang != "go" || ast.fkind() != "assignment_statement" {
        return n;
    }
    let is_plain_assign = ast
        .child_by_field_name("operator")
        .and_then(|op| text_of(op, code))
        .is_some_and(|op| op == "=");
    if !is_plain_assign {
        return n;
    }
    let Some(index_expr) = ast
        .child_by_field_name("left")
        .and_then(|lhs| subscript_lhs_node(lhs, lang))
    else {
        return n;
    };
    let Some(map) = index_expr.child_by_field_name("operand") else {
        return n;
    };
    if map.fkind() != "selector_expression" {
        return n;
    }
    let (Some(receiver), Some(field)) = (
        map.child_by_field_name("operand"),
        map.child_by_field_name("field"),
    ) else {
        return n;
    };
    if receiver.fkind() != "identifier" || text_of(field, code).as_deref() != Some("Values") {
        return n;
    }
    let Some(receiver_text) = text_of(receiver, code) else {
        return n;
    };
    if crate::labels::receiver_alias_prefix(&receiver_text) != Some("GorillaSession") {
        return n;
    }
    let Some(map_text) = text_of(map, code) else {
        return n;
    };
    if g[n].taint.defines.as_deref() != Some(map_text.as_str()) {
        return n;
    }

    let mut key_uses: Vec<String> = Vec::new();
    if let Some(index) = index_expr.child_by_field_name("index") {
        collect_idents(index, code, &mut key_uses);
    }
    let mut uses = key_uses.clone();
    uses.push(map_text.clone());

    let ord = *call_ordinal;
    *call_ordinal += 1;
    let mut labels: smallvec::SmallVec<[DataLabel; 2]> = smallvec::SmallVec::new();
    labels.push(DataLabel::Sink(Cap::TRUST_BOUNDARY));

    let sink = g.add_node(NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("__go_session_store__".to_string()),
            arg_uses: vec![key_uses, vec![map_text]],
            call_ordinal: ord,
            sink_payload_args: Some(vec![0, 1]),
            ..Default::default()
        },
        taint: TaintMeta {
            labels,
            uses,
            ..Default::default()
        },
        ast: AstMeta {
            span: (ast.start_byte(), ast.end_byte()),
            enclosing_func: enclosing_func.map(|s| s.to_string()),
        },
        ..Default::default()
    });
    connect_all(g, &[n], sink, EdgeKind::Seq);
    sink
}
