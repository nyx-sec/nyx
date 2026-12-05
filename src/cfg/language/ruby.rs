use crate::cfg::*;

#[cfg(not(feature = "dynamic"))]
/// Caps a Ruby sanitizer call strips from every request source inside `n`
/// (`File.basename(params[:p])` strips `FILE_IO`, `params[:id].to_i` strips
/// all).  Sibling sources combine by intersection, so a source outside the
/// sanitizer (`File.join(params[:d], File.basename(params[:f]))`) keeps its
/// caps.  `None` when `n` holds no source.
pub(in crate::cfg) fn ruby_sanitized_source_caps(
    n: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<Cap> {
    match n.fkind() {
        "identifier" | "constant" | "element_reference" => {
            if let Some(DataLabel::Source(_)) = first_member_label(n, "ruby", code, extra) {
                return Some(Cap::empty());
            }
        }
        // A block passed to the call is a body of its own.
        "block" | "do_block" => return None,
        _ => {}
    }
    let mut cursor = n.walk();
    let inner = n
        .named_children(&mut cursor)
        .filter_map(|c| ruby_sanitized_source_caps(c, code, extra))
        .reduce(|a, b| a & b)?;
    if n.fkind() != "call" {
        return Some(inner);
    }
    let Some(method) = n
        .child_by_field_name("method")
        .and_then(|m| text_of(m, code))
    else {
        return Some(inner);
    };
    let callee = match n
        .child_by_field_name("receiver")
        .and_then(|r| text_of(r, code))
    {
        Some(r) => format!("{r}.{method}"),
        None => method,
    };
    let stripped =
        classify_all("ruby", &callee, extra)
            .iter()
            .fold(Cap::empty(), |acc, l| match l {
                DataLabel::Sanitizer(c) => acc | *c,
                _ => acc,
            });
    Some(inner | stripped)
}

/// Mark the CFG node built from the tail statement of a Ruby method body, or
/// from the expression body of an arrow function / lambda / closure, as the
/// function's implicit return value.  Only a plain value expression
/// qualifies (a variable, a call, a literal container); control flow
/// (`if` / `case` / `begin`), assignments and explicit `return` keep their
/// own semantics.  The node is matched by span so only the node that
/// evaluates the whole statement is marked.
pub(in crate::cfg) fn mark_implicit_return(
    g: &mut Cfg,
    stmt: Node,
    exits: &[NodeIndex],
    lang: &str,
    code: &[u8],
) {
    if !matches!(
        lookup_node(lang, stmt),
        Kind::CallFn | Kind::CallMethod | Kind::CallWrapper | Kind::Other
    ) || matches!(
        stmt.fkind(),
        "assignment" | "operator_assignment" | "return" | "comment"
    ) {
        return;
    }
    let span = (stmt.start_byte(), stmt.end_byte());
    let escapes = helpers::collect_value_escapes(stmt, lang, code);
    if escapes.idents.is_empty() && escapes.call_callees.is_empty() {
        return;
    }
    for &idx in exits {
        let info = &mut g[idx];
        if info.ast.span == span && matches!(info.kind, StmtKind::Seq | StmtKind::Call) {
            info.implicit_return = true;
            info.returned_idents = escapes.idents.clone();
            info.returned_call_callees = escapes.call_callees.clone();
        }
    }
}
