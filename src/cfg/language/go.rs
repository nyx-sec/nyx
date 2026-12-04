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

/// The template inputs a Go statement hands to a template engine of
/// [`crate::labels::GO_TEMPLATE_APIS`]: the caps of the sink and the
/// identifiers of every argument that is template text or a template file,
/// at any link of any chain in the statement.  `None` when the statement
/// calls no such engine.  The package of a chain is read from the file's
/// imports, so `t := store{}; t.New("x").Parse(s)` is no template.
///
/// A chain is `pkg.New(..)`, `pkg.Must(<chain>)` or a package loader,
/// followed only by the engine's builder, text and file calls:
/// `template.Must(template.New("n").Funcs(fm).Parse(a)).Parse(b)` hands in
/// both `a` and `b`, never `fm` or the name.
#[inline(never)]
pub(in crate::cfg) fn go_template_sink_uses(stmt: Node, code: &[u8]) -> Option<(Cap, Vec<String>)> {
    let apis = crate::labels::GO_TEMPLATE_APIS;
    let stmt_text = std::str::from_utf8(code.get(stmt.start_byte()..stmt.end_byte())?).ok()?;
    if !apis
        .iter()
        .flat_map(|api| api.text.iter().chain(api.files))
        .any(|name| stmt_text.contains(name))
    {
        return None;
    }
    let mut caps = Cap::empty();
    let mut inputs: SmallVec<[Node; 4]> = SmallVec::new();
    // Explicit stack: function literals and blocks are lowered as their own
    // nodes.
    let mut stack = vec![stmt];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "func_literal" | "block" => continue,
            "call_expression" => {
                if let Some((link_caps, args)) = go_template_chain_inputs(n, code) {
                    caps |= link_caps;
                    for arg in args {
                        if !inputs.iter().any(|i| i.id() == arg.id()) {
                            inputs.push(arg);
                        }
                    }
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    // A source read written straight into an argument of the statement's
    // outer call is bound to a synthetic variable before the node; the
    // placeholder of its position resolves to that variable.
    let outer_args =
        find_call_node(stmt, "go").map(|c| go_call_args(c.child_by_field_name("arguments")));
    for arg in inputs {
        let before = idents.len() + paths.len();
        collect_idents_with_paths(arg, code, &mut idents, &mut paths);
        // A literal names nothing, so no source read sits in it.
        if idents.len() + paths.len() == before {
            continue;
        }
        if let Some(pos) = outer_args
            .as_ref()
            .and_then(|args| args.iter().position(|a| a.id() == arg.id()))
        {
            paths.push(crate::cfg::lower::calls::arg_source_placeholder(pos));
        }
    }
    paths.extend(idents);
    // Only constant template text and paths: nothing an attacker can reach.
    (!caps.is_empty() && !paths.is_empty()).then_some((caps, paths))
}

/// Calls one template chain may pass through.  Real chains are a few calls;
/// the bound keeps a statement of deeply nested chains linear.
const GO_TEMPLATE_CHAIN_LIMIT: usize = 32;

/// One call of a template chain above its root.
enum GoTemplateLink<'a> {
    /// A method on the template the chain built so far: name and arguments.
    Method(&'a str, Option<Node<'a>>),
    /// A package wrapper such as `template.Must(<chain>)`.
    Wrapper(&'static crate::labels::GoTemplateApi),
}

/// The sink caps and template input arguments of the chain whose last call
/// is `call`, when it is a chain of one template engine.
fn go_template_chain_inputs<'a>(
    call: Node<'a>,
    code: &'a [u8],
) -> Option<(Cap, SmallVec<[Node<'a>; 2]>)> {
    let text_caps = Cap::SSTI;
    let file_caps = Cap::SSTI | Cap::FILE_IO;
    let mut links: SmallVec<[GoTemplateLink<'a>; 4]> = SmallVec::new();
    let mut cur = call;
    for _ in 0..GO_TEMPLATE_CHAIN_LIMIT {
        let c = unwrap_parens(cur);
        if c.fkind() != "call_expression" {
            return None;
        }
        let func = c.child_by_field_name("function")?;
        if func.fkind() != "selector_expression" {
            return None;
        }
        let operand = func.child_by_field_name("operand")?;
        let field = func.child_by_field_name("field")?.utf8_text(code).ok()?;
        let args = c.child_by_field_name("arguments");
        let Some(api) = go_template_package(operand, code) else {
            // A method on the template that `operand` builds.
            links.push(GoTemplateLink::Method(field, args));
            cur = operand;
            continue;
        };
        if api.wrappers.contains(&field) {
            links.push(GoTemplateLink::Wrapper(api));
            cur = go_call_args(args).into_iter().next()?;
            continue;
        }
        // The root: a package function that starts a template.
        let mut caps = Cap::empty();
        let mut inputs: SmallVec<[Node<'a>; 2]> = SmallVec::new();
        if api.text.contains(&field) {
            caps |= text_caps;
            inputs.extend(go_call_args(args).into_iter().take(1));
        } else if api.files.contains(&field) {
            caps |= file_caps;
            inputs.extend(go_call_args(args));
        } else if !api.constructors.contains(&field) {
            return None;
        }
        for link in &links {
            match *link {
                GoTemplateLink::Wrapper(w) if std::ptr::eq(w, api) => {}
                GoTemplateLink::Wrapper(_) => return None,
                GoTemplateLink::Method(name, _) if api.builders.contains(&name) => {}
                GoTemplateLink::Method(name, margs) if api.text.contains(&name) => {
                    caps |= text_caps;
                    inputs.extend(go_call_args(margs).into_iter().take(1));
                }
                GoTemplateLink::Method(name, margs) if api.files.contains(&name) => {
                    caps |= file_caps;
                    inputs.extend(go_call_args(margs));
                }
                GoTemplateLink::Method(..) => return None,
            }
        }
        return (!caps.is_empty()).then_some((caps, inputs));
    }
    None
}

/// The engine `operand` names when it is a package identifier the file
/// imports from one of the engines' import paths and no local rebinds.
fn go_template_package(
    operand: Node,
    code: &[u8],
) -> Option<&'static crate::labels::GoTemplateApi> {
    if operand.fkind() != "identifier" {
        return None;
    }
    let import = go_import_binding(operand.utf8_text(code).ok()?)?;
    crate::labels::GO_TEMPLATE_APIS.iter().find(|api| {
        api.import_paths.iter().any(|p| {
            import.path == *p
                || import
                    .path
                    .strip_prefix(p)
                    .and_then(|rest| rest.strip_prefix("/v"))
                    .is_some_and(|v| !v.is_empty() && v.bytes().all(|b| b.is_ascii_digit()))
        })
    })
}

/// The positional arguments of a Go argument list, comments left out.
fn go_call_args(args: Option<Node>) -> SmallVec<[Node; 2]> {
    let mut out = SmallVec::new();
    if let Some(args) = args {
        let mut cursor = args.walk();
        out.extend(
            args.named_children(&mut cursor)
                .filter(|a| a.fkind() != "comment"),
        );
    }
    out
}
