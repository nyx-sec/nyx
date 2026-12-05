use crate::cfg::*;

#[path = "go_tuple_slots.rs"]
pub(in crate::cfg) mod tuple_slots;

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

/// A standalone write into a fresh standard digest consumes bytes in memory.
/// Keep the statement's labels when another argument evaluates a call: that
/// call may write to the response in its own right.
pub(in crate::cfg) fn go_writes_to_fresh_digest(call: Node, code: &[u8]) -> bool {
    use crate::cfg::go_http::{only_child, selector_call};
    use crate::patterns::go_jwt::{descendants, unparen};
    let Some((package, method)) = selector_call(call, code) else {
        return false;
    };
    if !matches!(method, "WriteString" | "Fprint" | "Fprintf" | "Fprintln") {
        return false;
    }
    let Some(statement) = call
        .parent()
        .filter(|n| n.kind() == "expression_statement" && only_child(*n) == Some(call))
    else {
        return false;
    };
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let mut args = args.named_children(&mut cursor).filter(|n| !n.is_extra());
    let Some(writer) = args.next().map(unparen) else {
        return false;
    };
    let ctor = if writer.kind() == "identifier" {
        // The declaration and use are adjacent in the same statement list:
        // no alternative assignment or escaping pointer can change the writer.
        let Some(previous) =
            std::iter::successors(statement.prev_named_sibling(), |n| n.prev_named_sibling())
                .find(|n| !n.is_extra())
        else {
            return false;
        };
        if previous.kind() != "short_var_declaration" {
            return false;
        }
        let Some(left) = previous.child_by_field_name("left").and_then(only_child) else {
            return false;
        };
        if left.kind() != "identifier" || left.utf8_text(code).ok() != writer.utf8_text(code).ok() {
            return false;
        }
        let Some(right) = previous.child_by_field_name("right").and_then(only_child) else {
            return false;
        };
        unparen(right)
    } else {
        writer
    };
    let Some((digest_package, constructor)) = selector_call(ctor, code) else {
        return false;
    };
    if !ctor
        .child_by_field_name("arguments")
        .is_some_and(|args| args.named_children(&mut args.walk()).all(|n| n.is_extra()))
    {
        return false;
    }
    let Some(digest) = go_import_at(digest_package, code) else {
        return false;
    };
    if !matches!(
        (digest.path.as_str(), constructor),
        ("crypto/md5" | "crypto/sha1", "New")
            | ("crypto/sha256", "New" | "New224")
            | (
                "crypto/sha512",
                "New" | "New384" | "New512_224" | "New512_256"
            )
            | (
                "crypto/sha3",
                "New224" | "New256" | "New384" | "New512" | "NewSHAKE128" | "NewSHAKE256"
            )
    ) {
        return false;
    }
    go_import_at(package, code).is_some_and(|p| {
        matches!(
            (p.path.as_str(), method),
            ("io", "WriteString") | ("fmt", "Fprint" | "Fprintf" | "Fprintln")
        )
    }) && args.all(|arg| !descendants(arg).any(|n| n.kind() == "call_expression"))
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

/// The template sink of a Go statement (see [`go_template_sink_uses`]).
pub(in crate::cfg) struct GoTemplateSink {
    /// Multiple parser calls are emitted independently to preserve each source.
    pub(in crate::cfg) separate_calls: bool,
    /// `SSTI`, with `FILE_IO` when a link loads template files.
    pub(in crate::cfg) caps: Cap,
    /// The names in the template inputs, and the source placeholder of each
    /// input that is an argument of the statement's outer call.
    pub(in crate::cfg) uses: Vec<String>,
    /// Byte spans of the inputs that are not literals.  A source call
    /// nested in the statement reaches the sink only from inside one.
    pub(in crate::cfg) input_spans: Vec<(usize, usize)>,
}

/// The template inputs a Go statement hands to a template engine of
/// [`crate::labels::GO_TEMPLATE_APIS`]: the caps of the sink and the
/// identifiers of every argument that is template text or a template file,
/// at any link of any chain in the statement.  `None` when the statement
/// calls no such engine, when every input is a literal, and when another
/// call of the statement is a sink of its own (`http.Post(u, ct,
/// strings.NewReader(raymond.MustRender(t, nil)))`): the node has one set of
/// sink operands, which then stays that call's.  The package of a chain is
/// read from the file's imports, so `t := store{}; t.New("x").Parse(s)` is
/// no template.
///
/// A chain is `pkg.New(..)`, `pkg.Must(<chain>)` or a package loader,
/// followed only by the engine's builder, text and file calls:
/// `template.Must(template.New("n").Funcs(fm).Parse(a)).Parse(b)` hands in
/// both `a` and `b`, never `fm` or the name.
#[inline(never)]
pub(in crate::cfg) fn go_template_sink_uses(
    stmt: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<GoTemplateSink> {
    let calls = go_template_calls(stmt, code, extra)?;
    if !calls.competitors.is_empty() {
        return None;
    }
    let caps = calls.caps;
    let inputs = calls.inputs;
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    let mut input_spans = Vec::new();
    // A source read written straight into an argument of the statement's
    // outer call is bound to a synthetic variable before the node; the
    // placeholder of its position resolves to that variable.
    let outer_positions: HashMap<_, _> = find_call_node(stmt, "go")
        .into_iter()
        .flat_map(|call| go_call_args(call.child_by_field_name("arguments")))
        .enumerate()
        .map(|(pos, arg)| (arg.id(), pos))
        .collect();
    for arg in inputs {
        let before = idents.len() + paths.len();
        collect_idents_with_paths(arg, code, &mut idents, &mut paths);
        // A literal names nothing, so no source read sits in it.
        if idents.len() + paths.len() == before {
            continue;
        }
        input_spans.push((arg.start_byte(), arg.end_byte()));
        if let Some(&pos) = outer_positions.get(&arg.id()) {
            paths.push(crate::cfg::lower::calls::arg_source_placeholder(pos));
        }
    }
    paths.extend(idents);
    // Only constant template text and paths: nothing an attacker can reach.
    if paths.is_empty() {
        return None;
    }
    Some(GoTemplateSink {
        separate_calls: calls.parsers.len() > 1,
        caps,
        uses: paths,
        input_spans,
    })
}

struct GoTemplateCalls<'a> {
    caps: Cap,
    inputs: SmallVec<[Node<'a>; 4]>,
    parsers: Vec<Node<'a>>,
    competitors: Vec<Node<'a>>,
}

fn go_template_calls<'a>(
    stmt: Node<'a>,
    code: &'a [u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Option<GoTemplateCalls<'a>> {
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
    let mut chain_calls = HashSet::new();
    let mut input_ids = HashSet::new();
    let mut parsers = Vec::new();
    let mut other_calls: SmallVec<[Node; 4]> = SmallVec::new();
    // Explicit stack: function literals and blocks are lowered as their own
    // nodes.
    let mut stack = vec![stmt];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "func_literal" | "block" => continue,
            "call_expression" => match go_template_chain_inputs(n, code) {
                Some(chain) => {
                    caps |= chain.caps;
                    chain_calls.extend(chain.calls);
                    let args = n.child_by_field_name("arguments");
                    if chain.inputs.iter().any(|input| input.parent() == args) {
                        parsers.push(n);
                    }
                    for arg in chain.inputs {
                        if input_ids.insert(arg.id()) {
                            inputs.push(arg);
                        }
                    }
                }
                None => other_calls.push(n),
            },
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    if caps.is_empty() {
        return None;
    }
    let competitors = other_calls
        .into_iter()
        .filter(|call| !chain_calls.contains(&call.id()) && go_call_is_sink(*call, code, extra))
        .collect();
    Some(GoTemplateCalls {
        caps,
        inputs,
        parsers,
        competitors,
    })
}

/// A statement with both a template input and an independent sink needs
/// separate CFG nodes so that each keeps its own input operands.
pub(in crate::cfg) fn mixed_go_template_sinks<'a>(
    stmt: Node<'a>,
    code: &'a [u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> Vec<Node<'a>> {
    let Some(calls) = go_template_calls(stmt, code, extra) else {
        return Vec::new();
    };
    if calls.competitors.is_empty() && calls.parsers.len() < 2 {
        return Vec::new();
    }
    let mut sinks = calls.parsers;
    sinks.extend(calls.competitors);
    sinks.retain(|call| *call != stmt);
    sinks.sort_unstable_by_key(|call| (call.end_byte(), call.start_byte()));
    sinks
}

/// A Go call with a sink of its own: a `Sink` label or a gated sink.
fn go_call_is_sink(
    call: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    if crate::cfg::imports::go_websocket_gate(call).is_some() {
        return true;
    }
    let Some(callee) = crate::cfg::literals::call_ident_of(call, "go", code) else {
        return false;
    };
    crate::labels::classify_all("go", &callee, extra)
        .iter()
        .any(|l| matches!(l, crate::labels::DataLabel::Sink(_)))
        || !crate::labels::classify_gated_sink("go", &callee, |_| None, |_| None, |_| false)
            .is_empty()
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

/// One template chain: its sink caps, the arguments that are template text
/// or template files, and the ids of the calls it is made of.
struct GoTemplateChain<'a> {
    caps: Cap,
    inputs: SmallVec<[Node<'a>; 2]>,
    calls: SmallVec<[usize; 4]>,
}

/// The chain whose last call is `call`, when it is a chain of one template
/// engine with at least one link that takes template text or files.
fn go_template_chain_inputs<'a>(call: Node<'a>, code: &'a [u8]) -> Option<GoTemplateChain<'a>> {
    let text_caps = Cap::SSTI;
    let file_caps = Cap::SSTI | Cap::FILE_IO;
    let mut links: SmallVec<[GoTemplateLink<'a>; 4]> = SmallVec::new();
    let mut calls: SmallVec<[usize; 4]> = SmallVec::new();
    let mut cur = call;
    for _ in 0..GO_TEMPLATE_CHAIN_LIMIT {
        let c = unwrap_parens(cur);
        if c.fkind() != "call_expression" {
            return None;
        }
        calls.push(c.id());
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
        return (!caps.is_empty()).then_some(GoTemplateChain {
            caps,
            inputs,
            calls,
        });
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

fn only_named_value(n: Node) -> Option<Node> {
    let mut cursor = n.walk();
    let mut children = n.named_children(&mut cursor).filter(|c| !c.is_extra());
    let value = children.next()?;
    children.next().is_none().then_some(value)
}

/// The only expression in a Go return, including transparent parentheses.
fn returned_expression(ret: Node) -> Option<Node> {
    let list = only_named_value(ret)?;
    (list.fkind() == "expression_list").then_some(())?;
    let mut value = only_named_value(list)?;
    while value.fkind() == "parenthesized_expression" {
        value = only_named_value(value)?;
    }
    Some(value)
}

fn has_unnamed_result(function: Node) -> bool {
    let Some(result) = function.child_by_field_name("result") else {
        return false;
    };
    result.fkind() != "parameter_list"
        || only_named_value(result).is_some_and(|param| {
            param.fkind() == "parameter_declaration" && param.child_by_field_name("name").is_none()
        })
}

/// A package function reached by this plain call. A parameter or local can
/// have the same name and return a completely different value.
fn returned_function<'a>(call: Node, code: &'a [u8]) -> Option<&'a str> {
    if call.fkind() != "call_expression" {
        return None;
    }
    let function = call.child_by_field_name("function")?;
    if function.fkind() != "identifier" {
        return None;
    }
    let name = node_str(function, code)?;
    (!crate::labels::go_name_bound_locally(function, name, code)).then_some(name)
}

/// Dependencies of a function whose every return is a literal or forwards
/// a package function. A deferred closure can change a named result after
/// its return expression is evaluated.
fn fixed_return_dependencies<'a>(function: Node, code: &'a [u8]) -> Option<Vec<&'a str>> {
    if !has_unnamed_result(function) {
        return None;
    }
    let body = function.child_by_field_name("body")?;
    let mut returned = false;
    let mut calls = Vec::new();
    let mut work = vec![body];
    while let Some(node) = work.pop() {
        match node.fkind() {
            "func_literal" => {}
            "return_statement" => {
                returned = true;
                let value = returned_expression(node)?;
                match value.fkind() {
                    "interpreted_string_literal"
                    | "raw_string_literal"
                    | "rune_literal"
                    | "int_literal"
                    | "float_literal"
                    | "imaginary_literal" => {}
                    _ => calls.push(returned_function(value, code)?),
                }
            }
            _ => work.extend(node.named_children(&mut node.walk())),
        }
    }
    returned.then_some(calls)
}

/// Resolve chains from literal-returning leaves. Cycles and calls outside
/// this file have no proved result.
fn fixed_return_functions<'a>(root: Node, code: &'a [u8]) -> HashSet<&'a str> {
    let mut seen = HashSet::new();
    let mut ambiguous = HashSet::new();
    let mut ready = Vec::new();
    let mut pending = HashMap::new();
    let mut callers: HashMap<&str, Vec<&str>> = HashMap::new();
    for function in root
        .named_children(&mut root.walk())
        .filter(|f| f.fkind() == "function_declaration")
    {
        let Some(name) = function
            .child_by_field_name("name")
            .and_then(|n| node_str(n, code))
        else {
            continue;
        };
        if !seen.insert(name) {
            ambiguous.insert(name);
            continue;
        }
        let Some(calls) = fixed_return_dependencies(function, code) else {
            continue;
        };
        if calls.is_empty() {
            ready.push(name);
        } else {
            pending.insert(name, calls.len());
            for callee in calls {
                callers.entry(callee).or_default().push(name);
            }
        }
    }
    let mut fixed = HashSet::new();
    while let Some(callee) = ready.pop() {
        if ambiguous.contains(callee) {
            continue;
        }
        fixed.insert(callee);
        for caller in callers.remove(callee).unwrap_or_default() {
            if let Some(count) = pending.get_mut(caller) {
                *count -= 1;
                if *count == 0 {
                    ready.push(caller);
                }
            }
        }
    }
    fixed
}

/// A return of a proved literal-valued helper reads none of the call's
/// inputs. The separate Call node still evaluates its arguments and keeps
/// their sources and sinks.
pub(in crate::cfg) fn mark_fixed_return_calls(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let fixed = fixed_return_functions(root, code);
    if fixed.is_empty() {
        return;
    }
    for body in bodies {
        // A deferred call can also overwrite the result of the forwarding function.
        let (start, end) = body.meta.span;
        if !root
            .descendant_for_byte_range(start, end)
            .is_some_and(has_unnamed_result)
        {
            continue;
        }
        for info in body.graph.node_weights_mut() {
            if info.kind != StmtKind::Return
                || info.taint.uses.is_empty()
                || !info.taint.labels.is_empty()
            {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(stmt) = root.descendant_for_byte_range(start, end) else {
                continue;
            };
            if stmt.fkind() == "return_statement"
                && stmt.byte_range() == (start..end)
                && returned_expression(stmt)
                    .and_then(|v| returned_function(v, code))
                    .is_some_and(|name| fixed.contains(name))
            {
                info.taint.uses.clear();
            }
        }
    }
}
