use super::constant_values::{extract_const_macro_arg, extract_const_string_arg};
use super::go_context::go_call_yields_context;
use super::named_args::{
    call_has_arg_at, extract_const_keyword_arg, extract_object_arg_property, has_keyword_arg,
    has_object_arg_property,
};
use crate::cfg::anon_fn_name;
use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::helpers::{
    find_constructor_type_child, first_call_ident, node_str, root_receiver_text, text_of,
};
use crate::labels::Kind;
use smallvec::SmallVec;
use tree_sitter::Node;

/// PHP expressions that wrap a call without hiding it: `!unlink($p)`,
/// `@unlink($p)` and `(unlink($p))`. They are searched through like `await`,
/// so `$ok = !unlink($p)` still exposes its call. Casts are left opaque: a
/// numeric cast of a call is handled as a number (see `yields_number`).
fn is_php_value_wrapper(lang: &str, n: Node) -> bool {
    lang == "php"
        && matches!(
            n.fkind(),
            "unary_op_expression" | "parenthesized_expression" | "error_suppression_expression"
        )
}

/// Find the inner CallFn/CallMethod/CallMacro node within an AST node.
/// For direct call nodes, returns the node itself. For wrappers, searches
/// up to two levels of children, transparently descending through
/// `await_expression` / `yield_expression` (`Kind::AwaitForward`) wrappers
/// so `const x = await foo(y)` reaches the inner `call_expression` at
/// effective depth 3 (`lexical_declaration > variable_declarator >
/// await_expression > call_expression`).
pub(in crate::cfg) fn find_call_node<'a>(n: Node<'a>, lang: &str) -> Option<Node<'a>> {
    match lookup_node(lang, n) {
        Kind::CallFn | Kind::CallMethod | Kind::CallMacro => Some(n),
        Kind::AwaitForward => {
            // Transparent wrapper: descend into the awaited expression.
            let mut cursor = n.walk();
            for c in n.children(&mut cursor) {
                if let Some(found) = find_call_node(c, lang) {
                    return Some(found);
                }
            }
            None
        }
        _ => {
            let mut cursor = n.walk();
            for c in n.children(&mut cursor) {
                match lookup_node(lang, c) {
                    Kind::CallFn | Kind::CallMethod | Kind::CallMacro => return Some(c),
                    // Skip past await/yield wrappers without consuming a
                    // recursion level — the wrapper itself is transparent.
                    Kind::AwaitForward => {
                        if let Some(found) = find_call_node(c, lang) {
                            return Some(found);
                        }
                    }
                    _ if is_php_value_wrapper(lang, c) => {
                        if let Some(found) = find_call_node(c, lang) {
                            return Some(found);
                        }
                    }
                    _ => {}
                }
            }
            // Recurse one more level (handles `expression_statement > variable_declarator > call`)
            let mut cursor2 = n.walk();
            for c in n.children(&mut cursor2) {
                // The loop above already ran the full search on wrapper
                // children, which covers every grandchild check below.
                // Searching their grandchildren again re-enters each nested
                // wrapper twice per level, so a PHP `~~~...~$x` chain cost
                // grew exponentially with its depth.
                if lookup_node(lang, c) == Kind::AwaitForward || is_php_value_wrapper(lang, c) {
                    continue;
                }
                let mut cursor3 = c.walk();
                for gc in c.children(&mut cursor3) {
                    match lookup_node(lang, gc) {
                        Kind::CallFn | Kind::CallMethod | Kind::CallMacro => return Some(gc),
                        Kind::AwaitForward => {
                            if let Some(found) = find_call_node(gc, lang) {
                                return Some(found);
                            }
                        }
                        _ if is_php_value_wrapper(lang, gc) => {
                            if let Some(found) = find_call_node(gc, lang) {
                                return Some(found);
                            }
                        }
                        // `$ok = unlink($f) or die('x')` parses as
                        // `(assignment) or (call)`: the assignment's call is
                        // the one the callee name came from.
                        _ if lang == "php"
                            && gc.fkind() == "assignment_expression"
                            && c.fkind() == "binary_expression" =>
                        {
                            if let Some(found) = find_call_node(gc, lang) {
                                return Some(found);
                            }
                        }
                        _ => {}
                    }
                }
            }
            None
        }
    }
}

/// Gated-sink matches for the call `call` whose callee text is `callee`,
/// reading the activation arguments (constants, keywords, presence) from the
/// call itself.  Shared by the chain rebinding and hoisted-sink paths so a
/// gate keyed on `shell=True` is judged against the call that carries it.
pub(in crate::cfg) fn classify_gates_at_call(
    lang: &str,
    callee: &str,
    call: Node,
    code: &[u8],
) -> SmallVec<[crate::labels::GateMatch; 2]> {
    let mut matches = crate::labels::classify_gated_sink_with_presence(
        lang,
        callee,
        |idx| {
            extract_const_string_arg(call, idx, code).or_else(|| {
                if matches!(lang, "c" | "cpp" | "c++" | "php" | "ruby" | "rb") {
                    extract_const_macro_arg(call, idx, code)
                } else {
                    None
                }
            })
        },
        |kw| {
            extract_const_keyword_arg(call, kw, code).or_else(|| {
                if matches!(lang, "javascript" | "typescript") {
                    extract_object_arg_property(call, 1, kw, code)
                } else {
                    None
                }
            })
        },
        |kw| {
            has_keyword_arg(call, kw, code)
                || (matches!(lang, "javascript" | "typescript")
                    && has_object_arg_property(call, 1, kw, code))
        },
        |idx| call_has_arg_at(call, idx),
    );
    if lang == "go" {
        matches.extend(crate::cfg::imports::go_websocket_gate(call));
    } else if matches!(lang, "javascript" | "typescript" | "tsx") {
        matches.extend(crate::cfg::js_template_compilers::gate(call));
    }
    matches
}

/// Whether `callee` is a gated sink at the chain level `call`: either a gate
/// that fires without inspecting arguments, or one whose activation
/// arguments on `call` itself select it.
pub(in crate::cfg) fn chain_level_is_gated(
    lang: &str,
    callee: &str,
    call: Node,
    code: &[u8],
) -> bool {
    (lang == "python" && crate::cfg::python_shapes::elementpath_selector_gate(call, code).is_some())
        || !crate::labels::classify_gated_sink(lang, callee, |_| None, |_| None, |_| false)
            .is_empty()
        || !classify_gates_at_call(lang, callee, call, code).is_empty()
}

/// For a chained method call (`a.b().c().d()`), walk down the receiver
/// chain (`function.object`) and return the innermost call_expression
/// alongside its callee text (e.g. `"http.get"`).
///
/// Returns `None` when:
/// * `outer` is not itself a CallFn / CallMethod node, or
/// * its `function`/`method` field is not a member-style expression whose
///   `object` field is itself a call (i.e. there is no chained receiver).
///
/// Motivated by CVE-2025-64430 (Parse Server SSRF via
/// `http.get(uri, cb).on('error', e => ...)`).  Without this, the outer
/// `.on(...)` call swallows classification of the inner gated sink.
pub(in crate::cfg) fn find_chained_inner_call<'a>(
    outer: Node<'a>,
    lang: &str,
    code: &[u8],
) -> Option<(Node<'a>, String)> {
    if !matches!(lookup_node(lang, outer), Kind::CallFn | Kind::CallMethod) {
        return None;
    }
    let function = outer
        .child_by_field_name("function")
        .or_else(|| outer.child_by_field_name("method"))?;
    // Direct double-call form (`f()(x)`): the outer call's `function`
    // field IS itself a call_expression, with no intermediate
    // member-chain.  Treat the inner call as the chain's innermost.
    // Without this, lodash-style template-render chains like
    // `_.template(t)(data)` evade the chained-inner rebinding because
    // the outer's function field is a `call_expression`, not the
    // `member_expression` shape the original branch below expects.
    if matches!(lookup_node(lang, function), Kind::CallFn | Kind::CallMethod) {
        // Recurse: the inner call may itself be chained.
        if let Some(inner) = find_chained_inner_call(function, lang, code) {
            return Some(inner);
        }
        let inner_func = function
            .child_by_field_name("function")
            .or_else(|| function.child_by_field_name("method"))
            .or_else(|| function.child_by_field_name("name"))?;
        let raw = text_of(inner_func, code)?;
        let inner_text: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        return Some((function, inner_text));
    }
    // The function/method field for a chained call is a member_expression
    // (JS/TS), attribute (Python), or field_expression (Rust); its
    // receiver is the `object` field (JS/TS/Python) or `value` field
    // (Rust).  Only proceed when that receiver is itself a call.
    let object = function
        .child_by_field_name("object")
        .or_else(|| function.child_by_field_name("value"))?;
    if !matches!(lookup_node(lang, object), Kind::CallFn | Kind::CallMethod) {
        return None;
    }
    // Decide whether `object` is itself a chained method call (its
    // function/method field is a member-style expression). When yes,
    // recurse one more level so deeper chains resolve to their innermost
    // method (e.g. `axios.get(u).then(h).catch(h)` → `axios.get`).
    // When no — the receiver is a plain function/constructor call like
    // Rust's `HttpResponse::Found()` — descending one more level would
    // strand us on the non-method leaf whose text would not match any
    // gate matcher. Stop here and return the current `outer` level,
    // which IS the innermost method call.
    let object_function = object
        .child_by_field_name("function")
        .or_else(|| object.child_by_field_name("method"));
    let object_is_chained_method = object_function
        .map(|f| {
            matches!(
                f.fkind(),
                "member_expression"
                    | "attribute"
                    | "field_expression"
                    | "scoped_identifier"
                    | "scope_resolution"
            ) && f
                .child_by_field_name("object")
                .or_else(|| f.child_by_field_name("value"))
                .is_some()
        })
        .unwrap_or(false);
    if object_is_chained_method {
        // Recurse: the inner call may itself be chained.
        if let Some(inner) = find_chained_inner_call(object, lang, code) {
            return Some(inner);
        }
        // `object` is the innermost call_expression in the chain.  Extract
        // its callee identifier the same way `first_call_ident_with_span`
        // does for a CallFn (member_expression text → "http.get").
        let inner_func = object
            .child_by_field_name("function")
            .or_else(|| object.child_by_field_name("method"))
            .or_else(|| object.child_by_field_name("name"))?;
        // Multi-line dotted member expressions (`http\n  .get`) include
        // formatting whitespace in the source-text slice. The labels map
        // keys are literal `"http.get"` etc., strip whitespace so the
        // chained-call inner-gate rebinding fires for both single-line and
        // multi-line chain styles. Also strips `\r` for CRLF sources.
        // Motivated by upstream Parse Server CVE-2025-64430 which uses the
        // multi-line `http\n  .get(uri, ...)\n  .on(...)` form.
        let raw = text_of(inner_func, code)?;
        let inner_text: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
        return Some((object, inner_text));
    }
    // Receiver is a non-chained call (Rust constructor `Foo::new()` /
    // `HttpResponse::Found()`, JS bare `f()`).  Outer level IS the
    // innermost method call — return its own function text so gate
    // matching sees the method name.
    let raw = text_of(function, code)?;
    let inner_text: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
    Some((outer, inner_text))
}

/// Walk the receiver chain of `outer` (the outer call plus every chained
/// receiver call), from outermost inward, and return the FIRST call whose
/// callee text classifies as a gated sink for `lang`.
///
/// Unlike [`find_chained_inner_call`] — which descends to the
/// structurally-innermost method regardless of what it classifies as —
/// this selects by GATE MATCH, so a gated sink that sits in the MIDDLE of a
/// builder chain is found rather than skipped.
///
/// Motivated by RUSTSEC-2022-0072 (hyper-staticfile open redirect): the
/// redirect Location header is set via
/// `HttpResponseBuilder::new().status(..).header(LOCATION, target).body(..)`,
/// where the gated `header` sink is neither the outermost call (`.body`) nor
/// the structurally-innermost (`.status`).  `find_chained_inner_call`
/// returned `.status`, so the existing rebind dispatch saw no gate and the
/// open-redirect flow was lost.  classify_gated_sink suffix-matches the last
/// dotted segment, so the full member text (e.g. `…status().header`) still
/// resolves to the `header` gate.
pub(in crate::cfg) fn find_chained_gated_sink_call<'a>(
    outer: Node<'a>,
    lang: &str,
    code: &[u8],
) -> Option<(Node<'a>, String)> {
    let mut cur = outer;
    loop {
        if !matches!(lookup_node(lang, cur), Kind::CallFn | Kind::CallMethod) {
            return None;
        }
        let mut function = cur
            .child_by_field_name("function")
            .or_else(|| cur.child_by_field_name("method"))?;
        // Rust turbofish (`sqlx::query_as::<_, User>(..)`): the callee is a
        // `generic_function` wrapping the real path.
        if function.fkind() == "generic_function"
            && let Some(inner) = function.child_by_field_name("function")
        {
            function = inner;
        }
        // Only treat THIS chain level as a candidate sink when its callee is a
        // real member/method access (has an own method-name segment). For an
        // immediately-invoked-call form `f(..)(..)` (e.g. lodash
        // `_.template(t)(data)`), `function` is itself a call_expression with
        // no member segment; the whole-chain text would spuriously normalise
        // to the inner gate, so we must NOT claim the outer application call
        // here — skip it and let the `find_chained_inner_call` fallback bind
        // the real inner call.
        //
        // A Python call through a bare imported name (`Popen(..)` after
        // `from subprocess import Popen`) has an identifier callee, which is
        // the whole callee of this level.
        let has_own_method = function.child_by_field_name("property").is_some()
            || function.child_by_field_name("field").is_some()
            || function.child_by_field_name("attribute").is_some()
            || function.child_by_field_name("name").is_some()
            || (matches!(lang, "python" | "py") && function.fkind() == "identifier");
        // Callee text of THIS chain level: the call's `function`/`method`
        // field text, whitespace-stripped (mirrors `find_chained_inner_call`
        // so the gate's suffix matchers hit on both single- and multi-line
        // chains).
        if has_own_method
            && let Some(raw) = crate::cfg::helpers::call_fn_callee_text(function, lang, code)
        {
            let callee: String = raw.chars().filter(|c| !c.is_whitespace()).collect();
            if chain_level_is_gated(lang, &callee, cur, code) {
                return Some((cur, callee));
            }
        }
        // Descend to the receiver call, if any.
        let object = function
            .child_by_field_name("object")
            .or_else(|| function.child_by_field_name("value"))
            .or_else(|| function.child_by_field_name("operand"));
        match object {
            Some(o) if matches!(lookup_node(lang, o), Kind::CallFn | Kind::CallMethod) => {
                cur = o;
            }
            _ => return None,
        }
    }
}

/// Recursively walk the receiver chain of `outer` (a CallFn / CallMethod
/// node) and yield each *named argument* of every inner call along the
/// way.  Outer's own arguments are NOT included, the caller already
/// handles those via the standard `pre_emit_arg_source_nodes` pass over
/// `outer.arguments`.
///
/// For `json.NewDecoder(r.Body).Decode(emoji)`:
///   outer  = `.Decode(emoji)`          , caller iterates `emoji`
///   inner  = `json.NewDecoder(r.Body)` , yielded arg: `r.Body`
///
/// We only pull from each inner call's `arguments` field, never from its
/// `function`/`method`/receiver expressions.  That distinction matters
/// because chained source-receivers like `r.URL.Query()` expose a
/// member-text path that classifies as a Source, but it's the OUTER
/// chain text (`r.URL.Query.Get`) that already classifies, so emitting
/// a synth source for the inner-call's own callee would double-count.
///
/// Used by Go (where chain shapes like `json.NewDecoder(r.Body).Decode`
/// hide source-labeled args inside parens between dots, leaving the
/// outer callee text un-classifiable).  The helper itself is
/// language-neutral, but callers should gate per-language until each
/// language's regression coverage catches up.
pub(in crate::cfg) fn walk_chain_inner_call_args<'a>(
    outer: Node<'a>,
    lang: &str,
    out: &mut Vec<Node<'a>>,
) {
    if !matches!(lookup_node(lang, outer), Kind::CallFn | Kind::CallMethod) {
        return;
    }
    let function = outer
        .child_by_field_name("function")
        .or_else(|| outer.child_by_field_name("method"));
    let Some(function) = function else { return };
    let object = function
        .child_by_field_name("object")
        .or_else(|| function.child_by_field_name("operand"))
        .or_else(|| function.child_by_field_name("value"));
    let Some(inner) = object else { return };
    if !matches!(lookup_node(lang, inner), Kind::CallFn | Kind::CallMethod) {
        return;
    }
    if let Some(args) = inner.child_by_field_name("arguments") {
        let mut cursor = args.walk();
        for arg in args.named_children(&mut cursor) {
            out.push(arg);
        }
    }
    walk_chain_inner_call_args(inner, lang, out);
}

/// Recursively find a call-expression node within an AST subtree (up to
/// 4 levels deep).  Unlike `find_call_node` which only checks 2 levels,
/// this handles `await`-wrapped calls inside declarations.
///
/// The walk stops at nested blocks and function literals: a call inside a
/// loop / `if` body or a callback is its own CFG node, so it must not stand
/// in for the enclosing statement (a `for` header picking up the gated sink
/// of a `res.setHeader(..)` call in its body).
pub(in crate::cfg) fn find_call_node_deep<'a>(
    n: Node<'a>,
    lang: &str,
    depth: u8,
) -> Option<Node<'a>> {
    if depth == 0 {
        return None;
    }
    match lookup_node(lang, n) {
        Kind::CallFn | Kind::CallMethod | Kind::CallMacro => Some(n),
        _ => {
            let mut cursor = n.walk();
            for c in n.children(&mut cursor) {
                if matches!(lookup_node(lang, c), Kind::Block | Kind::Function) {
                    continue;
                }
                if let Some(found) = find_call_node_deep(c, lang, depth - 1) {
                    return Some(found);
                }
            }
            None
        }
    }
}

/// Like `first_call_ident`, but also checks if `n` itself is a call node.
/// `first_call_ident` only searches children, so when `n` IS the call
/// expression (e.g. the argument `sanitize(cmd)`), this function catches it.
pub(in crate::cfg) fn call_ident_of<'a>(n: Node<'a>, lang: &str, code: &'a [u8]) -> Option<String> {
    // C++ new/delete: normalize callee before field extraction.
    if lang == "cpp" && n.fkind() == "new_expression" {
        return Some("new".to_string());
    }
    if lang == "cpp" && n.fkind() == "delete_expression" {
        return Some("delete".to_string());
    }
    match lookup_node(lang, n) {
        Kind::Function => {
            // Function/closure expression passed as argument, return the same
            // synthetic anon name used by build_sub so callback_bindings and
            // source_to_callback can match it to the extracted BodyCfg.
            n.child_by_field_name("name")
                .and_then(|nm| text_of(nm, code))
                .or_else(|| Some(anon_fn_name(n.start_byte())))
        }
        Kind::CallFn => n
            .child_by_field_name("function")
            .or_else(|| n.child_by_field_name("method"))
            .or_else(|| n.child_by_field_name("name"))
            .or_else(|| n.child_by_field_name("type"))
            .or_else(|| find_constructor_type_child(n))
            .and_then(|f| {
                let unwrapped = unwrap_parens(f);
                if lookup_node(lang, unwrapped) == Kind::Function {
                    Some(anon_fn_name(unwrapped.start_byte()))
                } else {
                    text_of(f, code)
                }
            }),
        Kind::CallMethod => {
            let func = n
                .child_by_field_name("method")
                .or_else(|| n.child_by_field_name("name"))
                .and_then(|f| text_of(f, code));
            let recv_node = n
                .child_by_field_name("object")
                .or_else(|| n.child_by_field_name("receiver"))
                .or_else(|| n.child_by_field_name("scope"));
            let recv = recv_node.and_then(|f| root_receiver_text(f, lang, code));
            match (recv, func) {
                (Some(r), Some(f)) => Some(format!("{r}.{f}")),
                (_, Some(f)) => Some(f),
                _ => None,
            }
        }
        Kind::CallMacro => n
            .child_by_field_name("macro")
            .and_then(|f| text_of(f, code)),
        _ => first_call_ident(n, lang, code),
    }
}

/// Go: whether the gate of the chained sink call `inner` can judge the whole
/// statement `stmt`, whose outermost call is `outer`.  The gate names payload
/// positions of `inner` only, so nothing else in the statement may carry a
/// payload.  Every argument of a chain level above `inner` must be a
/// destination (`.Scan(&x)`, `.First(&u)`) or a constant: GORM levels such as
/// `.Order(col)`, `.Select(col)`, `.Table(t)` or `.First(&u, cond)` take SQL
/// text of their own.  Every other call in the statement must yield plain
/// data, a `context.Context` or a source read: any other call may build SQL
/// that a bind position splices in (`db.Table(t).Select("id")` as a subquery,
/// `gorm.Expr(x)`) or be a second sink (`a, b := db.QueryRow(q1, v).Scan(&x),
/// db.QueryRow(q2).Scan(&y)`).  Otherwise the statement keeps its full
/// argument scan.
pub(in crate::cfg) fn go_chain_gate_covers_statement(
    stmt: Node,
    outer: Node,
    inner: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    let levels: SmallVec<[Node; 4]> = std::iter::once(outer)
        .chain(chain_receiver_calls(outer, "go"))
        .take_while(|c| c.id() != inner.id())
        .collect();
    let destinations_only = levels.iter().all(|level| {
        level.child_by_field_name("arguments").is_none_or(|args| {
            let mut cursor = args.walk();
            args.named_children(&mut cursor)
                .all(|arg| go_arg_is_destination_or_constant(arg, code))
        })
    });
    if !destinations_only {
        return false;
    }
    go_other_calls_yield_plain_data(stmt, code, extra, |n| n == inner || levels.contains(&n))
}

/// A prepared QueryRow returns a database row. Its Scan method only decodes
/// that row. Check the arguments and siblings of both calls for other sinks.
pub(in crate::cfg) fn go_prepared_call_covers_statement(
    stmt: Node,
    call: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    let scan = call
        .parent()
        .filter(|selector| {
            selector.fkind() == "selector_expression"
                && selector.child_by_field_name("operand") == Some(call)
                && selector
                    .child_by_field_name("field")
                    .and_then(|n| node_str(n, code))
                    == Some("Scan")
                && call
                    .child_by_field_name("function")
                    .and_then(|f| f.child_by_field_name("field"))
                    .and_then(|n| node_str(n, code))
                    .is_some_and(|m| matches!(m, "QueryRow" | "QueryRowContext"))
        })
        .and_then(|s| {
            s.parent()
                .filter(|p| p.child_by_field_name("function") == Some(s))
        });
    go_other_calls_yield_plain_data(stmt, code, extra, |n| n == call || Some(n) == scan)
}

/// The statement-wide sink label can be narrowed only when every other call
/// is a source or context read, including calls inside those reads.
fn go_other_calls_yield_plain_data(
    stmt: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
    allowed: impl Fn(Node) -> bool,
) -> bool {
    // Explicit stack: statements can nest expressions deeply.  Function
    // literals and blocks are lowered as their own nodes.
    let mut stack = vec![stmt];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "func_literal" | "block" => continue,
            "call_expression" if !allowed(n) && !go_call_yields_plain_data(n, code, extra) => {
                return false;
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// `&x` (an address the call writes through) or a literal constant.
fn go_arg_is_destination_or_constant(arg: Node, code: &[u8]) -> bool {
    let arg = unwrap_parens(arg);
    match arg.fkind() {
        "comment"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "int_literal"
        | "float_literal"
        | "imaginary_literal"
        | "rune_literal"
        | "true"
        | "false"
        | "nil" => true,
        "unary_expression" => arg
            .child_by_field_name("operator")
            .and_then(|op| text_of(op, code))
            .is_some_and(|op| op == "&"),
        _ => false,
    }
}

/// A Go call that yields a `context.Context` (`r.Context()`) or reads a
/// source (`r.FormValue("id")`) and is no sink.
fn go_call_yields_plain_data(
    call: Node,
    code: &[u8],
    extra: Option<&[crate::labels::RuntimeLabelRule]>,
) -> bool {
    use crate::labels::DataLabel;
    if go_call_yields_context(call, code) {
        return true;
    }
    let Some(callee) = call
        .child_by_field_name("function")
        .and_then(|f| text_of(f, code))
    else {
        return false;
    };
    let callee: String = callee.chars().filter(|c| !c.is_whitespace()).collect();
    let labels = crate::labels::classify_all("go", &callee, extra);
    labels.iter().any(|l| matches!(l, DataLabel::Source(_)))
        && !labels.iter().any(|l| matches!(l, DataLabel::Sink(_)))
        && crate::labels::classify_gated_sink("go", &callee, |_| None, |_| None, |_| false)
            .is_empty()
}

/// The calls whose results a method chain passes through, innermost last:
/// for `Popen([...]).wait()` called on `.wait()`, the `Popen([...])` call.
/// Empty when `outer` is not a call on a call.
pub(in crate::cfg) fn chain_receiver_calls<'a>(outer: Node<'a>, lang: &str) -> Vec<Node<'a>> {
    let mut out = Vec::new();
    let mut cur = outer;
    while matches!(lookup_node(lang, cur), Kind::CallFn | Kind::CallMethod) {
        let Some(function) = cur
            .child_by_field_name("function")
            .or_else(|| cur.child_by_field_name("method"))
        else {
            break;
        };
        let Some(object) = function
            .child_by_field_name("object")
            .or_else(|| function.child_by_field_name("value"))
            .or_else(|| function.child_by_field_name("operand"))
        else {
            break;
        };
        if !matches!(lookup_node(lang, object), Kind::CallFn | Kind::CallMethod) {
            break;
        }
        out.push(object);
        cur = object;
    }
    out
}
