//! Rust functions whose every return is a literal.
//!
//! The literal tail of a function body (`fn cmd(_: &str) -> &'static str {
//! "date" }`) lowers to a node that reads and defines nothing, so SSA drops
//! it and takes the return value from the instruction before it, often a
//! parameter.  [`mark_tail_returns`] makes that node a `Return` of the
//! literal, and does the same for the other tails SSA would misread: a tail
//! that only reads names, and the arm tails of an `if` or `match` that gives
//! the function its value.
//!
//! [`mark_constant_call_uses`] finds the calls in a file that can only reach
//! such a function and records on each CFG node the names it passes only to
//! them.  Those names cannot reach the value the node computes.

use crate::cfg::language::rust_value_branch::value_tails;
use crate::cfg::literals::{extract_rust_format_macro_named_idents, is_syntactic_literal};
use crate::cfg::{BodyCfg, Cfg, NodeIndex, NodeInfo, StmtKind, collect_idents_with_paths, text_of};
use crate::labels::DataLabel;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

/// Standard macros that evaluate their arguments and then yield a value or
/// diverge.  None of them returns from the function that invokes it.
const NON_RETURNING_STD_MACROS: &[&str] = &[
    "assert",
    "assert_eq",
    "assert_ne",
    "debug_assert",
    "debug_assert_eq",
    "debug_assert_ne",
    "eprint",
    "eprintln",
    "format",
    "format_args",
    "panic",
    "print",
    "println",
    "todo",
    "unimplemented",
    "unreachable",
    "vec",
    "write",
    "writeln",
];

/// The tail expression of a Rust block when it is a literal.
fn literal_tail<'a>(block: Node<'a>, code: &[u8]) -> Option<Node<'a>> {
    if block.kind() != "block" {
        return None;
    }
    let mut cursor = block.walk();
    let tail = block
        .named_children(&mut cursor)
        .filter(|n| !n.is_extra())
        .last()?;
    is_syntactic_literal(tail, code).then_some(tail)
}

/// How a node that gives the function its value becomes a `Return`.
enum TailReturn {
    /// A literal or another value that reads nothing: SSA returns a constant.
    Constant(Option<String>),
    /// `None`, which the CFG records as a read of a name.
    NoneVariant,
    /// A call that builds a constant, or an expression that only reads
    /// names: SSA returns the value the node computes.
    Value,
}

/// Turn the nodes that give a function body its value into returns.
///
/// SSA takes the return value of a block that falls off the end of the
/// function from the last value computed in it.  A literal tail computes
/// nothing, so that is an earlier value, often a parameter (`fn cmd(_: &str)
/// -> &'static str { "date" }`), and so is a tail that only reads a name
/// (`{ log("x"); a }` returns the log call, `fn f(a, b) { a }` returns `b`).
/// When the tail is an `if` or `match`, its arms join at the end, where SSA
/// has no return value at all and the summary keeps every parameter.
///
/// Each tail that is a literal, `None`, a value [`is_constant_value`] builds
/// from literals, or an expression that only reads names becomes a `Return`
/// of that value.  A name read must be one of `params`, `self` or a name some
/// node of the function defines: a binding the CFG does not model (`if let
/// S { path, .. } = r { path }`) would otherwise read as a free variable,
/// unrelated to the parameters.  A call that is the body's own tail is left
/// alone: it is the last value computed.  When an arm ends in anything else
/// (a call that reads a name, a macro), no node changes, because the arms
/// left in place could then be a single path into the end and get a wrong
/// value there.  A standard macro that never returns (`unreachable!()`)
/// gives no value and does not stop the others.
pub(in crate::cfg) fn mark_tail_returns(
    g: &mut Cfg,
    body: Node,
    exits: &[NodeIndex],
    params: &[String],
    code: &[u8],
) {
    if body.kind() != "block" {
        return;
    }
    let Some(tails) = value_tails(body).or_else(|| literal_tail(body, code).map(|t| vec![t]))
    else {
        return;
    };
    let mut marks: Vec<(NodeIndex, TailReturn)> = Vec::with_capacity(tails.len());
    let mut defined: Option<HashSet<String>> = None;
    for tail in tails {
        let own = tail.parent() == Some(body);
        if !own && is_diverging_macro(tail, code) {
            continue;
        }
        let span = (tail.start_byte(), tail.end_byte());
        let mark = exits
            .iter()
            .copied()
            .find(|&idx| g[idx].ast.span == span)
            .and_then(|idx| tail_return(&g[idx], tail, code, own).map(|m| (idx, m)))
            .filter(|(idx, m)| {
                !matches!(m, TailReturn::Value)
                    || g[*idx].call.callee.is_some()
                    || reads_only_defined(g, tail, code, params, &mut defined)
            });
        match mark {
            Some(m) => marks.push(m),
            None if own => {}
            None => return,
        }
    }
    for (idx, mark) in marks {
        let info = &mut g[idx];
        info.kind = StmtKind::Return;
        match mark {
            TailReturn::Constant(text) => info.taint.const_text = text,
            TailReturn::NoneVariant => {
                info.taint.uses.clear();
                info.taint.const_text = Some("None".to_string());
            }
            TailReturn::Value => {}
        }
    }
}

/// True when every variable `tail` names is one of `params`, `self`, or
/// defined by some node of `g` (collected into `defined` on first use).
/// Field names are not variables, though the CFG lists them as uses.
fn reads_only_defined(
    g: &Cfg,
    tail: Node,
    code: &[u8],
    params: &[String],
    defined: &mut Option<HashSet<String>>,
) -> bool {
    let defined = defined.get_or_insert_with(|| {
        g.node_weights()
            .flat_map(|n| n.taint.defines.iter().chain(n.taint.extra_defines.iter()))
            .cloned()
            .collect()
    });
    let mut stack = vec![tail];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" {
            let Ok(name) = n.utf8_text(code) else {
                return false;
            };
            if !params.iter().any(|p| p == name) && !defined.contains(name) {
                return false;
            }
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// How the node `info` built for `tail` becomes a `Return`, or `None` when
/// it cannot.  `own` is true for the body's own tail.
fn tail_return(info: &NodeInfo, tail: Node, code: &[u8], own: bool) -> Option<TailReturn> {
    if info.taint.defines.is_some() || !info.taint.labels.is_empty() {
        return None;
    }
    let read_only = info.kind == StmtKind::Seq && info.call.callee.is_none();
    if read_only && info.taint.uses.is_empty() {
        let constant = is_syntactic_literal(tail, code) || is_constant_value(tail, code);
        return constant.then(|| TailReturn::Constant(text_of(tail, code)));
    }
    if read_only && tail.kind() == "identifier" && tail.utf8_text(code) == Ok("None") {
        return Some(TailReturn::NoneVariant);
    }
    if read_only && only_reads_names(tail) {
        return Some(TailReturn::Value);
    }
    // A call node keeps its call; only one that builds a constant changes
    // kind, so nothing that looks for calls loses a real one.
    if !own && info.kind == StmtKind::Call && is_constant_value(tail, code) {
        return Some(TailReturn::Value);
    }
    None
}

/// True when `expr` reads names and computes from them without a call, a
/// macro or a closure, which the CFG may build as nodes of their own.
fn only_reads_names(expr: Node) -> bool {
    let mut stack = vec![expr];
    while let Some(n) = stack.pop() {
        if !matches!(
            n.kind(),
            "identifier"
                | "self"
                | "field_identifier"
                | "integer_literal"
                | "string_literal"
                | "string_content"
                | "escape_sequence"
                | "field_expression"
                | "reference_expression"
                | "mutable_specifier"
                | "index_expression"
                | "range_expression"
                | "parenthesized_expression"
                | "unary_expression"
                | "binary_expression"
                | "tuple_expression"
                | "type_cast_expression"
                | "primitive_type"
                | "try_expression"
        ) {
            return false;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor).filter(|c| !c.is_extra()));
    }
    true
}

/// Standard macros that never yield a value.
const DIVERGING_STD_MACROS: &[&str] = &["panic", "todo", "unimplemented", "unreachable"];

/// True when `tail` invokes a macro from [`DIVERGING_STD_MACROS`] whose name
/// the file does not rebind with `macro_rules!` or a `use`.
fn is_diverging_macro(tail: Node, code: &[u8]) -> bool {
    if tail.kind() != "macro_invocation" {
        return false;
    }
    let Some(name) = tail
        .child_by_field_name("macro")
        .and_then(|n| n.utf8_text(code).ok())
    else {
        return false;
    };
    let qualified = name
        .strip_prefix("std::")
        .or_else(|| name.strip_prefix("core::"));
    let bare = qualified.unwrap_or(name);
    if !DIVERGING_STD_MACROS.contains(&bare) {
        return false;
    }
    if qualified.is_some() {
        return true;
    }
    let mut root = tail;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        let rebinds = match n.kind() {
            "macro_definition" => n
                .child_by_field_name("name")
                .is_some_and(|m| m.utf8_text(code) == Ok(bare)),
            "identifier" => {
                n.utf8_text(code) == Ok(bare)
                    && std::iter::successors(n.parent(), |p| p.parent())
                        .any(|p| p.kind() == "use_declaration")
            }
            _ => false,
        };
        if rebinds {
            return false;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// Last segments of std paths whose call builds an owned or wrapped value
/// from its arguments and reads nothing else.
const STD_VALUE_CONSTRUCTORS: &[&str] = &[
    "Arc::new",
    "Box::new",
    "Cow::from",
    "OsString::from",
    "Path::new",
    "PathBuf::from",
    "Rc::new",
    "String::from",
    "String::new",
    "Vec::from",
    "Vec::new",
];

/// True when `expr` builds its value from literals alone: a literal, `None`,
/// `()`, a variant or tuple struct constructor (`Some(..)`, `Ok(..)`,
/// `Cow::Borrowed(..)`), a std constructor from [`STD_VALUE_CONSTRUCTORS`] or
/// a method call on such a value (`"x".to_string()`, `"/home".into()`), with
/// every receiver and argument built the same way.  Any name (a local, a
/// parameter, a constant, a static), any other call and any macro rejects
/// it: those can read what the function stored earlier.
fn is_constant_value(expr: Node, code: &[u8]) -> bool {
    let mut stack = vec![expr];
    while let Some(n) = stack.pop() {
        if n.is_extra() || is_syntactic_literal(n, code) {
            continue;
        }
        match n.kind() {
            "char_literal" | "unit_expression" => {}
            "identifier" if n.utf8_text(code) == Ok("None") => {}
            "parenthesized_expression" | "arguments" => {
                let mut cursor = n.walk();
                stack.extend(n.named_children(&mut cursor));
            }
            "reference_expression" => match n.child_by_field_name("value") {
                Some(v) => stack.push(v),
                None => return false,
            },
            "call_expression" => {
                let (Some(f), Some(args)) = (
                    n.child_by_field_name("function"),
                    n.child_by_field_name("arguments"),
                ) else {
                    return false;
                };
                let callee_ok = match f.kind() {
                    "field_expression" => match f.child_by_field_name("value") {
                        Some(receiver) => {
                            stack.push(receiver);
                            true
                        }
                        None => false,
                    },
                    "identifier" => f.utf8_text(code).is_ok_and(is_constructor_name),
                    "scoped_identifier" => {
                        let path = f.utf8_text(code).unwrap_or_default();
                        let mut segments = path.rsplit("::");
                        let last = segments.next().unwrap_or_default();
                        let owner = segments.next().unwrap_or_default();
                        is_constructor_name(last)
                            || STD_VALUE_CONSTRUCTORS
                                .iter()
                                .any(|c| c.split_once("::") == Some((owner, last)))
                    }
                    _ => false,
                };
                if !callee_ok {
                    return false;
                }
                stack.push(args);
            }
            _ => return false,
        }
    }
    true
}

/// A variant or tuple struct name (`Some`, `Borrowed`).  An all-caps name
/// is a constant or static, which may hold a function pointer.
fn is_constructor_name(name: &str) -> bool {
    name.chars().next().is_some_and(char::is_uppercase) && name.chars().any(char::is_lowercase)
}

/// True when `func`, a Rust `function_item`, returns a literal on every path:
/// its body ends in a literal and every `return` in it returns one.  A `?` or
/// a macro outside [`NON_RETURNING_STD_MACROS`] could return something else,
/// so either rejects the function, and so does a standard macro name the
/// file rebinds (`rebound`).  Closures and items nested in the body return
/// from themselves and are not walked.
fn returns_only_literals(func: Node, code: &[u8], rebound: &[&[u8]]) -> bool {
    if func.kind() != "function_item" || func.has_error() {
        return false;
    }
    let Some(body) = func.child_by_field_name("body") else {
        return false;
    };
    if literal_tail(body, code).is_none() {
        return false;
    }
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "closure_expression" | "function_item" | "async_block" | "macro_definition" => {
                continue;
            }
            "return_expression" => {
                let mut cursor = n.walk();
                let value = n.named_children(&mut cursor).find(|c| !c.is_extra());
                if !value.is_some_and(|v| is_syntactic_literal(v, code)) {
                    return false;
                }
                continue;
            }
            "try_expression" => return false,
            "macro_invocation" => {
                if !macro_cannot_return(n, code, rebound) {
                    return false;
                }
                continue;
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// A standard macro from [`NON_RETURNING_STD_MACROS`] whose arguments hold no
/// `return` and no `?`.  A bare name in `rebound` may expand to a local
/// `macro_rules!` or an imported macro instead, which can return.
fn macro_cannot_return(m: Node, code: &[u8], rebound: &[&[u8]]) -> bool {
    let Some(name) = m
        .child_by_field_name("macro")
        .and_then(|n| text_of(n, code))
    else {
        return false;
    };
    let qualified = name
        .strip_prefix("std::")
        .or_else(|| name.strip_prefix("core::"));
    if qualified.is_none() && rebound.contains(&name.as_bytes()) {
        return false;
    }
    let name = qualified.unwrap_or(&name);
    if !NON_RETURNING_STD_MACROS.contains(&name) {
        return false;
    }
    let mut stack = vec![m];
    while let Some(n) = stack.pop() {
        if n.child_count() == 0 && matches!(n.utf8_text(code), Ok("return" | "?")) {
            return false;
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    true
}

/// Names of the file's functions that return a literal on every path and
/// that every mention of the name in the file refers to.  The function must
/// be the only item of that name, declared at module or block scope (a method
/// is not reached by a plain call), and each other occurrence of the name
/// must be the callee of a plain call inside that scope and in the same
/// module.  Any other mention (a `use`, a path, a local or parameter of the
/// same name, a macro token) leaves the function out.
fn constant_functions(root: Node, code: &[u8]) -> HashSet<String> {
    let mut functions: Vec<Node> = Vec::new();
    // Every name a `macro_rules!` defines or a `use` mentions: a standard
    // macro name among them may stand for another macro in this file.
    let mut rebound: Vec<&[u8]> = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "function_item" => functions.push(n),
            "macro_definition" => {
                if let Some(name) = n.child_by_field_name("name") {
                    rebound.push(&code[name.byte_range()]);
                }
            }
            "use_declaration" => {
                let mut names = vec![n];
                while let Some(m) = names.pop() {
                    if m.kind() == "identifier" {
                        rebound.push(&code[m.byte_range()]);
                    }
                    let mut cursor = m.walk();
                    names.extend(m.named_children(&mut cursor));
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    let mut candidates: HashMap<&[u8], Node> = HashMap::new();
    for &f in &functions {
        let scope_ok = f.parent().is_some_and(|p| match p.kind() {
            "source_file" | "block" => true,
            "declaration_list" => p.parent().is_some_and(|m| m.kind() == "mod_item"),
            _ => false,
        });
        if scope_ok && returns_only_literals(f, code, &rebound) {
            let Some(name) = f.child_by_field_name("name") else {
                continue;
            };
            candidates.insert(&code[name.byte_range()], f);
        }
    }
    if candidates.is_empty() {
        return HashSet::new();
    }

    let mut rejected: HashSet<&[u8]> = HashSet::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
        // Value names are identifiers wherever they occur, macro token
        // trees included.  A type or a field of the same name is another
        // namespace.
        if n.kind() != "identifier" {
            continue;
        }
        let text = &code[n.byte_range()];
        let Some(&func) = candidates.get(text) else {
            continue;
        };
        if func.child_by_field_name("name") != Some(n) && !is_plain_call_in_scope(n, func) {
            rejected.insert(text);
        }
    }
    candidates
        .into_keys()
        .filter(|name| !rejected.contains(name))
        .filter_map(|name| std::str::from_utf8(name).ok().map(str::to_string))
        .collect()
}

/// True when `ident` is the callee of a plain call `ident(..)` that lies in
/// the scope `func` is declared in, without an inline module in between.
fn is_plain_call_in_scope(ident: Node, func: Node) -> bool {
    let Some(call) = ident.parent() else {
        return false;
    };
    if call.kind() != "call_expression" || call.child_by_field_name("function") != Some(ident) {
        return false;
    }
    let Some(scope) = func.parent() else {
        return false;
    };
    let mut cur = call.parent();
    while let Some(n) = cur {
        if n == scope {
            return true;
        }
        if n.kind() == "mod_item" {
            return false;
        }
        cur = n.parent();
    }
    false
}

/// Record on each CFG node the names it passes only to calls of a function
/// from [`constant_functions`] (`CallMeta::constant_call_uses`).
///
/// A node whose labelled call sits inside one of those calls is left alone,
/// and so is a sink whose own call is one: there the arguments matter for
/// what the call does, not for the value it returns.
pub(in crate::cfg) fn mark_constant_call_uses(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let functions = constant_functions(root, code);
    if functions.is_empty() {
        return;
    }
    for body in bodies {
        for info in body.graph.node_weights_mut() {
            if info.taint.uses.is_empty() || info.call.hoisted_sink.is_some() {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(node) = root.descendant_for_byte_range(start, end) else {
                continue;
            };
            if (node.start_byte(), node.end_byte()) != (start, end) {
                continue;
            }
            let Some((calls, names)) = uses_only_in_constant_calls(node, code, &functions) else {
                continue;
            };
            // The call the node's labels were taken from, when it is not the
            // whole node.
            let own_span = info.call.callee_span;
            let own_call_inside = own_span.is_some_and(|(s, e)| {
                calls.iter().any(|c| {
                    c.start_byte() <= s
                        && e <= c.end_byte()
                        && (s, e) != (c.start_byte(), c.end_byte())
                })
            });
            let own_call_constant = own_span
                .is_some_and(|s| calls.iter().any(|c| (c.start_byte(), c.end_byte()) == s))
                || info
                    .call
                    .callee
                    .as_deref()
                    .is_some_and(|c| functions.contains(c));
            let sink = info
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(_)));
            if own_call_inside || (own_call_constant && sink) {
                continue;
            }
            info.call.constant_call_uses = names;
        }
    }
}

/// The outermost calls to `functions` in `node` and the names that occur in
/// `node` only inside them, sorted.  `None` when there is no such call or
/// when `node` reads `self` outside them: the CFG records no use for `self`,
/// so the names it does record are what keeps such a node from looking
/// constant.
fn uses_only_in_constant_calls<'a>(
    node: Node<'a>,
    code: &[u8],
    functions: &HashSet<String>,
) -> Option<(Vec<Node<'a>>, Vec<String>)> {
    let mut calls: Vec<Node> = Vec::new();
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "self" {
            return None;
        }
        if n.kind() == "call_expression"
            && let Some(f) = n.child_by_field_name("function")
            && f.kind() == "identifier"
            && f.utf8_text(code).is_ok_and(|t| functions.contains(t))
        {
            calls.push(n);
            continue;
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    if calls.is_empty() {
        return None;
    }
    let total = occurrences(node, code);
    let mut inside: HashMap<String, usize> = HashMap::new();
    for &call in &calls {
        for (name, n) in occurrences(call, code) {
            *inside.entry(name).or_default() += n;
        }
    }
    let mut names: Vec<String> = total
        .into_iter()
        .filter(|(name, n)| inside.get(name) == Some(n))
        .map(|(name, _)| name)
        .collect();
    names.sort();
    Some((calls, names))
}

/// How often each identifier and member path occurs in `n`, counting the
/// names a format macro reads from its format string (`format!("{x}")`).
fn occurrences(n: Node, code: &[u8]) -> HashMap<String, usize> {
    let mut idents = Vec::new();
    let mut paths = Vec::new();
    collect_idents_with_paths(n, code, &mut idents, &mut paths);
    let mut stack = vec![n];
    while let Some(m) = stack.pop() {
        if m.kind() == "macro_invocation" {
            idents.extend(extract_rust_format_macro_named_idents(m, code));
        }
        let mut cursor = m.walk();
        stack.extend(m.named_children(&mut cursor));
    }
    let mut counts: HashMap<String, usize> = HashMap::new();
    for name in idents.into_iter().chain(paths) {
        *counts.entry(name).or_default() += 1;
    }
    counts
}
