//! Rust functions whose every return is a constant.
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
/// of that value.  A name read must hold the value SSA gives the name there
/// ([`reads_only_stable_names`]).  A call that is the body's own tail is left
/// alone: it is the last value computed.  When an arm ends in anything else
/// (a call that reads a name, a macro), no node changes, because the arms
/// left in place could then be a single path into the end and get a wrong
/// value there.  A standard macro that never returns (`unreachable!()`)
/// gives no value and does not stop the others.
pub(in crate::cfg) fn mark_tail_returns(
    g: &mut Cfg,
    fn_exit: NodeIndex,
    body: Node,
    exits: &[NodeIndex],
    params: &[String],
    code: &[u8],
) {
    if body.kind() != "block" {
        return;
    }
    // Only inherent methods on a concrete, module-level impl can be
    // resolved by the formatted-path transfer's receiver-type lookup.
    if let Some(func) = body.parent().filter(|n| n.kind() == "function_item")
        && func.parent().and_then(|p| p.parent()).is_some_and(|p| {
            p.kind() == "impl_item"
                && p.child_by_field_name("trait").is_none()
                && p.parent()
                    .is_some_and(|outer| outer.kind() == "source_file")
        })
        && let Some(entry) = g.node_weights_mut().next()
    {
        entry.declares_string_return = func
            .child_by_field_name("return_type")
            .and_then(|t| t.utf8_text(code).ok())
            .is_some_and(standard_string_type);
        entry.rust_forwards_text = super::super::rust_returned_text::forwards_text(
            func,
            code,
            entry.declares_string_return,
        );
        entry.rust_stores_response_body = entry.rust_forwards_text
            && !entry.declares_string_return
            && super::super::rust_returned_text::stores_response_body(func, code);
        #[cfg(not(feature = "dynamic"))]
        if entry.rust_forwards_text {
            entry.rust_credential_role = super::super::rust_credential::method_role(
                func,
                code,
                entry.declares_string_return,
                entry.rust_stores_response_body,
            );
        }
    }
    let Some(tails) = value_tails(body).or_else(|| literal_tail(body, code).map(|t| vec![t]))
    else {
        return;
    };
    if tails.is_empty() {
        return;
    }
    let string_result = string_conversion_result(body, code);
    if !visible_returns(body, code, |_| true) {
        // An opaque early return can bypass a literal or a name at the tail.
        // SSA must not use an unrelated instruction before that tail.
        if tails
            .iter()
            .any(|&tail| only_reads_names(tail) || is_constant_value(tail, code, string_result))
        {
            g[fn_exit].rust_unknown_tail_return = true;
        }
        return;
    }
    let by_span: HashMap<_, _> = exits.iter().map(|&idx| (g[idx].ast.span, idx)).collect();
    let mut marks: Vec<(NodeIndex, TailReturn)> = Vec::with_capacity(tails.len());
    let mut names = None;
    for tail in tails {
        let own = tail.parent() == Some(body);
        if !own && is_diverging_macro(tail, code) {
            continue;
        }
        let span = (tail.start_byte(), tail.end_byte());
        let mark = by_span
            .get(&span)
            .copied()
            .and_then(|idx| tail_return(&g[idx], tail, code, own, string_result).map(|m| (idx, m)));
        if let Some((idx, TailReturn::Value)) = mark
            && g[idx].call.callee.is_none()
            && !reads_only_stable_names(body, tail, code, params, &mut names)
        {
            g[fn_exit].rust_unknown_tail_return =
                has_unmodeled_binding(body, &g[idx].taint.uses, code);
            return;
        }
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

/// Names SSA can read directly at the tail. A simple parameter or a local
/// initialized to a literal must occur only at its binding and the tail.
/// Another occurrence could shadow, borrow or alias the value; even an
/// immutable binding can refer to a Cell or other shared state.
fn stable_names(body: Node, code: &[u8], params: &[String]) -> HashSet<String> {
    let owner = body.parent().unwrap_or(body);
    let formals: HashSet<_> = params.iter().map(String::as_str).collect();
    let mut candidates = HashSet::new();
    let mut occurrences: HashMap<&str, usize> = HashMap::new();
    let mut stack = vec![owner];
    while let Some(n) = stack.pop() {
        if n != owner && n.kind() == "function_item" {
            continue;
        }
        match n.kind() {
            "closure_expression" if n != owner => return HashSet::new(),
            "mutable_specifier" => return HashSet::new(),
            "identifier" | "shorthand_field_identifier" => {
                if let Ok(spelling) = n.utf8_text(code) {
                    let name = spelling.strip_prefix("r#").unwrap_or(spelling);
                    *occurrences.entry(name).or_default() += 1;
                }
            }
            "parameter" | "let_declaration" => {
                if let Some(pattern) = n.child_by_field_name("pattern")
                    && pattern.kind() == "identifier"
                    && let Ok(name) = pattern.utf8_text(code)
                    && ((n.kind() == "parameter" && formals.contains(name))
                        || n.child_by_field_name("value")
                            .is_some_and(|v| is_syntactic_literal(v, code)))
                {
                    candidates.insert(name.to_owned());
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    candidates.retain(|name| {
        let canonical = name.strip_prefix("r#").unwrap_or(name);
        occurrences.get(canonical) == Some(&2)
    });
    candidates
}

fn reads_only_stable_names(
    body: Node,
    tail: Node,
    code: &[u8],
    params: &[String],
    names: &mut Option<HashSet<String>>,
) -> bool {
    let stable = names.get_or_insert_with(|| stable_names(body, code, params));
    let mut stack = vec![tail];
    while let Some(n) = stack.pop() {
        if n.kind() == "self"
            || (n.kind() == "identifier"
                && !n.utf8_text(code).is_ok_and(|name| stable.contains(name)))
        {
            return false;
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    true
}

/// An alternate spelling or destructured binding can leave SSA with an
/// older value of a tail name. Other repeated reads can keep the ordinary
/// fall-through value, for example after observing an immutable literal.
fn has_unmodeled_binding(body: Node, uses: &[String], code: &[u8]) -> bool {
    let owner = body.parent().unwrap_or(body);
    let mut stack = vec![(owner, false)];
    while let Some((node, in_pattern)) = stack.pop() {
        if node != owner && node.kind() == "function_item" {
            continue;
        }
        let in_pattern =
            in_pattern || matches!(node.kind(), "match_pattern" | "closure_parameters");
        if matches!(node.kind(), "identifier" | "shorthand_field_identifier")
            && let Ok(spelling) = node.utf8_text(code)
            && (in_pattern || spelling.starts_with("r#"))
            && uses.iter().any(|name| {
                spelling.strip_prefix("r#").unwrap_or(spelling)
                    == name.strip_prefix("r#").unwrap_or(name)
            })
        {
            return true;
        }
        let pattern = node
            .child_by_field_name("pattern")
            .filter(|p| p.kind() != "identifier");
        let mut cursor = node.walk();
        stack.extend(
            node.named_children(&mut cursor)
                .map(|child| (child, in_pattern || Some(child) == pattern)),
        );
    }
    false
}

/// How the node `info` built for `tail` becomes a `Return`, or `None` when
/// it cannot.  `own` is true for the body's own tail.
fn tail_return(
    info: &NodeInfo,
    tail: Node,
    code: &[u8],
    own: bool,
    string_result: bool,
) -> Option<TailReturn> {
    if info.taint.defines.is_some() || !info.taint.labels.is_empty() {
        return None;
    }
    let read_only = info.kind == StmtKind::Seq && info.call.callee.is_none();
    if read_only && info.taint.uses.is_empty() {
        let constant =
            is_syntactic_literal(tail, code) || is_constant_value(tail, code, string_result);
        return constant.then(|| TailReturn::Constant(text_of(tail, code)));
    }
    if read_only
        && tail.kind() == "identifier"
        && tail.utf8_text(code) == Ok("None")
        && standard_name("None")
    {
        return Some(TailReturn::NoneVariant);
    }
    if read_only && only_reads_names(tail) {
        return Some(TailReturn::Value);
    }
    // A call node keeps its call; only one that builds a constant changes
    // kind, so nothing that looks for calls loses a real one.
    if !own && info.kind == StmtKind::Call && is_constant_value(tail, code, string_result) {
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

/// True when `tail` invokes a macro named like one of
/// [`DIVERGING_STD_MACROS`].  The file may define or import a macro of that
/// name that yields a value.  [`mark_tail_returns`] only leaves such an arm
/// as it is, and its node keeps its path into the end of the body, where SSA
/// takes that path's value from the node or keeps every parameter, so the
/// name alone is enough there.  [`returns_only_literals`] checks the
/// rebinding itself.
fn is_diverging_macro(tail: Node, code: &[u8]) -> bool {
    tail.kind() == "macro_invocation"
        && tail
            .child_by_field_name("macro")
            .and_then(|n| n.utf8_text(code).ok())
            .is_some_and(|name| {
                let bare = name
                    .strip_prefix("std::")
                    .or_else(|| name.strip_prefix("core::"))
                    .unwrap_or(name);
                DIVERGING_STD_MACROS.contains(&bare) && standard_name(bare)
            })
}

// An unqualified standard name can be shadowed anywhere in the file. Collect
// ambiguous names once so checking many arm tails stays linear.
#[derive(Default)]
struct StandardNames {
    shadowed: HashSet<String>,
    unknown_imports: bool,
}

thread_local! {
    static STANDARD_NAMES: std::cell::RefCell<StandardNames> = Default::default();
}

pub(in crate::cfg) fn collect_standard_names(root: Node, code: &[u8]) {
    let mut facts = StandardNames::default();
    let mut stack = vec![(root, false)];
    while let Some((n, in_binding)) = stack.pop() {
        let mut cursor = n.walk();
        let kind = n.kind();
        // An item macro can add a declaration or import that has no syntax
        // node of its own (including an item brought in with `include!`).
        let item_macro = kind == "macro_invocation"
            && n.parent().is_some_and(|parent| {
                let scope = if parent.kind() == "expression_statement" {
                    parent.parent()
                } else {
                    Some(parent)
                };
                scope.is_some_and(|s| matches!(s.kind(), "source_file" | "declaration_list"))
            });
        if item_macro
            || matches!(kind, "use_wildcard" | "extern_crate_declaration")
            || (kind == "attribute"
                && n.named_child(0).is_some_and(|id| {
                    matches!(id.utf8_text(code), Ok("no_implicit_prelude" | "macro_use"))
                }))
        {
            facts.unknown_imports = true;
        }
        let in_binding = in_binding
            || matches!(
                kind,
                "use_declaration" | "closure_parameters" | "type_parameters"
            );
        if matches!(kind, "identifier" | "type_identifier" | "field_identifier")
            && let Ok(spelling) = n.utf8_text(code)
            && let name = spelling.strip_prefix("r#").unwrap_or(spelling)
            && (NON_RETURNING_STD_MACROS.contains(&name)
                || matches!(
                    name,
                    "Some"
                        | "None"
                        | "Ok"
                        | "Err"
                        | "String"
                        | "Option"
                        | "Result"
                        | "std"
                        | "core"
                        | "to_string"
                        | "into"
                ))
            && (in_binding
                || n.parent().is_some_and(|p| {
                    p.child_by_field_name("name") == Some(n)
                        && !matches!(p.kind(), "scoped_identifier" | "scoped_type_identifier")
                }))
            && !(matches!(name, "std" | "core")
                && n.parent()
                    .is_some_and(|p| p.child_by_field_name("path") == Some(n)))
        {
            facts.shadowed.insert(name.to_owned());
        }
        let pattern = match kind {
            "parameter" | "let_declaration" | "let_condition" | "for_expression" => {
                n.child_by_field_name("pattern")
            }
            _ => None,
        };
        for child in n.named_children(&mut cursor) {
            stack.push((child, in_binding || Some(child) == pattern));
        }
    }
    STANDARD_NAMES.with(|slot| *slot.borrow_mut() = facts);
}

pub(in crate::cfg) fn clear_standard_names() {
    STANDARD_NAMES.with(|slot| *slot.borrow_mut() = StandardNames::default());
}

pub(in crate::cfg) fn standard_string_type(ty: &str) -> bool {
    match ty {
        "String" => standard_name("String"),
        "std::string::String" | "::std::string::String" => standard_name("std"),
        _ => false,
    }
}

pub(in crate::cfg) fn standard_name(name: &str) -> bool {
    STANDARD_NAMES.with(|slot| {
        let facts = slot.borrow();
        !facts.unknown_imports && !facts.shadowed.contains(name)
    })
}

/// Only these concrete result types fix a literal's `into()` target as the
/// standard owned string. A user-defined conversion can read other state.
fn string_conversion_result(body: Node, code: &[u8]) -> bool {
    if !(standard_name("String") && standard_name("Option") && standard_name("Result")) {
        return false;
    }
    let Some(ty) = body
        .parent()
        .and_then(|f| f.child_by_field_name("return_type"))
        .and_then(|t| t.utf8_text(code).ok())
    else {
        return false;
    };
    matches!(ty, "String" | "Option<String>" | "Result<String, String>")
}

/// Literals, standard Option/Result variants and owned string literals.
/// Rust permits uppercase function and closure names. A call's spelling or
/// a constant receiver alone cannot prove its result independent of input.
fn is_constant_value(expr: Node, code: &[u8], string_result: bool) -> bool {
    let mut stack = vec![expr];
    while let Some(n) = stack.pop() {
        if n.is_extra() || is_syntactic_literal(n, code) {
            continue;
        }
        match n.kind() {
            "char_literal" | "unit_expression" => {}
            "identifier" if n.utf8_text(code) == Ok("None") && standard_name("None") => {}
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
                let path = f.utf8_text(code).unwrap_or_default();
                match f.kind() {
                    "identifier"
                        if matches!(path, "Some" | "Ok" | "Err")
                            && standard_name(path)
                            && args.named_child_count() == 1 =>
                    {
                        stack.push(args)
                    }
                    "scoped_identifier"
                        if matches!(
                            path,
                            "String::from"
                                | "std::string::String::from"
                                | "::std::string::String::from"
                        ) && standard_name("String")
                            && standard_name("std")
                            && args.named_child_count() == 1
                            && args.named_child(0).is_some_and(|a| {
                                matches!(a.kind(), "string_literal" | "raw_string_literal")
                            }) => {}
                    "scoped_identifier"
                        if matches!(
                            path,
                            "String::new"
                                | "std::string::String::new"
                                | "::std::string::String::new"
                        ) && standard_name("String")
                            && standard_name("std")
                            && args.named_child_count() == 0 => {}
                    "field_expression"
                        if args.named_child_count() == 0
                            && f.child_by_field_name("value").is_some_and(|r| {
                                matches!(r.kind(), "string_literal" | "raw_string_literal")
                            }) =>
                    {
                        let method = f
                            .child_by_field_name("field")
                            .and_then(|m| m.utf8_text(code).ok());
                        match method {
                            Some("to_string") if standard_name("to_string") => {}
                            Some("into") if standard_name("into") && string_result => {}
                            _ => return false,
                        }
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
    }
    true
}

/// True when `func`, a Rust `function_item`, returns a constant on every
/// path: each value its body ends in (the tail, or every arm of a tail `if`
/// or `match`) and every `return` in it is a literal or a value
/// [`is_constant_value`] builds from literals, and an arm may instead be a
/// standard macro that never returns.  A `?` or a macro outside
/// [`NON_RETURNING_STD_MACROS`] could return something else, so either
/// rejects the function, and so does a standard macro name the file rebinds
/// in an import or definition. Closures and items nested in the body return from
/// themselves and are not walked.
fn returns_only_literals(func: Node, code: &[u8]) -> bool {
    if func.kind() != "function_item" || func.has_error() {
        return false;
    }
    let Some(body) = func.child_by_field_name("body") else {
        return false;
    };
    let string_result = string_conversion_result(body, code);
    let constant =
        |v: Node| is_syntactic_literal(v, code) || is_constant_value(v, code, string_result);
    let Some(tails) = value_tails(body).or_else(|| literal_tail(body, code).map(|t| vec![t]))
    else {
        return false;
    };
    let mut any_value = false;
    for tail in tails {
        if constant(tail) {
            any_value = true;
        } else if tail.parent() == Some(body) || !is_diverging_macro(tail, code) {
            return false;
        }
    }
    if !any_value {
        return false;
    }
    visible_returns(body, code, constant)
}

/// Branch tails do not account for an error propagated by `?` or an
/// opaque macro that returns from the function enclosing it.
fn visible_returns(body: Node, code: &[u8], check_return: impl Fn(Node) -> bool) -> bool {
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "closure_expression" | "function_item" | "async_block" | "macro_definition" => {
                continue;
            }
            "return_expression" => {
                let mut cursor = n.walk();
                let value = n.named_children(&mut cursor).find(|c| !c.is_extra());
                if !value.is_some_and(&check_return) {
                    return false;
                }
                continue;
            }
            "try_expression" => return false,
            "macro_invocation" => {
                if !macro_cannot_return(n, code) {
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
/// `return`, `?` or nested macro expansion. A shadowed name may expand to a local
/// `macro_rules!` or an imported macro instead, which can return.
fn macro_cannot_return(m: Node, code: &[u8]) -> bool {
    let Some(name) = m
        .child_by_field_name("macro")
        .and_then(|n| text_of(n, code))
    else {
        return false;
    };
    let qualified = name
        .strip_prefix("std::")
        .or_else(|| name.strip_prefix("core::"));
    if !standard_name(qualified.unwrap_or(&name))
        || (qualified.is_some() && (!standard_name("std") || !standard_name("core")))
    {
        return false;
    }
    let name = qualified.unwrap_or(&name);
    if !NON_RETURNING_STD_MACROS.contains(&name) {
        return false;
    }
    let mut stack = vec![m];
    while let Some(n) = stack.pop() {
        if n.child_count() == 0
            && (matches!(n.utf8_text(code), Ok("return" | "?"))
                || n.utf8_text(code) == Ok("!") && n.parent() != Some(m))
        {
            return false;
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    true
}

/// Names of the file's functions that return a constant on every path and
/// that every mention of the name in the file refers to.  The function must
/// be the only item of that name, declared at module or block scope (a method
/// is not reached by a plain call), and each other occurrence of the name
/// must be the callee of a plain call inside that scope and in the same
/// module.  Any other mention (a `use`, a path, a local or parameter of the
/// same name, a macro token) leaves the function out.
fn constant_functions(root: Node, code: &[u8]) -> HashSet<String> {
    resolved_functions(root, code, returns_only_literals)
}

/// Functions accepted by `qualifies` whose plain calls resolve uniquely in the file.
pub(in crate::cfg) fn resolved_functions(
    root: Node,
    code: &[u8],
    qualifies: impl Fn(Node, &[u8]) -> bool,
) -> HashSet<String> {
    let mut functions: Vec<Node> = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.kind() == "function_item" {
            functions.push(n);
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    let mut candidates: HashMap<&[u8], Node> = HashMap::new();
    for &f in &functions {
        // cfg can remove a declaration, and an attribute macro can replace
        // it. An outer binding may then be the one reached by a plain call.
        let uncertain_item =
            std::iter::successors(f.prev_named_sibling(), |n| n.prev_named_sibling())
                .filter(|n| !n.is_extra())
                .take_while(|n| n.kind() == "attribute_item")
                .any(|item| {
                    !matches!(
                        item.named_child(0)
                            .and_then(|a| a.named_child(0))
                            .and_then(|n| n.utf8_text(code).ok()),
                        Some(
                            "inline"
                                | "cold"
                                | "must_use"
                                | "doc"
                                | "allow"
                                | "warn"
                                | "deny"
                                | "forbid"
                                | "expect"
                                | "deprecated"
                                | "track_caller"
                        )
                    )
                });
        if uncertain_item {
            continue;
        }
        let scope_ok = f.parent().is_some_and(|p| match p.kind() {
            "source_file" | "block" => true,
            "declaration_list" => p.parent().is_some_and(|m| m.kind() == "mod_item"),
            _ => false,
        });
        if scope_ok && qualifies(f, code) {
            let Some(name) = f.child_by_field_name("name") else {
                continue;
            };
            let spelling = &code[name.byte_range()];
            candidates.insert(spelling.strip_prefix(b"r#").unwrap_or(spelling), f);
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
        // A shorthand struct pattern binds the field name in the value
        // namespace, just like an ordinary identifier pattern.
        if !matches!(n.kind(), "identifier" | "shorthand_field_identifier") {
            continue;
        }
        // A raw identifier and its plain spelling name the same value.
        let spelling = &code[n.byte_range()];
        let text = spelling.strip_prefix(b"r#").unwrap_or(spelling);
        let Some(&func) = candidates.get(text) else {
            continue;
        };
        if func.child_by_field_name("name") != Some(n) && !is_plain_call_in_scope(n, func) {
            rejected.insert(text);
        }
    }
    candidates
        .into_iter()
        .filter(|(name, _)| !rejected.contains(name))
        .filter_map(|(_, f)| text_of(f.child_by_field_name("name")?, code))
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
            if info.rmw_rhs_from_pred
                && crate::cfg::rust_string_mutation::appends_constant(node, code, &functions)
            {
                info.rmw_rhs_from_pred = false;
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
