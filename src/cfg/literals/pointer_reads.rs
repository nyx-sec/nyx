//! C / C++ pointer reads of one CFG node, for the use-after-free check of the
//! resource pass.

use super::argument_shapes::{is_c_unevaluated_operand, peel_c_value_wrappers};
use super::call_nodes::call_ident_of;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use crate::cfg::{AggregateSlot, BodyCfg, PassedPointer, PointerReads};
use std::collections::HashMap;
use std::collections::HashSet;
use tree_sitter::Node;

/// Deeper expressions are left unread rather than risking the stack.
const MAX_DEPTH: usize = 128;

/// Whether an expression is evaluated for its value or only names storage
/// whose address `&` takes (`&p->f`, `&p[i]`, `&s.f` read nothing).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ctx {
    Value,
    Address,
}

/// The pointer reads of the node expression `scope`; `None` when there are
/// none.  `is_return` marks the `return` statement of a Return node.
pub(in crate::cfg) fn extract_c_pointer_reads(
    scope: Node,
    is_return: bool,
    lang: &str,
    code: &[u8],
) -> Option<Box<PointerReads>> {
    let mut out = PointerReads::default();
    let expression = if scope.fkind() == "expression_statement" {
        scope.named_child(0).unwrap_or(scope)
    } else {
        scope
    };
    let binding = if expression.fkind() == "declaration" {
        let mut cursor = expression.walk();
        let mut declarators = expression
            .named_children(&mut cursor)
            .filter(|c| c.fkind() == "init_declarator");
        let first = declarators.next();
        first.filter(|_| declarators.next().is_none())
    } else {
        Some(expression)
    };
    if let Some(binding) = binding {
        let value = match binding.fkind() {
            "init_declarator" => binding.child_by_field_name("value"),
            "assignment_expression" => {
                out.stored = binding
                    .child_by_field_name("left")
                    .and_then(|lhs| aggregate_slot(lhs, code));
                (binding
                    .child_by_field_name("operator")
                    .is_some_and(|op| op.fkind() == "="))
                .then(|| binding.child_by_field_name("right"))
                .flatten()
            }
            _ => None,
        };
        if let Some(value) = value.map(peel_c_value_wrappers) {
            out.copied = plain_name(value, code);
            out.loaded = aggregate_slot(value, code);
        }
    }
    walk(scope, Ctx::Value, lang, code, 0, &mut out);
    if is_return && scope.fkind() == "return_statement" {
        let mut cursor = scope.walk();
        out.returned = scope
            .named_children(&mut cursor)
            .find(|c| !c.is_extra())
            .and_then(|value| plain_name(peel_c_value_wrappers(value), code));
    }
    let empty = out.deref.is_empty()
        && out.copied.is_none()
        && out.loaded.is_none()
        && out.stored.is_none()
        && out.projected_args.is_empty()
        && out.passed.is_empty()
        && out.addressed.is_empty()
        && out.returned.is_none();
    (!empty).then(|| Box::new(out))
}

fn aggregate_slot(node: Node, code: &[u8]) -> Option<AggregateSlot> {
    let node = peel_c_value_wrappers(node);
    let owner = plain_name(
        peel_c_value_wrappers(node.child_by_field_name("argument")?),
        code,
    )?;
    let key = match node.fkind() {
        "field_expression" => Some(text_of(node.child_by_field_name("field")?, code)?),
        "subscript_expression" => {
            let index = node.child_by_field_name("index").or_else(|| {
                let indices = node.child_by_field_name("indices")?;
                (indices.named_child_count() == 1)
                    .then(|| indices.named_child(0))
                    .flatten()
            })?;
            crate::cfg::parse_int_literal(index, code).map(|index| format!("[{index}]"))
        }
        "pointer_expression" if node.child_by_field_name("operator")?.fkind() == "*" => {
            Some("[0]".into())
        }
        _ => return None,
    };
    Some(AggregateSlot { owner, key })
}

fn walk(n: Node, ctx: Ctx, lang: &str, code: &[u8], depth: usize, out: &mut PointerReads) {
    // A lambda body or a nested block runs elsewhere, not as part of this
    // node; an unevaluated operand never runs.  A lambda that captures a
    // name by reference can store into it whenever it is called.
    if n.fkind() == "lambda_expression" {
        record_reference_captures(n, code, out);
        return;
    }
    if depth > MAX_DEPTH
        || matches!(n.fkind(), "compound_statement" | "ERROR")
        || is_c_unevaluated_operand(n, code)
    {
        return;
    }
    let depth = depth + 1;
    match n.fkind() {
        "pointer_expression" => {
            let Some(arg) = n.child_by_field_name("argument") else {
                return;
            };
            if n.child_by_field_name("operator").map(|o| o.fkind()) == Some("&") {
                if let Some(name) = plain_name(peel_parens(arg), code) {
                    push(&mut out.addressed, name);
                }
                walk(arg, Ctx::Address, lang, code, depth, out);
            } else {
                if ctx == Ctx::Value
                    && let Some(name) = pointer_base(arg, code)
                {
                    push(&mut out.deref, name);
                }
                walk(arg, Ctx::Value, lang, code, depth, out);
            }
        }
        "field_expression" => {
            let Some(arg) = n.child_by_field_name("argument") else {
                return;
            };
            if n.child_by_field_name("operator").map(|o| o.fkind()) == Some("->") {
                if ctx == Ctx::Value
                    && let Some(name) = pointer_base(arg, code)
                {
                    push(&mut out.deref, name);
                }
                walk(arg, Ctx::Value, lang, code, depth, out);
            } else {
                walk(arg, ctx, lang, code, depth, out);
            }
        }
        "subscript_expression" => {
            let arg = n.child_by_field_name("argument");
            if let Some(arg) = arg {
                if ctx == Ctx::Value
                    && let Some(name) = pointer_base(arg, code)
                {
                    push(&mut out.deref, name);
                }
                walk(arg, ctx, lang, code, depth, out);
            }
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                if Some(child) != arg {
                    walk(child, Ctx::Value, lang, code, depth, out);
                }
            }
        }
        "parenthesized_expression" => {
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                walk(child, ctx, lang, code, depth, out);
            }
        }
        "cast_expression" => {
            if let Some(value) = n.child_by_field_name("value") {
                walk(value, ctx, lang, code, depth, out);
            }
        }
        kind => {
            if matches!(kind, "call_expression" | "delete_expression") {
                record_passed(n, lang, code, out);
            }
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                walk(child, Ctx::Value, lang, code, depth, out);
            }
        }
    }
}

/// Add to `out.addressed` the names a C++ lambda captures by reference:
/// `[&p]`, and with a `[&]` default every name its body mentions.
fn record_reference_captures(lambda: Node, code: &[u8], out: &mut PointerReads) {
    let Some(captures) = lambda.child_by_field_name("captures") else {
        return;
    };
    let mut by_reference_default = false;
    let mut after_ampersand = false;
    let mut cursor = captures.walk();
    for child in captures.children(&mut cursor) {
        match child.fkind() {
            "lambda_default_capture" => {
                by_reference_default |= text_of(child, code).is_some_and(|t| t.trim() == "&");
            }
            "identifier" if after_ampersand => {
                if let Some(name) = text_of(child, code) {
                    push(&mut out.addressed, name);
                }
            }
            _ => {}
        }
        after_ampersand = child.fkind() == "&";
    }
    if !by_reference_default {
        return;
    }
    let Some(body) = lambda.child_by_field_name("body") else {
        return;
    };
    let mut stack = vec![(body, 0usize)];
    while let Some((n, depth)) = stack.pop() {
        if n.fkind() == "identifier" {
            if let Some(name) = text_of(n, code) {
                push(&mut out.addressed, name);
            }
            continue;
        }
        if depth >= MAX_DEPTH {
            continue;
        }
        let mut cursor = n.walk();
        for child in n.named_children(&mut cursor) {
            stack.push((child, depth + 1));
        }
    }
}

/// The pointers a call (or C++ `delete`) receives into a named block.
fn record_passed(call: Node, lang: &str, code: &[u8], out: &mut PointerReads) {
    let Some(callee) = call_ident_of(call, lang, code) else {
        return;
    };
    let mut cursor = call.walk();
    let args: Vec<Node> = if call.fkind() == "delete_expression" {
        call.named_children(&mut cursor)
            .filter(|c| !c.is_extra())
            .collect()
    } else {
        match call.child_by_field_name("arguments") {
            Some(list) => list
                .named_children(&mut cursor)
                .filter(|c| !c.is_extra())
                .collect(),
            None => return,
        }
    };
    for (pos, arg) in args.into_iter().enumerate() {
        let value = peel_c_value_wrappers(arg);
        if let Some(slot) = aggregate_slot(value, code) {
            out.projected_args.push((callee.clone(), pos, slot));
        }
        let entry = if let Some(name) = plain_name(value, code) {
            Some((name, true))
        } else if value.fkind() == "binary_expression" {
            pointer_base(value, code).map(|name| (name, false))
        } else if value.fkind() == "pointer_expression"
            && value.child_by_field_name("operator").map(|o| o.fkind()) == Some("&")
        {
            value
                .child_by_field_name("argument")
                .and_then(|part| addressed_block(part, code))
                .map(|name| (name, false))
        } else {
            None
        };
        if let Some((name, whole)) = entry {
            let item = PassedPointer {
                callee: callee.clone(),
                name,
                whole,
                arg: pos,
            };
            if !out.passed.contains(&item) {
                out.passed.push(item);
            }
        }
    }
}

/// The name whose block `&part` points into: `p` for `p[i]`, `p->m` and
/// `p->a.b`.
fn addressed_block(part: Node, code: &[u8]) -> Option<String> {
    let part = peel_parens(part);
    match part.fkind() {
        "subscript_expression" => pointer_base(part.child_by_field_name("argument")?, code),
        "field_expression" => {
            let arg = part.child_by_field_name("argument")?;
            match part.child_by_field_name("operator")?.fkind() {
                "->" => pointer_base(arg, code),
                "." => addressed_block(arg, code),
                _ => None,
            }
        }
        _ => None,
    }
}

/// The name a dereferenced expression points with: `p` in `*p`, `p[i]`,
/// `p->f`, `*(p + i)`, `*p++` and through parentheses and pointer casts.
fn pointer_base(expr: Node, code: &[u8]) -> Option<String> {
    let expr = peel_c_value_wrappers(expr);
    match expr.fkind() {
        "identifier" => text_of(expr, code),
        "update_expression" => plain_name(
            peel_c_value_wrappers(expr.child_by_field_name("argument")?),
            code,
        ),
        "binary_expression" => {
            let op = expr.child_by_field_name("operator")?.fkind();
            let left = expr.child_by_field_name("left").map(peel_c_value_wrappers);
            let right = expr.child_by_field_name("right").map(peel_c_value_wrappers);
            match op {
                "+" => left
                    .and_then(|l| plain_name(l, code))
                    .or_else(|| right.and_then(|r| plain_name(r, code))),
                "-" => left.and_then(|l| plain_name(l, code)),
                _ => None,
            }
        }
        _ => None,
    }
}

fn plain_name(node: Node, code: &[u8]) -> Option<String> {
    (node.fkind() == "identifier")
        .then(|| text_of(node, code))
        .flatten()
}

fn peel_parens(node: Node) -> Node {
    let mut cur = node;
    while cur.fkind() == "parenthesized_expression" && cur.named_child_count() == 1 {
        match cur.named_child(0) {
            Some(inner) => cur = inner,
            None => break,
        }
    }
    cur
}

fn push(list: &mut Vec<String>, name: String) {
    if !list.contains(&name) {
        list.push(name);
    }
}

/// Settle the pointer reads of every C / C++ body once the whole file is
/// lowered.
///
/// - A name whose address the body takes somewhere (`&p`, `load(&p)`), or
///   that the body declares more than once (a parameter or local shadowed in
///   a nested block), has no reads: a write through that address can happen
///   at any later node, and the analysis keys pointers by name, so no node
///   can tell what such a pointer holds.
/// - A pointer handed to a function this file defines, at a parameter that
///   function never evaluates beyond testing its value, reaches no memory
///   through that call (`log_freed(p)` with a body that ignores `p`).
pub(in crate::cfg) fn drop_address_taken_pointer_reads(
    bodies: &mut [BodyCfg],
    lang: &str,
    root: Node,
    code: &[u8],
) {
    let has_reads = |body: &BodyCfg| {
        body.graph
            .node_weights()
            .any(|info| info.pointer_reads.is_some())
    };
    if !matches!(lang, "c" | "cpp") || !bodies.iter().any(has_reads) {
        return;
    }
    let ignored = ignored_params(bodies, root, code);
    for body in bodies.iter_mut() {
        if !has_reads(body) {
            continue;
        }
        let mut taken: HashSet<String> = HashSet::new();
        for info in body.graph.node_weights() {
            taken.extend(info.call.out_param_names.iter().cloned());
            if let Some(reads) = info.pointer_reads.as_deref() {
                taken.extend(reads.addressed.iter().cloned());
            }
        }
        if let Some(func) = root.descendant_for_byte_range(body.meta.span.0, body.meta.span.1)
            && func.fkind() == "function_definition"
        {
            taken.extend(redeclared_names(func, &body.meta.params, code));
        }
        if taken.is_empty() && ignored.is_empty() {
            continue;
        }
        let ignores = |p: &PassedPointer| {
            ignored
                .get(p.callee.as_str())
                .and_then(|params| params.get(p.arg))
                .copied()
                .unwrap_or(false)
        };
        for info in body.graph.node_weights_mut() {
            let Some(reads) = info.pointer_reads.as_deref_mut() else {
                continue;
            };
            reads.deref.retain(|n| !taken.contains(n));
            reads
                .passed
                .retain(|p| !taken.contains(&p.name) && !ignores(p));
            if reads.returned.as_ref().is_some_and(|n| taken.contains(n)) {
                reads.returned = None;
            }
        }
    }
}

/// For each function the file defines, by name: per parameter, whether its
/// body never evaluates it beyond testing its value (`if (p)`, `p == q`,
/// `(void)p`).  An unnamed parameter is never used.  Parameters are read
/// from the definition's own parameter list, so a position always means
/// the same argument at a call; arguments from a `...` on are left out.
/// Only plain `name(..)` definitions count, so a call never matches a
/// method of some other class.  A name defined by more than one body
/// (alternative definitions under `#if`) keeps a parameter only when every
/// body ignores it, and a parameter named in a file-scope macro is used.
fn ignored_params(bodies: &[BodyCfg], root: Node, code: &[u8]) -> HashMap<String, Vec<bool>> {
    let mut out: HashMap<String, Vec<bool>> = HashMap::new();
    let mut unreadable: HashSet<String> = HashSet::new();
    let mut macros: Option<Vec<&str>> = None;
    for body in bodies {
        let Some(name) = body.meta.name.as_deref() else {
            continue;
        };
        if unreadable.contains(name) {
            continue;
        }
        let ignored = root
            .descendant_for_byte_range(body.meta.span.0, body.meta.span.1)
            .filter(|f| f.fkind() == "function_definition")
            .and_then(|func| {
                let block = func.child_by_field_name("body")?;
                let params = declared_params(func, name, code)?;
                if block.has_error() {
                    return None;
                }
                let macros = macros.get_or_insert_with(|| macro_bodies(root, code));
                Some(
                    params
                        .iter()
                        .map(|p| {
                            p.as_deref().is_none_or(|p| {
                                !evaluates(block, p, code, 0)
                                    && !macros.iter().any(|m| mentions_word(m, p))
                            })
                        })
                        .collect::<Vec<bool>>(),
                )
            });
        let Some(ignored) = ignored else {
            // A definition this cannot read hides what the others show.
            out.remove(name);
            unreadable.insert(name.to_string());
            continue;
        };
        match out.get_mut(name) {
            Some(prev) => {
                let len = prev.len().min(ignored.len());
                prev.truncate(len);
                for (keep, now) in prev.iter_mut().zip(ignored) {
                    *keep &= now;
                }
            }
            None => {
                out.insert(name.to_string(), ignored);
            }
        }
    }
    out.retain(|_, params| params.iter().any(|ignored| *ignored));
    out
}

/// The parameter names of the C / C++ function definition `func` in order,
/// `None` for an unnamed one, up to a `...`.  `None` when the definition is
/// not a plain `name(..)` or its list holds anything else (a K&R list).
fn declared_params(func: Node, name: &str, code: &[u8]) -> Option<Vec<Option<String>>> {
    let mut d = func.child_by_field_name("declarator")?;
    for _ in 0..16 {
        if d.fkind() == "function_declarator" {
            break;
        }
        d = d.child_by_field_name("declarator").or_else(|| {
            let mut cursor = d.walk();
            d.named_children(&mut cursor)
                .find(|c| !matches!(c.fkind(), "type_qualifier" | "ms_pointer_modifier"))
        })?;
    }
    let declared = d.child_by_field_name("declarator")?;
    if declared.fkind() != "identifier" || text_of(declared, code).as_deref() != Some(name) {
        return None;
    }
    let list = d.child_by_field_name("parameters")?;
    let mut out = Vec::new();
    let mut cursor = list.walk();
    for param in list.named_children(&mut cursor) {
        match param.fkind() {
            "parameter_declaration" | "optional_parameter_declaration" => {
                out.push(
                    param
                        .child_by_field_name("declarator")
                        .and_then(|d| declared_name(d, code)),
                );
            }
            "variadic_parameter_declaration" | "variadic_parameter" => break,
            "comment" => {}
            _ => return None,
        }
    }
    Some(out)
}

/// Whether `node` evaluates the name `name` beyond testing its value.  An
/// unevaluated operand (`sizeof *p`) does not run, and a mention in
/// preprocessor text the grammar leaves unparsed counts as a use.
fn evaluates(node: Node, name: &str, code: &[u8], depth: usize) -> bool {
    if depth > MAX_DEPTH {
        return true;
    }
    match node.fkind() {
        "identifier" => {
            return text_of(node, code).as_deref() == Some(name) && !only_tested(node, code);
        }
        "preproc_arg" => {
            return node
                .utf8_text(code)
                .is_ok_and(|text| mentions_word(text, name));
        }
        _ => {}
    }
    if is_c_unevaluated_operand(node, code) {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .any(|child| evaluates(child, name, code, depth + 1))
}

/// Whether the identifier `ident` only has its value tested: it is a
/// branch or loop condition, a comparison or logical operand, or cast to
/// `void`.
fn only_tested(ident: Node, code: &[u8]) -> bool {
    let mut child = ident;
    let mut parent = ident.parent();
    while let Some(p) = parent
        && p.fkind() == "parenthesized_expression"
    {
        child = p;
        parent = p.parent();
    }
    let Some(parent) = parent else {
        return false;
    };
    match parent.fkind() {
        "binary_expression" => parent.child_by_field_name("operator").is_some_and(|op| {
            matches!(
                op.fkind(),
                "==" | "!=" | "<" | ">" | "<=" | ">=" | "&&" | "||"
            )
        }),
        "unary_expression" => parent
            .child_by_field_name("operator")
            .is_some_and(|op| op.fkind() == "!"),
        "if_statement" | "while_statement" | "do_statement" | "conditional_expression" => {
            parent.child_by_field_name("condition") == Some(child)
        }
        "condition_clause" => parent.child_by_field_name("value") == Some(child),
        "cast_expression" => parent
            .child_by_field_name("type")
            .and_then(|t| t.utf8_text(code).ok())
            .is_some_and(|t| t.trim() == "void"),
        _ => false,
    }
}

/// The replacement text of every macro the file defines outside function
/// bodies.
fn macro_bodies<'a>(root: Node, code: &'a [u8]) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut stack = vec![(root, 0usize)];
    while let Some((n, depth)) = stack.pop() {
        if depth > MAX_DEPTH {
            continue;
        }
        match n.fkind() {
            "preproc_def" | "preproc_function_def" => {
                if let Some(text) = n
                    .child_by_field_name("value")
                    .and_then(|v| v.utf8_text(code).ok())
                {
                    out.push(text);
                }
            }
            "function_definition" | "compound_statement" | "field_declaration_list" => {}
            _ => {
                let mut cursor = n.walk();
                for child in n.named_children(&mut cursor) {
                    stack.push((child, depth + 1));
                }
            }
        }
    }
    out
}

/// Whether `text` holds `word` as a whole C identifier.
fn mentions_word(text: &str, word: &str) -> bool {
    let is_ident = |c: char| c == '_' || c.is_ascii_alphanumeric();
    text.match_indices(word).any(|(at, _)| {
        let before = text[..at].chars().next_back();
        let after = text[at + word.len()..].chars().next();
        !before.is_some_and(is_ident) && !after.is_some_and(is_ident)
    })
}

/// Names the C / C++ function `func` declares more than once, counting its
/// parameters: `void f(char *p) { for (..) { char *p = ..; } }`.  Nested
/// functions, lambdas and the parameter lists of local prototypes are not
/// part of the function's own scopes.
fn redeclared_names(func: Node, params: &[String], code: &[u8]) -> Vec<String> {
    let Some(body) = func.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut seen: HashSet<String> = params.iter().cloned().collect();
    let mut twice: Vec<String> = Vec::new();
    let mut note = |name: String| {
        if !seen.insert(name.clone()) && !twice.contains(&name) {
            twice.push(name);
        }
    };
    let mut stack = vec![(body, 0usize)];
    while let Some((n, depth)) = stack.pop() {
        if depth > MAX_DEPTH
            || matches!(
                n.fkind(),
                "function_definition"
                    | "lambda_expression"
                    | "parameter_list"
                    | "field_declaration_list"
            )
        {
            continue;
        }
        if matches!(n.fkind(), "declaration" | "for_range_loop") {
            let mut cursor = n.walk();
            for declarator in n.children_by_field_name("declarator", &mut cursor) {
                if let Some(name) = declared_name(declarator, code) {
                    note(name);
                }
            }
        }
        let mut cursor = n.walk();
        for child in n.named_children(&mut cursor) {
            stack.push((child, depth + 1));
        }
    }
    twice
}

/// The identifier a C / C++ declarator introduces: `p` in `p`, `*p`,
/// `p[4]`, `*p = ..`, `&p` and `(*p)`.
fn declared_name(declarator: Node, code: &[u8]) -> Option<String> {
    let mut d = declarator;
    for _ in 0..16 {
        match d.fkind() {
            "identifier" => return text_of(d, code),
            "init_declarator"
            | "pointer_declarator"
            | "array_declarator"
            | "reference_declarator"
            | "attributed_declarator"
            | "parenthesized_declarator" => {
                d = d.child_by_field_name("declarator").or_else(|| {
                    let mut cursor = d.walk();
                    d.named_children(&mut cursor)
                        .find(|c| !matches!(c.fkind(), "type_qualifier" | "ms_pointer_modifier"))
                })?;
            }
            _ => return None,
        }
    }
    None
}
