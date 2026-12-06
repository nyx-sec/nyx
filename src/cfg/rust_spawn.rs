//! Rust process spawns that run a fixed program and hand caller data to it
//! only as argv words: `Command::new("ping").arg("-c").arg("1").arg(host)`.
//!
//! `std::process::Command` and its async copies exec the program directly,
//! without a shell. For the explicitly modeled utilities below, a caller's
//! argv word can
//! only change what the program does by being read as an option.  A word
//! that cannot begin with `-` therefore injects nothing.  The node records
//! the spawn shape in [`super::CallMeta::argv_only_spawn`]; the taint engine
//! and `cfg-unguarded-sink` then ask of each value reaching the call whether
//! it can begin with `-`.  They answer from the binding that defines the
//! value ([`let_binding_facts`]), never from an inferred string prefix: a
//! slice (`&p[5..]`) or a call through `&mut` (`p.drain(..5)`) changes the
//! text without a definition the SSA form sees.

use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::node_str;
use crate::labels::{Cap, DataLabel, RuntimeLabelRule};
use tree_sitter::Node;

/// Builder calls that add argv words or connect a standard stream.  Any
/// other call before the process starts (`env`, `current_dir`, `pre_exec`)
/// can change what runs, so the chain is not proven.
const ARGV_METHODS: &[&str] = &["arg", "args", "stdin", "stdout", "stderr", "kill_on_drop"];

/// Calls that start the process.  Whatever follows works on its result.
const START_METHODS: &[&str] = &["output", "status", "spawn"];

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum ArgvUse {
    /// Option-like words may change the operation.
    CheckOptions,
    /// The program only prints its operands, or the complete argv is fixed by the code.
    NoCommandInput,
}

/// Return the argv semantics when `root` starts at least one process through a builder chain
/// `Command::new("<program>")` whose program [`is_argv_only_program`] and
/// whose calls before the start only add argv words or set streams, every
/// `Command::new` under `root` is such a chain, and no other call there is
/// a command sink.  The node's command label covers all of its calls, so
/// one unproven spawn keeps the whole node unproven.  Closures are bodies
/// of their own and are not searched.
pub(in crate::cfg) fn spawn_argv_use(
    root: Node,
    code: &[u8],
    extra: Option<&[RuntimeLabelRule]>,
) -> Option<ArgvUse> {
    let mut calls: Vec<Node> = Vec::new();
    let mut macros = Vec::new();
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        if n.fkind() == "closure_expression" && n.id() != root.id() {
            continue;
        }
        if n.fkind() == "call_expression" {
            calls.push(n);
        } else if n.fkind() == "macro_invocation" {
            macros.push(n);
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    let mut usage = ArgvUse::NoCommandInput;
    let mut chain_ids = rustc_hash::FxHashSet::default();
    let mut has_fixed_choice = false;
    let mut has_vector = false;
    for &call in &calls {
        let Some((constructor, program)) = command_new_program(call, code) else {
            if is_command_new(call, code) {
                return None;
            }
            continue;
        };
        let (ids, fixed_choice, vector) = started_chain(call, code)?;
        if vector
            && !matches!(
                constructor,
                "Command" | "std::process::Command" | "::std::process::Command"
            )
        {
            return None;
        }
        has_vector |= vector;
        // uptime also accepts a file operand on some platforms. Only its
        // entirely fixed argument lists qualify here.
        if !(is_argv_only_program(&program)
            || vector
                && matches!(
                    program.as_str(),
                    "uptime" | "/bin/uptime" | "/usr/bin/uptime"
                ))
        {
            return None;
        }
        has_fixed_choice |= fixed_choice;
        if !is_output_only_program(&program) && !fixed_choice {
            usage = ArgvUse::CheckOptions;
        }
        chain_ids.extend(ids);
    }
    if has_vector
        && macros.into_iter().any(|m| {
            // Only the two lists already inspected by started_chain may conceal
            // expressions in token trees. A sibling stream argument is separate.
            let Some(block) = m.parent().filter(|n| n.fkind() == "block") else {
                return true;
            };
            let Some(branch) = block.parent().and_then(|p| {
                if p.fkind() == "else_clause" {
                    p.parent()
                } else {
                    Some(p)
                }
            }) else {
                return true;
            };
            branch.fkind() != "if_expression"
                || !branch
                    .parent()
                    .filter(|n| n.fkind() == "arguments")
                    .and_then(|a| a.parent())
                    .is_some_and(|c| {
                        chain_ids.contains(&c.id())
                            && c.child_by_field_name("function")
                                .and_then(|f| f.child_by_field_name("field"))
                                .and_then(|m| node_str(m, code))
                                == Some("args")
                    })
        })
    {
        return None;
    }
    if chain_ids.is_empty() {
        return None;
    }
    let all_proven = calls.iter().all(|call| {
        if chain_ids.contains(&call.id()) {
            return true;
        }
        let Some(function) = call.child_by_field_name("function") else {
            return false;
        };
        // An aliased constructor may also start a process in the selector
        // or a sibling stream argument. Its receiver is outside this chain.
        if has_fixed_choice
            && function
                .child_by_field_name("field")
                .and_then(|method| node_str(method, code))
                .is_some_and(|method| START_METHODS.contains(&method))
        {
            return false;
        }
        node_str(function, code).is_none_or(|callee| {
            !crate::labels::classify_all("rust", callee, extra)
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::SHELL_ESCAPE)))
        })
    });
    all_proven.then_some(usage)
}

pub(super) fn is_output_only_program(program: &str) -> bool {
    matches!(program, "echo" | "/bin/echo" | "/usr/bin/echo")
}

/// Known utilities whose non-option operands are data. An arbitrary literal
/// executable can give its operands other semantics.
pub(super) fn is_argv_only_program(program: &str) -> bool {
    let name = program
        .strip_prefix("/usr/bin/")
        .or_else(|| program.strip_prefix("/bin/"))
        .unwrap_or(program);
    matches!(
        name,
        "cat" | "echo" | "file" | "ls" | "ping" | "sha256sum" | "stat" | "tail" | "wc"
    )
}

/// Whether `call` is `Command::new(..)`, through any module path.
fn is_command_new(call: Node, code: &[u8]) -> bool {
    let Some(f) = call.child_by_field_name("function") else {
        return false;
    };
    f.fkind() == "scoped_identifier"
        && f.child_by_field_name("name")
            .and_then(|n| node_str(n, code))
            .is_some_and(|n| n == "new")
        && f.child_by_field_name("path")
            .and_then(|p| node_str(p, code))
            .is_some_and(|p| p.rsplit("::").next() == Some("Command"))
}

/// The program of a `Command::new("<program>")` call whose only argument is
/// a string literal without escapes (`"\x73h"` is `sh`).
fn command_new_program<'a>(call: Node, code: &'a [u8]) -> Option<(&'a str, String)> {
    if !is_command_new(call, code) {
        return None;
    }
    let ty = call
        .child_by_field_name("function")?
        .child_by_field_name("path")?;
    let ty = node_str(ty, code)?;
    if !crate::cfg::rust_std_names::command_type(ty) {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    let mut cursor = args.walk();
    let named: Vec<Node> = args
        .named_children(&mut cursor)
        .filter(|n| !matches!(n.fkind(), "line_comment" | "block_comment"))
        .collect();
    let [lit] = named.as_slice() else {
        return None;
    };
    Some((ty, plain_string_literal(*lit, code)?))
}

/// Value of a Rust string literal that holds no escape sequence.
fn plain_string_literal(lit: Node, code: &[u8]) -> Option<String> {
    if !matches!(lit.fkind(), "string_literal" | "raw_string_literal") {
        return None;
    }
    let mut cursor = lit.walk();
    let mut content = String::new();
    for child in lit.named_children(&mut cursor) {
        if child.fkind() != "string_content" {
            return None;
        }
        content.push_str(node_str(child, code)?);
    }
    Some(content)
}

/// Ids of the calls of the builder chain that starts at `new_call` and
/// starts the process, or `None` when the chain calls anything else before
/// the start or does not start the process in this expression (it is bound
/// to a variable or passed on).
fn started_chain(new_call: Node, code: &[u8]) -> Option<(Vec<usize>, bool, bool)> {
    let mut has_vector = false;
    let mut has_choice = false;
    let mut all_fixed = true;
    let mut ids = vec![new_call.id()];
    let mut cur = new_call;
    loop {
        let parent = cur.parent()?;
        match parent.fkind() {
            "parenthesized_expression" => cur = parent,
            "field_expression"
                if parent.child_by_field_name("value").map(|v| v.id()) == Some(cur.id()) =>
            {
                let method = parent
                    .child_by_field_name("field")
                    .and_then(|f| node_str(f, code))?;
                let call = parent.parent().filter(|c| {
                    c.fkind() == "call_expression"
                        && c.child_by_field_name("function").map(|f| f.id()) == Some(parent.id())
                })?;
                ids.push(call.id());
                if START_METHODS.contains(&method) {
                    return (!has_choice || all_fixed).then_some((ids, has_choice, has_vector));
                }
                if !ARGV_METHODS.contains(&method) {
                    return None;
                }
                if matches!(method, "arg" | "args") {
                    let arg = only_child(call.child_by_field_name("arguments")?)?;
                    if matches!(arg.fkind(), "if_expression" | "match_expression") {
                        let fixed = crate::cfg::rust_std_names::fixed_command_methods_available()
                            && fixed_choice_words(arg, method == "args");
                        if !fixed {
                            if method != "args" || !fixed_vector_choice(arg, code) {
                                return None;
                            }
                            has_vector = true;
                        }
                        has_choice = true;
                    } else {
                        if !is_plain_word(arg, true, 0) {
                            return None;
                        }
                        all_fixed &= literal_words(arg, method == "args");
                    }
                }
                cur = call;
            }
            _ => return None,
        }
    }
}

fn only_child(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

/// A selector can depend on a request while every possible argv value is
/// fixed by the program. Keep calls inside the selector visible to the
/// enclosing sink check; macros and closures hide their contents from it.
fn fixed_choice_words(expr: Node, array: bool) -> bool {
    if expr.has_error() {
        return false;
    }
    let mut pending = vec![expr];
    while let Some(node) = pending.pop() {
        if matches!(
            node.fkind(),
            "macro_invocation"
                | "closure_expression"
                | "label"
                | "break_expression"
                | "continue_expression"
                | "return_expression"
                | "try_expression"
                | "yield_expression"
        ) {
            return false;
        }
        let mut cursor = node.walk();
        pending.extend(node.named_children(&mut cursor));
    }
    crate::cfg::language::rust_value_branch::value_tails(expr).is_some_and(|tails| {
        !tails.is_empty() && tails.into_iter().all(|tail| literal_words(tail, array))
    })
}

/// Direct vector literals in both arms of an if. An immutable local word
/// can select between authored literals without passing request text to argv.
fn fixed_vector_choice(expr: Node, code: &[u8]) -> bool {
    if expr.fkind() != "if_expression" || !crate::cfg::rust_std_names::standard_vector_arguments() {
        return false;
    }
    let Some(condition) = expr.child_by_field_name("condition") else {
        return false;
    };
    let mut pending = vec![condition];
    while let Some(n) = pending.pop() {
        if matches!(
            n.fkind(),
            "macro_invocation" | "closure_expression" | "let_condition" | "let_chain" | "block"
        ) {
            return false;
        }
        pending.extend(n.named_children(&mut n.walk()));
    }
    let Some(yes) = expr.child_by_field_name("consequence").and_then(only_child) else {
        return false;
    };
    let Some(no) = expr
        .child_by_field_name("alternative")
        .and_then(only_child)
        .filter(|n| n.fkind() == "block")
        .and_then(only_child)
    else {
        return false;
    };
    [yes, no].into_iter().all(|v| {
        if v.fkind() != "macro_invocation"
            || v.child_by_field_name("macro")
                .and_then(|m| node_str(m, code))
                != Some("vec")
        {
            return false;
        }
        let Some(tokens) = v
            .named_children(&mut v.walk())
            .find(|n| n.fkind() == "token_tree")
        else {
            return false;
        };
        let mut cursor = tokens.walk();
        let mut words = tokens.children(&mut cursor).filter(|n| !n.is_extra());
        if words.next().is_none_or(|n| n.fkind() != "[") {
            return false;
        }
        let mut need_word = true;
        for tok in words {
            match tok.fkind() {
                "]" => return true,
                "," if !need_word => need_word = true,
                "string_literal" | "raw_string_literal" if need_word => need_word = false,
                "identifier" if need_word && preceding_literal_choice(expr, tok, code) => {
                    need_word = false
                }
                _ => return false,
            }
        }
        false
    })
}

fn preceding_literal_choice(expr: Node, word: Node, code: &[u8]) -> bool {
    // A pattern between the outer let and this vector can bind a different word.
    let mut stmt = expr;
    loop {
        let Some(parent) = stmt.parent() else {
            return false;
        };
        match parent.fkind() {
            "block" => break,
            "arguments"
            | "call_expression"
            | "field_expression"
            | "parenthesized_expression"
            | "expression_statement"
            | "let_declaration" => stmt = parent,
            _ => return false,
        }
    }
    let Some(decl) = std::iter::successors(stmt.prev_named_sibling(), |n| n.prev_named_sibling())
        .find(|n| !n.is_extra())
        .filter(|n| n.fkind() == "let_declaration" && n.child_by_field_name("type").is_none())
    else {
        return false;
    };
    immutable_let_value(decl, code, node_str(word, code)).is_some_and(|v| {
        literal_words(v, false)
            || (matches!(v.fkind(), "if_expression" | "match_expression")
                && fixed_choice_words(v, false))
    })
}

fn literal_words(expr: Node, array: bool) -> bool {
    let expr = if expr.fkind() == "reference_expression" {
        let Some(value) = expr.child_by_field_name("value") else {
            return false;
        };
        value
    } else {
        expr
    };
    if array {
        let mut cursor = expr.walk();
        expr.fkind() == "array_expression"
            && expr.child_by_field_name("length").is_none()
            && expr
                .named_children(&mut cursor)
                .filter(|c| !c.is_extra())
                .all(|c| matches!(c.fkind(), "string_literal" | "raw_string_literal"))
    } else {
        matches!(expr.fkind(), "string_literal" | "raw_string_literal")
    }
}

fn is_plain_word(e: Node, array_ok: bool, depth: u32) -> bool {
    if depth > 8 {
        return false;
    }
    match e.fkind() {
        "identifier" | "string_literal" | "raw_string_literal" => true,
        "reference_expression" => e
            .child_by_field_name("value")
            .is_some_and(|v| is_plain_word(v, array_ok, depth + 1)),
        "array_expression" if array_ok => {
            let mut cursor = e.walk();
            e.named_children(&mut cursor)
                .filter(|c| !matches!(c.fkind(), "line_comment" | "block_comment"))
                .all(|c| is_plain_word(c, false, depth + 1))
        }
        _ => false,
    }
}

/// Facts about the binding the statement `stmt` of a CFG node makes, when
/// it is a `let` that binds the one name `defines`, not `mut`:
///
/// * whether its value cannot begin with `-` (the first of the pair): an
///   absolute path from a canonicalising call (`path.canonicalize()?`,
///   `fs::canonicalize(p)`, or a `match` on one whose arms yield the `Ok` /
///   `Some` binding or leave the function), a string literal, or a
///   `format!` whose template begins with literal text other than `-`;
/// * whether its value is another name or a reference to one (`let q =
///   &p;`), so it holds that name's text (the second).
///
/// An immutable binding keeps its value for its whole scope, whatever the
/// code does with references to it.  A `let mut` binding can change through
/// a call the SSA form does not see as a definition (`p.drain(..5)`), so it
/// gets neither fact.
pub(in crate::cfg) fn let_binding_facts(
    stmt: Node,
    code: &[u8],
    defines: Option<&str>,
) -> (bool, bool) {
    match immutable_let_value(stmt, code, defines) {
        Some(value) => (
            expr_cannot_start_with_dash(value, code, 0),
            is_name_copy(value, 0),
        ),
        None => (false, false),
    }
}

/// The value of the immutable `let` of the one name `defines` that `stmt`
/// is or wraps.
fn immutable_let_value<'t>(stmt: Node<'t>, code: &[u8], defines: Option<&str>) -> Option<Node<'t>> {
    let defines = defines?;
    let decl = if stmt.fkind() == "let_declaration" {
        stmt
    } else {
        let mut cursor = stmt.walk();
        stmt.named_children(&mut cursor)
            .find(|c| c.fkind() == "let_declaration")?
    };
    let mut cursor = decl.walk();
    if decl
        .children(&mut cursor)
        .any(|c| c.fkind() == "mutable_specifier")
    {
        return None;
    }
    let pattern = decl.child_by_field_name("pattern")?;
    if pattern.fkind() != "identifier" || node_str(pattern, code) != Some(defines) {
        return None;
    }
    decl.child_by_field_name("value")
}

/// A name, or a shared reference to one, through parentheses.
fn is_name_copy(e: Node, depth: u32) -> bool {
    if depth > 8 {
        return false;
    }
    match e.fkind() {
        "identifier" => true,
        "parenthesized_expression" => e
            .named_child(0)
            .is_some_and(|inner| is_name_copy(inner, depth + 1)),
        "reference_expression" => {
            let mut cursor = e.walk();
            let named: Vec<Node> = e.named_children(&mut cursor).collect();
            matches!(named.as_slice(), [inner] if is_name_copy(*inner, depth + 1))
        }
        _ => false,
    }
}

fn expr_cannot_start_with_dash(e: Node, code: &[u8], depth: u32) -> bool {
    if depth > 8 {
        return false;
    }
    match e.fkind() {
        "parenthesized_expression"
        | "reference_expression"
        | "try_expression"
        | "await_expression" => e
            .named_child(0)
            .is_some_and(|inner| expr_cannot_start_with_dash(inner, code, depth + 1)),
        "string_literal" | "raw_string_literal" => {
            plain_string_literal(e, code).is_some_and(|s| !s.starts_with('-'))
        }
        "macro_invocation" => format_template_head(e, code)
            .and_then(|head| head.chars().next())
            .is_some_and(|c| c != '-'),
        "call_expression" => crate::cfg::rust_std_names::canonical_path_call(e, code),
        "match_expression" => {
            e.child_by_field_name("value").is_some_and(|scrutinee| {
                scrutinee.fkind() == "call_expression"
                    && expr_cannot_start_with_dash(scrutinee, code, depth + 1)
            }) && e
                .child_by_field_name("body")
                .is_some_and(|body| arms_yield_binding_or_leave(body, code))
        }
        _ => false,
    }
}

/// Every arm of a `match` on a `Result` / `Option` either yields the single
/// name its `Ok(x)` / `Some(x)` pattern binds or leaves the function, the
/// loop or the program (`Err(_) => return resp`).
fn arms_yield_binding_or_leave(body: Node, code: &[u8]) -> bool {
    let mut cursor = body.walk();
    let arms: Vec<Node> = body
        .named_children(&mut cursor)
        .filter(|a| a.fkind() == "match_arm")
        .collect();
    !arms.is_empty()
        && arms.iter().all(|arm| {
            let Some(value) = arm.child_by_field_name("value") else {
                return false;
            };
            diverges(value, code)
                || arm_binding(*arm, code).is_some_and(|name| {
                    value.fkind() == "identifier" && node_str(value, code) == Some(name)
                })
        })
}

/// The spans of the patterns of the arms of the `match` expression `mat`
/// that yield their own `Ok(x)` / `Some(x)` binding (`Ok(p) => p`).  When
/// the whole `match` cannot begin with `-` ([`let_binding_facts`]), the
/// name each of these patterns binds cannot either.
pub(in crate::cfg) fn binding_arm_patterns(mat: Node, code: &[u8]) -> Vec<(usize, usize)> {
    let Some(body) = mat.child_by_field_name("body") else {
        return Vec::new();
    };
    let mut cursor = body.walk();
    body.named_children(&mut cursor)
        .filter(|arm| arm.fkind() == "match_arm")
        .filter(|arm| {
            arm_binding(*arm, code).is_some_and(|name| {
                arm.child_by_field_name("value")
                    .is_some_and(|v| v.fkind() == "identifier" && node_str(v, code) == Some(name))
            })
        })
        .filter_map(|arm| arm.child_by_field_name("pattern"))
        .map(|p| (p.start_byte(), p.end_byte()))
        .collect()
}

/// The name an arm pattern `Ok(x)` / `Some(x)` binds.
fn arm_binding<'c>(arm: Node, code: &'c [u8]) -> Option<&'c str> {
    let pattern = arm.child_by_field_name("pattern")?;
    let tuple = if pattern.fkind() == "tuple_struct_pattern" {
        pattern
    } else {
        pattern.named_child(0)?
    };
    if tuple.fkind() != "tuple_struct_pattern" {
        return None;
    }
    let ty = tuple.child_by_field_name("type")?;
    if !matches!(node_str(ty, code)?, "Ok" | "Some") {
        return None;
    }
    let mut cursor = tuple.walk();
    let inner: Vec<Node> = tuple
        .named_children(&mut cursor)
        .filter(|c| c.id() != ty.id())
        .collect();
    match inner.as_slice() {
        [name] if name.fkind() == "identifier" => node_str(*name, code),
        _ => None,
    }
}

/// An arm value that never yields: `return`, `break`, `continue`, a
/// panicking macro, or a block that ends in one of them.
fn diverges(value: Node, code: &[u8]) -> bool {
    match value.fkind() {
        "return_expression" | "break_expression" | "continue_expression" => true,
        "macro_invocation" => value
            .child_by_field_name("macro")
            .and_then(|m| node_str(m, code))
            .is_some_and(|m| matches!(m, "panic" | "unreachable" | "todo" | "unimplemented")),
        "expression_statement" => value.named_child(0).is_some_and(|e| diverges(e, code)),
        "block" => {
            let mut cursor = value.walk();
            value
                .named_children(&mut cursor)
                .filter(|c| !matches!(c.fkind(), "line_comment" | "block_comment"))
                .last()
                .is_some_and(|last| diverges(last, code))
        }
        _ => false,
    }
}

/// Literal text a `format!` template begins with, up to its first hole.
/// `None` for any other macro, a template that begins with a hole, or one
/// whose first fragment holds an escape.
fn format_template_head(mac: Node, code: &[u8]) -> Option<String> {
    let name = mac
        .child_by_field_name("macro")
        .and_then(|m| node_str(m, code))?;
    if !crate::cfg::rust_std_names::format_macro(name) {
        return None;
    }
    let mut cursor = mac.walk();
    let tt = mac
        .named_children(&mut cursor)
        .find(|c| c.fkind() == "token_tree")?;
    let mut tt_cursor = tt.walk();
    let template = tt.named_children(&mut tt_cursor).next()?;
    let text = plain_string_literal(template, code)?;
    let head: String = text.chars().take_while(|&c| c != '{' && c != '}').collect();
    (!head.is_empty()).then_some(head)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The binding facts of the first `let` in `fn f() { <body> }`, asked
    /// for the name it binds.
    fn first_let_facts(body: &str) -> (bool, bool) {
        let src = format!("fn f() {{\n    {body}\n}}\n");
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src.as_bytes(), None).unwrap();
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "let_declaration" {
                let name = n
                    .child_by_field_name("pattern")
                    .and_then(|p| p.utf8_text(src.as_bytes()).ok())
                    .map(|t| t.trim_start_matches("mut ").to_string());
                return let_binding_facts(n, src.as_bytes(), name.as_deref());
            }
            let mut cursor = n.walk();
            let children: Vec<Node> = n.children(&mut cursor).collect();
            stack.extend(children.into_iter().rev());
        }
        panic!("no let in {body}");
    }

    fn first_let_cannot_start_with_dash(body: &str) -> bool {
        first_let_facts(body).0
    }

    #[test]
    fn bindings_that_cannot_start_with_dash() {
        for body in [
            "let p = match std::path::Path::new(raw).canonicalize() { Ok(p) => p, Err(_) => return };",
            "let p = match std::fs::canonicalize(&raw) { Ok(c) => c, Err(e) => panic!(\"{e}\") };",
            "let p = std::path::Path::new(raw).canonicalize()?;",
            "let p = std::fs::canonicalize(&raw)?;",
            "let s = format!(\"/srv/data/{}\", name);",
            "let s = \"report.txt\";",
        ] {
            assert!(first_let_cannot_start_with_dash(body), "{body}");
        }
    }

    #[test]
    fn bindings_that_may_start_with_dash() {
        for body in [
            // A mutable binding can change before the spawn, also through a
            // call the SSA form does not see (`p.drain(..5)`).
            "let mut p = path.canonicalize()?;",
            "let mut s = format!(\"/srv/{}\", name);",
            // The fallback arm yields a value the proof knows nothing about.
            "let p = match path.canonicalize() { Ok(p) => p, Err(_) => raw };",
            // The template begins with the caller's value or with a dash.
            "let s = format!(\"{}/x\", name);",
            "let s = format!(\"-{}\", name);",
            "let s = \"--all\";",
            // Not a canonicalising call.
            "let p = path.to_path_buf();",
            "let p = custom.canonicalize()?;",
            "let p = tool::canonicalize(raw)?;",
            "let p = raw.trim().to_string();",
            // A slice drops the literal head.
            "let q = &p[5..];",
        ] {
            assert!(!first_let_cannot_start_with_dash(body), "{body}");
        }
    }

    #[test]
    fn copies_of_a_name() {
        for body in ["let q = p;", "let q = &p;", "let q = (&p);"] {
            assert!(first_let_facts(body).1, "{body}");
        }
        for body in [
            "let mut q = p;",
            "let q = &mut p;",
            "let q = &p[5..];",
            "let q = p.trim();",
            "let (q, r) = (p, s);",
        ] {
            assert!(!first_let_facts(body).1, "{body}");
        }
    }
}
