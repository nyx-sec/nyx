//! Authentication and authorization decisions in returned HTTP responses.
mod denial;
use super::helpers::node_str;
use super::language::rust_returns::{resolved_functions, standard_name, standard_string_type};
use super::rust_format_dirs::{StringAccessor, accessor, method};
use super::rust_shell_words::{immutable_local, literal};
use crate::rust_resolve::has_uncertain_attribute;
use crate::summary::GlobalSummaries;
use std::cell::LazyCell;
use std::collections::HashMap;
use std::path::Path;
use tree_sitter::Node;

#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum ResponseOrHeader {
    KeyedHeader,
    Denial,
    Success,
}

fn one(node: Node) -> Option<Node> {
    let mut cursor = node.walk();
    let mut children = node.named_children(&mut cursor).filter(|n| !n.is_extra());
    let first = children.next()?;
    children.next().is_none().then_some(first)
}

/// Called only for concrete inherent methods whose transfer has already proven
/// that a standard string is copied from the receiver or stored in the response.
pub(super) fn method_role(
    function: Node,
    code: &[u8],
    string: bool,
    status: Option<u16>,
) -> Option<ResponseOrHeader> {
    let methods = function.parent()?;
    let implementation = methods.parent()?;
    if has_uncertain_attribute(function, code)
        || has_uncertain_attribute(implementation, code)
        || crate::rust_resolve::uncertain_module_body(methods, code)
        || crate::rust_resolve::uncertain_module_body(implementation.parent()?, code)
    {
        return None;
    }
    if let Some(status) = status {
        return match status {
            401 | 403 => Some(ResponseOrHeader::Denial),
            200..=299 => Some(ResponseOrHeader::Success),
            _ => None,
        };
    }
    if !string {
        return None;
    }
    let params = function.child_by_field_name("parameters")?;
    if params.named_child_count() != 2 {
        return None;
    }
    let key = params.named_child(1)?.child_by_field_name("pattern")?;
    if key.kind() != "identifier" {
        return None;
    }
    let mut read = one(function.child_by_field_name("body")?)?;
    while read.kind() == "call_expression" {
        let (receiver, name, args) = method(read, code)?;
        match name {
            "cloned" | "unwrap_or_default" if args.named_child_count() == 0 => read = receiver,
            "get" if one(args).and_then(|n| node_str(n, code)) == node_str(key, code) => {
                return (receiver.kind() == "field_expression"
                    && receiver.child_by_field_name("value")?.kind() == "self"
                    && node_str(receiver.child_by_field_name("field")?, code)?
                        .eq_ignore_ascii_case("headers"))
                .then_some(ResponseOrHeader::KeyedHeader);
            }
            _ => return None,
        }
    }
    None
}

#[derive(Clone, Debug)]
enum Decision {
    Credential(StringAccessor),
    UnreachableDenial,
}

#[derive(Clone, Debug)]
pub struct Comparison {
    pub source: usize,
    pub comparison: usize,
    pub uses_format: bool,
    decision: Decision,
    denied: StringAccessor,
    accepted: StringAccessor,
}
impl Comparison {
    pub(crate) fn diagnostic(&self) -> (&'static str, &'static str) {
        match self.decision {
            Decision::Credential(_) => (
                "rs.authn.timing_unsafe_compare",
                "An incoming credential is compared with ordinary string equality to decide an authentication rejection. Use a constant-time credential check.",
            ),
            Decision::UnreachableDenial => (
                "rs.auth.unreachable_denial",
                "A constant boolean operand makes the branch that constructs a response with status 401 or 403 unreachable.",
            ),
        }
    }

    pub(crate) fn confirmed(
        &self,
        globals: &GlobalSummaries,
        namespace: &str,
        file: &Path,
        scan_root: Option<&Path>,
    ) -> bool {
        let root = scan_root.and_then(Path::to_str);
        let Some(filename) = file.to_str() else {
            return false;
        };
        let normalized = crate::symbol::normalize_namespace(filename, root);
        let Some(package) = namespace.strip_suffix(&normalized) else {
            return false;
        };
        let crate_src = LazyCell::new(|| {
            let src = crate::rust_resolve::find_crate_root(file, scan_root)?.join("src");
            let relative = file.strip_prefix(&src).ok()?;
            (!relative.starts_with("bin")).then_some(src)
        });
        let role = |method: &StringAccessor| {
            let mut parts = method.receiver_type.rsplit("::");
            let owner = parts.next()?;
            let module = match (parts.next(), parts.next(), parts.next()) {
                (None, None, None) => None,
                (Some(leaf), Some("crate"), None) => Some((crate_src.as_deref()?, leaf)),
                (Some(leaf), Some("super"), None) => {
                    let dir = match file.file_stem()?.to_str()? {
                        "lib" | "main" => return None,
                        "mod" => file.parent()?.parent()?,
                        _ => file.parent()?,
                    };
                    Some((dir, leaf))
                }
                _ => return None,
            };
            let qualified = format!("{owner}::{}", method.method);
            let mut keys = globals
                .keys_qualified(crate::symbol::Lang::Rust, &qualified)
                .iter()
                .filter(|key| {
                    let Some(relative) = key.namespace.strip_prefix(package) else {
                        return false;
                    };
                    let path = scan_root.unwrap_or_else(|| Path::new("")).join(relative);
                    match module {
                        None => path == file,
                        Some((dir, leaf)) => {
                            path == dir.join(leaf).with_extension("rs")
                                || path == dir.join(leaf).join("mod.rs")
                        }
                    }
                });
            let key = keys.next()?;
            if keys.next().is_some()
                || module.is_some_and(|(dir, leaf)| {
                    crate::ast::file_module_overridden(dir, leaf, scan_root)
                })
            {
                return None;
            }
            if module.is_some() && matches!(self.decision, Decision::UnreachableDenial) {
                let path = scan_root?.join(key.namespace.strip_prefix(package)?);
                if !crate::ast::unambiguous_response_module(&path, scan_root, false) {
                    return None;
                }
            }
            globals
                .get_body_shape(key)?
                .node_meta
                .get(&0)?
                .info
                .rust_credential_role
        };
        let source_confirmed = match &self.decision {
            Decision::Credential(accessor) => role(accessor) == Some(ResponseOrHeader::KeyedHeader),
            Decision::UnreachableDenial => {
                crate::ast::unambiguous_response_module(file, scan_root, true)
            }
        };
        source_confirmed
            && role(&self.denied) == Some(ResponseOrHeader::Denial)
            && role(&self.accepted) == Some(ResponseOrHeader::Success)
    }
}

#[derive(Clone, Copy)]
enum FixedText {
    Scheme,
    Value,
}

impl FixedText {
    fn from_literal(text: &str) -> Option<Self> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        // Public scheme names from the IANA HTTP Authentication Scheme Registry.
        const SCHEMES: &[&str] = &[
            "Basic",
            "Bearer",
            "Concealed",
            "Digest",
            "DPoP",
            "GNAP",
            "HOBA",
            "Mutual",
            "Negotiate",
            "OAuth",
            "PrivateToken",
            "SCRAM-SHA-1",
            "SCRAM-SHA-256",
            "vapid",
        ];
        Some(
            if SCHEMES.iter().any(|name| text.eq_ignore_ascii_case(name)) {
                Self::Scheme
            } else {
                Self::Value
            },
        )
    }
}

fn fixed_string(function: Node, code: &[u8]) -> Option<FixedText> {
    let params = function.child_by_field_name("parameters")?;
    let ty = node_str(function.child_by_field_name("return_type")?, code)?;
    if params.named_child_count() != 0
        || !standard_string_type(ty)
        || super::rust_std_names::collection_method_ambiguous()
    {
        return None;
    }
    let value = one(function.child_by_field_name("body")?)?;
    let (text, copy, args) = method(value, code)?;
    if !matches!(copy, "to_string" | "to_owned")
        || !standard_name(copy)
        || args.named_child_count() != 0
    {
        return None;
    }
    FixedText::from_literal(literal(text, code)?)
}

/// Only values whose evaluation preserves control flow can reach a response constructor.
fn response_argument(value: Node, code: &[u8]) -> bool {
    match value.kind() {
        "reference_expression" => value
            .child_by_field_name("value")
            .is_some_and(|v| response_argument(v, code)),
        "identifier" | "string_literal" | "raw_string_literal" => true,
        "macro_invocation" => super::rust_request::plain_format_macro(value, code),
        _ => false,
    }
}

fn constructor(tail: Node, function: Node, code: &[u8]) -> Option<StringAccessor> {
    let (arg, ctor) = super::rust_returned_text::returned_value(tail, function, code)?;
    if response_argument(arg, code) {
        ctor
    } else {
        None
    }
}

type Helpers<F> = LazyCell<HashMap<String, Helper>, F>;

enum Helper {
    Fixed(FixedText),
    Response(StringAccessor, bool),
    Never,
}

fn helper(function: Node, code: &[u8]) -> Option<Helper> {
    if function
        .child_by_field_name("return_type")
        .is_some_and(|n| node_str(n, code) == Some("!"))
    {
        return Some(Helper::Never);
    }
    if let Some(value) = fixed_string(function, code) {
        return Some(Helper::Fixed(value));
    }
    let ctor = constructor(one(function.child_by_field_name("body")?)?, function, code)?;
    Some(Helper::Response(ctor, uses_format(function)))
}

fn uses_format(node: Node) -> bool {
    let mut stack = vec![node];
    while let Some(n) = stack.pop() {
        if n.kind() == "macro_invocation" {
            return true;
        }
        stack.extend(n.named_children(&mut n.walk()));
    }
    false
}

fn resolved_helpers(root: Node, code: &[u8]) -> HashMap<String, Helper> {
    let resolved = resolved_functions(root, code, |f, bytes| helper(f, bytes).is_some());
    root.named_children(&mut root.walk())
        .filter(|f| f.kind() == "function_item")
        .filter_map(|f| {
            let name = node_str(f.child_by_field_name("name")?, code)?;
            if !resolved.contains(name) {
                return None;
            }
            Some((name.to_owned(), helper(f, code)?))
        })
        .collect()
}

fn returned_response(
    tail: Node,
    function: Node,
    code: &[u8],
    wrappers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<(StringAccessor, bool)> {
    if let Some(ctor) = constructor(tail, function, code) {
        return Some((ctor, uses_format(tail)));
    }
    let call = match tail.kind() {
        "return_expression" => one(tail)?,
        "expression_statement" => one(one(tail).filter(|e| e.kind() == "return_expression")?)?,
        _ => tail,
    };
    let callee = call.child_by_field_name("function")?;
    if call.kind() != "call_expression" || callee.kind() != "identifier" {
        return None;
    }
    let args = call.child_by_field_name("arguments")?;
    if !args
        .named_children(&mut args.walk())
        .filter(|n| !n.is_extra())
        .all(|a| response_argument(a, code))
    {
        return None;
    }
    match wrappers.get(node_str(callee, code)?)? {
        Helper::Response(ctor, formatted) => Some((ctor.clone(), *formatted || uses_format(args))),
        _ => None,
    }
}

/// A return, early exit, deferred computation or conditional in an initializer
/// requires separate reachability analysis before the final comparison.
fn straight_line(
    node: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> bool {
    let mut pending = vec![node];
    while let Some(value) = pending.pop() {
        if value.kind() == "call_expression"
            && let Some(callee) = value.child_by_field_name("function")
            && let Some(name) = node_str(callee, code)
            && (matches!(
                name.trim_start_matches("::"),
                "std::process::exit" | "std::process::abort"
            ) || callee.kind() == "identifier"
                && matches!(helpers.get(name), Some(Helper::Never)))
        {
            return false;
        }
        if matches!(
            value.kind(),
            "block"
                | "return_expression"
                | "break_expression"
                | "try_expression"
                | "macro_invocation"
                | "closure_expression"
                | "if_expression"
                | "match_expression"
                | "loop_expression"
                | "attribute_item"
        ) {
            return false;
        }
        pending.extend(value.named_children(&mut value.walk()));
    }
    true
}

pub(super) fn collect(root: Node, code: &[u8]) -> Vec<Comparison> {
    if root.has_error()
        || !root
            .utf8_text(code)
            .is_ok_and(|s| s.contains("==") || s.contains("!="))
    {
        return Vec::new();
    }
    let helpers = LazyCell::new(|| resolved_helpers(root, code));
    root.named_children(&mut root.walk())
        .filter(|n| n.kind() == "function_item")
        .filter_map(|function| {
            candidate(function, code, &helpers)
                .or_else(|| denial::candidate(function, code, &helpers))
        })
        .collect()
}

fn candidate(
    function: Node,
    code: &[u8],
    helpers: &Helpers<impl FnOnce() -> HashMap<String, Helper>>,
) -> Option<Comparison> {
    if has_uncertain_attribute(function, code) {
        return None;
    }
    let block = function.child_by_field_name("body")?;
    let mut statements = block
        .named_children(&mut block.walk())
        .filter(|n| !n.is_extra())
        .collect::<Vec<_>>();
    let branch = statements.pop()?;
    // A tail if is wrapped as an expression statement by tree-sitter-rust.
    // A semicolon discards its result, so that branch cannot select the response.
    let branch = if branch.kind() == "expression_statement" {
        if branch.children(&mut branch.walk()).any(|n| n.kind() == ";") {
            return None;
        }
        one(branch)?
    } else {
        branch
    };
    if branch.kind() != "if_expression"
        || !statements
            .iter()
            .all(|n| n.kind() == "let_declaration" && straight_line(*n, code, helpers))
    {
        return None;
    }
    let cond = branch.child_by_field_name("condition")?;
    if cond.kind() != "binary_expression" {
        return None;
    }
    let yes = one(branch.child_by_field_name("consequence")?)?;
    let no = one(one(branch.child_by_field_name("alternative")?)?)?;
    let (accepted_expr, denied) = match node_str(cond.child_by_field_name("operator")?, code)? {
        "==" => (yes, no),
        "!=" => (no, yes),
        _ => return None,
    };
    let (denied, deny_format) = returned_response(denied, function, code, helpers)?;
    if !super::rust_request::is_handler_response_type(function, &denied.receiver_type)
        || !super::rust_request::has_handler_shape(function, code)
    {
        return None;
    }
    let (accepted, accept_format) = returned_response(accepted_expr, function, code, helpers)?;
    if accepted.receiver_type != denied.receiver_type {
        return None;
    }
    let operands = [
        cond.child_by_field_name("left")?,
        cond.child_by_field_name("right")?,
    ];
    for [incoming, expected] in [operands, [operands[1], operands[0]]] {
        let binding = |n: Node<'_>| {
            (n.kind() == "identifier")
                .then(|| node_str(n, code))
                .flatten()
                .and_then(|name| immutable_local(cond, name, code))
        };
        let Some(read) = binding(incoming) else {
            continue;
        };
        let Some((_, _, args)) = method(read, code) else {
            continue;
        };
        let Some(key) = one(args).and_then(|v| literal(v, code)) else {
            continue;
        };
        if !["Authorization", "X-Api-Key"]
            .iter()
            .any(|k| key.eq_ignore_ascii_case(k))
        {
            continue;
        }
        let access = accessor(read, code)?;
        if !super::rust_request::is_handler_request_type(function, &access.receiver_type) {
            continue;
        }
        let expect = binding(expected).unwrap_or(expected);
        let fixed = literal(expect, code)
            .and_then(FixedText::from_literal)
            .or_else(|| {
                let callee = expect.child_by_field_name("function")?;
                if expect.kind() != "call_expression"
                    || callee.kind() != "identifier"
                    || expect.child_by_field_name("arguments")?.named_child_count() != 0
                {
                    return None;
                }
                match helpers.get(node_str(callee, code)?)? {
                    Helper::Fixed(value) => Some(*value),
                    _ => None,
                }
            });
        if matches!(fixed, Some(FixedText::Value))
            || matches!(fixed, Some(FixedText::Scheme)) && key.eq_ignore_ascii_case("X-Api-Key")
        {
            return Some(Comparison {
                uses_format: deny_format || accept_format,
                source: read.start_byte(),
                comparison: cond.start_byte(),
                decision: Decision::Credential(access),
                denied,
                accepted,
            });
        }
    }
    None
}
