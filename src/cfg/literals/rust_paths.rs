//! Rust path shapes the abstract path transfer cannot read off the SSA form:
//! the final component of a `std::path::Path` (`Path::new(s).file_name()`)
//! and a `format!` that builds a rooted path from whole components.  Both are
//! recognised on the syntax tree once per file and recorded on the CFG node.

use super::constant_values::strip_literal_quotes;
use crate::cfg::BodyCfg;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use tree_sitter::Node;

/// Nesting bound for the expression walks below.
const MAX_DEPTH: u32 = 12;

/// Set [`crate::cfg::NodeInfo::path_leaf_value`] and
/// [`crate::cfg::NodeInfo::format_path_root`] on the nodes of a Rust
/// file.  Only nodes that already name a `file_name` call or carry a rooted
/// string prefix are looked at.
pub(in crate::cfg) fn mark_rust_path_shapes(bodies: &mut [BodyCfg], root: Node, code: &[u8]) {
    let mut names: Option<StdPathNames> = None;
    for body in bodies.iter_mut() {
        for info in body.graph.node_weights_mut() {
            let leaf_candidate = info
                .call
                .callee
                .as_deref()
                .is_some_and(|c| c.contains("file_name"));
            let format_candidate = info
                .string_prefix
                .as_deref()
                .is_some_and(|p| p.starts_with('/'));
            if !leaf_candidate && !format_candidate {
                continue;
            }
            let (start, end) = info.ast.span;
            let Some(value) = root
                .descendant_for_byte_range(start, end)
                .and_then(bound_value)
            else {
                continue;
            };
            // A `mut` binding can change through `push_str`, a `&mut`
            // argument or a closure, none of which the SSA form sees.
            if in_mutable_binding(value) {
                continue;
            }
            if leaf_candidate {
                let names = *names.get_or_insert_with(|| std_path_names(root, code));
                info.path_leaf_value = is_path_leaf(value, code, names, 0);
            }
            if format_candidate {
                info.format_path_root = format_path_template(value, code)
                    .filter(|t| {
                        crate::abstract_interp::path_domain::rust_format_fills_components(t)
                    })
                    .and_then(|t| t.find('{').map(|open| t[..open].to_string()));
            }
        }
    }
}

/// The expression whose value the node binds: the value of `let x = <v>;`
/// or the node itself when it is an expression (a function's tail
/// expression).  An assignment `x = <v>` writes a `mut` variable and is not
/// read.
fn bound_value(stmt: Node) -> Option<Node> {
    let stmt = if stmt.fkind() == "expression_statement" {
        stmt.named_child(0)?
    } else {
        stmt
    };
    match stmt.fkind() {
        "let_declaration" => stmt.child_by_field_name("value"),
        "call_expression" | "try_expression" | "match_expression" | "macro_invocation" => {
            Some(stmt)
        }
        _ => None,
    }
}

/// True when `value` is, or sits inside, the value of a `let` that binds a
/// `mut` name, or the right side of an assignment.  Walks up to the
/// enclosing statement.
fn in_mutable_binding(value: Node) -> bool {
    let mut cur = value;
    while let Some(parent) = cur.parent() {
        match parent.fkind() {
            "let_declaration" => {
                let mut cursor = parent.walk();
                let mutable = parent
                    .children(&mut cursor)
                    .any(|c| c.fkind() == "mutable_specifier");
                return mutable
                    || parent
                        .child_by_field_name("pattern")
                        .is_some_and(pattern_has_mut);
            }
            "assignment_expression" | "compound_assignment_expr" => return true,
            "expression_statement" | "function_item" | "closure_expression" => return false,
            _ => cur = parent,
        }
    }
    false
}

fn pattern_has_mut(pattern: Node) -> bool {
    let mut stack = vec![pattern];
    while let Some(n) = stack.pop() {
        if matches!(n.fkind(), "mut_pattern" | "mutable_specifier") {
            return true;
        }
        let mut cursor = n.walk();
        stack.extend(n.children(&mut cursor));
    }
    false
}

/// Which of `Path` and `PathBuf` name the `std::path` types in this file.
/// Neither is in the prelude, so an unqualified `Path::new` is the std type
/// only when every `use` that binds the name takes it from `std::path` (or a
/// `std::path::*` glob is the only glob) and no item of the file is itself
/// called `Path`.
#[derive(Clone, Copy, Default)]
pub(in crate::cfg) struct StdPathNames {
    path: bool,
    path_buf: bool,
}

pub(in crate::cfg) fn std_path_names(root: Node, code: &[u8]) -> StdPathNames {
    #[derive(Default)]
    struct Seen {
        std_binding: bool,
        other_binding: bool,
        defined: bool,
    }
    let mut seen = [Seen::default(), Seen::default()];
    let (mut std_glob, mut other_glob) = (false, false);
    let slot = |name: &str| match name {
        "Path" => Some(0),
        "PathBuf" => Some(1),
        _ => None,
    };
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.fkind() {
            "use_declaration" => {
                let mut bindings = Vec::new();
                if let Some(arg) = n.child_by_field_name("argument") {
                    use_bindings(arg, "", code, &mut bindings);
                }
                for (name, path) in bindings {
                    let path = path.strip_prefix("::").unwrap_or(&path);
                    if name == "*" {
                        if path == "std::path::*" {
                            std_glob = true;
                        } else {
                            other_glob = true;
                        }
                    } else if let Some(i) = slot(&name) {
                        if path == format!("std::path::{name}") {
                            seen[i].std_binding = true;
                        } else {
                            seen[i].other_binding = true;
                        }
                    }
                }
                continue;
            }
            "struct_item" | "enum_item" | "union_item" | "type_item" | "trait_item"
            | "mod_item" | "macro_definition" => {
                if let Some(i) = n
                    .child_by_field_name("name")
                    .and_then(|id| text_of(id, code))
                    .and_then(|t| slot(&t))
                {
                    seen[i].defined = true;
                }
            }
            _ => {}
        }
        let mut cursor = n.walk();
        stack.extend(n.named_children(&mut cursor));
    }
    let resolves =
        |s: &Seen| !s.defined && !s.other_binding && (s.std_binding || (std_glob && !other_glob));
    StdPathNames {
        path: resolves(&seen[0]),
        path_buf: resolves(&seen[1]),
    }
}

/// The `(bound name, full path)` pairs a `use` tree brings into scope; a
/// glob binds `*`.  `use a::{b, c as d}` gives `(b, a::b)` and `(d, a::c)`.
pub(in crate::cfg) fn use_bindings(
    n: Node,
    prefix: &str,
    code: &[u8],
    out: &mut Vec<(String, String)>,
) {
    let join = |p: &str, rest: &str| {
        if p.is_empty() {
            rest.to_string()
        } else {
            format!("{p}::{rest}")
        }
    };
    let compact = |n: Node| text_of(n, code).map(|t| t.split_whitespace().collect::<String>());
    match n.fkind() {
        "identifier" | "scoped_identifier" | "crate" | "super" | "self" => {
            let Some(path) = compact(n) else { return };
            let name = path.rsplit("::").next().unwrap_or(&path).to_string();
            out.push((name, join(prefix, &path)));
        }
        "use_as_clause" => {
            let (Some(path), Some(alias)) = (
                n.child_by_field_name("path").and_then(compact),
                n.child_by_field_name("alias")
                    .and_then(|a| text_of(a, code)),
            ) else {
                return;
            };
            out.push((alias, join(prefix, &path)));
        }
        "use_wildcard" => {
            let path = n
                .named_child(0)
                .and_then(compact)
                .map(|p| join(prefix, &p))
                .unwrap_or_else(|| prefix.to_string());
            out.push(("*".to_string(), join(&path, "*")));
        }
        "scoped_use_list" => {
            let path = n
                .child_by_field_name("path")
                .and_then(compact)
                .map(|p| join(prefix, &p))
                .unwrap_or_else(|| prefix.to_string());
            if let Some(list) = n.child_by_field_name("list") {
                use_bindings(list, &path, code, out);
            }
        }
        "use_list" => {
            let mut cursor = n.walk();
            for child in n.named_children(&mut cursor) {
                use_bindings(child, prefix, code, out);
            }
        }
        _ => {}
    }
}

/// True when `n` evaluates to the final component of a `std::path::Path`
/// (or an `Option` / `Result` of it), converted to a string at most, or to a
/// literal fallback that is itself a plain name.  `Path::file_name` yields a
/// single normal component: never `..` or `.`, never a separator, never a
/// root.  A `file_name` method on any other receiver is not read: a
/// multipart field's `file_name()` is the client's own text.
fn is_path_leaf(n: Node, code: &[u8], names: StdPathNames, depth: u32) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let n = unwrap_parens(n);
    match n.fkind() {
        "try_expression" => n
            .named_child(0)
            .is_some_and(|inner| is_path_leaf(inner, code, names, depth + 1)),
        "match_expression" => is_leaf_match(n, code, names, depth),
        "call_expression" => {
            let Some((receiver, method, args)) = method_call(n, code) else {
                return false;
            };
            match method.as_str() {
                "file_name" => args.is_empty() && is_std_path(receiver, code, names, depth + 1),
                "and_then" | "map" => {
                    args.len() == 1
                        && is_conversion_closure(args[0], code)
                        && is_path_leaf(receiver, code, names, depth + 1)
                }
                "unwrap_or" => {
                    args.len() == 1
                        && is_plain_name_literal(args[0], code)
                        && is_path_leaf(receiver, code, names, depth + 1)
                }
                "expect" => {
                    args.len() == 1
                        && args[0].fkind() == "string_literal"
                        && is_path_leaf(receiver, code, names, depth + 1)
                }
                m if args.is_empty() && is_leaf_conversion(m) => {
                    is_path_leaf(receiver, code, names, depth + 1)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

/// Methods that keep the text of a path component: string conversions and
/// the `Option` / `Result` unwraps.
fn is_leaf_conversion(method: &str) -> bool {
    matches!(
        method,
        "to_str"
            | "to_string_lossy"
            | "to_os_string"
            | "to_owned"
            | "to_string"
            | "into_owned"
            | "into_string"
            | "unwrap"
            | "unwrap_or_default"
            | "clone"
            | "ok"
    )
}

/// `match <leaf> { Some(n) => <n converted>, None => <diverges or literal> }`.
fn is_leaf_match(n: Node, code: &[u8], names: StdPathNames, depth: u32) -> bool {
    let Some(scrutinee) = n.child_by_field_name("value") else {
        return false;
    };
    if !is_path_leaf(scrutinee, code, names, depth + 1) {
        return false;
    }
    let Some(block) = n.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = block.walk();
    let arms: Vec<Node> = block
        .named_children(&mut cursor)
        .filter(|c| c.fkind() == "match_arm")
        .collect();
    !arms.is_empty()
        && arms.iter().all(|arm| {
            let Some(pattern) = arm.child_by_field_name("pattern") else {
                return false;
            };
            let Some(value) = arm.child_by_field_name("value") else {
                return false;
            };
            // A guard could route the leaf to the other arm; not read.
            if pattern.child_by_field_name("condition").is_some() {
                return false;
            }
            match bound_variant_name(pattern, code) {
                Some(name) => is_conversion_of(value, &name, code, 0),
                None => diverges(value, code) || is_plain_name_literal(value, code),
            }
        })
}

/// The name bound by a `Some(name)` / `Ok(name)` arm pattern.  `None` for a
/// `None` / `Err(_)` / `_` pattern, which binds nothing from the leaf.
fn bound_variant_name(pattern: Node, code: &[u8]) -> Option<String> {
    let p = if pattern.fkind() == "match_pattern" {
        pattern.named_child(0)?
    } else {
        pattern
    };
    if p.fkind() != "tuple_struct_pattern" {
        return None;
    }
    let ty = text_of(p.child_by_field_name("type")?, code)?;
    if ty != "Some" && ty != "Ok" {
        return None;
    }
    let mut cursor = p.walk();
    let fields: Vec<Node> = p
        .named_children(&mut cursor)
        .filter(|c| c.id() != p.child_by_field_name("type").map_or(0, |t| t.id()))
        .collect();
    match fields.as_slice() {
        [ident] if ident.fkind() == "identifier" => text_of(*ident, code),
        _ => None,
    }
}

/// `|n| n.to_str()`: a closure whose body converts its only parameter.
fn is_conversion_closure(n: Node, code: &[u8]) -> bool {
    if n.fkind() != "closure_expression" {
        return false;
    }
    let Some(params) = n.child_by_field_name("parameters") else {
        return false;
    };
    let mut cursor = params.walk();
    let names: Vec<Node> = params.named_children(&mut cursor).collect();
    let [param] = names.as_slice() else {
        return false;
    };
    if param.fkind() != "identifier" {
        return false;
    }
    let (Some(name), Some(body)) = (text_of(*param, code), n.child_by_field_name("body")) else {
        return false;
    };
    is_conversion_of(body, &name, code, 0)
}

/// `name`, or `name` followed by leaf conversions only.
fn is_conversion_of(n: Node, name: &str, code: &[u8], depth: u32) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let n = unwrap_parens(n);
    match n.fkind() {
        "identifier" => text_of(n, code).as_deref() == Some(name),
        "call_expression" => method_call(n, code).is_some_and(|(receiver, method, args)| {
            args.is_empty()
                && is_leaf_conversion(&method)
                && is_conversion_of(receiver, name, code, depth + 1)
        }),
        _ => false,
    }
}

/// A `Path` built from a value: `std::path::Path::new(x)` or
/// `std::path::PathBuf::from(x)`, or the unqualified form when the file's
/// `Path` / `PathBuf` is the std type, optionally viewed through `as_path()`.
pub(in crate::cfg) fn is_std_path(n: Node, code: &[u8], names: StdPathNames, depth: u32) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let n = unwrap_parens(n);
    if n.fkind() != "call_expression" {
        return false;
    }
    if let Some((receiver, method, args)) = method_call(n, code) {
        return method == "as_path"
            && args.is_empty()
            && is_std_path(receiver, code, names, depth + 1);
    }
    let Some(func) = n.child_by_field_name("function") else {
        return false;
    };
    if func.fkind() != "scoped_identifier" {
        return false;
    }
    let Some(text) = text_of(func, code) else {
        return false;
    };
    match text
        .strip_prefix("std::path::")
        .or_else(|| text.strip_prefix("::std::path::"))
    {
        Some(rest) => matches!(rest, "Path::new" | "PathBuf::from"),
        None => match text.as_str() {
            "Path::new" => names.path,
            "PathBuf::from" => names.path_buf,
            _ => false,
        },
    }
}

/// `return ...`, `continue`, `break`, `panic!(..)` and friends, or a block
/// whose last expression is one of those.
fn diverges(n: Node, code: &[u8]) -> bool {
    let n = unwrap_parens(n);
    match n.fkind() {
        "return_expression" | "continue_expression" | "break_expression" => true,
        "macro_invocation" => n
            .child_by_field_name("macro")
            .and_then(|m| text_of(m, code))
            .is_some_and(|m| {
                matches!(
                    m.as_str(),
                    "panic" | "unreachable" | "todo" | "unimplemented"
                )
            }),
        "block" => {
            let mut cursor = n.walk();
            let last = n.named_children(&mut cursor).last();
            last.is_some_and(|l| {
                let l = if l.fkind() == "expression_statement" {
                    l.named_child(0).unwrap_or(l)
                } else {
                    l
                };
                diverges(l, code)
            })
        }
        _ => false,
    }
}

/// A string literal that is a plain file name (no separator, not `.` or
/// `..`), or `String::new()`.
fn is_plain_name_literal(n: Node, code: &[u8]) -> bool {
    let n = unwrap_parens(n);
    match n.fkind() {
        "string_literal" => {
            let mut cursor = n.walk();
            if n.named_children(&mut cursor)
                .any(|c| c.fkind() != "string_content")
            {
                return false;
            }
            let Some(raw) = text_of(n, code) else {
                return false;
            };
            strip_literal_quotes(&raw, n, code)
                .is_some_and(|s| !s.contains(['/', '\\']) && s != "." && s != "..")
        }
        "call_expression" => {
            n.child_by_field_name("function")
                .and_then(|f| text_of(f, code))
                .is_some_and(|f| f == "String::new")
                && n.child_by_field_name("arguments")
                    .is_some_and(|a| a.named_child_count() == 0)
        }
        _ => false,
    }
}

/// `(receiver, method, arguments)` of `receiver.method(args)`.
fn method_call<'t>(n: Node<'t>, code: &[u8]) -> Option<(Node<'t>, String, Vec<Node<'t>>)> {
    let func = n.child_by_field_name("function")?;
    if func.fkind() != "field_expression" {
        return None;
    }
    let receiver = func.child_by_field_name("value")?;
    let method = text_of(func.child_by_field_name("field")?, code)?;
    let args_node = n.child_by_field_name("arguments")?;
    let mut cursor = args_node.walk();
    let args = args_node.named_children(&mut cursor).collect();
    Some((receiver, method, args))
}

fn unwrap_parens(mut n: Node) -> Node {
    while n.fkind() == "parenthesized_expression" {
        match n.named_child(0) {
            Some(inner) => n = inner,
            None => break,
        }
    }
    n
}

/// The format string of a `format!` call whose arguments are all plain names
/// (`name` or `&name`), so each one is an SSA use the taint pass can check.
fn format_path_template(value: Node, code: &[u8]) -> Option<String> {
    if value.fkind() != "macro_invocation" {
        return None;
    }
    let name = text_of(value.child_by_field_name("macro")?, code)?;
    if !matches!(name.as_str(), "format" | "std::format" | "alloc::format") {
        return None;
    }
    let mut cursor = value.walk();
    let tt = value
        .children(&mut cursor)
        .find(|c| c.fkind() == "token_tree")?;
    let mut cursor = tt.walk();
    let mut items = tt
        .children(&mut cursor)
        .filter(|c| !matches!(c.kind(), "(" | ")"));
    let lit = items.next()?;
    if lit.fkind() != "string_literal" {
        return None;
    }
    // An escape (`\x2e`) splits the content and could spell a `.`; only a
    // plain single-run literal is read.
    let mut lc = lit.walk();
    if lit
        .named_children(&mut lc)
        .any(|c| c.fkind() != "string_content")
    {
        return None;
    }
    let raw = text_of(lit, code)?;
    let template = strip_literal_quotes(&raw, lit, code)?;
    let mut expect_comma = true;
    let mut after_ref = false;
    for item in items {
        match item.kind() {
            "," if expect_comma && !after_ref => expect_comma = false,
            "&" if !expect_comma && !after_ref => after_ref = true,
            "identifier" if !expect_comma => {
                expect_comma = true;
                after_ref = false;
            }
            _ => return None,
        }
    }
    (expect_comma && !after_ref).then_some(template)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(src: &str) -> tree_sitter::Tree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_rust::LANGUAGE))
            .unwrap();
        parser.parse(src, None).unwrap()
    }

    /// Whether the value bound by the first `let` in `body` is a leaf, with
    /// `header` (the file's `use` lines and items) in front of the function.
    fn leaf_in(header: &str, body: &str) -> bool {
        let src = format!("{header}\nfn f(name: &str) {{ {body} }}");
        let tree = parse(&src);
        let mut found = None;
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "let_declaration" && found.is_none() {
                found = Some(n);
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        let value = bound_value(found.unwrap()).unwrap();
        let names = std_path_names(tree.root_node(), src.as_bytes());
        !in_mutable_binding(value) && is_path_leaf(value, src.as_bytes(), names, 0)
    }

    fn leaf(body: &str) -> bool {
        leaf_in("use std::path::{Path, PathBuf};", body)
    }

    #[test]
    fn path_names_must_resolve_to_std() {
        let body = "let l = Path::new(name).file_name().unwrap().to_str().unwrap();";
        assert!(leaf_in("use std::path::Path;", body));
        assert!(leaf_in("use std::{fs, path::{self, Path}};", body));
        assert!(leaf_in("use std::path::*;", body));
        assert!(leaf_in(
            "",
            "let l = std::path::Path::new(name).file_name().unwrap().to_str().unwrap();"
        ));
        // Not imported, imported from elsewhere, renamed or defined here.
        assert!(!leaf_in("", body));
        assert!(!leaf_in("use store::Path;", body));
        assert!(!leaf_in("use camino::Utf8Path as Path;", body));
        assert!(!leaf_in(
            "use std::path::Path;\nmod m { use store::Path; }",
            body
        ));
        assert!(!leaf_in("use std::path::*;\nuse store::*;", body));
        assert!(!leaf_in("use std::path::Path;\nstruct Path(String);", body));
        assert!(!leaf_in(
            "use std::path::PathBuf;",
            "let l = PathBuf::from(name).file_name().unwrap().to_str().unwrap(); type PathBuf = String;"
        ));
    }

    #[test]
    fn mutable_bindings_are_not_leaves() {
        assert!(!leaf(
            "let mut l = Path::new(name).file_name().unwrap().to_string_lossy().to_string();"
        ));
        assert!(!leaf(
            "let mut l = match Path::new(name).file_name() { Some(n) => n.to_str().unwrap(), None => return };"
        ));
        // The scrutinee of a match bound to a `mut` name is skipped too.
        let src = "fn f(name: &str) { let mut l = match Path::new(name).file_name() { Some(n) => n, None => return }; }";
        let tree = parse(src);
        let at = src.find("Path::new").unwrap();
        let end = src.find(".file_name()").unwrap() + ".file_name()".len();
        let scrutinee = tree.root_node().descendant_for_byte_range(at, end).unwrap();
        assert_eq!(scrutinee.kind(), "call_expression");
        assert!(in_mutable_binding(scrutinee));
        let src = src.replace("let mut l", "let l");
        let tree = parse(&src);
        let scrutinee = tree
            .root_node()
            .descendant_for_byte_range(at - 4, end - 4)
            .unwrap();
        assert!(!in_mutable_binding(scrutinee));
    }

    #[test]
    fn std_path_file_name_chains_are_leaves() {
        assert!(leaf(
            "let l = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or(\"\");"
        ));
        assert!(leaf(
            "let l = std::path::PathBuf::from(name).file_name().unwrap().to_string_lossy().to_string();"
        ));
        assert!(leaf("let l = Path::new(name).file_name()?.to_str()?;"));
        assert!(leaf(
            "let l = match Path::new(name).file_name() { Some(n) => n.to_string_lossy().to_string(), None => return };"
        ));
    }

    #[test]
    fn other_values_are_not_leaves() {
        // Not a std path receiver.
        assert!(!leaf("let l = part.file_name().unwrap_or(\"\");"));
        // The fallback is the raw input.
        assert!(!leaf(
            "let l = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or(name);"
        ));
        // A fallback literal that is itself a path.
        assert!(!leaf(
            "let l = Path::new(name).file_name().and_then(|n| n.to_str()).unwrap_or(\"../x\");"
        ));
        // The closure builds a different value.
        assert!(!leaf(
            "let l = Path::new(name).file_name().and_then(|_| Some(name)).unwrap();"
        ));
        // The `None` arm hands back the raw input.
        assert!(!leaf(
            "let l = match Path::new(name).file_name() { Some(n) => n.to_str().unwrap(), None => name };"
        ));
        // The directory part, not the leaf.
        assert!(!leaf("let l = Path::new(name).parent().unwrap().to_str();"));
    }

    fn template(stmt: &str) -> Option<String> {
        let src = format!("fn f(a: &str, b: &str) {{ {stmt} }}");
        let tree = parse(&src);
        let mut stack = vec![tree.root_node()];
        while let Some(n) = stack.pop() {
            if n.kind() == "let_declaration" {
                return format_path_template(bound_value(n)?, src.as_bytes());
            }
            let mut c = n.walk();
            stack.extend(n.children(&mut c));
        }
        None
    }

    #[test]
    fn format_template_needs_plain_name_arguments() {
        assert_eq!(
            template("let p = format!(\"/srv/{}/{}\", a, &b);").as_deref(),
            Some("/srv/{}/{}")
        );
        assert_eq!(
            template("let p = format!(\"/srv/{a}\");").as_deref(),
            Some("/srv/{a}")
        );
        assert_eq!(template("let p = format!(\"/srv/{}\", a.trim());"), None);
        assert_eq!(template("let p = format!(\"/srv/{}\", \"..\");"), None);
        assert_eq!(template("let p = format!(\"/srv/\\x2e{}\", a);"), None);
    }
}
