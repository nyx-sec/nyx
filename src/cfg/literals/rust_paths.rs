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
            if leaf_candidate {
                info.path_leaf_value = is_path_leaf(value, code, 0);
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

/// The expression whose value the node binds: the value of `let x = <v>;`,
/// the right side of `x = <v>`, or the node itself when it is an expression
/// (a function's tail expression).
fn bound_value(stmt: Node) -> Option<Node> {
    let stmt = if stmt.fkind() == "expression_statement" {
        stmt.named_child(0)?
    } else {
        stmt
    };
    match stmt.fkind() {
        "let_declaration" => stmt.child_by_field_name("value"),
        "assignment_expression" => stmt.child_by_field_name("right"),
        "call_expression" | "try_expression" | "match_expression" | "macro_invocation" => {
            Some(stmt)
        }
        _ => None,
    }
}

/// True when `n` evaluates to the final component of a `std::path::Path`
/// (or an `Option` / `Result` of it), converted to a string at most, or to a
/// literal fallback that is itself a plain name.  `Path::file_name` yields a
/// single normal component: never `..` or `.`, never a separator, never a
/// root.  A `file_name` method on any other receiver is not read: a
/// multipart field's `file_name()` is the client's own text.
fn is_path_leaf(n: Node, code: &[u8], depth: u32) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let n = unwrap_parens(n);
    match n.fkind() {
        "try_expression" => n
            .named_child(0)
            .is_some_and(|inner| is_path_leaf(inner, code, depth + 1)),
        "match_expression" => is_leaf_match(n, code, depth),
        "call_expression" => {
            let Some((receiver, method, args)) = method_call(n, code) else {
                return false;
            };
            match method.as_str() {
                "file_name" => args.is_empty() && is_std_path(receiver, code, depth + 1),
                "and_then" | "map" => {
                    args.len() == 1
                        && is_conversion_closure(args[0], code)
                        && is_path_leaf(receiver, code, depth + 1)
                }
                "unwrap_or" => {
                    args.len() == 1
                        && is_plain_name_literal(args[0], code)
                        && is_path_leaf(receiver, code, depth + 1)
                }
                "expect" => {
                    args.len() == 1
                        && args[0].fkind() == "string_literal"
                        && is_path_leaf(receiver, code, depth + 1)
                }
                m if args.is_empty() && is_leaf_conversion(m) => {
                    is_path_leaf(receiver, code, depth + 1)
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
fn is_leaf_match(n: Node, code: &[u8], depth: u32) -> bool {
    let Some(scrutinee) = n.child_by_field_name("value") else {
        return false;
    };
    if !is_path_leaf(scrutinee, code, depth + 1) {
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

/// A `Path` built from a value: `Path::new(x)`, `PathBuf::from(x)` (any
/// `std::path::` qualification), optionally viewed through `as_path()`.
fn is_std_path(n: Node, code: &[u8], depth: u32) -> bool {
    if depth > MAX_DEPTH {
        return false;
    }
    let n = unwrap_parens(n);
    if n.fkind() != "call_expression" {
        return false;
    }
    if let Some((receiver, method, args)) = method_call(n, code) {
        return method == "as_path" && args.is_empty() && is_std_path(receiver, code, depth + 1);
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
    let text = text
        .strip_prefix("std::path::")
        .or_else(|| text.strip_prefix("::std::path::"))
        .unwrap_or(&text);
    matches!(text, "Path::new" | "PathBuf::from")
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

    /// The value bound by the first `let` in `body`.
    fn leaf(body: &str) -> bool {
        let src = format!("fn f(name: &str) {{ {body} }}");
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
        is_path_leaf(value, src.as_bytes(), 0)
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
