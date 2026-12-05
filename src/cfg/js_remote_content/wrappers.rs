//! Identify export and call-site pairs whose entire return is determined by the URL formal.
use super::{Bindings, node_str, unwrap_parens};
use std::collections::HashMap;
use tree_sitter::Node;

#[derive(Default)]
pub(super) struct WrapperReturns<'c> {
    pub(super) local: HashMap<&'c str, u8>,
    pub(super) exported: HashMap<(usize, usize), u8>,
}

/// For a small, straight-line wrapper, prove that its entire return value is
/// the global fetch response to one formal URL, or a body read from it. Any
/// other producer or control flow leaves the function unqualified.
pub(super) fn collect<'c>(root: Node, code: &'c [u8], bindings: &Bindings) -> WrapperReturns<'c> {
    let mut candidates = Vec::new();
    for statement in root.named_children(&mut root.walk()) {
        let exported = statement.kind() == "export_statement";
        let decl = if exported {
            if statement
                .children(&mut statement.walk())
                .any(|n| n.kind() == "default")
            {
                continue;
            }
            let Some(decl) = statement.child_by_field_name("declaration") else {
                continue;
            };
            decl
        } else {
            statement
        };
        let pair = if decl.kind() == "function_declaration" {
            decl.child_by_field_name("name").map(|name| (name, decl))
        } else if decl
            .child_by_field_name("kind")
            .is_some_and(|n| n.kind() == "const")
        {
            crate::cfg::helpers::single_binding_name_value(decl).filter(|(name, value)| {
                name.kind() == "identifier" && value.kind() == "arrow_function"
            })
        } else {
            None
        };
        let Some((name, function)) = pair else {
            continue;
        };
        let Some(text) = node_str(name, code) else {
            continue;
        };
        if crate::cfg::js_host_guard::namespace_uses_are_calls(name, text, code) {
            candidates.push((text, function, exported));
        }
        if candidates.len() > 32 {
            return WrapperReturns::default();
        }
    }
    let mut returns = WrapperReturns::default();
    // A single forwarding layer covers verb wrappers around a request function.
    for _ in 0..2 {
        let mut next = HashMap::new();
        for &(name, function, exported) in &candidates {
            let span = (function.start_byte(), function.end_byte());
            if !returns.local.contains_key(name)
                && let Some(param) =
                    returned_fetch_parameter(function, code, bindings, &returns.local)
            {
                next.insert(name, param);
                if exported {
                    returns.exported.insert(span, param);
                }
            }
        }
        if next.is_empty() {
            break;
        }
        returns.local.extend(next);
    }
    returns
}

fn returned_fetch_parameter(
    function: Node,
    code: &[u8],
    bindings: &Bindings,
    callees: &HashMap<&str, u8>,
) -> Option<u8> {
    let params = function.child_by_field_name("parameters")?;
    let body = function.child_by_field_name("body")?;
    let mut inputs = HashMap::new();
    let mut names = HashMap::new();
    for (i, p) in params
        .named_children(&mut params.walk())
        .filter(|n| n.kind() != "comment")
        .enumerate()
    {
        let name = match p.kind() {
            "identifier" => p,
            "required_parameter" if p.child_by_field_name("value").is_none() => {
                p.child_by_field_name("pattern")?
            }
            _ => continue,
        };
        if name.kind() == "identifier" {
            inputs.insert(node_str(name, code)?, u8::try_from(i).ok()?);
            names.insert(node_str(name, code)?, name);
        }
    }
    // Setup of headers and bodies cannot change a scalar URL formal used only
    // in the returned call. Reject every alternate return and every additional
    // use of the formal, including reassignments and captures.
    let ret = if body.kind() == "statement_block" {
        body.named_children(&mut body.walk())
            .filter(|n| n.kind() != "comment")
            .last()
            .filter(|n| n.kind() == "return_statement")
            .and_then(|n| n.named_child(0))
    } else {
        Some(body)
    };
    let ret = ret.map(unwrap_parens)?;
    if ret.kind() == "call_expression"
        && let Some(callee) = ret.child_by_field_name("function")
        && callee.kind() == "identifier"
        && let Some(name) = node_str(callee, code)
        && let Some(pos) = if name == "fetch" && !bindings.shadowed("fetch", ret.start_byte()) {
            Some(0)
        } else {
            callees.get(name).copied()
        }
        && let Some(args) = ret.child_by_field_name("arguments")
    {
        let actuals: Vec<_> = args
            .named_children(&mut args.walk())
            .filter(|n| n.kind() != "comment")
            .collect();
        if actuals.iter().all(|a| a.kind() != "spread_element")
            && let Some(&arg) = actuals.get(usize::from(pos))
            && arg.kind() == "identifier"
            && let Some(formal) = node_str(arg, code)
            && let Some(&idx) = inputs.get(formal)
        {
            let binding = names.get(formal)?;
            let mut stack = vec![body, params];
            let mut visited = 0;
            let mut safe = true;
            while let Some(n) = stack.pop() {
                visited += 1;
                if visited > 1024
                    || (n.kind() == "return_statement"
                        && n.named_child(0).map(unwrap_parens) != Some(ret))
                    || (matches!(
                        n.kind(),
                        "identifier"
                            | "shorthand_property_identifier"
                            | "shorthand_property_identifier_pattern"
                    ) && node_str(n, code) == Some(formal)
                        && n != arg
                        && n != *binding)
                    || (n.kind() == "identifier" && node_str(n, code) == Some("arguments"))
                {
                    safe = false;
                    break;
                }
                stack.extend(n.named_children(&mut n.walk()));
            }
            if safe {
                return Some(idx);
            }
        }
    }
    // The statement-by-statement proof below excludes default initializers that
    // could reassign a formal before the first fetch.
    if params.named_children(&mut params.walk()).any(|p| {
        !(p.kind() == "identifier"
            || (p.kind() == "required_parameter"
                && p.child_by_field_name("value").is_none()
                && p.child_by_field_name("pattern")
                    .is_some_and(|n| n.kind() == "identifier")))
    }) {
        return None;
    }
    let mut replies = HashMap::new();
    let read = |n: Node, replies: &HashMap<String, u8>| {
        let mut value = unwrap_parens(n);
        if value.kind() == "await_expression" {
            value = unwrap_parens(value.named_child(0)?)
        }
        if value.kind() == "identifier" {
            return replies.get(node_str(value, code)?).copied();
        }
        if value.kind() != "call_expression" {
            return None;
        }
        let callee = value.child_by_field_name("function")?;
        let args = value.child_by_field_name("arguments")?;
        if node_str(callee, code) == Some("fetch")
            && !bindings.shadowed("fetch", value.start_byte())
            && args.named_child_count() == 1
        {
            let arg = args.named_child(0)?;
            return (arg.kind() == "identifier")
                .then(|| inputs.get(node_str(arg, code)?).copied())
                .flatten();
        }
        if args.named_child_count() == 0
            && matches!(
                callee
                    .child_by_field_name("property")
                    .and_then(|p| node_str(p, code)),
                Some("text" | "json")
            )
        {
            let obj = callee.child_by_field_name("object")?;
            if obj.kind() == "identifier" {
                return replies.get(node_str(obj, code)?).copied();
            }
        }
        None
    };
    if body.named_child_count() > 8 {
        return None;
    }
    let mut statements = body
        .named_children(&mut body.walk())
        .filter(|n| n.kind() != "comment")
        .collect::<Vec<_>>();
    let ret = statements.pop()?;
    if ret.kind() != "return_statement" {
        return None;
    }
    for declaration in statements {
        if declaration.child_by_field_name("kind")?.kind() != "const" {
            return None;
        }
        let (binding, value) = crate::cfg::helpers::single_binding_name_value(declaration)?;
        let name = node_str(binding, code)?;
        if binding.kind() != "identifier" || inputs.contains_key(name) || replies.contains_key(name)
        {
            return None;
        }
        let idx = read(value, &replies)?;
        replies.insert(name.to_string(), idx);
    }
    read(ret.named_child(0)?, &replies)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_and_forwarded_returns_keep_exact_url_formals() {
        let parse = |src: &str| {
            let mut p = tree_sitter::Parser::new();
            p.set_language(&tree_sitter_javascript::LANGUAGE.into())
                .unwrap();
            let tree = p.parse(src, None).unwrap();
            let _kinds = crate::cfg::fast_kind::install(&tree.language(), "javascript");
            let bindings = Bindings::collect(tree.root_node(), src.as_bytes(), &HashMap::new());
            collect(tree.root_node(), src.as_bytes(), &bindings)
                .local
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v))
                .collect::<HashMap<_, _>>()
        };
        let direct = "function read(opts, url) { const headers = opts.headers; return fetch(url, {headers}); }";
        let forwarded = format!("{direct} export const get = (dest, opts) => read(opts, dest);");
        assert_eq!(parse(&forwarded).get("get"), Some(&0));
        for source in [
            "export function read(url) { if (flag) return fetch(other); return fetch(url); }",
            "export function read(url) { url = elsewhere; return fetch(url); }",
            "export function read(url, opt = (url = elsewhere)) { return fetch(url); }",
            "export function read(url) { return fetch(elsewhere); }",
            "export function read(url) { return fetch(url); } read = different;",
            "export const read = (url) => fetch(url); export const get = (url, read) => read(url);",
        ] {
            assert!(parse(source).is_empty(), "unexpected proof: {source}");
        }
    }
}
