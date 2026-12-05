//! Query values read from the request event of an exported h3 handler.
use super::{
    Scope, arguments, children, descendants, formal_parameters, has_token, identifier,
    stable_builtins_except, string_literal,
};
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
};
use tree_sitter::Node;

type Span = (usize, usize);
type Calls = HashSet<Span>;
thread_local! {static QUERIES:RefCell<Calls>=RefCell::default();}
pub(in crate::cfg) struct FileScope(Calls);
impl FileScope {
    pub(in crate::cfg) fn enter(root: Node, code: &[u8]) -> Self {
        Self(QUERIES.replace(collect(root, code)))
    }
}
impl Drop for FileScope {
    fn drop(&mut self) {
        QUERIES.replace(std::mem::take(&mut self.0));
    }
}
pub(in crate::cfg) fn source_for(mut value: Node) -> Option<Span> {
    QUERIES.with_borrow(|calls| {
        if calls.is_empty() {
            return None;
        }
        loop {
            let span = (value.start_byte(), value.end_byte());
            if calls.contains(&span) {
                return Some(span);
            }
            value = match value.kind() {
                "parenthesized_expression" => value.named_child(0)?,
                "member_expression" | "subscript_expression" => {
                    value.child_by_field_name("object")?
                }
                _ => return None,
            };
        }
    })
}

fn collect(root: Node, code: &[u8]) -> Calls {
    let mut queries = Calls::new();
    if !code.windows(2).any(|part| part == b"h3") || root.has_error() {
        return queries;
    }
    // A second namespace for the same package can replace its exported methods.
    let mut imports = children(root).into_iter().filter(|n| {
        n.kind() == "import_statement"
            && n.child_by_field_name("source")
                .and_then(|s| string_literal(s, code))
                == Some("h3")
    });
    if imports.next().is_none()
        || imports.next().is_some()
        || !stable_builtins_except(root, code, |_| false)
    {
        return queries;
    }
    if descendants(root).any(|n| {
        string_literal(n, code) == Some("h3")
            && !n.parent().is_some_and(|p| p.kind() == "import_statement")
    }) {
        return queries;
    }
    let scope = Scope::new(root, code);
    let mut bindings = HashMap::new();
    let mut is_api = |call: Node, expected: &str| {
        let Some(callee) = call.child_by_field_name("function") else {
            return false;
        };
        let Some((m, base)) = scope.module_use(callee) else {
            return false;
        };
        if m.specifier != "h3" || m.export != expected {
            return false;
        }
        let Some(name) = identifier(base, code) else {
            return false;
        };
        *bindings.entry(name).or_insert_with(|| {
            scope
                .binding(base)
                .and_then(|(decl, _)| decl.parent())
                .is_some_and(|p| matches!(p.kind(), "import_specifier" | "namespace_import"))
                && scope.native_module(callee).is_some()
        })
    };
    for export in children(root)
        .into_iter()
        .filter(|n| n.kind() == "export_statement" && has_token(*n, "default"))
    {
        let Some(factory) = export.child_by_field_name("value") else {
            continue;
        };
        if !is_api(factory, "defineEventHandler") {
            continue;
        }
        let Some(args) = arguments(factory) else {
            continue;
        };
        let [handler] = args.as_slice() else {
            continue;
        };
        if !matches!(handler.kind(), "arrow_function" | "function_expression") {
            continue;
        }
        let Some(params) = formal_parameters(*handler) else {
            continue;
        };
        let [event] = params.as_slice() else {
            continue;
        };
        let Some(name) = identifier(*event, code) else {
            continue;
        };
        let mut handler_queries = Vec::new();
        let stable = scope
            .references
            .get(name)
            .into_iter()
            .flatten()
            .filter(|n| {
                n.start_byte() >= handler.start_byte() && n.end_byte() <= handler.end_byte()
            })
            .all(|&n| {
                if n == *event {
                    return true;
                }
                let Some(args) = n.parent().filter(|p| p.kind() == "arguments") else {
                    return false;
                };
                let Some(read) = args.parent() else {
                    return false;
                };
                if !arguments(read).is_some_and(|values| values.as_slice() == [n])
                    || !is_api(read, "getQuery")
                {
                    return false;
                }
                // An intervening callback can introduce a new event or run after mutation.
                if std::iter::successors(n.parent(), |p| p.parent())
                    .take_while(|p| p != handler)
                    .any(|p| {
                        matches!(
                            p.kind(),
                            "function_expression"
                                | "function_declaration"
                                | "arrow_function"
                                | "method_definition"
                        )
                    })
                {
                    return false;
                }
                handler_queries.push((read.start_byte(), read.end_byte()));
                true
            });
        if stable {
            queries.extend(handler_queries);
        }
    }
    queries
}
