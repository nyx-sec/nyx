use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

thread_local! {
    /// Ruby scope start byte -> every name bound anywhere inside that scope
    /// (see [`ruby_scope_bindings`]).  Per file: cleared by
    /// [`clear_ruby_scope_bindings`] when a file's CFG build starts and ends.
    static RUBY_SCOPE_BINDINGS: RefCell<HashMap<usize, HashSet<String>>> =
        RefCell::new(HashMap::new());
}

/// Drop the per-file Ruby binding cache.
pub(in crate::cfg) fn clear_ruby_scope_bindings() {
    RUBY_SCOPE_BINDINGS.with(|c| c.borrow_mut().clear());
}

/// A bare `identifier` call argument in Ruby is a zero-argument method call
/// (`redirect_to redirect_url`) unless the enclosing scope binds the name as
/// a local, formal, block parameter, `for` / `rescue` variable or pattern
/// capture.  Returns the method name so the argument resolves through the
/// same callee summaries as the parenthesised `redirect_url()` form.
///
/// Names that carry a label of their own (`params`, `session`, `request`)
/// are left to the existing label handling.  The binding check is by name
/// over the whole scope, so a name bound anywhere in it stays a variable:
/// this can only miss a call, never turn a local into one.
pub(in crate::cfg) fn ruby_implicit_call_arg(arg: Node, lang: &str, code: &[u8]) -> Option<String> {
    if lang != "ruby" || arg.fkind() != "identifier" {
        return None;
    }
    let name = text_of(arg, code)?;
    let mut scope = arg.parent()?;
    while !matches!(
        scope.fkind(),
        "method" | "singleton_method" | "class" | "module" | "singleton_class" | "program"
    ) {
        scope = scope.parent()?;
    }
    if ruby_scope_bindings(scope, code, |b| b.contains(&name)) {
        return None;
    }
    if !crate::labels::classify_all("ruby", &name, None).is_empty() {
        return None;
    }
    Some(name)
}

/// Run `query` over the names bound inside the Ruby `scope` node, computing
/// and caching them on first use.
fn ruby_scope_bindings(
    scope: Node,
    code: &[u8],
    query: impl FnOnce(&HashSet<String>) -> bool,
) -> bool {
    RUBY_SCOPE_BINDINGS.with(|cache| {
        let mut cache = cache.borrow_mut();
        let set = cache.entry(scope.start_byte()).or_insert_with(|| {
            let mut out = HashSet::new();
            collect_ruby_bindings(scope, code, &mut out);
            out
        });
        query(set)
    })
}

fn collect_ruby_bindings(n: Node, code: &[u8], out: &mut HashSet<String>) {
    fn add_idents(n: Node, code: &[u8], out: &mut HashSet<String>) {
        if n.fkind() == "identifier"
            && let Some(t) = text_of(n, code)
        {
            out.insert(t);
        }
        let mut c = n.walk();
        for ch in n.children(&mut c) {
            add_idents(ch, code, out);
        }
    }
    let kind = n.fkind();
    match kind {
        "assignment" | "operator_assignment" => {
            if let Some(left) = n.child_by_field_name("left") {
                add_idents(left, code, out);
            }
        }
        "left_assignment_list"
        | "destructured_left_assignment"
        | "rest_assignment"
        | "method_parameters"
        | "block_parameters"
        | "lambda_parameters"
        | "destructured_parameter"
        | "exception_variable" => add_idents(n, code, out),
        "for" => {
            if let Some(pattern) = n.child_by_field_name("pattern") {
                add_idents(pattern, code, out);
            }
        }
        _ if kind.ends_with("_pattern") || kind == "in_clause" => add_idents(n, code, out),
        _ => {}
    }
    let mut c = n.walk();
    for ch in n.children(&mut c) {
        collect_ruby_bindings(ch, code, out);
    }
}
