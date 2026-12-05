use crate::cfg::conditions::unwrap_parens;
use crate::cfg::fast_kind::FastKind;
use crate::cfg::helpers::text_of;
use tree_sitter::Node;

/// Whether a Go call's first argument is a `context.Context`.
///
/// Go database APIs that take a context put it before the SQL text
/// (`db.Exec(ctx, query, args...)`), so a gate that names arg 0 as the
/// payload has to move to arg 1 for these calls.  Recognised without type
/// information: a call that produces a context (`context.Background()`,
/// `context.TODO()`, `context.With*(..)`, `x.Context()`), and an identifier
/// that the enclosing function declares as a parameter of type
/// `context.Context` or binds from such a call with `:=`.  Anything else,
/// including a plain string, is not a context.
pub(in crate::cfg) fn go_leading_arg_is_context(call: Node, code: &[u8]) -> bool {
    let Some(args) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut cursor = args.walk();
    let Some(arg0) = args.named_children(&mut cursor).next() else {
        return false;
    };
    let arg0 = unwrap_parens(arg0);
    match arg0.fkind() {
        "call_expression" => go_call_yields_context(arg0, code),
        "identifier" => {
            let Some(name) = text_of(arg0, code) else {
                return false;
            };
            go_ident_is_context(arg0, &name, code)
        }
        _ => false,
    }
}

pub(super) fn go_call_yields_context(call: Node, code: &[u8]) -> bool {
    let Some(f) = call.child_by_field_name("function") else {
        return false;
    };
    let Some(text) = text_of(f, code) else {
        return false;
    };
    let text: String = text.chars().filter(|c| !c.is_whitespace()).collect();
    if let Some(leaf) = text.strip_prefix("context.") {
        return matches!(leaf, "Background" | "TODO") || leaf.starts_with("With");
    }
    // `r.Context()`, `t.Context()`: a method named Context taking no arguments.
    text.ends_with(".Context")
        && call
            .child_by_field_name("arguments")
            .is_some_and(|a| a.named_child_count() == 0)
}

fn go_is_context_type(ty: Node, code: &[u8]) -> bool {
    text_of(ty, code).is_some_and(|t| t == "context.Context")
}

fn go_ident_is_context(use_node: Node, name: &str, code: &[u8]) -> bool {
    // Nearest enclosing function; its parameters and `:=` bindings decide.
    let mut cur = use_node.parent();
    while let Some(n) = cur {
        if matches!(
            n.fkind(),
            "function_declaration" | "method_declaration" | "func_literal"
        ) {
            if let Some(params) = n.child_by_field_name("parameters") {
                let mut pc = params.walk();
                for p in params.named_children(&mut pc) {
                    if p.fkind() != "parameter_declaration" {
                        continue;
                    }
                    let Some(ty) = p.child_by_field_name("type") else {
                        continue;
                    };
                    if !go_is_context_type(ty, code) {
                        continue;
                    }
                    let mut nc = p.walk();
                    if p.children_by_field_name("name", &mut nc)
                        .any(|id| text_of(id, code).is_some_and(|t| t == name))
                    {
                        return true;
                    }
                }
            }
            if let Some(body) = n.child_by_field_name("body") {
                return go_body_binds_context(body, use_node.start_byte(), name, code);
            }
            return false;
        }
        cur = n.parent();
    }
    false
}

/// `name := <context-producing call>` before `before` in `body`, without
/// descending into nested function literals.
fn go_body_binds_context(body: Node, before: usize, name: &str, code: &[u8]) -> bool {
    let mut stack = vec![body];
    while let Some(n) = stack.pop() {
        if n.start_byte() >= before {
            continue;
        }
        if n.fkind() == "short_var_declaration"
            && let (Some(l), Some(r)) = (
                n.child_by_field_name("left"),
                n.child_by_field_name("right"),
            )
        {
            let mut lc = l.walk();
            let mut rc = r.walk();
            let lhs: Vec<Node> = l.named_children(&mut lc).collect();
            let rhs: Vec<Node> = r.named_children(&mut rc).collect();
            if let Some(i) = lhs
                .iter()
                .position(|x| text_of(*x, code).is_some_and(|t| t == name))
                && let Some(call) = rhs.get(i.min(rhs.len().saturating_sub(1)))
                && call.fkind() == "call_expression"
                && go_call_yields_context(*call, code)
            {
                return true;
            }
        }
        if n.fkind() == "func_literal" {
            continue;
        }
        let mut c = n.walk();
        for ch in n.named_children(&mut c) {
            stack.push(ch);
        }
    }
    false
}
