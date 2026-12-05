use crate::cfg::anon_fn_name;
use crate::cfg::conditions::unwrap_parens;
use crate::cfg::expressions::strings::{iterable_label_text, rewrite_rust_bare_join_macro};
use crate::cfg::fast_kind::{FastKind, lookup_node};
use crate::cfg::helpers::{
    HeaderExpr, call_fn_callee_text, find_constructor_type_child, first_call_ident_with_span,
    php_output_construct, root_receiver_text, text_of,
};
#[cfg(not(feature = "dynamic"))]
use crate::cfg::lower::calls::awaited_call;
use crate::labels::Kind;
use tree_sitter::Node;

pub(super) struct NodeText {
    pub(super) text: String,
    pub(super) inner_text_span: Option<(usize, usize)>,
    pub(super) php_test_in_output: bool,
}

/// Get the text to classify before resolving labels and argument metadata.
pub(super) fn initial_node_text(
    ast: Node,
    header: Option<HeaderExpr<'_>>,
    lang: &str,
    code: &[u8],
) -> NodeText {
    // Primary guess (varies by AST kind)
    let mut text = match lookup_node(lang, ast) {
        // plain `foo(bar)` style call
        Kind::CallFn => ast
            .child_by_field_name("function")
            .or_else(|| ast.child_by_field_name("method"))
            .or_else(|| ast.child_by_field_name("name"))
            .or_else(|| ast.child_by_field_name("type"))
            // JS/TS `new_expression` uses `constructor` field.
            .or_else(|| ast.child_by_field_name("constructor"))
            // Fallback for constructors whose grammar lacks field names
            // (e.g. PHP `object_creation_expression` has positional children).
            .or_else(|| find_constructor_type_child(ast))
            .and_then(|n| {
                // IIFE: `(function(x){...})(arg)`, the called expression is a
                // function literal with no identifier. Bind the call to the
                // anonymous body's synthetic name so resolve_callee can find
                // the extracted BodyCfg/summary. Without this, text_of() would
                // return the function's full source slice, which matches no
                // summary key.
                let unwrapped = unwrap_parens(n);
                if lookup_node(lang, unwrapped) == Kind::Function {
                    Some(anon_fn_name(unwrapped.start_byte()))
                } else {
                    call_fn_callee_text(n, lang, code)
                }
            })
            .unwrap_or_default(),

        // method / UFCS call  `recv.method()`  or  `Type::func()`
        Kind::CallMethod => {
            let func = ast
                .child_by_field_name("method")
                .or_else(|| ast.child_by_field_name("name"))
                .and_then(|n| text_of(n, code));
            let recv = ast
                .child_by_field_name("object")
                .or_else(|| ast.child_by_field_name("receiver"))
                .or_else(|| ast.child_by_field_name("scope"))
                .and_then(|n| root_receiver_text(n, lang, code));
            match (recv, func) {
                (Some(r), Some(f)) => format!("{r}.{f}"),
                (_, Some(f)) => f,
                _ => String::new(),
            }
        }

        // `my_macro!(…)`
        Kind::CallMacro => ast
            .child_by_field_name("macro")
            .and_then(|n| text_of(n, code))
            .map(|raw| rewrite_rust_bare_join_macro(&raw, ast, lang, code).unwrap_or(raw))
            .unwrap_or_default(),

        // Function definitions: use just the function name, not the full
        // body text.  The raw body text can spuriously match label rules
        // (e.g. `def search\n  find_by_sql(…)\nend` would suffix-match
        // the `find_by_sql` sink via the `head = text.split('(')` logic
        // in classify_all).
        Kind::Function => ast
            .child_by_field_name("name")
            .or_else(|| ast.child_by_field_name("declarator"))
            .and_then(|n| text_of(n, code))
            .unwrap_or_default(),

        // everything else – fallback to raw slice.  A for-each header
        // classifies on its iterable; other headers have no text of their
        // own, a call in their condition is classified further down.
        _ => match header {
            Some(HeaderExpr::Iterable(iter)) => iterable_label_text(iter, code).unwrap_or_default(),
            Some(_) => String::new(),
            None => text_of(ast, code).unwrap_or_default(),
        },
    };

    // C++ new/delete: normalize callee to "new"/"delete" for resource pair
    // matching.  Without this, new_expression extracts the type name (e.g.
    // "int") and delete_expression extracts the full expression text.
    // Guarded to C++ only so JS/TS `new_expression` is unaffected.
    if lang == "cpp" {
        if ast.fkind() == "new_expression" {
            text = "new".to_string();
        } else if ast.fkind() == "delete_expression" {
            text = "delete".to_string();
        }
    }

    // Ruby backtick shell execution: the `subshell` AST node has no
    // `function`/`method` field so the CallFn text extraction above yields
    // "".  Stamp a synthetic callee name so the Sink(SHELL_ESCAPE) rule in
    // labels/ruby.rs fires.
    if lang == "ruby" && ast.fkind() == "subshell" {
        text = "subshell".to_string();
    }

    if let Some(iterable) = loop_iterable_text(ast, lang, code) {
        text = iterable;
    }

    // If this is a declaration/expression wrapper or an assignment that
    // *contains* a call, prefer the first inner call identifier instead of
    // the whole line.  Track the inner call's byte span so we can populate
    // `CallMeta.callee_span` once the labels settle, enabling narrow
    // source-location reporting when the classified call lives several lines
    // below the enclosing statement (e.g. call inside a multi-line template
    // literal).
    let mut inner_text_span: Option<(usize, usize)> = None;
    let mut php_test_in_output = false;
    if matches!(
        lookup_node(lang, ast),
        Kind::CallWrapper | Kind::Assignment | Kind::Return
    ) {
        // `echo isset($a) ? $a : ''`: `isset` / `empty` only test a value,
        // so the output construct stays the node's callee.
        let php_output = (lang == "php")
            .then(|| php_output_construct(ast, code))
            .flatten();
        let inner_call = first_call_ident_with_span(ast, lang, code).filter(|(name, _)| {
            let test = php_output.is_some() && matches!(name.as_str(), "isset" | "empty");
            php_test_in_output |= test;
            !test
        });
        if let Some((inner, inner_span)) = inner_call {
            text = inner;
            inner_text_span = Some(inner_span);
        } else if let Some(construct) = php_output {
            // `print $x;` and `<?= $x ?>`: the keyword is not the node's first
            // child, so name the construct explicitly.
            text = construct.keyword.to_string();
            inner_text_span = Some(construct.keyword_span);
        } else if matches!(lookup_node(lang, ast), Kind::CallWrapper) {
            // Fallback for language-construct "calls" (e.g. PHP `echo_statement`,
            // `print` expression):  the first child is a keyword leaf (e.g. "echo")
            // that acts as a callee but is not a function_call_expression.
            let mut cursor = ast.walk();
            if let Some(first) = ast.children(&mut cursor).next()
                && first.child_count() == 0
                && let Some(kw) = text_of(first, code)
                && kw.len() <= 16
            {
                text = kw;
                inner_text_span = Some((first.start_byte(), first.end_byte()));
            }
        }
    }

    // `\unlink($p)`: the global-namespace prefix names the same builtin.
    if lang == "php" && text.starts_with('\\') {
        text.remove(0);
    }

    NodeText {
        text,
        inner_text_span,
        php_test_in_output,
    }
}

/// Classify a loop against its iterable so its binding inherits source taint.
fn loop_iterable_text(ast: Node, lang: &str, code: &[u8]) -> Option<String> {
    match (lang, ast.fkind()) {
        ("javascript" | "typescript" | "tsx", "for_in_statement") => {
            let iterable = ast.child_by_field_name("right")?;
            #[cfg(not(feature = "dynamic"))]
            let iterable = awaited_call(iterable, lang).unwrap_or(iterable);
            text_of(iterable, code)
        }
        ("python", "for_statement") => text_of(ast.child_by_field_name("right")?, code),
        ("java", "enhanced_for_statement") | ("ruby", "for") => {
            iterable_label_text(ast.child_by_field_name("value")?, code)
        }
        ("php", "foreach_statement") => {
            // The iterable is the last named child before the as keyword.
            let mut cursor = ast.walk();
            let children: Vec<_> = ast.children(&mut cursor).collect();
            let separator = children.iter().position(|child| child.fkind() == "as")?;
            let iterable = children[..separator]
                .iter()
                .rev()
                .find(|child| child.is_named())?;
            iterable_label_text(*iterable, code)
        }
        _ => None,
    }
}
