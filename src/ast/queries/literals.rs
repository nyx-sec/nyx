//! Shared syntax and literal-value checks for AST matches.

/// Returns `true` when the captured call node has only literal arguments
/// (string, number, boolean, null/nil/none), or identifier arguments that
/// resolve to a file-level scalar constant (`const NAME = "x"` at module
/// scope and equivalent in Java / Go / Python / Rust).  Used to suppress
/// AST pattern findings on provably-constant calls like
/// `os.system(DEFAULT_CMD)` where `DEFAULT_CMD = "ls -la"`.
///
/// Conservative: returns `false` whenever the tree structure is unclear or
/// any argument is non-literal (including interpolated strings).
pub(super) fn is_call_all_args_literal(
    node: tree_sitter::Node,
    bytes: &[u8],
    lang_slug: &str,
) -> bool {
    // Walk upwards from the captured node to find the closest call_expression
    // (or similar) ancestor, then locate its argument list child.
    let call_node = find_enclosing_call(node);
    let call_node = match call_node {
        Some(n) => n,
        None => return false,
    };

    // Find the argument_list / arguments child of the call node.
    let arg_list = find_arg_list(call_node);
    let arg_list = match arg_list {
        Some(n) => n,
        None => return false,
    };

    // Build the file-level scalar binding set lazily: only resolve once per
    // call, never if every arg is a syntactic literal.  Cheap: walks the
    // file root's direct children for const / module-level assignment forms.
    let scalars = file_level_scalar_bindings(node, bytes, lang_slug);

    let mut has_any_arg = false;
    for i in 0..arg_list.named_child_count() as u32 {
        let child = match arg_list.named_child(i) {
            Some(c) => c,
            None => continue,
        };
        has_any_arg = true;
        if !is_literal_or_named_scalar(child, bytes, &scalars) {
            return false;
        }
    }

    // If the argument list is empty (no args), we conservatively do NOT
    // suppress, the danger may come from side effects, not arguments.
    has_any_arg
}

/// Walk up from `node` to the file root and collect every file-level scalar
/// binding name reachable on this language.  Empty set for languages without
/// a recognised binding form (JS/TS, Ruby, PHP, C/C++).
pub(super) fn file_level_scalar_bindings(
    node: tree_sitter::Node,
    bytes: &[u8],
    lang_slug: &str,
) -> std::collections::HashSet<String> {
    let mut root = node;
    while let Some(p) = root.parent() {
        root = p;
    }
    crate::cfg::safe_fields::collect_class_constant_scalars(root, lang_slug, bytes)
        .into_keys()
        .collect()
}

/// Like [`is_literal_node`] but also accepts identifiers that resolve to a
/// file-level scalar binding (constant string / number / bool).
pub(super) fn is_literal_or_named_scalar(
    node: tree_sitter::Node,
    bytes: &[u8],
    scalars: &std::collections::HashSet<String>,
) -> bool {
    if is_literal_node(node, bytes) {
        return true;
    }
    let kind = node.kind();
    // Identifier forms vary across grammars.  PHP / Ruby use `variable_name`;
    // every other supported language uses bare `identifier`.  An `argument`
    // wrapper (PHP / Go) lifts a single child — unwrap and recurse.
    match kind {
        "identifier" | "variable_name" => {
            let Some(text) = crate::cfg::node_str(node, bytes) else {
                return false;
            };
            scalars.contains(text)
        }
        "argument" => node
            .named_child(0)
            .is_some_and(|c| is_literal_or_named_scalar(c, bytes, scalars)),
        // Unary / binary forms over a scalar binding remain a literal-valued
        // expression at compile time.
        "unary_expression" | "unary_op" => node
            .named_child(0)
            .is_some_and(|c| is_literal_or_named_scalar(c, bytes, scalars)),
        "binary_expression" | "binary_operator" | "concatenated_string" => {
            node.named_child_count() >= 2
                && (0..node.named_child_count() as u32).all(|i| {
                    node.named_child(i)
                        .is_some_and(|c| is_literal_or_named_scalar(c, bytes, scalars))
                })
        }
        // A Python f-string reaches this arm only when `is_literal_node`
        // rejected it for its interpolations.  It is still a constant when
        // every interpolated expression is itself a literal or a file-level
        // scalar (`f"SELECT * FROM {TABLE}"`) and no format spec nests
        // another field.
        "string" => {
            let mut cursor = node.walk();
            let mut interpolations = 0;
            for child in node.children(&mut cursor) {
                if child.kind() != "interpolation" {
                    continue;
                }
                interpolations += 1;
                let constant = child
                    .child_by_field_name("expression")
                    .is_some_and(|e| is_literal_or_named_scalar(e, bytes, scalars))
                    // A format spec nests its own `{expr}` fields.
                    && !child
                        .child_by_field_name("format_specifier")
                        .is_some_and(|spec| spec.named_child_count() > 0);
                if !constant {
                    return false;
                }
            }
            interpolations > 0
        }
        _ => false,
    }
}

/// Walk up to find a call-expression-like ancestor of the captured node.
/// Stops at statement/block boundaries to avoid matching unrelated outer calls.
pub(super) fn find_enclosing_call(mut node: tree_sitter::Node) -> Option<tree_sitter::Node> {
    // The captured node may already be the call, or it could be the callee
    // identifier inside a call_expression.  Walk up a few levels.
    for _ in 0..4 {
        let kind = node.kind();
        if kind.contains("call") && !kind.contains("callee") {
            return Some(node);
        }
        // Java / PHP / C-family kinds that don't have "call" in their name
        // but represent the same call shape for arg-list inspection.
        if matches!(
            kind,
            "function_call_expression"
                | "method_invocation"
                | "object_creation_expression"
                | "explicit_constructor_invocation"
        ) {
            return Some(node);
        }
        // Stop at scope/statement boundaries, don't cross into outer calls
        if kind.contains("block")
            || kind.contains("body")
            || kind == "program"
            || kind == "module"
            || kind == "expression_statement"
        {
            return None;
        }
        node = node.parent()?;
    }
    None
}

/// Find the argument-list child of a call node across languages.
pub(super) fn find_arg_list(call: tree_sitter::Node) -> Option<tree_sitter::Node> {
    for i in 0..call.child_count() as u32 {
        if let Some(child) = call.child(i) {
            let kind = child.kind();
            // Common argument list node kinds across languages:
            // Python/JS/TS/Java/Go/C/C++/Rust: argument_list / arguments
            // PHP: arguments
            // Ruby: argument_list
            if kind == "argument_list" || kind == "arguments" || kind == "actual_parameters" {
                return Some(child);
            }
        }
    }
    None
}

/// Check if a tree-sitter node represents a literal value.
fn is_literal_node(node: tree_sitter::Node, bytes: &[u8]) -> bool {
    let kind = node.kind();
    match kind {
        // String literals, but Python's `string` node also covers
        // f-strings, which carry `interpolation` children.  An f-string
        // with interpolation is *not* a literal: it embeds arbitrary
        // expressions, so a sink call like `cursor.execute(f"…{x}")`
        // must not be suppressed under Layer A's "all-literal args"
        // shortcut.  Same shape applies to any tree-sitter grammar
        // that nests an `interpolation` (or `string_interpolation`)
        // child inside a string node.
        "string"
        | "string_literal"
        | "interpreted_string_literal"
        | "raw_string_literal"
        | "string_content"
        | "string_fragment" => !has_interpolation(node),

        // Numeric literals
        "integer" | "integer_literal" | "int_literal" | "float" | "float_literal" | "number" => {
            true
        }

        // Boolean / null / nil / none
        "true" | "false" | "null" | "nil" | "none" | "null_literal" | "boolean"
        | "boolean_literal" => true,

        // PHP encapsed_string: safe only if it has no variable interpolation
        "encapsed_string" => {
            // If it contains `$` variable interpolation nodes, it's not literal
            !has_interpolation(node)
        }

        // Wrapper nodes: PHP wraps each arg in an `argument` node,
        // Go uses `argument` too.  Unwrap and check the inner value.
        "argument" => {
            node.named_child_count() == 1
                && node
                    .named_child(0)
                    .is_some_and(|c| is_literal_node(c, bytes))
        }

        // Unary minus on a number literal: `-42`
        "unary_expression" | "unary_op" => {
            node.named_child_count() == 1
                && node
                    .named_child(0)
                    .is_some_and(|c| is_literal_node(c, bytes))
        }

        // String concatenation of literals: `"a" + "b"` or `"a" . "b"`.
        // Python spells `+` as `binary_operator`.
        "binary_expression" | "binary_operator" | "concatenated_string" => {
            node.named_child_count() >= 2
                && (0..node.named_child_count() as u32).all(|i| {
                    node.named_child(i)
                        .is_some_and(|c| is_literal_node(c, bytes))
                })
        }

        _ => false,
    }
}

pub(super) fn find_named_child_of_kind<'a>(
    parent: tree_sitter::Node<'a>,
    kind: &str,
) -> Option<tree_sitter::Node<'a>> {
    for i in 0..parent.named_child_count() as u32 {
        if let Some(child) = parent.named_child(i)
            && child.kind() == kind
        {
            return Some(child);
        }
    }
    None
}

/// Check if a string node contains interpolation (e.g., PHP `"Hello $name"`).
pub(super) fn has_interpolation(node: tree_sitter::Node) -> bool {
    for i in 0..node.child_count() as u32 {
        if let Some(child) = node.child(i) {
            let kind = child.kind();
            if kind == "variable_name"
                || kind == "simple_variable"
                || kind.contains("interpolation")
            {
                return true;
            }
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constant_arg_suppression_works() {
        use tree_sitter::StreamingIterator;

        // PHP: system("echo health-ok") should be suppressed
        {
            let mut parser = tree_sitter::Parser::new();
            let lang = tree_sitter::Language::from(tree_sitter_php::LANGUAGE_PHP);
            parser.set_language(&lang).unwrap();
            let code = b"<?php\nsystem(\"echo health-ok\");\n";
            let tree = parser.parse(code, None).unwrap();
            let query_str = r#"(function_call_expression
            function: (name) @n (#match? @n "^(system)$"))
            @vuln"#;
            let query = tree_sitter::Query::new(&lang, query_str).unwrap();
            let mut cursor = tree_sitter::QueryCursor::new();
            let mut matches = cursor.matches(&query, tree.root_node(), code.as_slice());
            let m = matches.next().expect("query should match");
            let cap = m.captures.iter().find(|c| c.index == 0).unwrap();
            assert!(
                is_call_all_args_literal(cap.node, code, "php"),
                "PHP system(\"echo health-ok\") should have all-literal args"
            );
        }

        // Python: os.system("echo health-ok") should be suppressed
        {
            let mut parser = tree_sitter::Parser::new();
            let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
            parser.set_language(&lang).unwrap();
            let code = b"import os\nos.system(\"echo health-ok\")\n";
            let tree = parser.parse(code, None).unwrap();
            let query_str = r#"(call
            function: (attribute
                object: (identifier) @pkg (#eq? @pkg "os")
                attribute: (identifier) @fn (#eq? @fn "system")))
            @vuln"#;
            let query = tree_sitter::Query::new(&lang, query_str).unwrap();
            let mut cursor = tree_sitter::QueryCursor::new();
            let mut matches = cursor.matches(&query, tree.root_node(), code.as_slice());
            let m = matches.next().expect("query should match");
            let cap = m.captures.iter().find(|c| c.index == 0).unwrap();
            assert!(
                is_call_all_args_literal(cap.node, code, "python"),
                "Python os.system(\"echo health-ok\") should have all-literal args"
            );
        }

        // Python: os.system(cmd) should NOT be suppressed (variable arg)
        {
            let mut parser = tree_sitter::Parser::new();
            let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
            parser.set_language(&lang).unwrap();
            let code = b"import os\nos.system(cmd)\n";
            let tree = parser.parse(code, None).unwrap();
            let query_str = r#"(call
            function: (attribute
                object: (identifier) @pkg (#eq? @pkg "os")
                attribute: (identifier) @fn (#eq? @fn "system")))
            @vuln"#;
            let query = tree_sitter::Query::new(&lang, query_str).unwrap();
            let mut cursor = tree_sitter::QueryCursor::new();
            let mut matches = cursor.matches(&query, tree.root_node(), code.as_slice());
            let m = matches.next().expect("query should match");
            let cap = m.captures.iter().find(|c| c.index == 0).unwrap();
            assert!(
                !is_call_all_args_literal(cap.node, code, "python"),
                "Python os.system(cmd) should NOT have all-literal args"
            );
        }

        // Python: os.system(DEFAULT_CMD) with module-level `DEFAULT_CMD = "ls -la"`
        // should be suppressed via the file-level scalar binding map.
        {
            let mut parser = tree_sitter::Parser::new();
            let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
            parser.set_language(&lang).unwrap();
            let code = b"import os\nDEFAULT_CMD = \"ls -la\"\nos.system(DEFAULT_CMD)\n";
            let tree = parser.parse(code, None).unwrap();
            let query_str = r#"(call
            function: (attribute
                object: (identifier) @pkg (#eq? @pkg "os")
                attribute: (identifier) @fn (#eq? @fn "system")))
            @vuln"#;
            let query = tree_sitter::Query::new(&lang, query_str).unwrap();
            let mut cursor = tree_sitter::QueryCursor::new();
            let mut matches = cursor.matches(&query, tree.root_node(), code.as_slice());
            let m = matches.next().expect("query should match");
            let cap = m.captures.iter().find(|c| c.index == 0).unwrap();
            assert!(
                is_call_all_args_literal(cap.node, code, "python"),
                "os.system(DEFAULT_CMD) with module-level scalar should be suppressed"
            );
        }

        // Go: db.Exec(DriverName) with package-level `const DriverName = "postgres"`
        // should be suppressed via the file-level scalar binding map.
        {
            let mut parser = tree_sitter::Parser::new();
            let lang = tree_sitter::Language::from(tree_sitter_go::LANGUAGE);
            parser.set_language(&lang).unwrap();
            let code = b"package main\nconst DriverName = \"postgres\"\nfunc f(db Db) { db.Exec(DriverName) }\n";
            let tree = parser.parse(code, None).unwrap();
            let query_str = r#"(call_expression
            function: (selector_expression
                field: (field_identifier) @m (#eq? @m "Exec")))
            @vuln"#;
            let query = tree_sitter::Query::new(&lang, query_str).unwrap();
            let mut cursor = tree_sitter::QueryCursor::new();
            let mut matches = cursor.matches(&query, tree.root_node(), code.as_slice());
            let m = matches.next().expect("query should match");
            let cap = m.captures.iter().find(|c| c.index == 0).unwrap();
            assert!(
                is_call_all_args_literal(cap.node, code, "go"),
                "db.Exec(DriverName) with package-level const should be suppressed"
            );
        }
    }

    /// Regression: `is_literal_node` must NOT classify a Python f-string
    /// (a `string` node containing `interpolation` children) as literal.
    /// Layer A's "all-args-literal → suppress Security finding" shortcut
    /// otherwise hides every CVE that injects via `cursor.execute(f"…{x}…")`
    /// or `text(f"…{x}…")`.  Motivated by CVE-2025-69662 (geopandas SQLi
    /// via `text(f"SELECT … '{geom_name}' …")`) and CVE-2025-24793
    /// (snowflake-connector-python f-string-built CREATE STAGE / DROP).
    #[test]
    fn is_literal_node_rejects_python_fstring_with_interpolation() {
        let mut parser = tree_sitter::Parser::new();
        let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        parser.set_language(&lang).unwrap();

        // f-string with one interpolation segment, must be non-literal.
        let code = b"x = f\"SELECT * WHERE y = '{u}'\"\n";
        let tree = parser.parse(code, None).unwrap();
        let assignment = tree
            .root_node()
            .child(0)
            .and_then(|s| s.child(0))
            .expect("assignment node");
        let rhs = assignment
            .child_by_field_name("right")
            .expect("RHS of assignment");
        assert_eq!(rhs.kind(), "string");
        assert!(
            !is_literal_node(rhs, code),
            "f-string with interpolation must not be classified as literal"
        );

        // Plain string literal, must remain literal.
        let code = b"x = \"plain literal\"\n";
        let tree = parser.parse(code, None).unwrap();
        let assignment = tree
            .root_node()
            .child(0)
            .and_then(|s| s.child(0))
            .expect("assignment node");
        let rhs = assignment
            .child_by_field_name("right")
            .expect("RHS of assignment");
        assert_eq!(rhs.kind(), "string");
        assert!(
            is_literal_node(rhs, code),
            "plain string literal must be classified as literal"
        );
    }

    #[test]
    fn python_binary_operator_over_literals_is_a_literal_call_argument() {
        let src = "def f():\n    os.system('ls ' + '-la')\n    os.system('ls ' + flag)\n";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
            .unwrap();
        let tree = parser.parse(src, None).unwrap();
        use tree_sitter::StreamingIterator;
        let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
        let query = tree_sitter::Query::new(
            &lang,
            r#"(call function: (attribute attribute: (identifier) @fn (#eq? @fn "system"))) @vuln"#,
        )
        .unwrap();
        let mut cursor = tree_sitter::QueryCursor::new();
        let mut verdicts = Vec::new();
        let mut matches = cursor.matches(&query, tree.root_node(), src.as_bytes());
        while let Some(m) = matches.next() {
            let cap = m.captures.iter().find(|c| c.index == 0).unwrap().node;
            verdicts.push(is_call_all_args_literal(cap, src.as_bytes(), "python"));
        }
        assert_eq!(verdicts, [true, false]);
    }
}
