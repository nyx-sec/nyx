//! Python-specific AST match filtering.

use super::literals::{
    file_level_scalar_bindings, find_arg_list, find_enclosing_call, find_named_child_of_kind,
    is_literal_or_named_scalar,
};

/// Layer G recogniser: the matched `<recv>.from_string(...)` call (captured by
/// the `py.xss.jinja_from_string` pattern) has a receiver that is a Jinja2
/// *sandboxed* environment, so the template-injection finding is a false
/// positive.  Recognises two shapes:
///   * inline — `ImmutableSandboxedEnvironment(...).from_string(x)`
///     (receiver is itself a sandboxed-env constructor call), and
///   * the two-statement form
///     `env = jinja2.sandbox.ImmutableSandboxedEnvironment(...); env.from_string(x)`
///     (receiver is a local whose only environment-constructor assignment in
///     the enclosing function is a sandboxed env).
///
/// Conservative: an unresolved receiver (field access, subscript, parameter,
/// or a name also assigned an unrestricted `Environment` / `Template`) keeps
/// the finding firing.
pub(super) fn is_python_sandboxed_jinja_from_string(
    captured: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    // The pattern's index-0 capture is the `from_string` identifier; walk up to
    // the enclosing `<recv>.from_string(...)` call.
    let Some(call_node) = find_enclosing_call(captured) else {
        return false;
    };
    // call_node = (call function: (attribute object: <recv> attribute: "from_string"))
    let Some(func) = call_node.child_by_field_name("function") else {
        return false;
    };
    if func.kind() != "attribute" {
        return false;
    }
    let Some(recv) = func.child_by_field_name("object") else {
        return false;
    };
    match recv.kind() {
        // Inline: `ImmutableSandboxedEnvironment(...).from_string(x)`.
        "call" => is_sandboxed_env_ctor_call(recv, bytes),
        // Local variable: resolve its environment-constructor assignment in the
        // enclosing function / module body.
        "identifier" => {
            let Some(name) = crate::cfg::node_str(recv, bytes) else {
                return false;
            };
            python_local_is_sandboxed_env(call_node, name, bytes)
        }
        _ => false,
    }
}

/// True when `call_node` is a constructor call for a Jinja2 sandboxed
/// environment (`SandboxedEnvironment` or `ImmutableSandboxedEnvironment`,
/// dotted-qualified or bare).
fn is_sandboxed_env_ctor_call(call_node: tree_sitter::Node, bytes: &[u8]) -> bool {
    if call_node.kind() != "call" {
        return false;
    }
    match python_call_ctor_name(call_node, bytes) {
        Some(name) => is_sandboxed_env_name(name),
        None => false,
    }
}

/// The final identifier of a Python call's `function` (the constructor / method
/// name): `jinja2.sandbox.ImmutableSandboxedEnvironment(...)` -> `"ImmutableSandboxedEnvironment"`,
/// `Environment(...)` -> `"Environment"`.
fn python_call_ctor_name<'a>(call_node: tree_sitter::Node, bytes: &'a [u8]) -> Option<&'a str> {
    let func = call_node.child_by_field_name("function")?;
    let ident = match func.kind() {
        "identifier" => func,
        "attribute" => func.child_by_field_name("attribute")?,
        _ => return None,
    };
    crate::cfg::node_str(ident, bytes)
}

fn is_sandboxed_env_name(name: &str) -> bool {
    // `ImmutableSandboxedEnvironment` ends with `SandboxedEnvironment`, so a
    // single suffix test covers both sandbox classes.
    name.ends_with("SandboxedEnvironment")
}

/// An unrestricted Jinja2 environment / template constructor — assigning one of
/// these to the receiver name means the receiver is NOT guaranteed sandboxed,
/// so the finding must keep firing.
fn is_unrestricted_jinja_env_name(name: &str) -> bool {
    matches!(name, "Environment" | "NativeEnvironment" | "Template")
}

/// Resolve a local receiver name to whether it holds a Jinja2 sandboxed
/// environment at the `from_string` use site.  Scans the enclosing
/// `function_definition` (or module) body for assignments `name = <ctor>(...)`:
/// returns true iff at least one assignment constructs a sandboxed environment
/// and none constructs an unrestricted `Environment` / `Template`.
fn python_local_is_sandboxed_env(use_node: tree_sitter::Node, name: &str, bytes: &[u8]) -> bool {
    // Find the enclosing scope to bound the assignment search.
    let mut scope = use_node;
    loop {
        match scope.kind() {
            "function_definition" | "lambda" | "module" => break,
            _ => match scope.parent() {
                Some(p) => scope = p,
                None => break,
            },
        }
    }
    let mut saw_sandboxed = false;
    let mut saw_unrestricted = false;
    scan_python_env_assignments(
        scope,
        name,
        bytes,
        &mut saw_sandboxed,
        &mut saw_unrestricted,
    );
    saw_sandboxed && !saw_unrestricted
}

/// Recursively walk `node`'s subtree collecting environment-constructor
/// assignments to `name` (`name = <ctor>(...)`), classifying each as sandboxed
/// or unrestricted.
fn scan_python_env_assignments(
    node: tree_sitter::Node,
    name: &str,
    bytes: &[u8],
    saw_sandboxed: &mut bool,
    saw_unrestricted: &mut bool,
) {
    if node.kind() == "assignment"
        && let Some(lhs) = node.child_by_field_name("left")
        && lhs.kind() == "identifier"
        && crate::cfg::node_str(lhs, bytes) == Some(name)
        && let Some(rhs) = node.child_by_field_name("right")
        && rhs.kind() == "call"
        && let Some(ctor) = python_call_ctor_name(rhs, bytes)
    {
        if is_sandboxed_env_name(ctor) {
            *saw_sandboxed = true;
        } else if is_unrestricted_jinja_env_name(ctor) {
            *saw_unrestricted = true;
        }
    }
    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        scan_python_env_assignments(child, name, bytes, saw_sandboxed, saw_unrestricted);
    }
}

/// Python-only Layer C4: returns `true` when a deserialization call
/// (`pickle.loads`, `yaml.load`, `shelve.open`, etc.) sits inside a
/// test assertion that bounds the result to a literal-expected shape.
///
/// Two assertion idioms are recognised:
/// 1. `unittest.TestCase` style — `self.assertEqual(LITERAL, pickle.loads(b))`,
///    `self.assertIsNone(pickle.loads(b))`, etc.
/// 2. pytest plain `assert` — `assert pickle.loads(b) == LITERAL`,
///    `assert pickle.loads(b) is None`, `assert isinstance(pickle.loads(b),
///    dict)`, `assert pickle.loads(b)` (truthy), `assert not
///    pickle.loads(b)` (falsy).
///
/// **Why this is a non-actionable site:** the assertion bounds the
/// deser result to a literal expected; if the blob argument were
/// attacker-controlled and produced a different shape, the assertion
/// would fail loudly rather than permit any object-injection side
/// effect to escape the test boundary.  Python projects ship
/// round-trip tests for every pickled / YAML-loaded data class, and
/// every firing on those test bodies is noise.
///
/// Conservative recognition:
/// - the deser call must reach the assertion through allowed wrappers
///   only (parenthesized_expression, comparison_operator with literal
///   counterpart, unary `not`, `isinstance(_, TYPE)`, `bool` / `len` /
///   `type` / `id` single-arg wrap); boolean ops and conditional
///   expressions break the bound and reject.
/// - unittest verbs must start with `assert` or `fail` (case-sensitive
///   per Python conventions) and pass the curated single-arg / multi-
///   arg bounding tables.
/// - pytest plain `assert` requires the deser to be the asserted
///   expression (named_child(0) of `assert_statement`), not the
///   optional message at named_child(1).
pub(in crate::ast) fn is_python_deser_inside_unittest_assertion(
    cap_node: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    // Three entry shapes:
    //   (a) unittest AST-pattern: `cap_node` is the `pickle` / `yaml` /
    //       `shelve` identifier under the deser call's `function.object`
    //       path.  Walk up to the deser call, then up to an outer
    //       assertion call via `argument_list`.
    //   (b) unittest CFG-emission: `cap_node` is somewhere inside the
    //       OUTER assertion call (`self.assertEqual(...)`).  Look for a
    //       deser sub-call inside its argument_list.
    //   (c) pytest plain-assert: `cap_node` resolves to the deser call,
    //       which sits directly under an `assert_statement` (possibly
    //       through allowed bounding wrappers).
    let enclosing_call = find_enclosing_call(cap_node);
    let Some(enclosing_call) = enclosing_call else {
        return false;
    };

    // Path (a)/(c): enclosing call IS the deser.
    if is_python_deser_call(enclosing_call, bytes) {
        // (a) walk to outer call assertion via argument_list.
        if let Some(arg_list) = enclosing_call.parent()
            && arg_list.kind() == "argument_list"
            && let Some(assertion_call) = arg_list.parent()
            && assertion_call.kind() == "call"
            && python_assertion_bounds_deser(assertion_call, enclosing_call, bytes)
        {
            return true;
        }
        // (c) walk up to assert_statement through allowed wrappers.
        if python_pytest_assert_bounds_deser(enclosing_call, bytes) {
            return true;
        }
        return false;
    }

    // Path (b): enclosing call IS an assertion that wraps a deser arg.
    if let Some(deser_call) = python_find_direct_deser_arg(enclosing_call, bytes) {
        return python_assertion_bounds_deser(enclosing_call, deser_call, bytes);
    }

    false
}

/// Search the assertion call's argument_list for a direct child that
/// is a recognised deserialization call.  Direct child only — wrapped
/// expressions (binary, conditional, parenthesized) break the literal
/// bound and must keep firing.
fn python_find_direct_deser_arg<'tree>(
    assertion_call: tree_sitter::Node<'tree>,
    bytes: &[u8],
) -> Option<tree_sitter::Node<'tree>> {
    let arg_list = assertion_call.child_by_field_name("arguments")?;
    if arg_list.kind() != "argument_list" {
        return None;
    }
    for i in 0..arg_list.named_child_count() as u32 {
        let Some(c) = arg_list.named_child(i) else {
            continue;
        };
        if c.kind() == "call" && is_python_deser_call(c, bytes) {
            return Some(c);
        }
    }
    None
}

/// Core bounding check: given an assertion `call` node and the
/// deser sub-call inside its arg list, decide whether the assertion
/// bounds the deser result so the call is non-actionable.
fn python_assertion_bounds_deser(
    assertion_call: tree_sitter::Node,
    deser_call: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    let Some(func) = assertion_call.child_by_field_name("function") else {
        return false;
    };
    let name_node = match func.kind() {
        "attribute" => func
            .child_by_field_name("attribute")
            .or_else(|| find_named_child_of_kind(func, "identifier")),
        "identifier" => Some(func),
        _ => return false,
    };
    let Some(name_node) = name_node else {
        return false;
    };
    let Some(verb) = crate::cfg::node_str(name_node, bytes) else {
        return false;
    };
    let lowered = verb.to_ascii_lowercase();
    if !(lowered.starts_with("assert") || lowered.starts_with("fail")) {
        return false;
    }

    let Some(arg_list) = assertion_call.child_by_field_name("arguments") else {
        return false;
    };
    if arg_list.kind() != "argument_list" {
        return false;
    }
    let mut pos_args: Vec<tree_sitter::Node> = Vec::new();
    let mut deser_pos: Option<usize> = None;
    for i in 0..arg_list.named_child_count() as u32 {
        let Some(c) = arg_list.named_child(i) else {
            continue;
        };
        if c.kind() == "keyword_argument" {
            continue;
        }
        if c.id() == deser_call.id() {
            deser_pos = Some(pos_args.len());
        }
        pos_args.push(c);
    }
    let Some(deser_pos) = deser_pos else {
        return false;
    };
    if pos_args.is_empty() {
        return false;
    }

    if pos_args.len() == 1 {
        return is_python_unittest_single_arg_bounding_verb(verb);
    }

    if matches!(verb, "assertIsInstance" | "assertNotIsInstance") {
        let type_pos = if deser_pos == 0 { 1 } else { 0 };
        if let Some(type_arg) = pos_args.get(type_pos)
            && is_python_type_reference(*type_arg)
        {
            return true;
        }
    }

    if !is_python_unittest_multi_arg_bounding_verb(verb) {
        return false;
    }
    for (i, arg) in pos_args.iter().enumerate() {
        if i == deser_pos {
            continue;
        }
        if is_python_assertion_literal_expected(*arg, bytes) {
            return true;
        }
    }
    false
}

/// pytest plain-`assert` bounding check.  `deser_call` must be the
/// recognised deser invocation; we walk upward through allowed
/// wrappers until we reach an `assert_statement` whose first named
/// child (the asserted expression, NOT the optional message) is the
/// chain we walked.  Boolean operators and conditional expressions
/// break the bound (they can short-circuit past the assertion).
fn python_pytest_assert_bounds_deser(deser_call: tree_sitter::Node, bytes: &[u8]) -> bool {
    let mut cur = deser_call;
    for _ in 0..8 {
        let Some(parent) = cur.parent() else {
            return false;
        };
        match parent.kind() {
            "assert_statement" => {
                // Asserted expression sits at named_child(0); the
                // optional message sits at named_child(1).
                let first = parent.named_child(0);
                return first.is_some_and(|n| n.id() == cur.id());
            }
            "comparison_operator" => {
                if !python_comparison_other_side_is_literal(parent, cur, bytes) {
                    return false;
                }
                cur = parent;
            }
            // `not deser` parses as `not_operator`; `+/-/~ deser` as
            // `unary_operator`.  Both leave the deser-side as the sole
            // operand and bound the assertion result to a scalar.
            "unary_operator" | "not_operator" => {
                cur = parent;
            }
            "parenthesized_expression" => {
                cur = parent;
            }
            "argument_list" => {
                let Some(parent_call) = parent.parent() else {
                    return false;
                };
                if parent_call.kind() != "call" {
                    return false;
                }
                let Some(func) = parent_call.child_by_field_name("function") else {
                    return false;
                };
                if func.kind() != "identifier" {
                    return false;
                }
                let Some(name) = crate::cfg::node_str(func, bytes) else {
                    return false;
                };
                match name {
                    "isinstance" => {
                        // isinstance(deser, TYPE) — deser must be at
                        // positional index 0 and the second positional
                        // arg must be a type reference.
                        let mut pos = 0usize;
                        let mut found_at: Option<usize> = None;
                        let mut other_args: Vec<tree_sitter::Node> = Vec::new();
                        for i in 0..parent.named_child_count() as u32 {
                            let Some(c) = parent.named_child(i) else {
                                return false;
                            };
                            if c.kind() == "keyword_argument" {
                                continue;
                            }
                            if c.id() == cur.id() {
                                found_at = Some(pos);
                            } else {
                                other_args.push(c);
                            }
                            pos += 1;
                        }
                        if found_at != Some(0)
                            || other_args.len() != 1
                            || !is_python_type_reference(other_args[0])
                        {
                            return false;
                        }
                    }
                    "bool" | "len" | "type" | "id" => {
                        // bool(deser) / len(deser) / type(deser) /
                        // id(deser) — single-arg scalar wrappers.
                        let mut named_count = 0usize;
                        for i in 0..parent.named_child_count() as u32 {
                            let Some(c) = parent.named_child(i) else {
                                return false;
                            };
                            if c.kind() == "keyword_argument" {
                                continue;
                            }
                            named_count += 1;
                        }
                        if named_count != 1 {
                            return false;
                        }
                    }
                    _ => return false,
                }
                cur = parent_call;
            }
            // Boolean ops and conditionals can short-circuit and let
            // a poisoned blob's side effect run before the assertion
            // fires.  Reject so the original finding stands.
            "boolean_operator" | "conditional_expression" => return false,
            _ => return false,
        }
    }
    false
}

/// `comparison_operator` bounding: the other operand(s) must all be
/// literal expressions (recursive literal classifier).  Operator-kind
/// children (`is` / `is_not` / `in` / `not_in` are named in
/// tree-sitter-python) are skipped.  Also requires `deser_side` to
/// actually be one of the named children, defending against unrelated
/// chained comparisons.
fn python_comparison_other_side_is_literal(
    cmp: tree_sitter::Node,
    deser_side: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    let mut found_self = false;
    for i in 0..cmp.named_child_count() as u32 {
        let Some(c) = cmp.named_child(i) else {
            return false;
        };
        match c.kind() {
            "is" | "is_not" | "in" | "not_in" => continue,
            _ => {}
        }
        if c.id() == deser_side.id() {
            found_self = true;
            continue;
        }
        if !is_python_assertion_literal_expected(c, bytes) {
            return false;
        }
    }
    found_self
}

/// Returns `true` when `call_node` is a Python `call` whose callee
/// is a recognised deserialization function (`pickle.loads` /
/// `pickle.load` / `yaml.load` / `shelve.open` / `marshal.loads` /
/// `marshal.load`).  Plain identifier callees (`loads(blob)` after
/// `from pickle import loads`) are also recognised by leaf name to
/// match the import-shape ambiguity.
fn is_python_deser_call(call_node: tree_sitter::Node, bytes: &[u8]) -> bool {
    let Some(func) = call_node.child_by_field_name("function") else {
        return false;
    };
    match func.kind() {
        "attribute" => {
            let Some(obj) = func.child_by_field_name("object") else {
                return false;
            };
            let Some(attr) = func.child_by_field_name("attribute") else {
                return false;
            };
            let Some(obj_text) = crate::cfg::node_str(obj, bytes) else {
                return false;
            };
            let Some(attr_text) = crate::cfg::node_str(attr, bytes) else {
                return false;
            };
            matches!(
                (obj_text, attr_text),
                ("pickle", "loads")
                    | ("pickle", "load")
                    | ("cPickle", "loads")
                    | ("cPickle", "load")
                    | ("yaml", "load")
                    | ("yaml", "unsafe_load")
                    | ("shelve", "open")
                    | ("marshal", "loads")
                    | ("marshal", "load")
            )
        }
        "identifier" => {
            let Some(name) = crate::cfg::node_str(func, bytes) else {
                return false;
            };
            matches!(name, "loads" | "load" | "unsafe_load")
        }
        _ => false,
    }
}

/// Single-arg `unittest.TestCase` assertion verbs whose name itself
/// constrains the inspected value.  When the deser call is the sole
/// positional argument to one of these, a failed assertion aborts
/// the test rather than letting an object-injection side effect
/// escape.
fn is_python_unittest_single_arg_bounding_verb(name: &str) -> bool {
    matches!(
        name,
        "assertIsNone"
            | "assertIsNotNone"
            | "assertTrue"
            | "assertFalse"
            | "assertNotNone"
            | "assertNone"
            | "failIf"
            | "failUnless"
            | "assert_"
    )
}

/// Multi-arg `unittest.TestCase` assertion verbs that perform a
/// literal-comparable bound on every value position (equality,
/// ordering, membership, regex match, type-equality).
fn is_python_unittest_multi_arg_bounding_verb(name: &str) -> bool {
    matches!(
        name,
        "assertEqual"
            | "assertEquals"
            | "assertNotEqual"
            | "assertNotEquals"
            | "assert_equal"
            | "assert_not_equal"
            | "assertIs"
            | "assertIsNot"
            | "assertAlmostEqual"
            | "assertNotAlmostEqual"
            | "assertGreater"
            | "assertGreaterEqual"
            | "assertLess"
            | "assertLessEqual"
            | "assertListEqual"
            | "assertTupleEqual"
            | "assertDictEqual"
            | "assertSetEqual"
            | "assertSequenceEqual"
            | "assertMultiLineEqual"
            | "assertCountEqual"
            | "assertItemsEqual"
            | "assertIn"
            | "assertNotIn"
            | "assertRegex"
            | "assertNotRegex"
            | "assertRegexpMatches"
            | "assertNotRegexpMatches"
            | "failUnlessEqual"
            | "failIfEqual"
    )
}

/// Recognise a Python type reference suitable as the second arg to
/// `assertIsInstance(value, type)`.  Accepts builtin/user-class
/// identifiers, dotted attribute access (`module.Type`), generic
/// subscripts (`list[int]`), and tuples-of-types.
fn is_python_type_reference(node: tree_sitter::Node) -> bool {
    match node.kind() {
        "identifier" | "attribute" | "subscript" => true,
        "tuple" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(c) = node.named_child(i) else {
                    return false;
                };
                if !is_python_type_reference(c) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// Python literal expression suitable as the "expected" argument of
/// a `unittest.TestCase.assertEqual`-family assertion.  Recursive:
/// list / tuple / set / dict elements and unary signs on numerics
/// must themselves be literal.  Identifier references and attribute
/// access do NOT count (those could resolve to dynamic values).
fn is_python_assertion_literal_expected(node: tree_sitter::Node, bytes: &[u8]) -> bool {
    match node.kind() {
        "string" => !has_python_string_interpolation(node),
        "concatenated_string" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(c) = node.named_child(i) else {
                    return false;
                };
                if !is_python_assertion_literal_expected(c, bytes) {
                    return false;
                }
            }
            true
        }
        "integer" | "float" | "true" | "false" | "none" | "ellipsis" => true,
        "unary_operator" => node
            .named_child(0)
            .is_some_and(|c| is_python_assertion_literal_expected(c, bytes)),
        "list" | "tuple" | "set" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(c) = node.named_child(i) else {
                    return false;
                };
                if !is_python_assertion_literal_expected(c, bytes) {
                    return false;
                }
            }
            true
        }
        "dictionary" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(c) = node.named_child(i) else {
                    return false;
                };
                if c.kind() != "pair" {
                    return false;
                }
                let Some(key) = c.child_by_field_name("key") else {
                    return false;
                };
                let Some(value) = c.child_by_field_name("value") else {
                    return false;
                };
                if !is_python_assertion_literal_expected(key, bytes) {
                    return false;
                }
                if !is_python_assertion_literal_expected(value, bytes) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

/// Python f-strings are `string` nodes with `interpolation` children.
/// Treat them as non-literal because the interpolated value is
/// dynamic.
fn has_python_string_interpolation(node: tree_sitter::Node) -> bool {
    for i in 0..node.named_child_count() as u32 {
        if let Some(c) = node.named_child(i)
            && c.kind() == "interpolation"
        {
            return true;
        }
    }
    false
}

/// True when the SQL text of a Python DB-API `execute(<sql>, <params>)` or
/// SQLAlchemy `text(<sql>)` call is constant: a literal, a concatenation or
/// f-string over literals and file-level scalar constants. The first
/// positional argument is the SQL. Later arguments are bound by the driver.
pub(super) fn python_sql_arg0_is_constant(cap_node: tree_sitter::Node, bytes: &[u8]) -> bool {
    let Some(call) = find_enclosing_call(cap_node) else {
        return false;
    };
    let Some(arg_list) = find_arg_list(call) else {
        return false;
    };
    let mut cursor = arg_list.walk();
    let Some(sql) = arg_list
        .named_children(&mut cursor)
        .find(|c| !matches!(c.kind(), "comment" | "keyword_argument"))
    else {
        return false;
    };
    let scalars = file_level_scalar_bindings(cap_node, bytes, "python");
    is_literal_or_named_scalar(sql, bytes, &scalars)
}

#[cfg(test)]
mod tests;
