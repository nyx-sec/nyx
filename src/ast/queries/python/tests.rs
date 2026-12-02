use super::*;

/// Helper that runs a tree-sitter query against Python source and
/// returns the first capture-0 node, panicking if no match is found.
/// Used by the Python suppression tests below.
#[cfg(test)]
fn first_python_capture<'tree>(
    tree: &'tree tree_sitter::Tree,
    code: &[u8],
    query_str: &str,
) -> tree_sitter::Node<'tree> {
    use tree_sitter::StreamingIterator;
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let query = tree_sitter::Query::new(&lang, query_str).expect("query compiles");
    let mut cursor = tree_sitter::QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), code);
    let m = matches.next().expect("query should match");
    let cap = m
        .captures
        .iter()
        .find(|c| c.index == 0)
        .expect("capture index 0");
    cap.node
}

#[test]
fn python_deser_inside_unittest_assertion_recognises_roundtrip_shapes() {
    let mut parser = tree_sitter::Parser::new();
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    parser.set_language(&lang).unwrap();
    // Pickle pattern equivalent: capture the `pickle` identifier under
    // the deser call's `function.object` path.
    let q = r#"(call function: (attribute object: (identifier) @pkg (#eq? @pkg "pickle") attribute: (identifier) @fn (#match? @fn "^loads?$"))) @vuln"#;

    // Canonical assertEqual with dict literal expected.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertEqual({'a': 1}, pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertEqual(dict literal, pickle.loads(b)) should be suppressed"
    );

    // assertEquals with list literal expected.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertEquals([1, 2, 3], pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertEquals(list literal, pickle.loads(b)) should be suppressed"
    );

    // pytest-style ordering: deser first, literal second.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertEqual(pickle.loads(b), {'k': 'v'})\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertEqual(pickle.loads(b), dict literal) should be suppressed"
    );

    // Unary negative literal.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertEqual(-7, pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertEqual(unary-negative literal, pickle.loads(b)) should be suppressed"
    );

    // Single-arg verb: assertIsNone.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertIsNone(pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertIsNone(pickle.loads(b)) should be suppressed (verb bounds)"
    );

    // Single-arg verb: assertTrue.
    let code =
        b"import pickle\nclass T:\n    def t(self, b):\n        self.assertTrue(pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertTrue(pickle.loads(b)) should be suppressed (verb bounds)"
    );

    // assertIsInstance(value, type).
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertIsInstance(pickle.loads(b), dict)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assertIsInstance(pickle.loads(b), dict) should be suppressed (type bounds)"
    );

    // msg=... kwarg: keep firing? actually no, msg is just informational; bound is satisfied.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertEqual([1], pickle.loads(b), msg='preserve')\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "msg= kwarg should not break the literal-positional bound"
    );

    // Free function shape (`from pickle import loads`) covered via leaf-
    // name match.  Use a different query that captures the identifier
    // call shape.
    let code_ff = b"from pickle import loads\nclass T:\n    def t(self, b):\n        self.assertEqual([1], loads(b))\n";
    let tree = parser.parse(code_ff, None).unwrap();
    // For free-function calls, use a query matching the bare identifier callee.
    let q2 = r#"(call function: (identifier) @fn (#match? @fn "^loads?$")) @vuln"#;
    let cap = first_python_capture(&tree, code_ff, q2);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code_ff),
        "assertEqual(literal, loads(b)) for `from pickle import loads` should be suppressed"
    );

    // Production call (no assertion wrap) keeps firing.
    let code = b"import pickle\ndef handler(blob):\n    return pickle.loads(blob)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "production pickle.loads should NOT be suppressed"
    );

    // Non-literal expected ($computed) keeps firing.
    let code = b"import pickle\nclass T:\n    def t(self, b, expected):\n        self.assertEqual(expected, pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "assertEqual(non-literal, pickle.loads(b)) should NOT be suppressed"
    );

    // Non-assert verb keeps firing.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.checkEqual([1], pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "checkEqual (non-assert verb) should NOT be suppressed"
    );

    // Wrapped in ternary: bound is broken.
    let code = b"import pickle\nclass T:\n    def t(self, b, c):\n        self.assertEqual([1], pickle.loads(b) if c else [])\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "ternary wrapping pickle.loads should NOT be suppressed"
    );

    // assertCustom (unrecognised single-arg verb) keeps firing.
    let code = b"import pickle\nclass T:\n    def t(self, b):\n        self.assertCustomCheck(pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "assertCustomCheck single-arg should NOT be suppressed (verb not in bounding set)"
    );

    // assertEqual where both args are non-literal keeps firing.
    let code = b"import pickle\nclass T:\n    def t(self, b, e):\n        self.assertEqual(e, pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "two non-literal positional args should NOT be suppressed"
    );

    // f-string expected (interpolation) keeps firing.
    let code = b"import pickle\nclass T:\n    def t(self, b, x):\n        self.assertEqual(f'pre-{x}', pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "f-string expected (interpolation) should NOT be suppressed"
    );
}

/// Layer G: `<env>.from_string(...)` is suppressed only when the receiver is a
/// Jinja2 *sandboxed* environment.  Motivated by CVE-2024-32651
/// (changedetection.io) whose fix routes notification bodies through
/// `ImmutableSandboxedEnvironment(...).from_string(...)`.
#[test]
fn python_sandboxed_jinja_from_string_only_suppresses_sandbox() {
    let mut parser = tree_sitter::Parser::new();
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    parser.set_language(&lang).unwrap();
    // Exactly the production `py.xss.jinja_from_string` query — index-0 capture
    // is the `from_string` identifier, mirroring `run_ast_queries`.
    let q = r#"(call function: (attribute attribute: (identifier) @fn (#eq? @fn "from_string"))) @vuln"#;

    // Two-statement sandboxed env (the patched-CVE shape) → suppressed.
    let code = b"import jinja2.sandbox\ndef render(t):\n    env = jinja2.sandbox.ImmutableSandboxedEnvironment(extensions=[])\n    return env.from_string(t).render({})\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_sandboxed_jinja_from_string(cap, code),
        "ImmutableSandboxedEnvironment local receiver should be suppressed"
    );

    // Bare `SandboxedEnvironment` local receiver → suppressed.
    let code = b"from jinja2.sandbox import SandboxedEnvironment\ndef render(t):\n    env = SandboxedEnvironment()\n    return env.from_string(t).render()\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_sandboxed_jinja_from_string(cap, code),
        "SandboxedEnvironment local receiver should be suppressed"
    );

    // Inline sandboxed constructor receiver → suppressed.
    let code = b"import jinja2.sandbox\ndef render(t):\n    return jinja2.sandbox.ImmutableSandboxedEnvironment().from_string(t).render()\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_sandboxed_jinja_from_string(cap, code),
        "inline ImmutableSandboxedEnvironment receiver should be suppressed"
    );

    // Unrestricted `Environment(loader=BaseLoader)` (the vulnerable shape) → fires.
    let code = b"from jinja2 import Environment, BaseLoader\ndef render(t):\n    env = Environment(loader=BaseLoader)\n    return env.from_string(t).render()\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_sandboxed_jinja_from_string(cap, code),
        "unrestricted Environment receiver must keep firing"
    );

    // Receiver later downgraded from sandbox to unrestricted Environment → fires.
    let code = b"from jinja2 import Environment\nfrom jinja2.sandbox import SandboxedEnvironment\ndef render(t):\n    env = SandboxedEnvironment()\n    env = Environment()\n    return env.from_string(t).render()\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_sandboxed_jinja_from_string(cap, code),
        "receiver reassigned to unrestricted Environment must keep firing"
    );

    // Unresolved receiver (field access) → conservatively fires.
    let code = b"def render(self, t):\n    return self.env.from_string(t).render()\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_sandboxed_jinja_from_string(cap, code),
        "unresolved field receiver must keep firing (conservative)"
    );
}

/// Pytest plain-`assert` round-trip recogniser invariants.  Same
/// entry point as the unittest test above (the function handles both
/// idioms) but the asserted shape sits under an `assert_statement`
/// instead of a `unittest.TestCase` method call.
#[test]
fn python_deser_inside_pytest_assert_recognises_roundtrip_shapes() {
    let mut parser = tree_sitter::Parser::new();
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    parser.set_language(&lang).unwrap();
    let q = r#"(call function: (attribute object: (identifier) @pkg (#eq? @pkg "pickle") attribute: (identifier) @fn (#match? @fn "^loads?$"))) @vuln"#;

    // assert deser == LITERAL
    let code = b"import pickle\ndef t(b):\n    assert pickle.loads(b) == [1, 2, 3]\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser == [literal] should be suppressed"
    );

    // assert deser is None
    let code = b"import pickle\ndef t(b):\n    assert pickle.loads(b) is None\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser is None should be suppressed"
    );

    // assert deser in [LITERAL, ...]
    let code = b"import pickle\ndef t(b):\n    assert pickle.loads(b) in [1, 2, 3]\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser in [literal] should be suppressed"
    );

    // assert deser  (truthy bare)
    let code = b"import pickle\ndef t(b):\n    assert pickle.loads(b)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser (truthy bare) should be suppressed"
    );

    // assert not deser
    let code = b"import pickle\ndef t(b):\n    assert not pickle.loads(b)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert not deser should be suppressed"
    );

    // assert isinstance(deser, dict)
    let code = b"import pickle\ndef t(b):\n    assert isinstance(pickle.loads(b), dict)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert isinstance(deser, dict) should be suppressed"
    );

    // assert (deser == LITERAL) — paren wrap.
    let code = b"import pickle\ndef t(b):\n    assert (pickle.loads(b) == [1])\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert (deser == literal) with paren wrap should be suppressed"
    );

    // assert deser == LITERAL, "msg"
    let code = b"import pickle\ndef t(b):\n    assert pickle.loads(b) == 1, 'round trip'\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser == literal, msg should be suppressed (msg is named_child(1))"
    );

    // assert bool(deser)
    let code = b"import pickle\ndef t(b):\n    assert bool(pickle.loads(b))\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert bool(deser) should be suppressed"
    );

    // assert len(deser) == 3
    let code = b"import pickle\ndef t(b):\n    assert len(pickle.loads(b)) == 3\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert len(deser) == int_literal should be suppressed"
    );

    // Negatives ----------------------------------------------------------

    // assert deser and X — boolean op short-circuits, can run side effect.
    let code = b"import pickle\ndef t(b, x):\n    assert pickle.loads(b) and x\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser and X (boolean op) should NOT be suppressed"
    );

    // assert deser if cond else X — conditional short-circuits.
    let code = b"import pickle\ndef t(b, c):\n    assert (pickle.loads(b) if c else 0)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "assert (deser if c else x) should NOT be suppressed"
    );

    // assert wrapper(deser) == LITERAL — arbitrary user fn breaks bound.
    let code = b"import pickle\ndef t(b):\n    assert wrapper(pickle.loads(b)) == [1]\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "assert wrapper(deser) == literal should NOT be suppressed"
    );

    // assert deser == non-literal — bound depends on dynamic var.
    let code = b"import pickle\ndef t(b, e):\n    assert pickle.loads(b) == e\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "assert deser == non_literal should NOT be suppressed"
    );

    // assert isinstance(deser, type_var) where type is dynamic.
    let code = b"import pickle\ndef t(b):\n    t = some_type_factory()\n    assert isinstance(pickle.loads(b), t)\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    // `t` is an `identifier` and `is_python_type_reference` accepts
    // identifier (assertIsInstance treats user-class identifiers as
    // type references), so this case stays suppressed.  Pinned to
    // document the matching behaviour rather than tighten it.
    assert!(
        is_python_deser_inside_unittest_assertion(cap, code),
        "assert isinstance(deser, identifier) treats identifier as type ref"
    );

    // Production assignment-then-assert: deser sits in `actual = pickle.loads(b)`,
    // not under the assert.  Must keep firing.
    let code =
        b"import pickle\ndef t(b):\n    actual = pickle.loads(b)\n    assert actual == [1]\n";
    let tree = parser.parse(code, None).unwrap();
    let cap = first_python_capture(&tree, code, q);
    assert!(
        !is_python_deser_inside_unittest_assertion(cap, code),
        "deser bound to a name then asserted should NOT be suppressed (assignment context)"
    );
}

#[cfg(test)]
fn python_call_attribute_capture<'tree>(
    tree: &'tree tree_sitter::Tree,
    code: &[u8],
    attribute: &str,
) -> tree_sitter::Node<'tree> {
    use tree_sitter::StreamingIterator;
    let lang = tree_sitter::Language::from(tree_sitter_python::LANGUAGE);
    let query_str = format!(
        r#"(call function: (attribute attribute: (identifier) @fn (#eq? @fn "{attribute}"))) @vuln"#
    );
    let query = tree_sitter::Query::new(&lang, &query_str).expect("query compiles");
    let mut cursor = tree_sitter::QueryCursor::new();
    let mut matches = cursor.matches(&query, tree.root_node(), code);
    let m = matches.next().expect("query should match");
    m.captures
        .iter()
        .find(|c| c.index == 0)
        .expect("capture index 0")
        .node
}

#[cfg(test)]
fn python_sql_is_constant(src: &str) -> bool {
    let mut parser = tree_sitter::Parser::new();
    parser
        .set_language(&tree_sitter::Language::from(tree_sitter_python::LANGUAGE))
        .unwrap();
    let tree = parser.parse(src, None).unwrap();
    let cap = python_call_attribute_capture(&tree, src.as_bytes(), "execute");
    python_sql_arg0_is_constant(cap, src.as_bytes())
}

/// The SQL text is the first argument of `execute`; later arguments are bound
/// by the driver and may be anything.
#[test]
fn python_sql_arg0_constant_shapes() {
    let consts = "TABLE = 'users'\nBASE_Q = 'SELECT * FROM users'\n";
    for call in [
        "cur.execute('SELECT 1')",
        "cur.execute('SELECT a ' + 'FROM b')",
        "cur.execute(BASE_Q + ' WHERE id = ?', (uid,))",
        "cur.execute(BASE_Q, {'id': uid})",
        "cur.execute(f'SELECT * FROM {TABLE} WHERE id = ?', (uid,))",
        "cur.execute('SELECT * FROM t WHERE id = %s', [request.args['id']])",
    ] {
        let src = format!("{consts}def f(cur, uid):\n    {call}\n");
        assert!(python_sql_is_constant(&src), "{call}");
    }
}

#[test]
fn python_sql_arg0_dynamic_shapes() {
    let consts = "TABLE = 'users'\n";
    for call in [
        "cur.execute(f'SELECT * FROM {user_table}')",
        "cur.execute('SELECT * FROM t WHERE id = ' + uid)",
        "cur.execute('SELECT * FROM t WHERE id = %s' % uid)",
        "cur.execute(self.table)",
        "cur.execute(build_query(uid), (uid,))",
        "cur.execute(f'SELECT * FROM {TABLE} WHERE id = {uid}')",
        "cur.execute(f'SELECT * FROM {TABLE:{width}}')",
        "cur.execute()",
    ] {
        let src = format!("{consts}def f(cur, uid):\n    {call}\n");
        assert!(!python_sql_is_constant(&src), "{call}");
    }
}
