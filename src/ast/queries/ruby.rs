//! Ruby-specific AST match filtering.

use super::literals::{find_arg_list, find_enclosing_call};

/// Ruby Layer C5: returns `true` when a `Marshal.load` / `YAML.load` /
/// `Psych.load` call sits directly inside a Minitest assertion or RSpec
/// matcher chain whose other operand is a literal expected.  Same
/// non-actionability rationale as the Python and PHP recognisers
/// above: round-trip tests bound the deser result to a literal, a
/// poisoned blob would fail the assertion, no object-injection side
/// effect escapes the test boundary.
///
/// Conservative recognition:
/// - Minitest: `assert_equal LIT, deser`, `assert_nil deser`,
///   `assert deser` (truthy), and the `refute_*` mirrors.
/// - RSpec: `expect(deser).to eq(LIT)`, `expect(deser).to be_nil`,
///   `expect(deser).to be_a(TYPE)`, `be_truthy`, `not_to`/`to_not`.
/// - Old-style `.should ==` chains are NOT recognised (they're
///   discouraged in modern RSpec and the AST shape parses as a
///   `binary` rather than the receiver-method-arguments shape).
pub(in crate::ast) fn is_ruby_deser_inside_test_assertion(
    cap_node: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    let enclosing_call = find_enclosing_call(cap_node);
    let Some(deser_call) = enclosing_call else {
        return false;
    };
    if !is_ruby_deser_call(deser_call, bytes) {
        return false;
    }
    let Some(arg_list) = deser_call.parent() else {
        return false;
    };
    if arg_list.kind() != "argument_list" {
        return false;
    }
    let Some(outer_call) = arg_list.parent() else {
        return false;
    };
    if outer_call.kind() != "call" {
        return false;
    }
    if outer_call.child_by_field_name("receiver").is_some() {
        return false;
    }
    let Some(method_node) = outer_call.child_by_field_name("method") else {
        return false;
    };
    let Some(name) = crate::cfg::node_str(method_node, bytes) else {
        return false;
    };

    if is_ruby_minitest_single_arg_bounding_verb(name)
        || is_ruby_minitest_multi_arg_bounding_verb(name)
        || matches!(
            name,
            "assert_kind_of" | "assert_instance_of" | "refute_kind_of" | "refute_instance_of"
        )
    {
        return ruby_minitest_assertion_bounds_deser(outer_call, deser_call, bytes);
    }

    if name == "expect" {
        let Some(rspec_outer) = outer_call.parent() else {
            return false;
        };
        if rspec_outer.kind() != "call" {
            return false;
        }
        let Some(receiver) = rspec_outer.child_by_field_name("receiver") else {
            return false;
        };
        if receiver.id() != outer_call.id() {
            return false;
        }
        let Some(rspec_method) = rspec_outer.child_by_field_name("method") else {
            return false;
        };
        let Some(verb) = crate::cfg::node_str(rspec_method, bytes) else {
            return false;
        };
        if !matches!(verb, "to" | "not_to" | "to_not") {
            return false;
        }
        let Some(matcher_args) = rspec_outer.child_by_field_name("arguments") else {
            return false;
        };
        return ruby_rspec_matcher_bounds_deser(matcher_args, bytes);
    }

    false
}

/// True iff the Ruby `instance_eval` / `class_eval` / `module_eval` call
/// enclosing `cap_node` is passed a **code-string argument** — the shape
/// that actually evaluates dynamic code — rather than a block.
///
/// `instance_eval` / `class_eval` / `module_eval` are dual-form methods:
///
/// * **Block form** (`obj.instance_eval do … end`, `klass.class_eval { …
///   }`): the code is statically authored in the source and lives in the
///   call's separate `block:` field (a `do_block` / `block` node), never
///   in the argument list.  This is the canonical Ruby metaprogramming
///   DSL idiom (Rails `included` mixins, RSpec object probes) and carries
///   **no injection surface** — there is nothing an attacker can steer.
/// * **String form** (`klass.class_eval("def #{m}; end")`): the first
///   positional argument is the code string, which CAN be built from
///   dynamic / attacker-controlled data.  This is the genuine
///   code-execution sink.
///
/// So the presence of a non-block-pass argument in the call's argument
/// list is the signal that this is a real string-eval.  A `&proc`
/// block-pass (`instance_eval(&blk)`) is not a code string and is
/// skipped.  `cap_node` may be the method-name identifier capture or the
/// whole-call capture; [`find_enclosing_call`] normalises both.
pub(super) fn is_ruby_eval_string_arg(cap_node: tree_sitter::Node) -> bool {
    let Some(call) = find_enclosing_call(cap_node) else {
        return false;
    };
    // Block form (or a bare receiver-less `eval`-family call with neither
    // args nor block) has no `argument_list` child at all — the block sits
    // in the `block:` field.  No argument list ⇒ no code string.
    let Some(arg_list) = find_arg_list(call) else {
        return false;
    };
    for i in 0..arg_list.named_child_count() as u32 {
        let Some(child) = arg_list.named_child(i) else {
            continue;
        };
        // `&blk` block-pass is a proc, not a code string.  Any other
        // positional argument is the evaluated code string (the method
        // contract puts it first), so it is a real string-eval.
        if child.kind() == "block_argument" {
            continue;
        }
        return true;
    }
    false
}

/// True iff `ident` (the first argument of a Ruby `send`) is the element
/// parameter of an enclosing iterator block whose receiver is a closed set of
/// literals: an array / `%w` / `%i` literal, or a constant assigned exactly
/// once in this file to such a literal and never mutated here.
///
/// `[:scheme, :host].each { |c| uri.send(c) }` can only dispatch to the
/// listed names, so it is not arbitrary method dispatch.  Constants defined
/// in other files, scoped constants and constants that are appended to keep
/// firing, because the set is then not provably closed.
pub(super) fn is_ruby_send_closed_set_arg(ident: tree_sitter::Node, bytes: &[u8]) -> bool {
    if ident.kind() != "identifier" {
        return false;
    }
    let Ok(name) = ident.utf8_text(bytes) else {
        return false;
    };
    let mut cur = ident.parent();
    while let Some(n) = cur {
        if matches!(n.kind(), "block" | "do_block") && ruby_block_binds_name(n, name, bytes) {
            // The nearest block that binds `name` decides: an inner block
            // parameter shadows any outer literal-iterating block.
            return ruby_iterator_literal_receiver(n, name, bytes).is_some_and(|recv| {
                ruby_receiver_is_closed_literal_set(recv, bytes)
                    && !ruby_node_assigns_identifier(n, name, bytes)
            });
        }
        if matches!(n.kind(), "method" | "singleton_method" | "program") {
            return false;
        }
        cur = n.parent();
    }
    false
}

/// True iff any parameter (or block-local) of `block` is named `name`.
fn ruby_block_binds_name(block: tree_sitter::Node, name: &str, bytes: &[u8]) -> bool {
    let Some(params) = block.child_by_field_name("parameters") else {
        return false;
    };
    let mut stack = vec![params];
    while let Some(n) = stack.pop() {
        if n.kind() == "identifier" && n.utf8_text(bytes).ok() == Some(name) {
            return true;
        }
        let mut w = n.walk();
        stack.extend(n.named_children(&mut w));
    }
    false
}

/// For an iterator block whose FIRST parameter is `name`, the receiver of the
/// call the block is attached to.
fn ruby_iterator_literal_receiver<'a>(
    block: tree_sitter::Node<'a>,
    name: &str,
    bytes: &[u8],
) -> Option<tree_sitter::Node<'a>> {
    let params = block.child_by_field_name("parameters")?;
    let first = params.named_child(0)?;
    if first.kind() != "identifier" || first.utf8_text(bytes).ok()? != name {
        return None;
    }
    let call = block.parent()?;
    if call.kind() != "call" {
        return None;
    }
    let method = call.child_by_field_name("method")?.utf8_text(bytes).ok()?;
    if !matches!(
        method,
        "each"
            | "map"
            | "collect"
            | "flat_map"
            | "filter_map"
            | "select"
            | "reject"
            | "each_with_index"
            | "each_with_object"
            | "any?"
            | "all?"
            | "none?"
            | "find"
            | "detect"
            | "sum"
    ) {
        return None;
    }
    call.child_by_field_name("receiver")
}

fn ruby_literal_collection_is_closed(node: tree_sitter::Node) -> bool {
    match node.kind() {
        "string_array" | "symbol_array" => (0..node.named_child_count() as u32).all(|i| {
            node.named_child(i as _).is_some_and(|c| {
                let mut w = c.walk();
                !c.named_children(&mut w)
                    .any(|g| g.kind() == "interpolation")
            })
        }),
        "array" => (0..node.named_child_count() as u32).all(|i| {
            node.named_child(i as _).is_some_and(|c| match c.kind() {
                "simple_symbol" | "integer" | "float" | "true" | "false" | "nil" => true,
                "string" => {
                    let mut w = c.walk();
                    !c.named_children(&mut w)
                        .any(|g| g.kind() == "interpolation")
                }
                _ => false,
            })
        }),
        _ => false,
    }
}

fn ruby_receiver_is_closed_literal_set(recv: tree_sitter::Node, bytes: &[u8]) -> bool {
    let mut recv = recv;
    // `LIST.freeze` / `%w[a b].freeze`
    if recv.kind() == "call"
        && recv
            .child_by_field_name("method")
            .and_then(|m| m.utf8_text(bytes).ok())
            == Some("freeze")
        && let Some(inner) = recv.child_by_field_name("receiver")
    {
        recv = inner;
    }
    match recv.kind() {
        "constant" => ruby_constant_is_closed_literal_set(recv, bytes),
        _ => ruby_literal_collection_is_closed(recv),
    }
}

fn ruby_constant_is_closed_literal_set(constant: tree_sitter::Node, bytes: &[u8]) -> bool {
    let Ok(name) = constant.utf8_text(bytes) else {
        return false;
    };
    let mut root = constant;
    while let Some(p) = root.parent() {
        root = p;
    }
    let mut assigned = 0usize;
    let mut closed = false;
    let mut mutated = false;
    let mut stack = vec![root];
    while let Some(n) = stack.pop() {
        match n.kind() {
            "assignment" | "operator_assignment" => {
                if n.child_by_field_name("left").is_some_and(|l| {
                    l.kind() == "constant" && l.utf8_text(bytes).ok() == Some(name)
                }) {
                    assigned += 1;
                    if n.kind() == "assignment"
                        && let Some(mut r) = n.child_by_field_name("right")
                    {
                        if r.kind() == "call"
                            && r.child_by_field_name("method")
                                .and_then(|m| m.utf8_text(bytes).ok())
                                == Some("freeze")
                            && let Some(inner) = r.child_by_field_name("receiver")
                        {
                            r = inner;
                        }
                        closed = ruby_literal_collection_is_closed(r);
                    }
                }
            }
            "call" => {
                if n.child_by_field_name("receiver").is_some_and(|r| {
                    r.kind() == "constant" && r.utf8_text(bytes).ok() == Some(name)
                }) && n
                    .child_by_field_name("method")
                    .and_then(|m| m.utf8_text(bytes).ok())
                    .is_some_and(|m| {
                        matches!(
                            m,
                            "push"
                                | "append"
                                | "<<"
                                | "concat"
                                | "unshift"
                                | "prepend"
                                | "insert"
                                | "replace"
                                | "[]="
                                | "map!"
                                | "collect!"
                                | "fill"
                        )
                    })
                {
                    mutated = true;
                }
            }
            "binary"
                if n.child_by_field_name("left").is_some_and(|l| {
                    l.kind() == "constant" && l.utf8_text(bytes).ok() == Some(name)
                }) && n
                    .child_by_field_name("operator")
                    .is_some_and(|o| o.kind() == "<<") =>
            {
                mutated = true;
            }
            _ => {}
        }
        let mut w = n.walk();
        stack.extend(n.children(&mut w));
    }
    assigned == 1 && closed && !mutated
}

/// True iff `scope` assigns to a local named `name`, which would let the
/// iterator element be replaced by something other than the literal.
fn ruby_node_assigns_identifier(scope: tree_sitter::Node, name: &str, bytes: &[u8]) -> bool {
    let mut stack = vec![scope];
    while let Some(n) = stack.pop() {
        if matches!(n.kind(), "assignment" | "operator_assignment")
            && n.child_by_field_name("left")
                .is_some_and(|l| l.kind() == "identifier" && l.utf8_text(bytes).ok() == Some(name))
        {
            return true;
        }
        let mut w = n.walk();
        stack.extend(n.children(&mut w));
    }
    false
}

/// `Marshal.load` / `YAML.load` / `YAML.unsafe_load` / `Psych.load` /
/// `Psych.unsafe_load` shape recogniser.  Only the canonical `Module.method`
/// chain — bare-leaf `load(b)` is ambiguous in Ruby and not flagged as a
/// pattern hit, so no need to handle it here.
fn is_ruby_deser_call(call_node: tree_sitter::Node, bytes: &[u8]) -> bool {
    let Some(receiver) = call_node.child_by_field_name("receiver") else {
        return false;
    };
    let Some(method) = call_node.child_by_field_name("method") else {
        return false;
    };
    if receiver.kind() != "constant" {
        return false;
    }
    let Some(recv_text) = crate::cfg::node_str(receiver, bytes) else {
        return false;
    };
    let Some(method_text) = crate::cfg::node_str(method, bytes) else {
        return false;
    };
    matches!(
        (recv_text, method_text),
        ("Marshal", "load")
            | ("Marshal", "restore")
            | ("YAML", "load")
            | ("YAML", "unsafe_load")
            | ("YAML", "load_file")
            | ("Psych", "load")
            | ("Psych", "unsafe_load")
            | ("Psych", "load_file")
    )
}

fn ruby_minitest_assertion_bounds_deser(
    call: tree_sitter::Node,
    deser_call: tree_sitter::Node,
    bytes: &[u8],
) -> bool {
    let Some(method) = call.child_by_field_name("method") else {
        return false;
    };
    let Some(name) = crate::cfg::node_str(method, bytes) else {
        return false;
    };
    let Some(arg_list) = call.child_by_field_name("arguments") else {
        return false;
    };
    let mut pos_args: Vec<tree_sitter::Node> = Vec::new();
    let mut deser_pos: Option<usize> = None;
    for i in 0..arg_list.named_child_count() as u32 {
        let Some(c) = arg_list.named_child(i) else {
            continue;
        };
        // Minitest verbs accept a trailing message argument as last
        // positional; both that and the value positions are checked
        // through the literal tester so kwargs and hash splats are
        // the only kinds that need to be stripped here.
        if matches!(c.kind(), "pair" | "hash_splat_argument") {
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
        return is_ruby_minitest_single_arg_bounding_verb(name);
    }

    if matches!(
        name,
        "assert_kind_of" | "assert_instance_of" | "refute_kind_of" | "refute_instance_of"
    ) {
        let type_pos = if deser_pos == 0 { 1 } else { 0 };
        if let Some(type_arg) = pos_args.get(type_pos)
            && is_ruby_type_reference(*type_arg)
        {
            return true;
        }
    }

    if !is_ruby_minitest_multi_arg_bounding_verb(name) {
        return false;
    }
    for (i, arg) in pos_args.iter().enumerate() {
        if i == deser_pos {
            continue;
        }
        if is_ruby_assertion_literal_expected(*arg, bytes) {
            return true;
        }
    }
    false
}

fn ruby_rspec_matcher_bounds_deser(args_node: tree_sitter::Node, bytes: &[u8]) -> bool {
    let Some(matcher) = args_node.named_child(0) else {
        return false;
    };
    match matcher.kind() {
        "identifier" => {
            // Bare-name matchers: be_nil, be_truthy, be_falsey, etc.
            let Some(name) = crate::cfg::node_str(matcher, bytes) else {
                return false;
            };
            is_ruby_rspec_bare_matcher(name)
        }
        "call" => {
            let Some(method) = matcher.child_by_field_name("method") else {
                return false;
            };
            let Some(name) = crate::cfg::node_str(method, bytes) else {
                return false;
            };
            let Some(matcher_args) = matcher.child_by_field_name("arguments") else {
                return false;
            };
            match name {
                "eq" | "eql" | "equal" | "match_array" | "contain_exactly" => {
                    let mut any = false;
                    for i in 0..matcher_args.named_child_count() as u32 {
                        let Some(c) = matcher_args.named_child(i) else {
                            return false;
                        };
                        if !is_ruby_assertion_literal_expected(c, bytes) {
                            return false;
                        }
                        any = true;
                    }
                    any
                }
                "be_a" | "be_an" | "be_kind_of" | "be_instance_of" | "be_a_kind_of" => {
                    let Some(c) = matcher_args.named_child(0) else {
                        return false;
                    };
                    is_ruby_type_reference(c)
                }
                "be" => {
                    // `be(LITERAL)` — `be == LIT` shape isn't representable here,
                    // accept a single literal arg.
                    let Some(c) = matcher_args.named_child(0) else {
                        return false;
                    };
                    is_ruby_assertion_literal_expected(c, bytes)
                }
                _ => false,
            }
        }
        _ => false,
    }
}

fn is_ruby_minitest_single_arg_bounding_verb(name: &str) -> bool {
    matches!(
        name,
        "assert" | "assert_nil" | "refute" | "refute_nil" | "assert_empty" | "refute_empty"
    )
}

fn is_ruby_minitest_multi_arg_bounding_verb(name: &str) -> bool {
    matches!(
        name,
        "assert_equal"
            | "assert_not_equal"
            | "refute_equal"
            | "assert_in_delta"
            | "assert_in_epsilon"
            | "assert_includes"
            | "refute_includes"
            | "assert_match"
            | "refute_match"
            | "assert_operator"
            | "refute_operator"
            | "assert_predicate"
            | "refute_predicate"
            | "assert_same"
            | "refute_same"
    )
}

fn is_ruby_rspec_bare_matcher(name: &str) -> bool {
    matches!(
        name,
        "be_nil"
            | "be_truthy"
            | "be_falsey"
            | "be_falsy"
            | "be_empty"
            | "be_present"
            | "be_zero"
            | "be_positive"
            | "be_negative"
    )
}

fn is_ruby_type_reference(node: tree_sitter::Node) -> bool {
    matches!(node.kind(), "constant" | "scope_resolution" | "identifier")
}

/// Recursive Ruby literal classifier.  Strings count when they have no
/// `interpolation` children (`"hello"` literal yes, `"#{x}"` no).
/// Symbols, numbers, booleans, `nil`, arrays / hashes (recursive),
/// negative numeric unary, and ranges with literal endpoints all
/// qualify.
fn is_ruby_assertion_literal_expected(node: tree_sitter::Node, bytes: &[u8]) -> bool {
    match node.kind() {
        "string" => !has_ruby_string_interpolation(node),
        "string_array" | "symbol_array" => true,
        "integer" | "float" | "true" | "false" | "nil" | "simple_symbol" | "hash_key_symbol"
        | "rational" | "complex" | "regex" => true,
        "unary" => node
            .named_child(0)
            .is_some_and(|c| is_ruby_assertion_literal_expected(c, bytes)),
        "array" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(c) = node.named_child(i) else {
                    return false;
                };
                if !is_ruby_assertion_literal_expected(c, bytes) {
                    return false;
                }
            }
            true
        }
        "hash" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(pair) = node.named_child(i) else {
                    return false;
                };
                if pair.kind() != "pair" {
                    return false;
                }
                let Some(key) = pair.child_by_field_name("key") else {
                    return false;
                };
                let Some(value) = pair.child_by_field_name("value") else {
                    return false;
                };
                if !is_ruby_assertion_literal_expected(key, bytes) {
                    return false;
                }
                if !is_ruby_assertion_literal_expected(value, bytes) {
                    return false;
                }
            }
            true
        }
        "range" => {
            for i in 0..node.named_child_count() as u32 {
                let Some(c) = node.named_child(i) else {
                    return false;
                };
                if !is_ruby_assertion_literal_expected(c, bytes) {
                    return false;
                }
            }
            true
        }
        _ => false,
    }
}

fn has_ruby_string_interpolation(node: tree_sitter::Node) -> bool {
    for i in 0..node.named_child_count() as u32 {
        if let Some(c) = node.named_child(i)
            && c.kind() == "interpolation"
        {
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Helper that runs a tree-sitter query against Ruby source and returns
    /// the first capture-0 node, panicking if no match is found.  Used by
    /// the Ruby suppression tests below.
    #[cfg(test)]
    fn first_ruby_capture<'tree>(
        tree: &'tree tree_sitter::Tree,
        code: &[u8],
        query_str: &str,
    ) -> tree_sitter::Node<'tree> {
        use tree_sitter::StreamingIterator;
        let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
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

    /// Ruby Layer C5 invariants.  The recogniser must accept Minitest
    /// `assert_*`/`refute_*` shapes, RSpec `expect(_).to MATCHER` shapes,
    /// and reject production calls / dynamic-expected / unrelated wrappers.
    #[test]
    fn ruby_deser_inside_test_assertion_recognises_roundtrip_shapes() {
        let mut parser = tree_sitter::Parser::new();
        let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
        parser.set_language(&lang).unwrap();
        // Capture the `Marshal` constant under the deser call's `receiver` field.
        let q = r#"(call receiver: (constant) @recv (#eq? @recv "Marshal") method: (identifier) @m (#eq? @m "load")) @vuln"#;

        // Minitest assert_equal LITERAL, deser
        let code =
            b"class T\n  def t(b)\n    assert_equal [1, 2, 3], Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "assert_equal [literal], Marshal.load(b) should be suppressed"
        );

        // Minitest assert_nil
        let code = b"class T\n  def t(b)\n    assert_nil Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "assert_nil Marshal.load(b) should be suppressed"
        );

        // Minitest single-arg truthy assert
        let code = b"class T\n  def t(b)\n    assert Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "assert Marshal.load(b) (truthy) should be suppressed"
        );

        // Minitest assert_kind_of TYPE, deser
        let code = b"class T\n  def t(b)\n    assert_kind_of Array, Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "assert_kind_of TYPE, deser should be suppressed"
        );

        // Minitest refute_equal
        let code = b"class T\n  def t(b)\n    refute_equal [9, 9], Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "refute_equal [literal], deser should be suppressed"
        );

        // RSpec expect(deser).to eq(LITERAL)
        let code =
        b"describe X do\n  it 'x' do\n    expect(Marshal.load(b)).to eq([1, 2, 3])\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "expect(deser).to eq([literal]) should be suppressed"
        );

        // RSpec expect(deser).to be_nil
        let code =
            b"describe X do\n  it 'x' do\n    expect(Marshal.load(b)).to be_nil\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "expect(deser).to be_nil should be suppressed"
        );

        // RSpec expect(deser).to be_a(TYPE)
        let code =
            b"describe X do\n  it 'x' do\n    expect(Marshal.load(b)).to be_a(Array)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "expect(deser).to be_a(TYPE) should be suppressed"
        );

        // RSpec not_to be_nil
        let code =
            b"describe X do\n  it 'x' do\n    expect(Marshal.load(b)).not_to be_nil\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            is_ruby_deser_inside_test_assertion(cap, code),
            "expect(deser).not_to be_nil should be suppressed"
        );

        // Negatives ----------------------------------------------------------

        // Production call (no assertion) keeps firing.
        let code = b"def handler(blob)\n  Marshal.load(blob)\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            !is_ruby_deser_inside_test_assertion(cap, code),
            "production Marshal.load should NOT be suppressed"
        );

        // assert_equal with dynamic expected keeps firing.
        let code =
        b"class T\n  def t(b, expected)\n    assert_equal expected, Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            !is_ruby_deser_inside_test_assertion(cap, code),
            "assert_equal non_literal, deser should NOT be suppressed"
        );

        // RSpec expect(deser).to eq(dynamic) keeps firing.
        let code =
        b"describe X do\n  it 'x' do\n    expect(Marshal.load(b)).to eq(expected)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            !is_ruby_deser_inside_test_assertion(cap, code),
            "expect(deser).to eq(non_literal) should NOT be suppressed"
        );

        // Custom unrecognised verb (not in the bounding sets) keeps firing.
        let code = b"class T\n  def t(b)\n    custom_check Marshal.load(b)\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            !is_ruby_deser_inside_test_assertion(cap, code),
            "non-assertion-verb wrap should NOT be suppressed"
        );

        // RSpec .should == LIT (old-style, parses as `binary`, not the
        // expected receiver-method-arguments shape) keeps firing.
        let code = b"describe X do\n  it 'x' do\n    Marshal.load(b).should == [1]\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q);
        assert!(
            !is_ruby_deser_inside_test_assertion(cap, code),
            "old-style .should == LIT should NOT be suppressed"
        );
    }

    /// Ruby Layer I invariants.  `instance_eval` / `class_eval` /
    /// `module_eval` are string-eval sinks ONLY in the string-argument form;
    /// the block form (`do … end` / `{ … }`) is a static metaprogramming DSL
    /// with no injection surface and must NOT fire.
    #[test]
    fn ruby_eval_string_arg_distinguishes_block_from_string() {
        let mut parser = tree_sitter::Parser::new();
        let lang = tree_sitter::Language::from(tree_sitter_ruby::LANGUAGE);
        parser.set_language(&lang).unwrap();
        let q_ie = r#"(call method: (identifier) @id (#eq? @id "instance_eval")) @vuln"#;
        let q_ce =
            r#"(call method: (identifier) @id (#match? @id "^(class_eval|module_eval)$")) @vuln"#;

        // ── Block forms → NOT a string eval (suppress) ─────────────────────
        // `do … end` block.
        let code = b"module M\n  def self.included(model)\n    model.class_eval do\n      belongs_to :author\n    end\n  end\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ce);
        assert!(
            !is_ruby_eval_string_arg(cap),
            "class_eval do … end block is a static DSL, not a string eval"
        );

        // `{ … }` brace block.
        let code = b"before do\n  @fetcher.instance_eval {\n    @person = person\n  }\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ie);
        assert!(
            !is_ruby_eval_string_arg(cap),
            "instance_eval brace block is not a string eval"
        );

        // `&proc` block-pass — a proc, not a code string.
        let code = b"def run(blk)\n  obj.instance_eval(&blk)\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ie);
        assert!(
            !is_ruby_eval_string_arg(cap),
            "instance_eval(&blk) block-pass is a proc, not a code string"
        );

        // ── String forms → real string eval (fires) ───────────────────────
        // Interpolated string argument (dynamic — the real sink).
        let code = b"def define(m)\n  klass.class_eval(\"def #{m}; end\")\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ce);
        assert!(
            is_ruby_eval_string_arg(cap),
            "class_eval(\"def #{{m}}; end\") interpolated string IS a string eval"
        );

        // Variable argument — could hold a dynamic code string.
        let code = b"def run(code)\n  obj.instance_eval(code)\nend\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ie);
        assert!(
            is_ruby_eval_string_arg(cap),
            "instance_eval(code) variable arg IS a string eval"
        );

        // String literal argument (recogniser reports true; Layer A separately
        // handles the all-literal case).
        let code = b"obj.instance_eval(\"2 + 2\")\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ie);
        assert!(
            is_ruby_eval_string_arg(cap),
            "instance_eval(\"literal\") carries a code-string argument"
        );

        // String argument alongside a trailing block still counts as a string
        // eval (the string is evaluated).
        let code = b"obj.instance_eval(code) { extra }\n";
        let tree = parser.parse(code, None).unwrap();
        let cap = first_ruby_capture(&tree, code, q_ie);
        assert!(
            is_ruby_eval_string_arg(cap),
            "instance_eval(code) with both arg and trailing block still evals the string"
        );
    }
}
