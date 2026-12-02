use super::*;

/// End-to-end: lowering an `obj.f = rhs` statement populates
/// `SsaBody.field_writes` with the synthetic base-update Assign's
/// `(receiver, FieldId)` mapping. A single-write shape suffices ,
/// every formal gets a Param op at block 0 so the first write
/// finds the formal in `var_stacks`.
#[test]
fn w1_end_to_end_field_write_records_side_table_when_parent_has_prior_def() {
    // Single write to `obj.cache`: the formal `obj` provides the
    // prior reaching def via the synthetic Param at block 0.
    let src = b"function f(obj) { obj.cache = 42; }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    assert!(
        !body.field_writes.is_empty(),
        "single `obj.cache = 42` on a JS formal must populate \
         field_writes via the formal's W1.b synthetic Param; got \
         body.field_writes={:?}\nbody:\n{body}",
        body.field_writes,
    );
    // Every recorded field name resolves to "cache".
    for (_rcv, fid) in body.field_writes.values() {
        assert_eq!(body.field_interner.resolve(*fid), "cache");
    }
}

/// W1.b: Python, single `obj.cache = 42` on a formal also
/// populates `field_writes` thanks to the formal Param op.
#[test]
fn w1b_single_write_records_field_write_python() {
    let src = b"def f(obj):\n    obj.cache = 42\n";
    let body = parse_to_first_body(
        src,
        "python",
        tree_sitter::Language::from(tree_sitter_python::LANGUAGE),
        "test.py",
    );
    assert!(
        !body.field_writes.is_empty(),
        "Python single `obj.cache = 42` must populate field_writes; \
         got body.field_writes={:?}\nbody:\n{body}",
        body.field_writes,
    );
}

/// W1.b: Rust, single `obj.cache = 42` on a method-style formal
/// (`fn f(obj: &mut O)`) also populates `field_writes`.
#[test]
fn w1b_single_write_records_field_write_rust() {
    let src = b"struct O { cache: i32 } fn f(obj: &mut O) { obj.cache = 42; }";
    let body = parse_to_first_body(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
        "test.rs",
    );
    assert!(
        !body.field_writes.is_empty(),
        "Rust single `obj.cache = 42` must populate field_writes; \
         got body.field_writes={:?}\nbody:\n{body}",
        body.field_writes,
    );
}

/// W1: a plain non-dotted assignment (`x = 1`) records nothing
/// in `field_writes`.  Strict-additive: existing behaviour is
/// unchanged for non-field-write shapes.
#[test]
fn w1_end_to_end_plain_assign_records_no_field_write() {
    let src = b"function f() { let x = 1; x = 2; }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    assert!(
        body.field_writes.is_empty(),
        "plain assign must not populate field_writes; got {:?}",
        body.field_writes,
    );
}
