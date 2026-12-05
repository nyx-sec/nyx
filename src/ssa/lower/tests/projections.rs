use super::super::projections::try_lower_field_proj_chain;
use super::*;

// FieldProj chain lowering tests
//
// These tests pin the contract that `try_lower_field_proj_chain`
// emits a `FieldProj` chain for chained-receiver method calls
// (`a.b.c.method()`) and bails (preserving the existing single-Call
// lowering) for everything else.  Per-language end-to-end coverage
// lives below in `phase2_e2e_*` tests; the unit tests here pin the
// helper's behaviour without going through tree-sitter.

/// Build a freshly-allocated empty SSA scratch state suitable for
/// invoking `try_lower_field_proj_chain` in isolation.  Returns
/// `(var_stacks, field_interner, ssa_blocks, value_defs, next_value)`.
fn fresh_proj_scratch() -> (
    FxHashMap<String, Vec<SsaValue>>,
    crate::ssa::ir::FieldInterner,
    Vec<SsaBlock>,
    Vec<ValueDef>,
    u32,
) {
    let blocks = vec![SsaBlock {
        id: BlockId(0),
        phis: Vec::new(),
        body: Vec::new(),
        terminator: Terminator::Unreachable,
        preds: SmallVec::new(),
        succs: SmallVec::new(),
    }];
    (
        FxHashMap::default(),
        crate::ssa::ir::FieldInterner::new(),
        blocks,
        Vec::new(),
        0,
    )
}

/// Seed a single SSA value `SsaValue(0)` for `name` so the chain
/// helper's base lookup succeeds.
fn seed_var(
    var_stacks: &mut FxHashMap<String, Vec<SsaValue>>,
    value_defs: &mut Vec<ValueDef>,
    next_value: &mut u32,
    name: &str,
) -> SsaValue {
    let v = SsaValue(*next_value);
    *next_value += 1;
    value_defs.push(ValueDef {
        var_name: Some(name.into()),
        cfg_node: NodeIndex::new(0),
        block: BlockId(0),
    });
    var_stacks.entry(name.into()).or_default().push(v);
    v
}

#[test]
fn try_lower_field_proj_chain_too_few_segments_returns_none() {
    // 0 dots: bare callee → no chain.
    let (mut vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    seed_var(&mut vs, &mut defs, &mut nv, "obj");
    assert!(
        try_lower_field_proj_chain(
            "foo",
            &vs,
            &mut interner,
            0,
            BlockId(0),
            &mut nv,
            &mut blocks,
            &mut defs,
            NodeIndex::new(0),
            (0, 0),
        )
        .is_none()
    );

    // 1 dot: simple receiver, NOT decomposed (existing receiver channel
    // already handles `obj.method()` calls).
    assert!(
        try_lower_field_proj_chain(
            "obj.method",
            &vs,
            &mut interner,
            0,
            BlockId(0),
            &mut nv,
            &mut blocks,
            &mut defs,
            NodeIndex::new(0),
            (0, 0),
        )
        .is_none()
    );

    // No FieldProj instructions emitted; interner stays empty.
    assert!(blocks[0].body.is_empty());
    assert!(interner.is_empty());
}

#[test]
fn try_lower_field_proj_chain_complex_token_returns_none() {
    // Each of these contains a token signaling complexity that breaks
    // the simple `<ident>.<ident>...` shape; helper must bail.
    let cases = [
        "Foo::bar::baz", // Rust path
        "ptr->field.f",  // C-style arrow
        "obj.f().g",     // intermediate call
        "vec[0].field",  // index expression
        "obj.f.<T>",     // template-ish
        "obj.f g",       // whitespace
        "obj?.f.g",      // optional chain
    ];
    let (mut vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    seed_var(&mut vs, &mut defs, &mut nv, "obj");
    for s in &cases {
        assert!(
            try_lower_field_proj_chain(
                s,
                &vs,
                &mut interner,
                0,
                BlockId(0),
                &mut nv,
                &mut blocks,
                &mut defs,
                NodeIndex::new(0),
                (0, 0),
            )
            .is_none(),
            "expected bail on complex callee {s}"
        );
    }
    assert!(blocks[0].body.is_empty());
    assert!(interner.is_empty());
}

#[test]
fn try_lower_field_proj_chain_unknown_base_returns_none() {
    // The chain root must be a known SSA variable; otherwise the chain
    // root SSA value is unrecoverable and we must fall back.
    let (vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    // "ghost" intentionally not seeded.
    assert!(
        try_lower_field_proj_chain(
            "ghost.f.method",
            &vs,
            &mut interner,
            0,
            BlockId(0),
            &mut nv,
            &mut blocks,
            &mut defs,
            NodeIndex::new(0),
            (0, 0),
        )
        .is_none()
    );
    assert!(blocks[0].body.is_empty());
    assert!(interner.is_empty());
}

#[test]
fn try_lower_field_proj_chain_basic_two_dots_emits_one_proj() {
    // `c.mu.Lock()` → emit one FieldProj, return (v_mu, "Lock").
    let (mut vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    let v_c = seed_var(&mut vs, &mut defs, &mut nv, "c");

    let (recv, method) = try_lower_field_proj_chain(
        "c.mu.Lock",
        &vs,
        &mut interner,
        0,
        BlockId(0),
        &mut nv,
        &mut blocks,
        &mut defs,
        NodeIndex::new(0),
        (10, 20),
    )
    .expect("chain decomposition should succeed");

    // The returned receiver is a NEW SsaValue (one past v_c).
    assert_eq!(recv, SsaValue(1));
    assert_eq!(method, "Lock");
    // Exactly one FieldProj op was emitted.
    assert_eq!(blocks[0].body.len(), 1);
    let inst = &blocks[0].body[0];
    match &inst.op {
        SsaOp::FieldProj {
            receiver,
            field,
            projected_type,
        } => {
            assert_eq!(*receiver, v_c);
            assert_eq!(interner.resolve(*field), "mu");
            assert!(projected_type.is_none());
        }
        other => panic!("expected FieldProj, got {other:?}"),
    }
    // Span propagated to the FieldProj instruction.
    assert_eq!(inst.span, (10, 20));
    assert_eq!(inst.var_name.as_deref(), Some("c.mu"));
    // value_defs has an entry for the new SSA value.
    assert_eq!(defs.last().unwrap().var_name.as_deref(), Some("c.mu"));
}

#[test]
fn try_lower_field_proj_chain_three_dots_emits_two_projs_chained() {
    // `c.writer.header.set` → 2 FieldProj ops, chained: v_writer reads c,
    // v_header reads v_writer.
    let (mut vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    let v_c = seed_var(&mut vs, &mut defs, &mut nv, "c");

    let (recv, method) = try_lower_field_proj_chain(
        "c.writer.header.set",
        &vs,
        &mut interner,
        0,
        BlockId(0),
        &mut nv,
        &mut blocks,
        &mut defs,
        NodeIndex::new(0),
        (0, 0),
    )
    .expect("chain decomposition should succeed");
    assert_eq!(method, "set");
    assert_eq!(recv, SsaValue(2)); // v_c=0, v_writer=1, v_header=2

    assert_eq!(blocks[0].body.len(), 2, "expected 2 FieldProj ops");
    match &blocks[0].body[0].op {
        SsaOp::FieldProj {
            receiver, field, ..
        } => {
            assert_eq!(*receiver, v_c);
            assert_eq!(interner.resolve(*field), "writer");
        }
        other => panic!("expected FieldProj, got {other:?}"),
    }
    match &blocks[0].body[1].op {
        SsaOp::FieldProj {
            receiver, field, ..
        } => {
            assert_eq!(*receiver, SsaValue(1)); // chained on v_writer
            assert_eq!(interner.resolve(*field), "header");
        }
        other => panic!("expected FieldProj, got {other:?}"),
    }
    // var_names form a readable chain
    assert_eq!(blocks[0].body[0].var_name.as_deref(), Some("c.writer"));
    assert_eq!(
        blocks[0].body[1].var_name.as_deref(),
        Some("c.writer.header")
    );
}

#[test]
fn try_lower_field_proj_chain_dedupes_field_names() {
    // Two separate chains that share a field name should reuse the
    // same FieldId via the per-body interner.
    let (mut vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    let v_a = seed_var(&mut vs, &mut defs, &mut nv, "a");
    let v_b = seed_var(&mut vs, &mut defs, &mut nv, "b");

    let _ = try_lower_field_proj_chain(
        "a.shared.f",
        &vs,
        &mut interner,
        0,
        BlockId(0),
        &mut nv,
        &mut blocks,
        &mut defs,
        NodeIndex::new(0),
        (0, 0),
    )
    .unwrap();
    let _ = try_lower_field_proj_chain(
        "b.shared.g",
        &vs,
        &mut interner,
        0,
        BlockId(0),
        &mut nv,
        &mut blocks,
        &mut defs,
        NodeIndex::new(0),
        (0, 0),
    )
    .unwrap();

    // Two FieldProj insts emitted, both pointing at the same FieldId.
    assert_eq!(blocks[0].body.len(), 2);
    let f0 = match &blocks[0].body[0].op {
        SsaOp::FieldProj { field, .. } => *field,
        _ => panic!(),
    };
    let f1 = match &blocks[0].body[1].op {
        SsaOp::FieldProj { field, .. } => *field,
        _ => panic!(),
    };
    assert_eq!(f0, f1, "dedup should reuse FieldId");
    assert_eq!(interner.len(), 1, "only one unique field name interned");
    let _ = (v_a, v_b);
}

#[test]
fn try_lower_field_proj_chain_rejects_empty_segments() {
    // Defensive: leading/trailing/double dots are not a member chain.
    let (mut vs, mut interner, mut blocks, mut defs, mut nv) = fresh_proj_scratch();
    seed_var(&mut vs, &mut defs, &mut nv, "x");
    for s in [".x.f", "x..f", "x.f."] {
        assert!(
            try_lower_field_proj_chain(
                s,
                &vs,
                &mut interner,
                0,
                BlockId(0),
                &mut nv,
                &mut blocks,
                &mut defs,
                NodeIndex::new(0),
                (0, 0),
            )
            .is_none(),
            "expected bail on {s}"
        );
    }
    assert!(blocks[0].body.is_empty());
}

// ── End-to-end SSA decomposition tests via real tree-sitter parsing ──────────
//
// These exercise the integration between CFG construction (which sets
// `info.call.callee = "c.mu.Lock"`) and SSA lowering.  We assert that
// the resulting SsaBody contains a `FieldProj` op whose interned name
// matches the source-level field name.

/// Iterate every FieldProj instance in `body` along with its resolved
/// field name.
fn collect_field_projs(body: &SsaBody) -> Vec<(SsaValue, SsaValue, String)> {
    let mut out = Vec::new();
    for blk in &body.blocks {
        for inst in blk.phis.iter().chain(blk.body.iter()) {
            if let SsaOp::FieldProj {
                receiver, field, ..
            } = &inst.op
            {
                out.push((inst.value, *receiver, body.field_name(*field).to_string()));
            }
        }
    }
    out
}

/// Iterate every Call instance in `body` along with its callee + callee_text.
fn collect_calls(body: &SsaBody) -> Vec<(String, Option<String>, Option<SsaValue>)> {
    let mut out = Vec::new();
    for blk in &body.blocks {
        for inst in blk.body.iter() {
            if let SsaOp::Call {
                callee,
                callee_text,
                receiver,
                ..
            } = &inst.op
            {
                out.push((callee.clone(), callee_text.clone(), *receiver));
            }
        }
    }
    out
}

#[test]
fn phase2_e2e_go_chained_receiver_emits_field_proj() {
    // Go: `c.writer.header.set(k, v)`, 3-segment receiver, 2 FieldProjs.
    // Chain root `c` is a function parameter so it is resolvable.
    let src = b"package p\nfunc f(c *T, k string, v string) { c.writer.header.set(k, v) }\n";
    let body = parse_to_first_body(
        src,
        "go",
        tree_sitter::Language::from(tree_sitter_go::LANGUAGE),
        "test.go",
    );
    let projs = collect_field_projs(&body);
    assert!(
        projs.len() >= 2,
        "expected ≥2 FieldProj ops for c.writer.header.<m>; got {projs:?}"
    );
    // Field names match the source-level field structure.
    let names: Vec<&str> = projs.iter().map(|(_, _, n)| n.as_str()).collect();
    assert!(
        names.contains(&"writer"),
        "missing 'writer' projection in {names:?}"
    );
    assert!(
        names.contains(&"header"),
        "missing 'header' projection in {names:?}"
    );

    // The Call op carries the bare method name and callee_text retains the path.
    let calls = collect_calls(&body);
    let bare = calls.iter().find(|(c, _, _)| c == "set");
    assert!(
        bare.is_some(),
        "expected a Call with bare callee 'set'; got {calls:?}"
    );
    let (_, ctext, recv) = bare.unwrap();
    assert!(recv.is_some(), "decomposed call must carry an SSA receiver");
    assert_eq!(
        ctext.as_deref(),
        Some("c.writer.header.set"),
        "callee_text should preserve the original textual path"
    );
}

/// Collect the arg groups of the first Call whose bare callee matches.
fn call_args_for(body: &SsaBody, bare_callee: &str) -> Option<Vec<SmallVec<[SsaValue; 2]>>> {
    for blk in &body.blocks {
        for inst in blk.body.iter() {
            if let SsaOp::Call { callee, args, .. } = &inst.op {
                if callee == bare_callee {
                    return Some(args.clone());
                }
            }
        }
    }
    None
}

#[test]
fn phase2_e2e_chain_root_genuine_positional_arg_is_kept() {
    // Regression for the soundness hole where decomposing a chained-receiver
    // call stripped a *genuine* positional argument equal to the chain root.
    // For `a.b.m(p, a)` the second `a` is a real argument, not the implicit
    // chain-root group `build_call_args` appends, so it must survive
    // decomposition.  Previously `retain(... == [base_v])` deleted every
    // `[a]` group, losing the argument (and shifting later positions left).
    //
    // Go: `a` and `p` are parameters so the chain root resolves.
    let with_arg = parse_to_first_body(
        b"package p\nfunc f(a *T, p string) { a.b.m(p, a) }\n",
        "go",
        tree_sitter::Language::from(tree_sitter_go::LANGUAGE),
        "with.go",
    );
    let control = parse_to_first_body(
        b"package p\nfunc f(a *T, p string) { a.b.m(p) }\n",
        "go",
        tree_sitter::Language::from(tree_sitter_go::LANGUAGE),
        "ctrl.go",
    );

    let with_args = call_args_for(&with_arg, "m").expect("decomposed m() call present");
    let ctrl_args = call_args_for(&control, "m").expect("decomposed m() call present");

    // The soundness invariant: adding a genuine positional argument `a`
    // (which equals the chain root) must add EXACTLY one arg group versus
    // the control.  The buggy `retain(... == [base_v])` deleted the genuine
    // `a` group, so `with` would have had the SAME count as `control` (the
    // argument silently vanished).  The fix's `root_is_real_arg` guard keeps
    // it, so `with` has one more group than `control`.
    //
    // We compare the two counts rather than asserting an absolute value:
    // for Go's multi-segment field receiver the implicit chain-root group
    // `build_call_args` appends is a multi-value group (`[a, a.b, ...]`),
    // not a clean single `[base_v]`, so the absolute group count is an
    // implementation detail — the *delta* is the property under test.
    assert_eq!(
        with_args.len(),
        ctrl_args.len() + 1,
        "a.b.m(p, a) must keep the genuine `a` argument: expected one more \
         arg group than the control a.b.m(p).\n  with: {with_args:?}\n  ctrl: {ctrl_args:?}"
    );
}

#[test]
fn phase2_e2e_python_chained_receiver_emits_field_proj() {
    // Python: `obj.client.session.send(p)`, 3-segment receiver.
    let src = b"def f(obj, p):\n    obj.client.session.send(p)\n";
    let body = parse_to_first_body(
        src,
        "python",
        tree_sitter::Language::from(tree_sitter_python::LANGUAGE),
        "test.py",
    );
    let projs = collect_field_projs(&body);
    let names: Vec<&str> = projs.iter().map(|(_, _, n)| n.as_str()).collect();
    assert!(
        names.contains(&"client") && names.contains(&"session"),
        "expected client + session projections, got {names:?}"
    );
    let calls = collect_calls(&body);
    assert!(
        calls.iter().any(|(c, ct, r)| c == "send"
            && ct.as_deref() == Some("obj.client.session.send")
            && r.is_some()),
        "expected bare 'send' Call with callee_text retained; got {calls:?}"
    );
}

#[test]
fn phase2_e2e_javascript_chained_receiver_emits_field_proj() {
    // JS: `obj.foo.bar.baz()`, 3-segment receiver.
    let src = b"function f(obj) { obj.foo.bar.baz(); }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    let projs = collect_field_projs(&body);
    let names: Vec<&str> = projs.iter().map(|(_, _, n)| n.as_str()).collect();
    assert!(
        names.contains(&"foo") && names.contains(&"bar"),
        "expected foo + bar projections, got {names:?}"
    );
}

#[test]
fn hoisted_member_read_does_not_create_a_method_receiver() {
    for (lang, grammar, file) in [
        ("javascript", tree_sitter_javascript::LANGUAGE, "test.js"),
        (
            "typescript",
            tree_sitter_typescript::LANGUAGE_TYPESCRIPT,
            "test.ts",
        ),
    ] {
        let body = parse_to_first_body(
            b"function f() { process.env.PORT = '3000'; consume({mode: process.env.MODE}); }",
            lang,
            tree_sitter::Language::from(grammar),
            file,
        );
        assert!(
            body.blocks
                .iter()
                .flat_map(|b| &b.body)
                .any(|inst| matches!(
                    &inst.op,
                    SsaOp::Call { callee, args, receiver: None, .. }
                        if callee == "process.env.MODE" && !args.is_empty()
                )),
            "{:#?}",
            body.blocks
        );
    }
}

#[test]
fn phase2_e2e_java_chained_receiver_emits_field_proj() {
    // Java: `obj.config.handler.run()`, 3-segment receiver chain through
    // a parameter `obj`.  We avoid `this.…` because `this` is a Java
    // keyword (not an identifier_node) so it isn't extracted as an
    // external use, outside SSA decomposition.s scope.
    let src = b"class C { void f(Object obj) { obj.config.handler.run(); } }";
    let body = parse_to_first_body(
        src,
        "java",
        tree_sitter::Language::from(tree_sitter_java::LANGUAGE),
        "test.java",
    );
    let projs = collect_field_projs(&body);
    let names: Vec<&str> = projs.iter().map(|(_, _, n)| n.as_str()).collect();
    assert!(
        names.contains(&"config") && names.contains(&"handler"),
        "expected config + handler projections, got {names:?}; full body:\n{body}"
    );
    let calls = collect_calls(&body);
    assert!(
        calls.iter().any(|(c, ct, r)| c == "run"
            && ct.as_deref() == Some("obj.config.handler.run")
            && r.is_some()),
        "expected bare 'run' Call with callee_text retained; got {calls:?}"
    );
}

#[test]
fn phase2_e2e_simple_receiver_no_field_proj() {
    // REGRESSION: `obj.foo()`, single-dot receiver.  SSA lowering must NOT
    // decompose this into a FieldProj chain (existing receiver channel
    // already covers it).  Verify the body has zero FieldProj ops and
    // the Call's callee_text stays None.
    let src = b"function f(obj) { obj.foo(); }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    assert!(
        collect_field_projs(&body).is_empty(),
        "single-dot call should not generate FieldProj"
    );
    let calls = collect_calls(&body);
    assert!(
        calls.iter().any(|(_, ct, _)| ct.is_none()),
        "single-dot Call should have callee_text=None; calls={calls:?}"
    );
}

#[test]
fn phase2_e2e_bare_call_no_field_proj() {
    // REGRESSION: a free-function call `foo()` must produce zero
    // FieldProj ops and an empty per-body interner.
    let src = b"function f() { foo(1, 2); }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    assert!(collect_field_projs(&body).is_empty());
    assert!(
        body.field_interner.is_empty(),
        "no chain → interner stays empty"
    );
}

#[test]
fn phase2_e2e_global_root_chain_still_emits_field_proj() {
    // REGRESSION-NEGATIVE: when the chain root is a global identifier
    // (`Math.foo.bar()`), the lowerer's external-var synthesis makes
    // `Math` available as a synthetic Param, the chain still
    // decomposes, treating `Math` as the SSA receiver.  This is the
    // semantically correct outcome even for global-rooted chains: the
    // FieldProj op precisely captures the field-access structure.
    let src = b"function f() { Math.foo.bar(); }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    let projs = collect_field_projs(&body);
    let names: Vec<&str> = projs.iter().map(|(_, _, n)| n.as_str()).collect();
    assert!(
        names.contains(&"foo"),
        "expected 'foo' projection (chain root Math is a synthesized external var); got {names:?}"
    );
}

#[test]
fn phase2_e2e_rust_method_call_through_field_emits_field_proj() {
    // Rust: `c.mu.lock()`, `c` is a function parameter, `mu` is a field,
    // `lock` is the method.  Verifies we generate FieldProj for `mu`.
    // (Rust paths like `std::env::var` use `::` and are excluded by
    // the helper's complex-token check.)
    let src = b"fn f(c: &T) { c.mu.lock(); }";
    let body = parse_to_first_body(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
        "test.rs",
    );
    let projs = collect_field_projs(&body);
    let names: Vec<&str> = projs.iter().map(|(_, _, n)| n.as_str()).collect();
    assert!(
        names.contains(&"mu"),
        "expected 'mu' projection from c.mu.lock(); got {names:?}; body:\n{body}"
    );
    let calls = collect_calls(&body);
    assert!(
        calls
            .iter()
            .any(|(c, ct, r)| c == "lock" && ct.as_deref() == Some("c.mu.lock") && r.is_some()),
        "expected bare 'lock' Call with callee_text='c.mu.lock'; got {calls:?}"
    );
}

#[test]
fn phase2_e2e_rust_path_call_does_not_emit_field_proj() {
    // REGRESSION: `std::env::var(...)` is a Rust path (uses `::`), NOT
    // a member-access chain.  Helper must bail.
    let src = br#"fn f() { let _ = std::env::var("X"); }"#;
    let body = parse_to_first_body(
        src,
        "rust",
        tree_sitter::Language::from(tree_sitter_rust::LANGUAGE),
        "test.rs",
    );
    assert!(
        collect_field_projs(&body).is_empty(),
        "Rust path expression must not be decomposed into FieldProj"
    );
}

#[test]
fn phase2_e2e_field_interner_populated_only_when_chain_emitted() {
    // Helper invariant: a body with a chained call has a non-empty
    // interner; a body with no chained calls has an empty interner.
    let src_chain = b"function f(o) { o.a.b.c(); }";
    let src_plain = b"function f(o) { o.foo(); }";
    let body_chain = parse_to_first_body(
        src_chain,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    let body_plain = parse_to_first_body(
        src_plain,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    assert!(
        !body_chain.field_interner.is_empty(),
        "interner should hold the chain field names"
    );
    assert!(
        body_plain.field_interner.is_empty(),
        "single-dot call should not populate interner"
    );
}

#[test]
fn phase2_e2e_field_proj_chain_preserves_receiver_dataflow() {
    // The FieldProj receiver chain must trace back to the chain root
    // (parameter `c` here) via `uses_iter()`.  This is the contract
    // every downstream consumer relies on for taint propagation.
    let src = b"function f(c) { c.a.b.m(); }";
    let body = parse_to_first_body(
        src,
        "javascript",
        tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE),
        "test.js",
    );
    let projs = collect_field_projs(&body);
    assert_eq!(projs.len(), 2, "expected 2 FieldProj ops, got {projs:?}");

    // The first FieldProj's receiver should be a parameter or external
    // var; the second FieldProj's receiver should be the first
    // FieldProj's value.
    let v_first = projs[0].0;
    let r_second = projs[1].1;
    assert_eq!(
        r_second, v_first,
        "second FieldProj must chain off the first's value"
    );
}

#[test]
fn environment_arguments_skip_only_disjoint_global_stores() {
    for (params, write, argument, keeps_write) in [
        ("", "OTHER", "process.env.MODE", false),
        ("", "MODE", "process.env.MODE", true),
        ("process", "OTHER", "process.env.MODE", true),
        ("", "OTHER", "process.env.MODE || useAll(process)", true),
    ] {
        let code = format!(
            "function run({params}) {{ process.env.FIRST = initial; process.env.{write} = input; consume({{mode: {argument}}}); }}"
        );
        let body = parse_to_first_body(
            code.as_bytes(),
            "javascript",
            tree_sitter_javascript::LANGUAGE.into(),
            "test.js",
        );
        let args = body
            .blocks
            .iter()
            .flat_map(|b| &b.body)
            .find_map(|inst| match &inst.op {
                SsaOp::Call { callee, args, .. }
                    if callee == "process.env.MODE" && !args.is_empty() =>
                {
                    Some(args)
                }
                _ => None,
            })
            .expect("the outer call carries the hoisted mode read");
        let roots: Vec<_> = args[0]
            .iter()
            .filter(|v| body.value_defs[v.0 as usize].var_name.as_deref() == Some("process"))
            .collect();
        assert!(!roots.is_empty(), "{code}");
        assert_eq!(
            roots.iter().any(|v| body.field_writes.contains_key(v)),
            keeps_write,
            "{code}\nroots {roots:?} writes {:?} blocks {:#?}",
            body.field_writes,
            body.blocks
        );
    }
}
