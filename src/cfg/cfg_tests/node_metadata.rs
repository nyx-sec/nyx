use super::*;

// ── NodeInfo sub-struct refactor tests ──────────────────────────────

#[test]
fn nodeinfo_default_is_valid() {
    let n = NodeInfo::default();
    assert_eq!(n.kind, StmtKind::Seq);
    assert!(n.call.callee.is_none());
    assert!(n.call.outer_callee.is_none());
    assert_eq!(n.call.call_ordinal, 0);
    assert!(n.call.arg_uses.is_empty());
    assert!(n.call.receiver.is_none());
    assert!(n.call.sink_payload_args.is_none());
    assert!(n.taint.labels.is_empty());
    assert!(n.taint.const_text.is_none());
    assert!(n.taint.defines.is_none());
    assert!(n.taint.uses.is_empty());
    assert!(n.taint.extra_defines.is_empty());
    assert_eq!(n.ast.span, (0, 0));
    assert!(n.ast.enclosing_func.is_none());
    assert!(!n.all_args_literal);
    assert!(!n.catch_param);
    assert!(n.condition_text.is_none());
    assert!(n.condition_vars.is_empty());
    assert!(!n.condition_negated);
    assert!(n.arg_callees.is_empty());
    assert!(n.cast_target_type.is_none());
    assert!(n.bin_op.is_none());
    assert!(n.bin_op_const.is_none());
    assert!(!n.managed_resource);
    assert!(!n.in_defer);
    assert!(!n.is_eq_with_const);
}

#[test]
fn callmeta_default() {
    let c = CallMeta::default();
    assert!(c.callee.is_none());
    assert!(c.outer_callee.is_none());
    assert_eq!(c.call_ordinal, 0);
    assert!(c.arg_uses.is_empty());
    assert!(c.receiver.is_none());
    assert!(c.sink_payload_args.is_none());
}

#[test]
fn taintmeta_default() {
    let t = TaintMeta::default();
    assert!(t.labels.is_empty());
    assert!(t.const_text.is_none());
    assert!(t.defines.is_none());
    assert!(t.uses.is_empty());
    assert!(t.extra_defines.is_empty());
}

#[test]
fn astmeta_default() {
    let a = AstMeta::default();
    assert_eq!(a.span, (0, 0));
    assert!(a.enclosing_func.is_none());
}

#[test]
fn synthetic_catch_param_node_structure() {
    let n = NodeInfo {
        kind: StmtKind::Seq,
        ast: AstMeta {
            span: (100, 100),
            enclosing_func: Some("handle_request".into()),
        },
        taint: TaintMeta {
            defines: Some("e".into()),
            ..Default::default()
        },
        call: CallMeta {
            callee: Some("catch(e)".into()),
            ..Default::default()
        },
        catch_param: true,
        ..Default::default()
    };
    assert_eq!(n.kind, StmtKind::Seq);
    assert_eq!(n.ast.span, (100, 100));
    assert_eq!(n.ast.enclosing_func.as_deref(), Some("handle_request"));
    assert_eq!(n.taint.defines.as_deref(), Some("e"));
    assert_eq!(n.call.callee.as_deref(), Some("catch(e)"));
    assert!(n.catch_param);
    assert!(n.taint.labels.is_empty());
    assert!(n.call.arg_uses.is_empty());
}

#[test]
fn synthetic_passthrough_node_structure() {
    let n = NodeInfo {
        kind: StmtKind::Seq,
        ast: AstMeta {
            span: (50, 50),
            enclosing_func: Some("main".into()),
        },
        ..Default::default()
    };
    assert_eq!(n.kind, StmtKind::Seq);
    assert_eq!(n.ast.span, (50, 50));
    assert!(n.taint.defines.is_none());
    assert!(n.call.callee.is_none());
    assert!(!n.catch_param);
}

#[test]
fn normal_call_node_structure() {
    let n = NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("eval".into()),
            receiver: Some("window".into()),
            call_ordinal: 3,
            arg_uses: vec![vec!["x".into()], vec!["y".into()]],
            sink_payload_args: Some(vec![0]),
            ..Default::default()
        },
        taint: TaintMeta {
            labels: {
                let mut v = SmallVec::new();
                v.push(crate::labels::DataLabel::Sink(
                    crate::labels::Cap::CODE_EXEC,
                ));
                v
            },
            defines: Some("result".into()),
            uses: vec!["x".into(), "y".into()],
            ..Default::default()
        },
        ast: AstMeta {
            span: (10, 50),
            enclosing_func: Some("handler".into()),
        },
        ..Default::default()
    };
    assert_eq!(n.call.callee.as_deref(), Some("eval"));
    assert_eq!(n.call.receiver.as_deref(), Some("window"));
    assert_eq!(n.call.call_ordinal, 3);
    assert_eq!(n.call.arg_uses.len(), 2);
    assert_eq!(n.call.sink_payload_args.as_deref(), Some(&[0usize][..]));
    assert_eq!(n.taint.labels.len(), 1);
    assert_eq!(n.taint.defines.as_deref(), Some("result"));
    assert_eq!(n.taint.uses, vec!["x", "y"]);
    assert_eq!(n.ast.span, (10, 50));
    assert_eq!(n.ast.enclosing_func.as_deref(), Some("handler"));
}

#[test]
fn condition_node_preserves_fields() {
    let n = NodeInfo {
        kind: StmtKind::If,
        ast: AstMeta {
            span: (0, 20),
            enclosing_func: None,
        },
        condition_text: Some("x > 0".into()),
        condition_vars: vec!["x".into()],
        condition_negated: true,
        ..Default::default()
    };
    assert_eq!(n.kind, StmtKind::If);
    assert_eq!(n.condition_text.as_deref(), Some("x > 0"));
    assert_eq!(n.condition_vars, vec!["x"]);
    assert!(n.condition_negated);
}

#[test]
fn clone_preserves_all_sub_structs() {
    #[cfg(feature = "dynamic")]
    let original = NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("foo".into()),
            callee_text: Some("obj.foo".into()),
            outer_callee: Some("bar".into()),
            callee_span: Some((7, 17)),
            call_ordinal: 5,
            arg_uses: vec![vec!["a".into()]],
            receiver: Some("obj".into()),
            sink_payload_args: Some(vec![1, 2]),
            sink_reaching_uses: Some(vec!["a".into()]),
            kwargs: vec![("shell".into(), vec!["True".into()])],
            arg_string_literals: vec![Some("lit".into())],
            arg_string_prefixes: vec![None],
            arg_bare_names: 0b1,
            arg_raw_string_mask: 0b10,
            destination_uses: None,
            gate_filters: Vec::new(),
            is_constructor: false,
            java_empty_generic_map: false,
            callee_nesting: CalleeNesting::Own,
            ctor_owned_args: vec!["in".into()],
            produces_null_proto: false,
            hoisted_sink: Some(Box::new(crate::cfg::HoistedSink {
                payload_args: Some(vec![0]),
                arg_string_literals: vec![Some("SELECT 1".into())],
            })),
            nested_calls: Some(Box::new(NestedCallTree {
                calls: vec![NestedCall {
                    callee: "foo".into(),
                    span: (7, 17),
                    parent: None,
                    slot: CallSlot::Other,
                    arity: Some(1),
                    exact_arg: false,
                    label_source: crate::labels::Cap::empty(),
                    label_strip: crate::labels::Cap::HTML_ESCAPE,
                    label_sink: false,
                    labelled: true,
                }],
                anchor: Some(0),
                confined_go_cookie_value: None,
                uses: vec![NestedUse {
                    text: "a".into(),
                    call: None,
                    slot: CallSlot::Other,
                }],
                sink_inputs: Vec::new(),
            })),
            receiver_decl_type: Some(crate::ssa::type_facts::TypeKind::JdbcTemplate),
            kw_arg_positions: Vec::new(),
            ..Default::default()
        },
        taint: TaintMeta {
            labels: {
                let mut v = SmallVec::new();
                v.push(crate::labels::DataLabel::Source(crate::labels::Cap::all()));
                v
            },
            const_text: Some("42".into()),
            const_collection: false,
            defines: Some("r".into()),
            uses: vec!["a".into(), "b".into()],
            extra_defines: vec!["c".into()],
            array_pattern_indices: smallvec::SmallVec::new(),
            rhs_array_elements: smallvec::SmallVec::new(),
            rhs_object_literal: Some(Box::new(crate::cfg::RhsObjectLiteral {
                fields: smallvec::smallvec![("k".into(), crate::cfg::RhsObjectSlot::Literal)],
                open: false,
            })),
        },
        ast: AstMeta {
            span: (10, 100),
            enclosing_func: Some("main".into()),
        },
        all_args_literal: true,
        catch_param: true,
        ..Default::default()
    };

    #[cfg(not(feature = "dynamic"))]
    let original = NodeInfo {
        kind: StmtKind::Call,
        call: CallMeta {
            callee: Some("foo".into()),
            callee_text: Some("obj.foo".into()),
            outer_callee: Some("bar".into()),
            callee_span: Some((7, 17)),
            call_ordinal: 5,
            arg_uses: vec![vec!["a".into()]],
            receiver: Some("obj".into()),
            sink_payload_args: Some(vec![1, 2]),
            sink_reaching_uses: Some(vec!["a".into()]),
            kwargs: vec![("shell".into(), vec!["True".into()])],
            arg_string_literals: vec![Some("lit".into())],
            arg_string_prefixes: vec![None],
            arg_const_names: vec![None, Some("PHP_URL_HOST".into())],
            arg_bare_names: 0b1,
            arg_raw_string_mask: 0b10,
            php_filter_args: 0,
            arg_projection_mask: 0b100,
            out_param_names: vec!["p".into()],
            arg_zero_literal_mask: 0b100,
            destination_uses: None,
            gate_filters: Vec::new(),
            is_constructor: false,
            java_empty_generic_map: false,
            callee_nesting: CalleeNesting::Own,
            ctor_owned_args: vec!["in".into()],
            produces_null_proto: false,
            hoisted_sink: Some(Box::new(crate::cfg::HoistedSink {
                payload_args: Some(vec![0]),
                arg_string_literals: vec![Some("SELECT 1".into())],
            })),
            nested_calls: Some(Box::new(NestedCallTree {
                calls: vec![NestedCall {
                    callee: "foo".into(),
                    span: (7, 17),
                    parent: None,
                    slot: CallSlot::Other,
                    arity: Some(1),
                    exact_arg: false,
                    label_source: crate::labels::Cap::empty(),
                    label_strip: crate::labels::Cap::HTML_ESCAPE,
                    label_sink: false,
                    labelled: true,
                }],
                anchor: Some(0),
                confined_go_cookie_value: None,
                uses: vec![NestedUse {
                    text: "a".into(),
                    call: None,
                    slot: CallSlot::Other,
                }],
                sink_inputs: Vec::new(),
            })),
            receiver_decl_type: Some(crate::ssa::type_facts::TypeKind::JdbcTemplate),
            receiver_decl_class: Some("JdbcTemplate".into()),
            kw_arg_positions: Vec::new(),
            ..Default::default()
        },
        taint: TaintMeta {
            labels: {
                let mut v = SmallVec::new();
                v.push(crate::labels::DataLabel::Source(crate::labels::Cap::all()));
                v
            },
            const_text: Some("42".into()),
            const_collection: false,
            defines: Some("r".into()),
            uses: vec!["a".into(), "b".into()],
            extra_defines: vec!["c".into()],
            array_pattern_indices: smallvec::SmallVec::new(),
            rhs_array_elements: smallvec::SmallVec::new(),
            rhs_object_literal: Some(Box::new(crate::cfg::RhsObjectLiteral {
                fields: smallvec::smallvec![("k".into(), crate::cfg::RhsObjectSlot::Literal)],
                open: false,
            })),
        },
        ast: AstMeta {
            span: (10, 100),
            enclosing_func: Some("main".into()),
        },
        all_args_literal: true,
        catch_param: true,
        ..Default::default()
    };

    let cloned = original.clone();
    assert_eq!(cloned.call.callee, original.call.callee);
    assert_eq!(cloned.call.outer_callee, original.call.outer_callee);
    assert_eq!(cloned.call.call_ordinal, original.call.call_ordinal);
    assert_eq!(cloned.call.arg_uses, original.call.arg_uses);
    assert_eq!(cloned.call.receiver, original.call.receiver);
    assert_eq!(
        cloned.call.sink_payload_args,
        original.call.sink_payload_args
    );
    assert_eq!(
        cloned.call.sink_reaching_uses,
        original.call.sink_reaching_uses
    );
    assert_eq!(cloned.call.kwargs, original.call.kwargs);
    assert_eq!(
        cloned.call.receiver_decl_type,
        original.call.receiver_decl_type
    );
    #[cfg(not(feature = "dynamic"))]
    assert_eq!(
        cloned.call.receiver_decl_class,
        original.call.receiver_decl_class
    );

    assert_eq!(cloned.taint.labels.len(), original.taint.labels.len());
    assert_eq!(cloned.taint.const_text, original.taint.const_text);
    assert_eq!(cloned.taint.defines, original.taint.defines);
    assert_eq!(cloned.taint.uses, original.taint.uses);
    assert_eq!(cloned.taint.extra_defines, original.taint.extra_defines);
    assert_eq!(
        cloned.taint.rhs_object_literal,
        original.taint.rhs_object_literal
    );
    assert_eq!(cloned.ast.span, original.ast.span);
    assert_eq!(cloned.ast.enclosing_func, original.ast.enclosing_func);
    assert_eq!(cloned.all_args_literal, original.all_args_literal);
    assert_eq!(cloned.catch_param, original.catch_param);
}

#[test]
fn cfg_output_equivalence_js_catch() {
    // This test verifies that the refactored NodeInfo produces the same
    // CFG structure as before for a JS try/catch.
    let src = b"function f() { try { foo(x); } catch(e) { bar(e); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    let body = file_cfg.first_body();

    // Verify catch-param node exists with correct nested field access
    let catch_params: Vec<_> = body
        .graph
        .node_weights()
        .filter(|n| n.catch_param)
        .collect();
    assert_eq!(catch_params.len(), 1);
    assert_eq!(catch_params[0].taint.defines.as_deref(), Some("e"));
    assert!(
        catch_params[0]
            .call
            .callee
            .as_deref()
            .unwrap()
            .starts_with("catch(")
    );
}

#[test]
fn cfg_output_equivalence_condition_chain() {
    // Verify If nodes use the correct sub-struct paths
    let src = b"function f(x) { if (x > 0) { sink(x); } }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let if_nodes: Vec<_> = cfg
        .node_weights()
        .filter(|n| n.kind == StmtKind::If)
        .collect();
    assert!(!if_nodes.is_empty());
    // Condition text and vars should be on the If node directly
    let if_node = if_nodes[0];
    assert!(if_node.condition_text.is_some() || !if_node.condition_vars.is_empty());
    // Labels should be empty on If nodes (they're structural)
    assert!(if_node.taint.labels.is_empty());
}

#[test]
fn make_empty_node_info_uses_sub_structs() {
    let n = make_empty_node_info(StmtKind::Entry, (0, 100), Some("test_func"));
    assert_eq!(n.kind, StmtKind::Entry);
    assert_eq!(n.ast.span, (0, 100));
    assert_eq!(n.ast.enclosing_func.as_deref(), Some("test_func"));
    assert!(n.call.callee.is_none());
    assert!(n.taint.defines.is_none());
    assert!(n.taint.uses.is_empty());
}

//  Constant-branch fold: CondArith capture + evaluation

/// `CondArith::eval`/`eval_bool` must fold the two OWASP-Benchmark
/// arithmetic guard shapes to a definite boolean, using integer
/// (truncating) division, and must return `None` — never a wrong fold —
/// for any undefined operation or unresolved variable.
#[test]
fn cond_arith_eval_is_sound() {
    use crate::cfg::{BinOp, CondArith, CondVal};
    let lit = |n| Box::new(CondArith::Lit(n));
    let var = |s: &str| Box::new(CondArith::Var(s.to_string()));
    let bin = |op, l, r| Box::new(CondArith::Bin(op, l, r));

    // num = 86 resolver.
    let r86 = |name: &str| if name == "num" { Some(86) } else { None };
    // (7*42) - num > 200  →  208 > 200  →  true.
    let shape1 = CondArith::Bin(
        BinOp::Gt,
        bin(BinOp::Sub, bin(BinOp::Mul, lit(7), lit(42)), var("num")),
        lit(200),
    );
    assert_eq!(shape1.eval_bool(&r86), Some(true));

    // (500/42) + num > 200  →  11 + 196 = 207 > 200  →  true (integer div).
    let r196 = |name: &str| if name == "num" { Some(196) } else { None };
    let shape2 = CondArith::Bin(
        BinOp::Gt,
        bin(BinOp::Add, bin(BinOp::Div, lit(500), lit(42)), var("num")),
        lit(200),
    );
    assert_eq!(shape2.eval_bool(&r196), Some(true));
    // Integer division truncates toward zero (500/42 == 11, not ~11.9).
    assert_eq!(
        CondArith::Bin(BinOp::Div, lit(500), lit(42)).eval(&r86),
        Some(CondVal::Int(11))
    );

    // Unresolved variable → None (no prune).
    let none = |_: &str| None;
    assert_eq!(shape1.eval_bool(&none), None);

    // Division / modulo by zero → None (never a wrong fold).
    assert_eq!(CondArith::Bin(BinOp::Div, lit(1), lit(0)).eval(&r86), None);
    assert_eq!(CondArith::Bin(BinOp::Mod, lit(1), lit(0)).eval(&r86), None);

    // Arithmetic overflow → None.
    assert_eq!(
        CondArith::Bin(BinOp::Mul, lit(i64::MAX), lit(2)).eval(&r86),
        None
    );

    // Bare integer at the top level is not a branch condition → eval_bool None.
    assert_eq!(CondArith::Lit(1).eval_bool(&r86), None);

    // Comparing a boolean sub-result as an integer operand → None.
    let cmp = bin(BinOp::Gt, lit(2), lit(1)); // yields Bool
    assert_eq!(CondArith::Bin(BinOp::Add, cmp, lit(1)).eval(&r86), None);
}

/// The CFG builder must capture a pure integer-arithmetic comparison as a
/// `CondArith` on the `If` node, and must refuse (None) any condition that
/// touches a call / field access / string.
#[test]
fn build_cond_arith_captures_pure_int_comparison() {
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let src = br#"
class C {
  void m(int num, String s) {
    if ((7 * 42) - num > 200) { foo(); }
    if (s.length() > 200) { bar(); }
  }
}
"#;
    let (cfg, _entry) = parse_and_build(src, "java", ts_lang);
    let ifs = if_nodes(&cfg);
    let arith: Vec<_> = ifs
        .iter()
        .filter_map(|&n| cfg[n].cond_arith.clone())
        .collect();

    // Exactly one If condition is a pure int-arith comparison; the
    // `s.length() > 200` one must NOT be captured (it contains a call).
    assert_eq!(
        arith.len(),
        1,
        "only the pure int comparison should yield a CondArith, got {arith:?}"
    );
    // It folds to a definite bool once `num` is known constant.
    let r = |name: &str| if name == "num" { Some(86) } else { None };
    assert_eq!(arith[0].eval_bool(&r), Some(true));
}

#[test]
fn rhs_object_literal_records_property_shape() {
    use crate::cfg::RhsObjectSlot;
    let src = b"function f(req) {\n\
        const a = { k: 'v', \"q\": 1, n: null, t: `x`, i: req.query.x, s, id: other, o: { p: 'c' } };\n\
        const b = { ...req.body, safe: 'x' };\n\
        const c = { [req.query.k]: 1 };\n\
        const d = ({ m() { return 1; } });\n\
        const e = req.body;\n\
        const g = { u: `a${req.query.x}` }, h = { v: 1 };\n\
    }";
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "javascript", ts_lang);

    let a = object_literal_of(&cfg, "a").expect("`a` binds an object literal");
    assert!(!a.open);
    let slot = |k: &str| {
        a.fields
            .iter()
            .find(|(n, _)| n == k)
            .map(|(_, s)| s.clone())
    };
    assert_eq!(slot("k"), Some(RhsObjectSlot::Literal));
    assert_eq!(
        slot("q"),
        Some(RhsObjectSlot::Literal),
        "quoted key is unquoted"
    );
    assert_eq!(slot("n"), Some(RhsObjectSlot::Literal));
    assert_eq!(
        slot("t"),
        Some(RhsObjectSlot::Literal),
        "template without substitutions"
    );
    assert_eq!(slot("i"), Some(RhsObjectSlot::Complex));
    assert_eq!(
        slot("s"),
        Some(RhsObjectSlot::Ident("s".into())),
        "shorthand"
    );
    assert_eq!(slot("id"), Some(RhsObjectSlot::Ident("other".into())));
    match slot("o") {
        Some(RhsObjectSlot::Object(inner)) => {
            assert_eq!(inner.fields.len(), 1);
            assert_eq!(inner.fields[0], ("p".into(), RhsObjectSlot::Literal));
        }
        other => panic!("nested literal expected, got {other:?}"),
    }

    assert!(object_literal_of(&cfg, "b").expect("spread literal").open);
    assert!(
        object_literal_of(&cfg, "c")
            .expect("computed key literal")
            .open
    );
    assert!(
        object_literal_of(&cfg, "d")
            .expect("parenthesised literal")
            .open
    );
    assert!(object_literal_of(&cfg, "e").is_none(), "non-literal RHS");
    assert!(
        object_literal_of(&cfg, "g").is_none() && object_literal_of(&cfg, "h").is_none(),
        "multi-declarator statements are not single bindings"
    );
}

#[test]
fn rhs_object_literal_unwraps_ts_assertions() {
    let src = b"function f(req: any) {\n\
        const a = { k: 'v' } as const;\n\
        const b = { k: req.query.x } satisfies Record<string, unknown>;\n\
        let c: any;\n\
        c = { k: 1 };\n\
    }";
    let ts_lang = Language::from(tree_sitter_typescript::LANGUAGE_TYPESCRIPT);
    let (cfg, _entry) = parse_and_build(src, "typescript", ts_lang);
    assert!(object_literal_of(&cfg, "a").is_some(), "`as const` literal");
    assert!(
        object_literal_of(&cfg, "b").is_some(),
        "`satisfies` literal"
    );
    assert!(object_literal_of(&cfg, "c").is_some(), "plain assignment");
}

#[test]
fn numeric_confined_inline_parse_chain_into_shell_arg() {
    // `Command::new("nc").arg(e.parse::<u16>().unwrap().to_string())` — the
    // tainted leaf `e` is consumed only by a numeric parse, so it must be
    // recorded as numeric-confined on the sink node.
    let src = b"fn f() { let e = std::env::var(\"P\").unwrap_or_default(); \
                let _ = std::process::Command::new(\"nc\").arg(e.parse::<u16>().unwrap().to_string()).output(); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "Command").expect("sink node present");
    assert!(
        confined.iter().any(|u| u == "e"),
        "expected `e` numeric-confined; got {confined:?}"
    );
}

#[test]
fn numeric_confined_skips_string_tostring_receiver() {
    // `Command::new("nc").arg(e.to_string())` where `e` is a String — the
    // receiver of `.to_string()` is not numeric, so `e` must NOT be confined
    // (the command injection must still fire).
    let src = b"fn f() { let e = std::env::var(\"P\").unwrap_or_default(); \
                let _ = std::process::Command::new(\"nc\").arg(e.to_string()).output(); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "Command").expect("sink node present");
    assert!(
        !confined.iter().any(|u| u == "e"),
        "`e.to_string()` on a String must not be numeric-confined; got {confined:?}"
    );
}

#[test]
fn numeric_confined_blocked_by_raw_occurrence() {
    // Same leaf used raw AND parsed: `Command::new(e.clone()).arg(e.parse::<u16>()…)`
    // — the raw `e.clone()` occurrence (receiver of a non-numeric call) must
    // block confinement so the real injection still fires.  Soundness guard.
    let src = b"fn f() { let e = std::env::var(\"P\").unwrap_or_default(); \
                let _ = std::process::Command::new(e.clone()).arg(e.parse::<u16>().unwrap().to_string()).output(); }";
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    let confined = confined_uses_of(&cfg, "Command").expect("sink node present");
    assert!(
        !confined.iter().any(|u| u == "e"),
        "raw `e.clone()` occurrence must block confinement of `e`; got {confined:?}"
    );
}

/// The `argv_only_spawn` flag on the spawn node of a one-function Rust
/// snippet whose body is `body`.
fn rust_spawn_is_argv_only(body: &str) -> bool {
    let src = format!(
        "use std::process::Command;\nfn f() {{\n    let e = std::env::var(\"P\").unwrap_or_default();\n    {body}\n}}\n"
    );
    let file_cfg = parse_to_file_cfg(
        src.as_bytes(),
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );
    let spawn = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .find(|n| has_sink(n, Cap::SHELL_ESCAPE))
        .unwrap_or_else(|| panic!("no shell sink in {body}"));
    spawn.call.argv_only_spawn
}

#[test]
fn rust_fixed_program_argv_spawn_is_argv_only() {
    for body in [
        r#"let _ = Command::new("cat").arg(&e).output();"#,
        r#"let _ = Command::new("/usr/bin/ls").arg("-l").args([&e]).status();"#,
        r#"let _ = (Command::new("wc").arg(&e)).output();"#,
        r#"let _ = Command::new("ls").args(["-l", &e]).stdout(std::process::Stdio::piped()).output();"#,
    ] {
        assert!(rust_spawn_is_argv_only(body), "{body} should be argv only");
    }
}

#[test]
fn rust_direct_echo_only_affects_output() {
    for name in ["echo", "/usr/bin/echo"] {
        let body = format!(r#"let _ = Command::new("{name}").arg(&raw).output();"#);
        assert!(
            !rust_body_nodes(&body)
                .iter()
                .any(|n| has_sink(n, Cap::SHELL_ESCAPE))
        );
    }
    // The nested dynamic program retains the containing node's command sink.
    let nested =
        r#"let _ = (Command::new("echo").arg(&raw).output(), Command::new(&raw).output());"#;
    assert!(
        rust_body_nodes(nested)
            .iter()
            .any(|n| has_sink(n, Cap::SHELL_ESCAPE))
    );
}

#[test]
fn rust_quoted_shell_words_require_the_active_binding() {
    let has_shell_sink = |bindings: &str| {
        let body = format!(
            r#"fn quote(s: &str) -> String {{ format!("'{{}}'", s.replace('\'', "'\\''")) }}
            {bindings}
            let script = format!("ls -- {{}}", word);
            let _ = Command::new("sh").arg("-c").arg(script).output();"#
        );
        rust_body_nodes(&body)
            .iter()
            .any(|node| has_sink(node, Cap::SHELL_ESCAPE))
    };
    assert!(!has_shell_sink("let word = quote(&raw);"));
    for bindings in [
        "let word = quote(&raw); let r#word = raw;",
        "let word = raw.clone(); #[cfg(any())] let word = quote(&raw);",
        "let r#quote = |s: &str| s.to_owned(); let word = quote(&raw);",
        "struct Inputs { quote: fn(&str) -> String } let Inputs { quote } = Inputs { quote: |s| s.to_owned() }; let word = quote(&raw);",
        "macro_rules! r#format { ($fmt:literal, $x:expr) => { $x.to_string() } } let word = quote(&raw);",
        "let word = quote(&raw); macro_rules! pick { ($x:ident, $y:expr) => { let $x = $y; } } pick!(word, raw);",
    ] {
        assert!(has_shell_sink(bindings), "{bindings}");
    }
}

#[test]
fn rust_shell_quote_helper_requires_a_live_declaration() {
    for (attribute, expect_sink) in [("#[cfg(any())]", true), ("#[inline]", false)] {
        let body = format!(
            r#"use std::convert::*;
            {attribute}
            fn identity(s: &str) -> String {{ format!("'{{}}'", s.replace('\'', "'\\''")) }}
            let word = identity(&raw);
            let script = format!("ls -- {{}}", word);
            let _ = Command::new("sh").arg("-c").arg(script).output();"#
        );
        assert_eq!(
            rust_body_nodes(&body)
                .iter()
                .any(|node| has_sink(node, Cap::SHELL_ESCAPE)),
            expect_sink,
            "{attribute}"
        );
    }
}

#[test]
fn rust_runner_or_open_spawn_is_not_argv_only() {
    for body in [
        // Shells and interpreters run their argument as code.
        r#"let _ = Command::new("sh").arg("-c").arg(&e).output();"#,
        r#"let _ = Command::new("python3").arg("-c").arg(&e).output();"#,
        // Wrappers and option runners can be told to run another command.
        r#"let _ = Command::new("env").arg(&e).output();"#,
        r#"let _ = Command::new("find").arg(&e).output();"#,
        r#"let _ = Command::new("git").arg(&e).output();"#,
        // An unknown utility or a private executable can interpret operands.
        r#"let _ = Command::new("report-driver").arg(&e).output();"#,
        r#"let _ = Command::new("/opt/private/cat").arg(&e).output();"#,
        r#"let _ = local::Command::new("cat").arg(&e).output();"#,
        // The program itself is not a fixed literal.
        r#"let _ = Command::new(&e).output();"#,
        // Batch files run through cmd.exe on Windows.
        r#"let _ = Command::new("run.bat").arg(&e).output();"#,
        // The value reaches the child through a channel other than argv.
        r#"let _ = Command::new("cat").current_dir(&e).output();"#,
        r#"let _ = Command::new("cat").env("X", &e).output();"#,
        // A word computed in place is not the value of the name it reads.
        r#"let _ = Command::new("cat").arg(std::path::Path::new(&e).file_name().unwrap()).output();"#,
        r#"let _ = Command::new("cat").arg(e.trim_start_matches('/')).output();"#,
        // A builder that escapes the chain may be changed before it starts.
        r#"let mut c = Command::new("cat"); c.arg(&e); let _ = c.output();"#,
    ] {
        assert!(
            !rust_spawn_is_argv_only(body),
            "{body} must not be argv only"
        );
    }
}

/// The nodes of a one-function Rust snippet whose body is `body`.
fn rust_body_nodes(body: &str) -> Vec<NodeInfo> {
    let src = format!("use std::process::Command;\nfn f(raw: String, n: u32) {{\n    {body}\n}}\n");
    let file_cfg = parse_to_file_cfg(
        src.as_bytes(),
        "rust",
        Language::from(tree_sitter_rust::LANGUAGE),
    );
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights().cloned())
        .collect()
}

/// The node of `body` that defines `name`.
fn rust_binding_node(body: &str, name: &str) -> NodeInfo {
    rust_body_nodes(body)
        .into_iter()
        .find(|n| n.taint.defines.as_deref() == Some(name))
        .unwrap_or_else(|| panic!("no definition of {name} in {body}"))
}

#[test]
fn rust_format_binding_composes_only_plain_arguments() {
    for body in [
        r#"let s = format!("LIMIT {} OFFSET {}", n, (n - 1) * 20);"#,
        r#"let s = format!("id = {} AND flag = {}", n, true);"#,
        r#"let s = format!("id = {n}");"#,
    ] {
        assert!(
            rust_binding_node(body, "s").call.rust_composes_uses,
            "{body} composes its uses"
        );
    }
    for body in [
        // A cast or a call turns the number into other text.
        r#"let s = format!("echo {}", n as u8 as char);"#,
        r#"let s = format!("echo {}", char::from_u32(n).unwrap());"#,
        r#"let s = format!("{}", lookup(n));"#,
        r#"let s = format!("{}", raw.len());"#,
        r#"let s = local::format!("x{}", n);"#,
        r#"macro_rules! format { ($($t:tt)*) => { raw } } let s = format!("x{}", n);"#,
        // A name `format` is a value, not the macro's own pseudo-use.
        r#"let s = format!("kind = {}", format);"#,
        r#"let s = format!("kind = {format}");"#,
        // A negative value after `-` starts a `--` SQL comment.
        r#"let s = format!("balance = balance-{}", n);"#,
        // A mutable string can grow later through `push_str`.
        r#"let mut s = format!("LIMIT {}", n);"#,
    ] {
        assert!(
            !rust_binding_node(body, "s").call.rust_composes_uses,
            "{body} must not compose its uses"
        );
    }
}

#[test]
fn rust_declared_scalar_and_path_require_standard_types() {
    use crate::ssa::type_facts::TypeKind;
    let path = rust_binding_node(
        "let base = std::path::Path::new(&raw); if !base.exists() { return; } let path = base.canonicalize()?;",
        "path",
    );
    assert!(path.call.rust_dash_free_binding);
    let node = rust_binding_node("type u32 = String; let text: u32 = raw;", "text");
    assert_eq!(node.decl_type, Some(TypeKind::Object));
    for body in [
        "let path = raw.canonicalize()?;",
        "let path = custom::canonicalize(raw)?;",
        "let base = std::path::Path::new(&raw); let (base, _) = pair; let path = base.canonicalize()?;",
        "struct Path; let path = Path::new(raw).canonicalize()?;",
    ] {
        assert!(
            !rust_binding_node(body, "path").call.rust_dash_free_binding,
            "{body}"
        );
    }
}

#[test]
fn rust_sink_that_reshapes_numbers() {
    let sink_of = |body: &str| {
        rust_body_nodes(body)
            .into_iter()
            .find(|n| has_sink(n, Cap::SHELL_ESCAPE))
            .unwrap_or_else(|| panic!("no shell sink in {body}"))
    };
    for body in [
        r#"let _ = Command::new("sh").arg("-c").arg(format!("echo {}", n as u8 as char)).output();"#,
        r#"let _ = Command::new("sh").arg("-c").arg((n as u8 as char).to_string()).output();"#,
        r#"let _ = Command::new("sh").arg("-c").arg(char::from_u32(n).unwrap().to_string()).output();"#,
        r#"let _ = Command::new("sh").arg("-c").arg(format!("x-{}", n)).output();"#,
    ] {
        assert!(sink_of(body).call.rust_reshapes_scalars, "{body}");
    }
    for body in [
        r#"let _ = Command::new("sh").arg("-c").arg(format!("sleep {}", n)).output();"#,
        r#"let _ = Command::new("sleep").arg(n.to_string()).output();"#,
    ] {
        assert!(!sink_of(body).call.rust_reshapes_scalars, "{body}");
    }
}

#[test]
fn rust_argv_word_binding_facts() {
    let body = r#"let p = format!("/srv/{}", raw); let q = &p; let r = &p[5..]; let mut m = format!("/srv/{}", raw); let c = raw.clone();"#;
    let p = rust_binding_node(body, "p");
    assert!(p.call.rust_dash_free_binding && !p.call.rust_copy_binding);
    let q = rust_binding_node(body, "q");
    assert!(!q.call.rust_dash_free_binding && q.call.rust_copy_binding);
    for name in ["r", "m", "c"] {
        let n = rust_binding_node(body, name);
        assert!(
            !n.call.rust_dash_free_binding && !n.call.rust_copy_binding,
            "{name} must not be proven"
        );
    }
}

#[test]
fn rust_value_arm_takes_let_facts() {
    let arm_of = |body: &str, name: &str| {
        rust_body_nodes(body)
            .into_iter()
            .find(|n| n.value_arm && n.taint.defines.as_deref() == Some(name))
            .unwrap_or_else(|| panic!("no arm value of {name} in {body}"))
    };
    let p = arm_of(
        "let p = match std::path::Path::new(&raw).canonicalize() { Ok(p) => p, Err(_) => return };",
        "p",
    );
    assert!(p.call.rust_dash_free_binding);
    // The `Ok(p)` pattern binds the same canonical path.
    let body = "let p = match std::path::Path::new(&raw).canonicalize() { Ok(p) => p, Err(e) => panic!(\"{e}\") };";
    let defs: Vec<NodeInfo> = rust_body_nodes(body)
        .into_iter()
        .filter(|n| n.taint.defines.as_deref() == Some("p"))
        .collect();
    assert!(defs.len() >= 2, "{defs:?}");
    assert!(defs.iter().all(|n| n.call.rust_dash_free_binding));
    let id = arm_of(
        "let id: u64 = match raw.parse::<u64>() { Ok(v) => v, Err(_) => return };",
        "id",
    );
    assert_eq!(id.decl_type, Some(crate::ssa::type_facts::TypeKind::Int));
    let m = arm_of(
        "let mut p = match std::path::Path::new(&raw).canonicalize() { Ok(p) => p, Err(_) => return };",
        "p",
    );
    assert!(!m.call.rust_dash_free_binding);
}
