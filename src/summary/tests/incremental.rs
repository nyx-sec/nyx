//! Summary changes, stable indices, and resolution reads.

use super::*;

#[test]
fn snapshot_caps_detects_change() {
    let a = FuncSummary {
        source_caps: 0x01,
        propagating_params: vec![0],
        ..make("foo", 0, 0, 0)
    };
    let b = make("bar", 0, 0, 0x04);

    let mut gs = merge_summaries(vec![a, b], None);

    let snap1 = gs.snapshot_caps();

    // Mutate one summary by inserting a changed version.
    let key = FuncKey::from_parts(
        Lang::Rust,
        "test.rs",
        String::new(),
        "bar",
        Some(0),
        None,
        FuncKind::Function,
    );
    let updated = FuncSummary {
        sink_caps: 0x08,
        ..make("bar", 0, 0, 0)
    };
    gs.insert(key, updated);

    let snap2 = gs.snapshot_caps();

    assert_ne!(snap1, snap2, "snapshot should detect changed caps");

    // Without further changes, snapshot should be stable.
    let snap3 = gs.snapshot_caps();
    assert_eq!(snap2, snap3, "snapshot should be stable without changes");
}

// ── SCC change tracking and canonical sink sets ─────────────────────────

/// The change log must report exactly the keys a whole-map snapshot diff
/// reports: a changed key, a key that did not exist before, and nothing
/// for a rewrite with an identical value.
#[test]
fn summary_change_log_matches_snapshot_diff() {
    let mut gs = GlobalSummaries::new();
    let (k_same, s_same) = free_summary("src/a.java", "same", 1, 0x01);
    let (k_grow, s_grow) = free_summary("src/a.java", "grow", 1, 0x01);
    let (k_untouched, s_untouched) = free_summary("src/b.java", "untouched", 1, 0x01);
    gs.insert(k_same.clone(), s_same.clone());
    gs.insert(k_grow.clone(), s_grow.clone());
    gs.insert(k_untouched.clone(), s_untouched);
    gs.insert_ssa(k_same.clone(), SsaFuncSummary::default());
    gs.insert_ssa(k_grow.clone(), SsaFuncSummary::default());

    let caps_before = gs.snapshot_caps();
    let ssa_before = gs.snapshot_ssa().clone();

    let mut log = SummaryChangeLog::new();
    gs.insert_tracked(k_same.clone(), s_same, &mut log);
    gs.insert_ssa_tracked(k_same.clone(), SsaFuncSummary::default(), &mut log);
    let grown = FuncSummary {
        sink_caps: 0x03,
        ..s_grow
    };
    gs.insert_tracked(k_grow.clone(), grown, &mut log);
    let grown_ssa = SsaFuncSummary {
        source_caps: Cap::ENV_VAR,
        ..Default::default()
    };
    gs.insert_ssa_tracked(k_grow.clone(), grown_ssa, &mut log);
    let (k_new, s_new) = free_summary("src/a.java", "fresh", 1, 0x01);
    gs.insert_tracked(k_new.clone(), s_new, &mut log);
    gs.insert_ssa_tracked(k_new.clone(), SsaFuncSummary::default(), &mut log);

    let caps_after = gs.snapshot_caps();
    let mut want_caps: Vec<FuncKey> = caps_after
        .iter()
        .filter(|(k, v)| caps_before.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect();
    let mut want_ssa: Vec<FuncKey> = gs
        .snapshot_ssa()
        .iter()
        .filter(|(k, v)| ssa_before.get(*k) != Some(*v))
        .map(|(k, _)| k.clone())
        .collect();
    let mut got_caps: Vec<FuncKey> = log.changed_cap_keys(&gs).into_iter().collect();
    let mut got_ssa: Vec<FuncKey> = log.changed_ssa_keys(&gs).into_iter().collect();
    for v in [&mut want_caps, &mut want_ssa, &mut got_caps, &mut got_ssa] {
        v.sort_by_key(|k| k.to_string());
    }
    assert_eq!(got_caps, want_caps);
    assert_eq!(got_ssa, want_ssa);
    assert_eq!(got_caps.len(), 2, "grow and fresh changed caps");
    assert_eq!(got_ssa.len(), 2, "grow and fresh changed SSA");
    assert!(!got_caps.contains(&k_same) && !got_ssa.contains(&k_same));
    assert!(!got_caps.contains(&k_untouched));
    assert_eq!(
        log.ssa_before(&k_grow),
        Some(&SsaFuncSummary::default()),
        "the log keeps the value from before the first write"
    );

    // Rewriting a summary with the same facts in a different order is not
    // a change.
    let site = |line| SinkSite {
        file_rel: "a.java".into(),
        package_prefix_len: 0,
        line,
        col: 1,
        snippet: String::new(),
        cap: Cap::SQL_QUERY,
        from_chain: true,
    };
    let ordered = SsaFuncSummary {
        param_to_sink: vec![(0, smallvec![site(3), site(9)])],
        ..Default::default()
    };
    let flipped = SsaFuncSummary {
        param_to_sink: vec![(0, smallvec![site(9), site(3)])],
        ..Default::default()
    };
    let (k_order, _) = free_summary("src/c.java", "reorder", 1, 0x01);
    gs.insert_ssa(k_order.clone(), ordered);
    let mut log = SummaryChangeLog::new();
    gs.insert_ssa_tracked(k_order, flipped, &mut log);
    assert!(log.changed_ssa_keys(&gs).is_empty());
}

fn site(line: u32, cap: Cap, from_chain: bool) -> SinkSite {
    SinkSite {
        file_rel: "main.go".into(),
        package_prefix_len: 0,
        line,
        col: 2,
        snippet: format!("line {line}"),
        cap,
        from_chain,
    }
}

/// Two summaries holding the same sink facts in a different order must
/// compare equal after canonicalisation, and `same_facts` must say so
/// without canonicalising either.  The SCC fixed-point loop compares
/// summaries this way; an order that flips on every iteration otherwise
/// keeps a recursive batch running to its cap.
#[test]
fn canonicalize_makes_sink_set_order_irrelevant() {
    let a = SsaFuncSummary {
        param_to_sink: vec![
            (1, smallvec![site(9, Cap::SQL_QUERY, false)]),
            (
                0,
                smallvec![
                    site(34, Cap::HEADER_INJECTION, true),
                    site(53, Cap::HEADER_INJECTION, true)
                ],
            ),
        ],
        param_to_sink_param: vec![
            (0, 2, Cap::HEADER_INJECTION),
            (0, 0, Cap::HEADER_INJECTION),
            (0, 0, Cap::HEADER_INJECTION),
        ],
        param_to_gate_filters: vec![(1, Cap::SSRF), (0, Cap::SSRF), (1, Cap::SSRF)],
        validated_params_to_return: smallvec![2, 0, 2],
        ..Default::default()
    };
    let b = SsaFuncSummary {
        param_to_sink: vec![
            (0, smallvec![site(53, Cap::HEADER_INJECTION, true)]),
            (1, smallvec![site(9, Cap::SQL_QUERY, false)]),
            // A second entry for the same parameter, as a merge of two
            // extraction passes can produce.  The duplicate site upgrades
            // to `from_chain` like `union_sink_sites` does.
            (
                0,
                smallvec![
                    site(34, Cap::HEADER_INJECTION, false),
                    site(34, Cap::HEADER_INJECTION, true)
                ],
            ),
        ],
        param_to_sink_param: vec![(0, 0, Cap::HEADER_INJECTION), (0, 2, Cap::HEADER_INJECTION)],
        param_to_gate_filters: vec![(0, Cap::SSRF), (1, Cap::SSRF)],
        validated_params_to_return: smallvec![0, 2],
        ..Default::default()
    };
    assert_ne!(a, b);
    assert!(a.same_facts(&b) && b.same_facts(&a));
    let mut fewer = b.clone();
    fewer.param_to_sink.pop();
    assert!(!a.same_facts(&fewer), "a dropped site is a different fact");
    let (mut a, mut b) = (a, b);
    a.canonicalize();
    b.canonicalize();
    assert_eq!(a, b);
    assert_eq!(
        a.param_to_sink
            .iter()
            .map(|(i, s)| (*i, s.iter().map(|s| s.line).collect::<Vec<_>>()))
            .collect::<Vec<_>>(),
        vec![(0, vec![34, 53]), (1, vec![9])]
    );
    assert!(a.param_to_sink[0].1.iter().all(|s| s.from_chain));
    assert_eq!(
        a.param_to_sink_param,
        vec![(0, 0, Cap::HEADER_INJECTION), (0, 2, Cap::HEADER_INJECTION)]
    );
    assert_eq!(
        a.param_to_gate_filters,
        vec![(0, Cap::SSRF), (1, Cap::SSRF)]
    );
    assert_eq!(a.validated_params_to_return.as_slice(), &[0, 2]);

    // Idempotent.
    let once = a.clone();
    a.canonicalize();
    assert_eq!(a, once);
}

fn go_key(ns: &str, container: &str, name: &str) -> FuncKey {
    let kind = if container.is_empty() {
        FuncKind::Function
    } else {
        FuncKind::Method
    };
    FuncKey::from_parts(Lang::Go, ns, container, name, Some(0), None, kind)
}

#[test]
fn name_index_order_ignores_insertion_order() {
    let keys = [
        go_key("b.go", "", "run"),
        go_key("a.go", "T", "run"),
        go_key("c.go", "", "run"),
    ];
    let mut fwd = GlobalSummaries::new();
    for k in &keys {
        fwd.insert(k.clone(), make("run", 0, 0, 0));
    }
    let mut rev = GlobalSummaries::new();
    for k in keys.iter().rev() {
        rev.insert(k.clone(), make("run", 0, 0, 0));
    }
    assert_eq!(
        fwd.keys_same_lang(Lang::Go, "run"),
        rev.keys_same_lang(Lang::Go, "run")
    );
    let files: Vec<&str> = fwd
        .keys_same_lang(Lang::Go, "run")
        .iter()
        .map(|k| k.namespace.as_str())
        .collect();
    assert_eq!(files, ["a.go", "b.go", "c.go"]);
}

#[test]
fn resolution_read_depends_on_its_outcome_only() {
    let mut gs = GlobalSummaries::new();
    gs.insert(go_key("io.go", "File", "Close"), make("Close", 0, 0, 0));
    gs.insert(go_key("net.go", "Conn", "Close"), make("Close", 0, 0, 0));
    #[cfg(feature = "dynamic")]
    let typed = CalleeQuery {
        name: "Close",
        caller_lang: Lang::Go,
        caller_namespace: "main.go",
        caller_container: None,
        receiver_type: Some("File"),
        namespace_qualifier: None,
        receiver_var: None,
        arity: Some(0),
    };

    #[cfg(not(feature = "dynamic"))]
    let typed = CalleeQuery {
        name: "Close",
        caller_lang: Lang::Go,
        caller_namespace: "main.go",
        caller_container: None,
        receiver_type: Some("File"),
        namespace_qualifier: None,
        receiver_var: None,
        arity: Some(0),
        caller_name: None,
        receiver_class: None,
    };

    let bare = CalleeQuery {
        receiver_type: None,
        caller_namespace: "util.go",
        ..typed
    };

    let guard = deps::start_trace();
    let resolved = gs.resolve_callee_unique(&typed);
    let unresolved = gs.resolve_callee_unique(&bare);
    let trace = guard.finish();
    assert_eq!(resolved.map(|k| k.container), Some("File".to_string()));
    assert_eq!(unresolved, None, "two methods, no same-file candidate");

    let guard = deps::start_trace();
    let _ = gs.resolve_callee_unique(&typed);
    let typed_only = guard.finish();

    // A new free `Close` in util.go: `f.Close()` on a File still resolves
    // to File::Close, but a bare `Close()` inside util.go now resolves to
    // the new function.
    gs.insert(go_key("util.go", "", "Close"), make("Close", 0, 0, 0));
    assert!(
        typed_only.holds(&gs),
        "a resolution the new function does not change stays valid"
    );
    assert!(
        !trace.holds(&gs),
        "a resolution the new function changes is invalidated"
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn input_call_leaves_index_answers_and_replays() {
    use deps::DepOracle;
    let a = FuncSummary {
        input_call_leaves: vec!["runFilter".into(), "toString".into()],
        ..make("orders", 0x01, 0x00, 0x00)
    };
    // A second summary for the same function (cross-file collision) unions
    // its leaves into the stored one.
    let b = FuncSummary {
        input_call_leaves: vec!["audit".into()],
        ..make("orders", 0x01, 0x00, 0x00)
    };
    let gs = merge_summaries(vec![a, b, make("job", 0x00, 0x00, 0x00)], None);
    assert!(gs.has_input_caller(Lang::Rust, "runFilter"));
    assert!(gs.has_input_caller(Lang::Rust, "audit"));
    assert!(!gs.has_input_caller(Lang::Rust, "runReport"));
    assert!(!gs.has_input_caller(Lang::Java, "runFilter"));
    let key = FuncKey::from_parts(
        Lang::Rust,
        "test.rs",
        String::new(),
        "orders",
        Some(0),
        None,
        FuncKind::Function,
    );
    assert_eq!(
        gs.get(&key).unwrap().input_call_leaves,
        vec!["audit".to_string(), "runFilter".into(), "toString".into()]
    );
    // The dependency oracle answers a recorded read the way the lookup did.
    assert_eq!(
        gs.named_fp(&NamedRead::InputCaller(Lang::Rust, "runFilter".into())),
        deps::fp_bool(true)
    );
    assert_eq!(
        gs.named_fp(&NamedRead::InputCaller(Lang::Rust, "runReport".into())),
        deps::fp_bool(false)
    );
}
