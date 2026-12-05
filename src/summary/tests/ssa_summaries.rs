//! SSA summary storage, merging, and serialization.

use super::*;

#[test]
fn ssa_summary_serde_round_trip_identity() {
    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
}

#[test]
fn ssa_summary_serde_round_trip_strip_bits() {
    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(
            0,
            TaintTransform::StripBits(Cap::HTML_ESCAPE | Cap::URL_ENCODE),
        )],
        param_to_sink: vec![(1, cap_sites(Cap::SQL_QUERY))],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(
            0,
            TaintTransform::StripBits(Cap::HTML_ESCAPE | Cap::URL_ENCODE),
        )],
        param_to_sink: vec![(1, cap_sites(Cap::SQL_QUERY))],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
}

#[test]
fn ssa_summary_serde_round_trip_add_bits() {
    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(2, TaintTransform::AddBits(Cap::CODE_EXEC))],
        param_to_sink: vec![],
        source_caps: Cap::ENV_VAR | Cap::FILE_IO,
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(2, TaintTransform::AddBits(Cap::CODE_EXEC))],
        param_to_sink: vec![],
        source_caps: Cap::ENV_VAR | Cap::FILE_IO,
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
}

#[test]
fn ssa_summary_serde_round_trip_all_variants() {
    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![
            (0, TaintTransform::Identity),
            (1, TaintTransform::StripBits(Cap::SHELL_ESCAPE)),
            (2, TaintTransform::AddBits(Cap::SSRF)),
        ],
        param_to_sink: vec![
            (0, cap_sites(Cap::SQL_QUERY)),
            (1, cap_sites(Cap::CODE_EXEC | Cap::CRYPTO)),
        ],
        source_caps: Cap::all(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![
            (0, TaintTransform::Identity),
            (1, TaintTransform::StripBits(Cap::SHELL_ESCAPE)),
            (2, TaintTransform::AddBits(Cap::SSRF)),
        ],
        param_to_sink: vec![
            (0, cap_sites(Cap::SQL_QUERY)),
            (1, cap_sites(Cap::CODE_EXEC | Cap::CRYPTO)),
        ],
        source_caps: Cap::all(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
}

#[test]
fn global_summaries_insert_ssa_exact_key_replacement() {
    let mut gs = GlobalSummaries::new();
    let key = FuncKey::from_parts(
        Lang::Python,
        "app.py",
        String::new(),
        "process",
        Some(1),
        None,
        FuncKind::Function,
    );

    #[cfg(feature = "dynamic")]
    let v1 = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let v1 = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    gs.insert_ssa(key.clone(), v1.clone());
    assert_eq!(gs.get_ssa(&key), Some(&v1));

    #[cfg(feature = "dynamic")]
    // Replace with a different summary, exact replacement, not union
    let v2 = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::StripBits(Cap::HTML_ESCAPE))],
        param_to_sink: vec![(0, cap_sites(Cap::SQL_QUERY))],
        source_caps: Cap::ENV_VAR,
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    // Replace with a different summary, exact replacement, not union
    let v2 = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::StripBits(Cap::HTML_ESCAPE))],
        param_to_sink: vec![(0, cap_sites(Cap::SQL_QUERY))],
        source_caps: Cap::ENV_VAR,
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    gs.insert_ssa(key.clone(), v2.clone());
    assert_eq!(gs.get_ssa(&key), Some(&v2));
}

#[test]
fn global_summaries_merge_with_ssa_entries() {
    let mut gs1 = GlobalSummaries::new();
    let mut gs2 = GlobalSummaries::new();

    let key_a = FuncKey::from_parts(
        Lang::Python,
        "a.py",
        String::new(),
        "foo",
        Some(1),
        None,
        FuncKind::Function,
    );
    let key_b = FuncKey::from_parts(
        Lang::Python,
        "b.py",
        String::new(),
        "bar",
        Some(2),
        None,
        FuncKind::Function,
    );

    #[cfg(feature = "dynamic")]
    let sum_a = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let sum_a = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    #[cfg(feature = "dynamic")]
    let sum_b = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![],
        param_to_sink: vec![(0, cap_sites(Cap::CODE_EXEC))],
        source_caps: Cap::ENV_VAR,
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let sum_b = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![],
        param_to_sink: vec![(0, cap_sites(Cap::CODE_EXEC))],
        source_caps: Cap::ENV_VAR,
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    gs1.insert_ssa(key_a.clone(), sum_a.clone());
    gs2.insert_ssa(key_b.clone(), sum_b.clone());

    gs1.merge(gs2);

    assert_eq!(gs1.get_ssa(&key_a), Some(&sum_a));
    assert_eq!(gs1.get_ssa(&key_b), Some(&sum_b));
}

#[test]
fn global_summaries_is_empty_considers_ssa() {
    let mut gs = GlobalSummaries::new();
    assert!(gs.is_empty());

    let key = FuncKey::from_parts(
        Lang::Rust,
        "lib.rs",
        String::new(),
        "f",
        Some(1),
        None,
        FuncKind::Function,
    );
    #[cfg(feature = "dynamic")]
    gs.insert_ssa(
        key,
        SsaFuncSummary {
            returned_fetch_parameter: None,
            param_to_return: vec![(0, TaintTransform::Identity)],
            param_to_sink: vec![],
            source_caps: Cap::empty(),
            param_to_sink_param: vec![],
            param_container_to_return: vec![],
            param_to_container_store: vec![],
            return_type: None,
            return_abstract: None,
            java_constant_return_owner: None,
            source_to_callback: vec![],

            receiver_to_return: None,

            receiver_to_sink: Cap::empty(),

            abstract_transfer: vec![],
            param_return_paths: vec![],
            points_to: Default::default(),
            field_points_to: Default::default(),
            return_path_facts: smallvec::SmallVec::new(),
            typed_call_receivers: vec![],
            validated_params_to_return: smallvec::SmallVec::new(),
            confines_path_params: smallvec::SmallVec::new(),
            asserts_path_confined_params: Default::default(),
            result_reject_guard_params: Default::default(),
            sanitizes_open_redirect_return: false,
            confines_path_return: false,
            param_to_gate_filters: vec![],
            entry_kind: None,
        },
    );

    #[cfg(not(feature = "dynamic"))]
    gs.insert_ssa(
        key,
        SsaFuncSummary {
            returned_fetch_parameter: None,
            param_to_return: vec![(0, TaintTransform::Identity)],
            param_to_sink: vec![],
            source_caps: Cap::empty(),
            param_to_sink_param: vec![],
            param_container_to_return: vec![],
            param_to_container_store: vec![],
            return_type: None,
            return_abstract: None,
            java_constant_return_owner: None,
            source_to_callback: vec![],

            receiver_to_return: None,

            receiver_to_sink: Cap::empty(),

            abstract_transfer: vec![],
            param_return_paths: vec![],
            points_to: Default::default(),
            field_points_to: Default::default(),
            return_path_facts: smallvec::SmallVec::new(),
            declared_call_receivers: Vec::new(),
            typed_call_receivers: vec![],
            validated_params_to_return: smallvec::SmallVec::new(),
            confines_path_params: smallvec::SmallVec::new(),
            asserts_path_confined_params: Default::default(),
            result_reject_guard_params: Default::default(),
            sanitizes_open_redirect_return: false,
            confines_path_return: false,
            param_to_gate_filters: vec![],
            entry_kind: None,
            field_flow: Default::default(),
            forwarded_filter: None,
        },
    );

    assert!(!gs.is_empty());
}

#[test]
fn ssa_summary_serde_round_trip_param_to_sink_param() {
    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![(0, cap_sites(Cap::SQL_QUERY))],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![(0, 0, Cap::SQL_QUERY), (1, 0, Cap::CODE_EXEC)],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![(0, cap_sites(Cap::SQL_QUERY))],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![(0, 0, Cap::SQL_QUERY), (1, 0, Cap::CODE_EXEC)],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
    assert_eq!(back.param_to_sink_param.len(), 2);
    assert_eq!(back.param_to_sink_param[0], (0, 0, Cap::SQL_QUERY));
    assert_eq!(back.param_to_sink_param[1], (1, 0, Cap::CODE_EXEC));
}

#[test]
fn ssa_summary_backward_compat_missing_param_to_sink_param() {
    // Old JSON without param_to_sink_param should deserialize with empty vec
    let json = r#"{
        "param_to_return": [[0, "Identity"]],
        "param_to_sink": [],
        "source_caps": 0
    }"#;
    let summary: SsaFuncSummary = serde_json::from_str(json).unwrap();
    assert!(summary.param_to_sink_param.is_empty());
}

#[test]
fn ssa_summary_serde_round_trip_container_fields() {
    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![0],
        param_to_container_store: vec![(1, 0)],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![0],
        param_to_container_store: vec![(1, 0)],
        return_type: None,
        return_abstract: None,
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
    assert_eq!(back.param_container_to_return, vec![0]);
    assert_eq!(back.param_to_container_store, vec![(1, 0)]);
}

#[test]
fn ssa_summary_backward_compat_missing_container_fields() {
    // Old JSON without container fields should deserialize with empty vecs
    let json = r#"{
        "param_to_return": [[0, "Identity"]],
        "param_to_sink": [],
        "source_caps": 0
    }"#;
    let summary: SsaFuncSummary = serde_json::from_str(json).unwrap();
    assert!(summary.param_container_to_return.is_empty());
    assert!(summary.param_to_container_store.is_empty());
}

#[test]
fn ssa_summary_serde_round_trip_return_abstract() {
    use crate::abstract_interp::{AbstractValue, BitFact, IntervalFact, PathFact, StringFact};

    #[cfg(feature = "dynamic")]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: Some(AbstractValue {
            interval: IntervalFact {
                lo: Some(-2_147_483_648),
                hi: Some(2_147_483_647),
            },
            string: StringFact::top(),
            bits: BitFact::top(),
            path: PathFact::top(),
        }),
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
    };

    #[cfg(not(feature = "dynamic"))]
    let summary = SsaFuncSummary {
        returned_fetch_parameter: None,
        param_to_return: vec![(0, TaintTransform::Identity)],
        param_to_sink: vec![],
        source_caps: Cap::empty(),
        param_to_sink_param: vec![],
        param_container_to_return: vec![],
        param_to_container_store: vec![],
        return_type: None,
        return_abstract: Some(AbstractValue {
            interval: IntervalFact {
                lo: Some(-2_147_483_648),
                hi: Some(2_147_483_647),
            },
            string: StringFact::top(),
            bits: BitFact::top(),
            path: PathFact::top(),
        }),
        java_constant_return_owner: None,
        source_to_callback: vec![],

        receiver_to_return: None,

        receiver_to_sink: Cap::empty(),

        abstract_transfer: vec![],
        param_return_paths: vec![],
        points_to: Default::default(),
        field_points_to: Default::default(),
        return_path_facts: smallvec::SmallVec::new(),
        declared_call_receivers: Vec::new(),
        typed_call_receivers: vec![],
        validated_params_to_return: smallvec::SmallVec::new(),
        confines_path_params: smallvec::SmallVec::new(),
        asserts_path_confined_params: Default::default(),
        result_reject_guard_params: Default::default(),
        sanitizes_open_redirect_return: false,
        confines_path_return: false,
        param_to_gate_filters: vec![],
        entry_kind: None,
        field_flow: Default::default(),
        forwarded_filter: None,
    };

    let json = serde_json::to_string(&summary).unwrap();
    let back: SsaFuncSummary = serde_json::from_str(&json).unwrap();
    assert_eq!(summary, back);
    assert!(back.return_abstract.is_some());
    let abs = back.return_abstract.unwrap();
    assert_eq!(abs.interval.lo, Some(-2_147_483_648));
    assert_eq!(abs.interval.hi, Some(2_147_483_647));
    assert!(abs.string.is_top());
}

#[test]
fn ssa_summary_backward_compat_missing_return_abstract() {
    // Old JSON without return_abstract should deserialize with None
    let json = r#"{
        "param_to_return": [],
        "param_to_sink": [],
        "source_caps": 0
    }"#;
    let summary: SsaFuncSummary = serde_json::from_str(json).unwrap();
    assert_eq!(summary.return_abstract, None);
}
