//! Receiver-aware dispatch and callable signatures.

use super::*;

/// two `findById`
/// definitions on different containers must remain structurally
/// disjoint after [`merge_summaries`], no cap union may leak
/// across them.  The FuncKey identity model already keys on
/// `(lang, namespace, container, name, arity, ...)` so this is
/// supposed to be true today; the test pins it down so a future
/// refactor can't silently widen the merge granularity.
///
/// Concretely: `Repository::findById` is parameterised (no
/// `SQL_QUERY` sink cap), `UnsafeCache::findById` runs a string-
/// concatenated query (carries `Cap::SQL_QUERY`).  After merge,
/// each FuncKey must own only its own caps, Repository must NOT
/// inherit Cache's `SQL_QUERY` bit.
#[test]
fn cross_file_devirt_does_not_union_unrelated_findbyids() {
    use crate::labels::Cap;
    use crate::symbol::FuncKey;

    fn method_summary(name: &str, container: &str, file: &str, sink_caps: u32) -> FuncSummary {
        FuncSummary {
            name: name.into(),
            file_path: file.into(),
            lang: "rust".into(),
            param_count: 1,
            param_names: vec!["id".into()],
            source_caps: 0,
            sanitizer_caps: 0,
            sink_caps,
            propagating_params: vec![],
            propagates_taint: false,
            tainted_sink_params: if sink_caps != 0 { vec![0] } else { vec![] },
            callees: vec![],
            container: container.into(),
            ..Default::default()
        }
    }

    let safe_repo = method_summary("findById", "Repository", "src/repo.rs", 0);
    let unsafe_cache = method_summary(
        "findById",
        "UnsafeCache",
        "src/cache.rs",
        Cap::SQL_QUERY.bits(),
    );

    let gs = merge_summaries(vec![safe_repo, unsafe_cache], None);

    // Two distinct keys must coexist, no merge collision.
    let repo_key = FuncKey::from_parts(
        Lang::Rust,
        "src/repo.rs",
        "Repository",
        "findById",
        Some(1),
        None,
        FuncKind::Function,
    );
    let cache_key = FuncKey::from_parts(
        Lang::Rust,
        "src/cache.rs",
        "UnsafeCache",
        "findById",
        Some(1),
        None,
        FuncKind::Function,
    );

    let repo_sum = gs.get(&repo_key).expect("Repository::findById missing");
    let cache_sum = gs.get(&cache_key).expect("UnsafeCache::findById missing");

    // Sink caps stay on their own owner, the whole point of
    // devirtualisation.  Repository must not have inherited the
    // SQL_QUERY bit from UnsafeCache.
    assert_eq!(
        repo_sum.sink_caps, 0,
        "Repository::findById inherited a sink cap from UnsafeCache::findById — \
         the per-FuncKey identity model has been broken (sink_caps bits = {:#x})",
        repo_sum.sink_caps,
    );
    assert_eq!(
        cache_sum.sink_caps,
        Cap::SQL_QUERY.bits(),
        "UnsafeCache::findById lost its own sink cap during merge"
    );
    // Same invariant on tainted_sink_params, must not bleed across.
    assert!(
        repo_sum.tainted_sink_params.is_empty(),
        "Repository::findById inherited tainted_sink_params from UnsafeCache: {:?}",
        repo_sum.tainted_sink_params,
    );
    assert_eq!(cache_sum.tainted_sink_params, vec![0]);
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn rust_method_call_site_counts_the_receiver_formal() {
    use crate::summary::{call_site_arity, rust_method_call_syntax};
    assert!(rust_method_call_syntax("handle.update_config"));
    assert!(rust_method_call_syntax("self.open_it"));
    assert!(rust_method_call_syntax("req.headers().get"));
    assert!(rust_method_call_syntax("Store::new().load"));
    assert!(!rust_method_call_syntax("Store::load"));
    assert!(!rust_method_call_syntax("std::fs::read"));
    assert!(!rust_method_call_syntax("helper"));
    assert_eq!(call_site_arity(Lang::Rust, "store.load", Some(1)), Some(2));
    assert_eq!(call_site_arity(Lang::Rust, "Store::load", Some(1)), Some(1));
    assert_eq!(call_site_arity(Lang::Rust, "store.load", None), None);
    // Languages whose method keys leave the receiver out keep the count.
    assert_eq!(call_site_arity(Lang::Java, "store.load", Some(1)), Some(1));
    assert_eq!(
        call_site_arity(Lang::Python, "store.load", Some(1)),
        Some(1)
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn rust_method_call_targets_take_self() {
    use crate::summary::rust_method_call_target;
    let key = |container: &str, kind: FuncKind| {
        FuncKey::from_parts(
            Lang::Rust,
            "src/lib.rs",
            container,
            "run",
            Some(2),
            None,
            kind,
        )
    };
    // A method that takes `self` is a target.
    assert!(rust_method_call_target(
        &key("Runner", FuncKind::Method),
        Some("self")
    ));
    assert!(rust_method_call_target(
        &key("Runner", FuncKind::Method),
        None
    ));
    // A free function or closure of the same name and arity is not.
    assert!(!rust_method_call_target(&key("", FuncKind::Function), None));
    assert!(!rust_method_call_target(
        &key("", FuncKind::Function),
        Some("cmd")
    ));
    assert!(!rust_method_call_target(&key("", FuncKind::Closure), None));
    // Nor is an associated function without a `self` formal.
    assert!(!rust_method_call_target(
        &key("Runner", FuncKind::Method),
        Some("cmd")
    ));
    // Other languages are left alone.
    let mut py = key("", FuncKind::Function);
    py.lang = Lang::Python;
    py.recompute_hash();
    assert!(rust_method_call_target(&py, None));
}

#[cfg(not(feature = "dynamic"))]
fn java_query<'a>(
    caller_name: &'a str,
    caller_container: &'a str,
    receiver_var: Option<&'a str>,
) -> CalleeQuery<'a> {
    CalleeQuery {
        name: "getFile",
        caller_lang: Lang::Java,
        caller_namespace: "src/LogResource.java",
        caller_container: Some(caller_container),
        receiver_type: None,
        namespace_qualifier: None,
        receiver_var,
        arity: Some(2),
        caller_name: Some(caller_name),
        // `logServer` is a field declared `LogServer`.
        receiver_class: receiver_var.filter(|v| *v != "this").map(|_| "LogServer"),
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn call_on_another_object_does_not_resolve_to_the_caller() {
    // `LogResource.getFile(a, f)` calls `logServer.getFile(a, f)`.  The
    // only other `getFile/2` lives in `LocalLogServer`; the caller is the
    // one in its own file.
    let mut gs = GlobalSummaries::new();
    let (k_self, s_self) = method_summary("src/LogResource.java", "LogResource", "getFile", 2, 0);
    gs.insert(k_self.clone(), s_self);

    // The caller is the only `getFile/2`: the method is outside the project.
    let other = java_query("getFile", "LogResource", Some("logServer"));
    assert_eq!(gs.resolve_callee(&other), CalleeResolution::NotFound);

    // With another definition the name is shared, and leaf lookup does not
    // guess between them.
    let (k_impl, s_impl) = method_summary(
        "src/LocalLogServer.java",
        "LocalLogServer",
        "getFile",
        2,
        0x08,
    );
    gs.insert(k_impl.clone(), s_impl);
    assert!(matches!(
        gs.resolve_callee(&other),
        CalleeResolution::Ambiguous(_)
    ));

    // Inside a lambda in `getFile` the caller's container runs through it.
    let lambda = java_query("<anon#3>", "LogResource::getFile", Some("logServer"));
    assert!(lambda.binds_to_caller(&k_self, false, [&k_self, &k_impl]));
    // A bare call and a `this.` call are the caller's own: recursion stays.
    let own = java_query("getFile", "LogResource", Some("this"));
    assert_eq!(
        gs.resolve_callee(&own),
        CalleeResolution::Resolved(k_self.clone())
    );
    assert!(!java_query("getFile", "LogResource", None).binds_to_caller(&k_self, false, [&k_self]));

    // Without a declared receiver class nothing proves the receiver is
    // another object (it may be another `LogResource`), and a receiver
    // declared as the caller's own class is recursion on another instance:
    // both keep the leaf binding.
    let undeclared = CalleeQuery {
        receiver_class: None,
        ..other
    };
    assert!(!undeclared.binds_to_caller(&k_self, false, [&k_self, &k_impl]));
    let same_class = CalleeQuery {
        receiver_class: Some("LogResource"),
        ..other
    };
    assert!(!same_class.binds_to_caller(&k_self, false, [&k_self, &k_impl]));
    let mut only_self = GlobalSummaries::new();
    let (_, s_self) = method_summary("src/LogResource.java", "LogResource", "getFile", 2, 0);
    only_self.insert(k_self.clone(), s_self);
    assert_eq!(
        only_self.resolve_callee(&undeclared),
        CalleeResolution::Resolved(k_self.clone())
    );
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn overload_on_another_receiver_is_not_the_caller() {
    // `static run(String c) { return INSTANCE.run(c, 30); }` next to the
    // instance overload `run(String, int)`: the container defines two `run`,
    // so the name does not identify the caller and the overload resolves.
    let mut gs = GlobalSummaries::new();
    let (k_one, s_one) = method_summary("src/CommandRunner.java", "CommandRunner", "run", 1, 0);
    let (k_two, s_two) = method_summary("src/CommandRunner.java", "CommandRunner", "run", 2, 0x08);
    gs.insert(k_one.clone(), s_one);
    gs.insert(k_two.clone(), s_two);
    let q = CalleeQuery {
        name: "run",
        caller_lang: Lang::Java,
        caller_namespace: "src/CommandRunner.java",
        caller_container: Some("CommandRunner"),
        receiver_type: None,
        namespace_qualifier: None,
        receiver_var: Some("INSTANCE"),
        arity: Some(2),
        caller_name: Some("run"),
        receiver_class: Some("CommandRunner"),
    };
    assert!(!q.binds_to_caller(&k_two, false, [&k_one, &k_two]));
    assert_eq!(gs.resolve_callee(&q), CalleeResolution::Resolved(k_two));
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn declared_type_dispatches_along_project_hierarchy_edges() {
    let q = java_query("download", "LogResource", Some("logServer"));
    let mut gs = GlobalSummaries::new();
    // LogServer <- AbstractFileLogServer <- LocalFileLogServer, plus a nested
    // `NullLogServerFactory::NullLogServer implements LogServer`.
    let (k_abs, mut s_abs) = method_summary(
        "src/AbstractFileLogServer.java",
        "AbstractFileLogServer",
        "getFile",
        2,
        0x08,
    );
    s_abs.hierarchy_edges = vec![("AbstractFileLogServer".into(), "LogServer".into())];
    let (k_local, mut s_local) = method_summary(
        "src/LocalFileLogServer.java",
        "LocalFileLogServer",
        "getFile",
        2,
        0x08,
    );
    s_local.hierarchy_edges = vec![("LocalFileLogServer".into(), "AbstractFileLogServer".into())];
    let (k_null, mut s_null) = method_summary(
        "src/NullLogServerFactory.java",
        "NullLogServerFactory::NullLogServer",
        "getFile",
        2,
        0,
    );
    s_null.hierarchy_edges = vec![("NullLogServer".into(), "LogServer".into())];
    // A project subclass of a JDK collection and an unrelated class.
    let (k_map, mut s_map) = method_summary("src/HeaderMap.java", "HeaderMap", "getFile", 2, 0);
    s_map.hierarchy_edges = vec![("HeaderMap".into(), "LinkedHashMap".into())];
    let (k_plain, s_plain) = method_summary("src/Plain.java", "Plain", "getFile", 2, 0);
    gs.insert(k_abs.clone(), s_abs);
    gs.insert(k_local.clone(), s_local);
    gs.insert(k_null.clone(), s_null);
    gs.insert(k_map, s_map);
    gs.insert(k_plain, s_plain);
    gs.install_hierarchy();

    // Name lookup alone is ambiguous.
    assert!(matches!(
        gs.resolve_callee(&q),
        CalleeResolution::Ambiguous(_)
    ));
    let mut got = gs.resolve_declared_dispatch(&q, "LogServer");
    got.sort_by(|a, b| a.container.cmp(&b.container));
    assert_eq!(got, vec![k_abs, k_local.clone(), k_null]);
    assert_eq!(
        gs.resolve_declared_dispatch(&q, "LocalFileLogServer"),
        vec![k_local]
    );
    // A library type reaches a project class only through a direct edge:
    // `Map` is not `LinkedHashMap`, and a name is never matched by shape.
    assert!(gs.resolve_declared_dispatch(&q, "Map").is_empty());
    assert!(gs.resolve_declared_dispatch(&q, "BlobStore").is_empty());

    // An implementation in a test source is not a target of production
    // code, but stays one for a caller in another test.
    let (k_test, mut s_test) = method_summary(
        "src/test/java/FakeLogServerTest.java",
        "FakeLogServerTest::FakeLogServer",
        "getFile",
        2,
        0x08,
    );
    s_test.hierarchy_edges = vec![("FakeLogServer".into(), "LogServer".into())];
    gs.insert(k_test.clone(), s_test);
    gs.install_hierarchy();
    assert!(
        !gs.resolve_declared_dispatch(&q, "LogServer")
            .contains(&k_test)
    );
    let from_test = CalleeQuery {
        caller_namespace: "src/test/java/LogResourceTest.java",
        ..q
    };
    assert!(
        gs.resolve_declared_dispatch(&from_test, "LogServer")
            .contains(&k_test)
    );

    // Dispatch is gated: a call that does not collide with its caller is
    // left to name lookup ...
    assert!(gs.dispatch_targets(&q, false, "LogServer").is_empty());
    // ... while `logServer.getFile` inside `LogResource.getFile` dispatches.
    let (k_self, s_self) = method_summary("src/LogResource.java", "LogResource", "getFile", 2, 0);
    gs.insert(k_self, s_self);
    gs.install_hierarchy();
    let delegate = java_query("getFile", "LogResource", Some("logServer"));
    assert_eq!(gs.dispatch_targets(&delegate, false, "LogServer").len(), 3);
    // A call on the caller's own instance dispatches only when the caller's
    // class and its supertypes define no body for the method.
    let own = java_query("getFile", "AbstractFileLogServer", None);
    assert!(
        gs.dispatch_targets(&own, true, "AbstractFileLogServer")
            .is_empty()
    );
    assert!(
        gs.dispatch_targets(&own, true, "LocalFileLogServer")
            .is_empty()
    );
    assert_eq!(gs.dispatch_targets(&own, true, "LogServer").len(), 3);
}
