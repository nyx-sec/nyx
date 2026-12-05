//! Prepared callee bodies, function identity, and typed receivers.

use super::*;

#[cfg(not(feature = "dynamic"))]
#[test]
fn deferred_capture_uses_only_proven_unique_lowering_origins() {
    use super::UnindexedCalleeBody;
    for shape in ["unique", "duplicate", "unkeyed"] {
        let mut file =
            parse_rust(b"fn one(x: u32) -> u32 { x + 1 } fn two(x: u32) -> u32 { x + 2 }");
        match shape {
            "duplicate" => file.bodies[2].meta.func_key = file.bodies[1].meta.func_key.clone(),
            "unkeyed" => file.bodies[2].meta.func_key = None,
            _ => {}
        }
        let (_, bodies) = super::lower_all_functions_from_bodies(
            &file,
            Lang::Rust,
            "normalized.rs",
            &file.summaries,
            None,
            None,
            None,
            None,
        );
        let expected = super::build_eligible_bodies(&file, bodies.clone());
        let actual = super::unindexed_pass1_bodies(&file, bodies);
        assert!(!expected.is_empty());
        assert_eq!(actual.len(), expected.len());
        for ((expected_key, expected), (key, body)) in expected.into_iter().zip(actual) {
            assert_eq!(key, expected_key);
            assert_eq!(
                matches!(&body, UnindexedCalleeBody::FromLiveGraph(_)),
                shape == "unique"
            );
            let mut gs = crate::summary::GlobalSummaries::default();
            gs.insert_unindexed_body(key.clone(), body);
            let actual = gs.get_body(&key).unwrap();
            assert_eq!(
                rmp_serde::to_vec_named(actual).unwrap(),
                rmp_serde::to_vec_named(&expected).unwrap()
            );
            let graph = actual.body_graph.as_ref().unwrap();
            let original = expected.body_graph.as_ref().unwrap();
            assert!(graph.node_weights().eq(original.node_weights()));
            assert!(graph.edge_weights().eq(original.edge_weights()));
        }
    }
}

#[cfg(not(feature = "dynamic"))]
#[test]
fn deferred_capture_rejects_every_invalid_ssa_graph_reference() {
    use crate::ssa::ir::{BlockId, Terminator};
    use petgraph::graph::NodeIndex;
    let file = parse_rust(b"fn one(x: u32) -> u32 { x + 1 }");
    let (_, original) = super::lower_all_functions_from_bodies(
        &file,
        Lang::Rust,
        "test.rs",
        &file.summaries,
        None,
        None,
        None,
        None,
    );
    assert_eq!(original.len(), 1);
    for site in ["phi", "instruction", "terminator"] {
        let mut bodies = original.clone();
        let body = bodies.values_mut().next().unwrap();
        let invalid = NodeIndex::new(body.body_graph.as_ref().unwrap().node_count());
        let block = body
            .ssa
            .blocks
            .iter_mut()
            .find(|b| !b.body.is_empty())
            .unwrap();
        match site {
            "phi" => {
                let mut phi = block.body[0].clone();
                phi.cfg_node = invalid;
                block.phis.push(phi);
            }
            "instruction" => block.body[0].cfg_node = invalid,
            _ => {
                block.terminator = Terminator::Branch {
                    cond: invalid,
                    true_blk: BlockId(0),
                    false_blk: BlockId(0),
                    condition: None,
                }
            }
        }
        assert!(super::build_eligible_bodies(&file, bodies.clone()).is_empty());
        assert!(super::unindexed_pass1_bodies(&file, bodies).is_empty());
    }
}

/// Regression guard for the FuncKey-based re-keying of local SSA summaries
/// and cached callee bodies.
///
/// Two class methods share the leaf name `process` in the same file.  If the
/// summary map were keyed by bare name (or raw file-path namespace), the
/// second lowering would overwrite the first, both methods would end up
/// pointing at whichever summary was extracted last.
///
/// With canonical `FuncKey` identity (`container` discriminates them) both
/// methods must appear as distinct entries with matching containers.
#[test]
fn same_name_methods_distinct_func_keys() {
    let src = br#"
class Sanitizer {
    process(x) {
        return escape(x);
    }
}

class Worker {
    process(x) {
        eval(x);
    }
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);

    let (summaries, bodies) = super::extract_ssa_artifacts_from_file_cfg(
        &file_cfg,
        Lang::JavaScript,
        "test.js",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );

    // Collect containers of every key named "process".
    let mut containers: Vec<String> = summaries
        .keys()
        .filter(|k| k.name == "process")
        .map(|k| k.container.clone())
        .collect();
    containers.sort();

    assert_eq!(
        containers,
        vec!["Sanitizer".to_string(), "Worker".to_string()],
        "FuncKey-based keying must produce one `process` summary per container; \
         got {containers:?} from {:?}",
        summaries.keys().collect::<Vec<_>>(),
    );

    // Same invariant on the cached-bodies map, inline analysis depends on
    // being able to fetch the correct body by full FuncKey.
    let mut body_containers: Vec<String> = bodies
        .iter()
        .filter(|(k, _)| k.name == "process")
        .map(|(k, _)| k.container.clone())
        .collect();
    body_containers.sort();
    assert_eq!(
        body_containers,
        vec!["Sanitizer".to_string(), "Worker".to_string()],
        "callee-body cache must keep both same-name methods distinct; got {body_containers:?}",
    );

    // Cross-map agreement: every summary key must also be a body key.
    // (Pass 2 looks up bodies and summaries with the same key.)
    for key in summaries.keys() {
        assert!(
            bodies.iter().any(|(bk, _)| bk == key),
            "summary key {key:?} missing from callee-body map"
        );
    }
}

/// Same-name *free function* overloads (not methods): two `helper` functions
/// with identical names and arities at the same scope collide on
/// `(name, arity)` but are disambiguated by `FuncKey.disambig` (body start
/// byte).  Regression guard that neither overwrites the other in the SSA
/// summary / callee-body maps.
#[test]
fn same_name_same_arity_functions_distinct_func_keys() {
    // Two top-level `helper(x)` declarations in one file.  JS allows the
    // later one to shadow the first at runtime, but our static summary
    // extraction must retain *both* so cross-file callers of either body
    // span still find their intended definition.
    let src = br#"
function helper(x) {
    return escape(x);
}

function helper(x) {
    eval(x);
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_lang(src, "javascript", lang);

    let (summaries, bodies) = super::extract_ssa_artifacts_from_file_cfg(
        &file_cfg,
        Lang::JavaScript,
        "test.js",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );

    let helper_keys: Vec<_> = summaries.keys().filter(|k| k.name == "helper").collect();
    assert_eq!(
        helper_keys.len(),
        2,
        "two same-name same-arity definitions must produce two distinct summary entries; \
         got {} keys: {:?}",
        helper_keys.len(),
        helper_keys,
    );

    // Disambiguator must actually differ (body start bytes).
    let disambigs: std::collections::HashSet<_> = helper_keys.iter().map(|k| k.disambig).collect();
    assert_eq!(
        disambigs.len(),
        2,
        "FuncKey.disambig should differ for colliding same-name same-arity defs",
    );

    // And the body cache agrees.
    let body_count = bodies.iter().filter(|(k, _)| k.name == "helper").count();
    assert_eq!(body_count, 2, "callee-body cache must also keep both defs");
}

//  Typed call-graph devirtualisation (typed_call_receivers)

/// when a method call's receiver was constructed from a known
/// constructor (`File::open` → `FileHandle`), the SSA-extraction
/// pipeline must record `(call_ordinal, "FileHandle")` on the
/// caller's [`crate::summary::ssa_summary::SsaFuncSummary::typed_call_receivers`]
/// so build_call_graph can devirtualise the cross-file edge.
///
/// Uses Java because `FileInputStream` / `FileOutputStream` are part
/// of the [`crate::ssa::type_facts::constructor_type`] table for Java
/// and yield [`crate::ssa::type_facts::TypeKind::FileHandle`] without
/// any framework annotation plumbing.
#[test]
fn typed_call_receivers_populated_for_constructor_typed_receiver() {
    let src = br#"
class Reader {
    void read() {
        FileInputStream f = new FileInputStream("/etc/passwd");
        f.close();
    }
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);

    let (summaries, _bodies) = super::extract_ssa_artifacts_from_file_cfg(
        &file_cfg,
        Lang::Java,
        "Reader.java",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );

    let read_sum = summaries
        .iter()
        .find(|(k, _)| k.name == "read")
        .map(|(_, s)| s)
        .expect("read() summary must be extracted");

    let containers: Vec<&str> = read_sum
        .typed_call_receivers
        .iter()
        .map(|(_, c)| c.as_str())
        .collect();
    assert!(
        containers.contains(&"FileHandle"),
        "FileInputStream-typed receiver must surface as `FileHandle` container; got {:?}",
        read_sum.typed_call_receivers,
    );
}

/// Negative control: free-function calls (no receiver) must
/// never appear in `typed_call_receivers`.  Even when the callee is a
/// known type-producing constructor, it sits in the body as a Call
/// with `receiver = None` and is not a candidate for devirtualisation.
#[test]
fn typed_call_receivers_skips_free_function_calls() {
    // `new FileInputStream(...)` is a constructor invocation with no
    // receiver, exactly the shape we want to ignore.
    let src = br#"
class Maker {
    void make() {
        new FileInputStream("/tmp/x");
    }
}
"#;
    let lang = tree_sitter::Language::from(tree_sitter_java::LANGUAGE);
    let file_cfg = parse_lang(src, "java", lang);

    let (summaries, _) = super::extract_ssa_artifacts_from_file_cfg(
        &file_cfg,
        Lang::Java,
        "Maker.java",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );

    // make() has zero parameters and no fresh-allocation return, so the
    // generic insertion gate skips it.  The phase-2 patch only force-
    // inserts when `typed_call_receivers` is non-empty, which it
    // isn't here, since `new FileInputStream(...)` is a free-function-
    // shaped constructor call (no SSA receiver).  So either the
    // summary is absent, or, if some other side effect inserted it ,
    // its `typed_call_receivers` is empty.  Both forms prove no
    // spurious typed entry was recorded.
    let typed = summaries
        .iter()
        .find(|(k, _)| k.name == "make")
        .map(|(_, s)| s.typed_call_receivers.clone())
        .unwrap_or_default();
    assert!(
        typed.is_empty(),
        "constructor-invocation Call has no receiver and must not surface a typed entry; \
         got {typed:?}",
    );
}

/// Negative regression for the array-method validator-callback gate:
/// the same shape WITHOUT the `filter(isSafe…)` step keeps the path
/// traversal flow alive end-to-end.  Pins the precision claim — the
/// strip is element-of-array-after-filter scoped, not a wholesale
/// kill on any `<arr>.filter` call regardless of callback identity.
#[test]
fn callee_body_carries_file_cross_package_imports() {
    // Phase 09: every `CalleeSsaBody` produced from a file's lowering
    // pipeline should carry the file-level cross-package import map
    // so the inline-analysis frame can resolve the callee's local
    // names against the callee's own package boundary (step 0.7
    // inside an inlined frame).
    let src = b"export function passthrough(s) { return s; }\n";
    let lang = tree_sitter::Language::from(tree_sitter_javascript::LANGUAGE);
    let mut file_cfg = parse_lang(src, "javascript", lang);

    // Inject a synthetic resolved import binding the way the Phase 04
    // resolver would for `import { helper } from "@scope/util/helper";`.
    file_cfg
        .resolved_imports
        .push(crate::resolve::ImportBinding {
            local_name: "helper".to_string(),
            source_module: "@scope/util/helper".to_string(),
            resolved_file: Some(std::path::PathBuf::from("/scope/util/src/helper.ts")),
            exported_name: Some("helper".to_string()),
        });

    let (_summaries, bodies) = super::extract_ssa_artifacts_from_file_cfg(
        &file_cfg,
        Lang::JavaScript,
        "test.js",
        &file_cfg.summaries,
        None,
        None,
        None,
        None,
    );

    assert!(
        !bodies.is_empty(),
        "expected at least one eligible body for `passthrough`",
    );
    for (_key, body) in &bodies {
        assert!(
            !body.cross_package_imports.is_empty(),
            "every body in a file with resolved imports should carry the file's cross-package import map; got an empty map",
        );
        assert!(
            body.cross_package_imports.contains_key("helper"),
            "expected the synthetic `helper` binding to surface in the body's cross-package import map",
        );
    }
}

// ── Phase 09 cross-package namespace migration ─────────────────────────────

/// `build_cross_package_func_keys` produces a package-prefixed
/// [`FuncKey::namespace`] for files inside a discovered monorepo
/// package and a plain namespace otherwise.
///
/// Locks in the migration done as part of the deferred Phase 09 audit:
/// SSA summary keys produced by
/// [`crate::taint::lower_all_functions_from_bodies`] use
/// `namespace_with_package` for their namespace, so the cross-package
/// import map's `FuncKey::namespace` must agree for step 0.7 of
/// `resolve_callee_full` to land hits in
/// [`crate::summary::GlobalSummaries::ssa_by_key`].
#[test]
fn cross_package_func_keys_namespace_uses_resolver_when_available() {
    use crate::resolve::{ImportBinding, build_module_graph};
    use std::path::PathBuf;

    let mut fixture_root = PathBuf::from(env!("NYX_TEST_DATA_ROOT"));
    fixture_root.push("tests/fixtures/resolver");
    let root = fixture_root
        .canonicalize()
        .unwrap_or_else(|_| fixture_root.clone());
    let graph = build_module_graph(std::slice::from_ref(&root));

    let resolved_file = root.join("packages/util/src/index.ts");
    let binding = ImportBinding {
        local_name: "doStuff".to_string(),
        source_module: "@scope/util".to_string(),
        resolved_file: Some(resolved_file.clone()),
        exported_name: Some("doStuff".to_string()),
    };
    let scan_root = root.to_string_lossy().to_string();

    let with_resolver = crate::taint::build_cross_package_func_keys(
        std::slice::from_ref(&binding),
        Some(&scan_root),
        Some(&graph),
        Lang::TypeScript,
    );
    let key = with_resolver
        .get("doStuff")
        .expect("resolved binding maps to a FuncKey");
    assert!(
        key.namespace.starts_with("@scope/util::"),
        "expected package-prefixed namespace, got {ns}",
        ns = key.namespace,
    );
    assert!(
        key.namespace.ends_with("packages/util/src/index.ts"),
        "expected the suffix to remain the scan-root-relative path, got {ns}",
        ns = key.namespace,
    );

    let without_resolver = crate::taint::build_cross_package_func_keys(
        std::slice::from_ref(&binding),
        Some(&scan_root),
        None,
        Lang::TypeScript,
    );
    let plain = without_resolver
        .get("doStuff")
        .expect("plain binding maps to a FuncKey");
    assert!(
        !plain.namespace.contains("::"),
        "without a resolver the namespace must stay plain, got {ns}",
        ns = plain.namespace,
    );
    assert_eq!(plain.namespace, "packages/util/src/index.ts");
}
