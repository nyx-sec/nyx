mod assignments;
mod call_labels;
mod call_sites;
mod conditions;
#[cfg(not(feature = "dynamic"))]
mod environment;
mod exceptions;
mod functions;
mod go_decode;
mod go_mongo;
mod imports;
mod java;
mod loops_and_switches;
mod node_metadata;
mod pointers;
mod strings;
mod value_refinement;

use super::*;

use petgraph::visit::EdgeRef;

use tree_sitter::Language;

fn parse_and_build(src: &[u8], lang_str: &str, ts_lang: Language) -> (Cfg, NodeIndex) {
    let file_cfg = parse_to_file_cfg(src, lang_str, ts_lang);
    // If there's a function body, return it (most tests wrap code in a function).
    // Otherwise return the top-level body.
    let body = if file_cfg.bodies.len() > 1 {
        &file_cfg.bodies[1]
    } else {
        &file_cfg.bodies[0]
    };
    (body.graph.clone(), body.entry)
}

fn parse_to_file_cfg(src: &[u8], lang_str: &str, ts_lang: Language) -> FileCfg {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    let tree = parser.parse(src, None).unwrap();
    build_cfg(&tree, src, lang_str, "test.js", None)
}

//  Short-circuit evaluation tests

/// Helper: collect all If nodes from the CFG.
fn if_nodes(cfg: &Cfg) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::If)
        .collect()
}

/// Helper: check if an edge of the given kind exists from `src` to `dst`.
fn has_edge(cfg: &Cfg, src: NodeIndex, dst: NodeIndex, kind_match: fn(&EdgeKind) -> bool) -> bool {
    cfg.edges(src)
        .any(|e| e.target() == dst && kind_match(e.weight()))
}

// ── first_call_ident tests ──────────────────────────────────────────

/// Helper: parse source with a given language, return the root tree-sitter node.
fn parse_tree(src: &[u8], ts_lang: Language) -> tree_sitter::Tree {
    let mut parser = tree_sitter::Parser::new();
    parser.set_language(&ts_lang).unwrap();
    parser.parse(src, None).unwrap()
}

/// Every call node in `file_cfg` whose callee text is `callee`.
fn js_call_nodes<'a>(file_cfg: &'a FileCfg, callee: &str) -> Vec<&'a NodeInfo> {
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| n.call.callee.as_deref() == Some(callee))
        .collect()
}

fn has_sink(n: &NodeInfo, cap: Cap) -> bool {
    n.taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(cap)))
}

/// The first node whose callee ends with `suffix`, across all bodies.
fn node_with_callee_suffix(file_cfg: &FileCfg, suffix: &str) -> NodeInfo {
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .find(|n| {
            n.call
                .callee
                .as_deref()
                .is_some_and(|c| c.ends_with(suffix))
        })
        .unwrap_or_else(|| panic!("no call ending with {suffix}"))
        .clone()
}

/// Every Sanitizer cap set that landed on a node of a Go snippet.
fn go_body_sanitizer_caps(src: &[u8]) -> Vec<Cap> {
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "go", ts_lang);
    cfg.node_indices()
        .flat_map(|i| cfg[i].taint.labels.clone())
        .filter_map(|l| match l {
            DataLabel::Sanitizer(c) => Some(c),
            _ => None,
        })
        .collect()
}

//  Anonymous function body naming via syntactic context
//  (derive_anon_fn_name_from_context coverage)

fn js_body_names(src: &[u8]) -> Vec<String> {
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    file_cfg
        .bodies
        .iter()
        .filter_map(|b| b.meta.func_key.as_ref().map(|k| k.name.clone()))
        .collect()
}

fn js_body_kinds(src: &[u8]) -> Vec<BodyKind> {
    let ts_lang = Language::from(tree_sitter_javascript::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "javascript", ts_lang);
    file_cfg.bodies.iter().map(|b| b.meta.kind).collect()
}

/// Helper: collect every Sanitizer cap set that landed on any CFG node in
/// the function body for a Rust snippet.  Used by the replace-chain
/// detector tests.
fn rust_body_sanitizer_caps(src: &[u8]) -> Vec<Cap> {
    let ts_lang = Language::from(tree_sitter_rust::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "rust", ts_lang);
    cfg.node_indices()
        .flat_map(|i| cfg[i].taint.labels.clone())
        .filter_map(|l| match l {
            DataLabel::Sanitizer(c) => Some(c),
            _ => None,
        })
        .collect()
}

// ── is_numeric_length_access detector ─────────────────────────────────

fn find_node_defining<'a>(cfg: &'a Cfg, var: &str) -> Option<&'a NodeInfo> {
    cfg.node_indices()
        .map(|i| &cfg[i])
        .find(|n| n.taint.defines.as_deref() == Some(var))
}

//── subscript lowering tests ────────────────────────

/// Scope for tests that flip `NYX_POINTER_ANALYSIS=1` so the CFG-side
/// subscript synthesis activates.  The env-var is restored afterwards
/// so the rest of the test suite stays bit-identical to the unset
/// state.  Mirrors the env-var serialisation pattern used elsewhere in
/// the test suite (see `tests/pointer_disabled_bit_identity.rs`).
use std::sync::Mutex;

static POINTER_ENV_GUARD: Mutex<()> = Mutex::new(());

fn with_pointer_env<R>(value: Option<&str>, f: impl FnOnce() -> R) -> R {
    let _lock = POINTER_ENV_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let prev = std::env::var("NYX_POINTER_ANALYSIS").ok();
    unsafe {
        match value {
            Some(v) => std::env::set_var("NYX_POINTER_ANALYSIS", v),
            None => std::env::remove_var("NYX_POINTER_ANALYSIS"),
        }
    }
    let r = f();
    unsafe {
        match prev {
            Some(v) => std::env::set_var("NYX_POINTER_ANALYSIS", v),
            None => std::env::remove_var("NYX_POINTER_ANALYSIS"),
        }
    }
    r
}

fn with_pointer_on<R>(f: impl FnOnce() -> R) -> R {
    with_pointer_env(Some("1"), f)
}

fn count_nodes_with_callee(cfg: &Cfg, callee: &str) -> usize {
    cfg.node_indices()
        .filter(|i| cfg[*i].call.callee.as_deref() == Some(callee))
        .count()
}

fn find_node_with_callee<'a>(cfg: &'a Cfg, callee: &str) -> Option<&'a NodeInfo> {
    cfg.node_indices()
        .map(|i| &cfg[i])
        .find(|n| n.call.callee.as_deref() == Some(callee))
}

//  Loop CFG structure: every loop variant must produce a Loop header
//  with at least one Back edge that targets that header. Without these
//  invariants the SSA loop-induction-variable phi placement is wrong
//  and the abstract-interp widening points are missed.

fn loop_headers(cfg: &Cfg) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Loop)
        .collect()
}

fn back_edges(cfg: &Cfg) -> Vec<(NodeIndex, NodeIndex)> {
    cfg.edge_references()
        .filter(|e| matches!(e.weight(), EdgeKind::Back))
        .map(|e| (e.source(), e.target()))
        .collect()
}

fn assert_loop_with_back_edge(cfg: &Cfg, label: &str) {
    let headers = loop_headers(cfg);
    assert!(
        !headers.is_empty(),
        "{label}: expected at least one Loop header, found none"
    );
    let backs = back_edges(cfg);
    assert!(
        !backs.is_empty(),
        "{label}: expected at least one Back edge"
    );
    for (_, dst) in &backs {
        assert!(
            headers.contains(dst),
            "{label}: Back edge target {:?} is not a Loop header (headers={:?})",
            dst,
            headers
        );
    }
}

// ── rhs_object_literal (JS/TS object-literal property shape) ──────────────

fn object_literal_of<'a>(cfg: &'a Cfg, name: &str) -> Option<&'a crate::cfg::RhsObjectLiteral> {
    cfg.node_indices()
        .map(|i| &cfg[i])
        .find(|n| n.taint.defines.as_deref() == Some(name))
        .and_then(|n| n.taint.rhs_object_literal.as_deref())
}

// ── numeric_confined_uses (inline numeric-chain confinement) ──────────────

/// Find the sink node carrying a non-empty `numeric_confined_uses`, plus the
/// node whose callee contains `needle` (the collapsed sink chain text).
fn confined_uses_of<'a>(cfg: &'a Cfg, needle: &str) -> Option<&'a Vec<String>> {
    cfg.node_indices()
        .map(|i| &cfg[i])
        .find(|n| n.call.callee.as_deref().is_some_and(|c| c.contains(needle)))
        .map(|n| &n.numeric_confined_uses)
}

// ── Java borrowed-vs-owned JDBC connection classification ───────────────
// Pins `NodeInfo.borrowed_resource`, set at CFG build by receiver-type
// discrimination (`java_getconnection_receiver_is_borrowed`).  A connection
// borrowed from a managed session / DB abstraction (Liquibase `Database`,
// Hibernate `Session`, MyBatis `SqlSession`, JPA `EntityManager`) is closed
// by its owner, so leak-at-exit on the borrower is a false positive; an
// OWNED `DataSource` / static `DriverManager` connection stays a real leak.

fn java_any_borrowed_resource(src: &[u8]) -> bool {
    let ts_lang = Language::from(tree_sitter_java::LANGUAGE);
    let (cfg, _entry) = parse_and_build(src, "java", ts_lang);
    cfg.node_weights().any(|n| n.borrowed_resource)
}

fn file_cfg_nodes(file_cfg: &FileCfg) -> Vec<&NodeInfo> {
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .collect()
}

// ── Read-modify-write assignments (`x += y`, `x ||= y`) ─────────────────

fn rmw_all_nodes(src: &[u8], lang_str: &str, ts_lang: Language) -> Vec<NodeInfo> {
    let fc = parse_to_file_cfg(src, lang_str, ts_lang);
    fc.bodies
        .iter()
        .flat_map(|b| b.graph.node_weights().cloned().collect::<Vec<_>>())
        .collect()
}

/// The single node that defines `var` from a read-modify-write.
fn rmw_def_node(nodes: &[NodeInfo], var: &str) -> NodeInfo {
    let defs: Vec<&NodeInfo> = nodes
        .iter()
        .filter(|n| n.rmw_assign && n.taint.defines.as_deref() == Some(var))
        .collect();
    assert_eq!(
        defs.len(),
        1,
        "expected one read-modify-write def of `{var}`, got {defs:#?}"
    );
    defs[0].clone()
}

fn assert_compound_reads_target(src: &[u8], lang_str: &str, ts_lang: Language) {
    let nodes = rmw_all_nodes(src, lang_str, ts_lang);
    let n = rmw_def_node(&nodes, "x");
    assert_eq!(
        n.taint.uses.first().map(String::as_str),
        Some("x"),
        "{lang_str}: the target must be the first use: {:?}",
        n.taint.uses
    );
    assert!(
        n.taint.uses.iter().any(|u| u == "y"),
        "{lang_str}: the right-hand side must stay a use: {:?}",
        n.taint.uses
    );
    assert!(
        n.taint.const_text.is_none(),
        "{lang_str}: a compound assignment is not a literal def"
    );
}

/// `i++` / `--i` define their operand from its old value plus one, so SSA
/// lowering builds `i' = i + 1` instead of leaving `i` unchanged.
fn assert_update_defines_operand(
    src: &[u8],
    lang_str: &str,
    ts_lang: Language,
    var: &str,
    op: BinOp,
) {
    let nodes = rmw_all_nodes(src, lang_str, ts_lang);
    let n = rmw_def_node(&nodes, var);
    assert_eq!(n.taint.uses, vec![var.to_string()], "{lang_str}");
    assert_eq!(n.bin_op, Some(op), "{lang_str}");
    assert_eq!(n.bin_op_const, Some(1), "{lang_str}");
    assert!(n.taint.const_text.is_none(), "{lang_str}");
}

//   Multi-way branches: match / select / case / arrow switch

/// The Call node whose callee is exactly `callee`.
fn call_named(cfg: &Cfg, callee: &str) -> NodeIndex {
    cfg.node_indices()
        .find(|&n| cfg[n].call.callee.as_deref() == Some(callee))
        .unwrap_or_else(|| panic!("expected a Call node for `{callee}`"))
}

/// Nodes reachable from `from` over forward (Seq/True/False) edges,
/// skipping `blocked` nodes.
fn forward_reach(
    cfg: &Cfg,
    from: NodeIndex,
    blocked: &[NodeIndex],
) -> std::collections::HashSet<NodeIndex> {
    let mut seen = std::collections::HashSet::new();
    let mut stack = vec![from];
    while let Some(n) = stack.pop() {
        if blocked.contains(&n) || !seen.insert(n) {
            continue;
        }
        for e in cfg.edges(n) {
            if matches!(e.weight(), EdgeKind::Seq | EdgeKind::True | EdgeKind::False) {
                stack.push(e.target());
            }
        }
    }
    seen
}

fn rust_cfg(src: &[u8]) -> (Cfg, NodeIndex) {
    parse_and_build(src, "rust", Language::from(tree_sitter_rust::LANGUAGE))
}

fn go_cfg(src: &[u8]) -> (Cfg, NodeIndex) {
    parse_and_build(src, "go", Language::from(tree_sitter_go::LANGUAGE))
}

fn java_cfg(src: &[u8]) -> (Cfg, NodeIndex) {
    parse_and_build(src, "java", Language::from(tree_sitter_java::LANGUAGE))
}

//   Branch and loop headers: classified from the condition only

fn lang_cfg(lang: &str, src: &[u8]) -> (Cfg, NodeIndex) {
    let ts_lang = match lang {
        "javascript" => Language::from(tree_sitter_javascript::LANGUAGE),
        "python" => Language::from(tree_sitter_python::LANGUAGE),
        "ruby" => Language::from(tree_sitter_ruby::LANGUAGE),
        "rust" => Language::from(tree_sitter_rust::LANGUAGE),
        "go" => Language::from(tree_sitter_go::LANGUAGE),
        "java" => Language::from(tree_sitter_java::LANGUAGE),
        "c" => Language::from(tree_sitter_c::LANGUAGE),
        "php" => Language::from(tree_sitter_php::LANGUAGE_PHP),
        other => panic!("unsupported test language {other}"),
    };
    parse_and_build(src, lang, ts_lang)
}

fn header_nodes(cfg: &Cfg) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&n| matches!(cfg[n].kind, StmtKind::If | StmtKind::Loop))
        .collect()
}

fn has_any_sink(info: &NodeInfo) -> bool {
    info.taint
        .labels
        .iter()
        .any(|l| matches!(l, DataLabel::Sink(_)))
}

//   try / finally and begin / ensure on early exits

fn exit_node(cfg: &Cfg) -> NodeIndex {
    cfg.node_indices()
        .find(|&n| cfg[n].kind == StmtKind::Exit)
        .expect("function body has an Exit node")
}

fn return_nodes(cfg: &Cfg) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&n| cfg[n].kind == StmtKind::Return)
        .collect()
}

fn calls_named(cfg: &Cfg, callee: &str) -> Vec<NodeIndex> {
    cfg.node_indices()
        .filter(|&n| cfg[n].call.callee.as_deref() == Some(callee))
        .collect()
}

fn reachable_from_entry(cfg: &Cfg, entry: NodeIndex) -> usize {
    let mut bfs = petgraph::visit::Bfs::new(cfg, entry);
    let mut n = 0;
    while bfs.next(cfg).is_some() {
        n += 1;
    }
    n
}

// ── nested_calls (per-operand call nesting) ──────────────────────────────

/// The nested-call record of the first node whose callee is `callee`.
fn nested_calls_of<'a>(cfg: &'a Cfg, callee: &str) -> Option<&'a NestedCallTree> {
    cfg.node_indices()
        .map(|i| &cfg[i])
        .find(|n| n.call.callee.as_deref() == Some(callee))
        .and_then(|n| n.call.nested_calls.as_deref())
}

fn occ<'a>(tree: &'a NestedCallTree, text: &'a str) -> Vec<&'a NestedUse> {
    tree.uses_of(text).collect()
}

/// Outgoing non-exception edge count of the first Call node whose callee is
/// `callee`, across every body of `src`.
fn call_fallthrough_count(src: &[u8], lang: &str, ts_lang: Language, callee: &str) -> usize {
    let fc = parse_to_file_cfg(src, lang, ts_lang);
    for body in &fc.bodies {
        let g = &body.graph;
        if let Some(n) = g
            .node_indices()
            .find(|&i| g[i].kind == StmtKind::Call && g[i].call.callee.as_deref() == Some(callee))
        {
            return g
                .edges(n)
                .filter(|e| !matches!(e.weight(), EdgeKind::Exception))
                .count();
        }
    }
    panic!("no call to {callee}");
}

/// Condition texts of every `If` node in `src`, across all bodies.
fn if_condition_texts(src: &[u8], lang: &str, ts_lang: Language) -> Vec<String> {
    let fc = parse_to_file_cfg(src, lang, ts_lang);
    fc.bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .filter(|n| n.kind == StmtKind::If)
        .filter_map(|n| n.condition_text.clone())
        .collect()
}

/// Callee text and `all_args_literal` of every call node with a callee in a
/// Java snippet's method body.
fn java_call_literal_flags(src: &[u8]) -> Vec<(String, bool)> {
    let (cfg, _) = parse_and_build(src, "java", Language::from(tree_sitter_java::LANGUAGE));
    cfg.node_indices()
        .filter_map(|n| {
            let callee = cfg[n].call.callee.clone()?;
            Some((callee, cfg[n].all_args_literal))
        })
        .collect()
}

/// Declared receiver type recorded on the Java call nodes of a snippet,
/// keyed by callee text.
fn java_receiver_decl_types(src: &[u8]) -> Vec<(String, Option<crate::ssa::type_facts::TypeKind>)> {
    let file_cfg = parse_to_file_cfg(src, "java", Language::from(tree_sitter_java::LANGUAGE));
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| {
            b.graph
                .node_indices()
                .filter_map(|n| {
                    let callee = b.graph[n].call.callee.clone()?;
                    Some((callee, b.graph[n].call.receiver_decl_type.clone()))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Callee text of every Java call node that carries a `Source` label.
fn java_source_callees(src: &[u8]) -> Vec<String> {
    let file_cfg = parse_to_file_cfg(src, "java", Language::from(tree_sitter_java::LANGUAGE));
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| {
            b.graph
                .node_indices()
                .filter(|&n| {
                    b.graph[n]
                        .taint
                        .labels
                        .iter()
                        .any(|l| matches!(l, crate::labels::DataLabel::Source(_)))
                })
                .filter_map(|n| b.graph[n].call.callee.clone())
                .collect::<Vec<_>>()
        })
        .collect()
}

// ── NullCheck extraction (resource null / failure guards) ───────────────

/// `(var, null_on_true)` of the single null-check `If` node built from
/// `src`, or `None` when no `If` node carries one.
fn null_checks(src: &[u8], lang: &str, ts_lang: Language) -> Vec<(String, bool)> {
    let fc = parse_to_file_cfg(src, lang, ts_lang);
    fc.bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .filter(|n| n.kind == StmtKind::If)
        .filter_map(|n| n.null_check.as_ref())
        .map(|nc| (nc.var.clone(), nc.null_on_true))
        .collect()
}

fn one_null_check(src: &[u8], lang: &str, ts_lang: Language) -> Option<(String, bool)> {
    let all = null_checks(src, lang, ts_lang);
    assert!(
        all.len() <= 1,
        "expected at most one null check, got {all:?}"
    );
    all.into_iter().next()
}

#[cfg(not(feature = "dynamic"))]
/// `(left, right, equal_on_true)` of every `If` node built from `src` that
/// compares two plain names.
fn ptr_equalities(src: &[u8], lang: &str, ts_lang: Language) -> Vec<(String, String, bool)> {
    let fc = parse_to_file_cfg(src, lang, ts_lang);
    fc.bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .filter(|n| n.kind == StmtKind::If)
        .filter_map(|n| n.ptr_equality.as_deref())
        .map(|eq| (eq.left.clone(), eq.right.clone(), eq.equal_on_true))
        .collect()
}

// ── Return escapes (ownership handed to the caller) ─────────────────────

fn return_escapes(src: &[u8], lang: &str, ts_lang: Language) -> Vec<(Vec<String>, Vec<String>)> {
    let fc = parse_to_file_cfg(src, lang, ts_lang);
    fc.bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| &b.graph[i]))
        .filter(|n| n.kind == StmtKind::Return)
        .map(|n| (n.returned_idents.clone(), n.returned_call_callees.clone()))
        .collect()
}

// ── Stores that leave the body, constructor ownership ───────────────────

fn all_nodes(src: &[u8], lang: &str, ts_lang: Language) -> Vec<NodeInfo> {
    let fc = parse_to_file_cfg(src, lang, ts_lang);
    fc.bodies
        .iter()
        .flat_map(|b| b.graph.node_indices().map(move |i| b.graph[i].clone()))
        .collect()
}

fn escaping_defines(src: &[u8], lang: &str, ts_lang: Language) -> Vec<String> {
    let mut out: Vec<String> = all_nodes(src, lang, ts_lang)
        .into_iter()
        .filter(|n| n.escaping_store)
        .filter_map(|n| n.taint.defines.clone())
        .collect();
    out.sort();
    out.dedup();
    out
}

// ── Assignment targets for Java / PHP member LHS ────────────────────────

fn defines_of(src: &[u8], lang: &str, ts_lang: Language) -> Vec<(Option<String>, Vec<String>)> {
    all_nodes(src, lang, ts_lang)
        .into_iter()
        .filter(|n| n.taint.defines.is_some())
        .map(|n| (n.taint.defines.clone(), n.taint.extra_defines.clone()))
        .collect()
}

// ── URL string prefixes ─────────────────────────────────────────────────────

/// `string_prefix` of the first node (any body) whose callee ends with
/// `callee_suffix`, or of the node that defines `defines`.
fn url_prefix_of(
    src: &str,
    lang_str: &str,
    ts_lang: Language,
    callee_suffix: Option<&str>,
    defines: Option<&str>,
) -> Option<String> {
    let file_cfg = parse_to_file_cfg(src.as_bytes(), lang_str, ts_lang);
    for body in &file_cfg.bodies {
        for idx in body.graph.node_indices() {
            let info = &body.graph[idx];
            let by_callee = callee_suffix
                .is_some_and(|s| info.call.callee.as_deref().is_some_and(|c| c.ends_with(s)));
            let by_def = defines.is_some_and(|d| info.taint.defines.as_deref() == Some(d));
            if (by_callee || by_def) && info.string_prefix.is_some() {
                return info.string_prefix.clone();
            }
        }
    }
    None
}

/// Callee text and `all_args_literal` of every Rust call node.
fn rust_call_literal_flags(src: &[u8]) -> Vec<(String, bool)> {
    let (cfg, _) = rust_cfg(src);
    cfg.node_indices()
        .filter_map(|n| {
            let info = &cfg[n];
            Some((info.call.callee.clone()?, info.all_args_literal))
        })
        .collect()
}

/// Whether the first prefix-test condition in the file was flagged as having a
/// root that provably lacks a trailing separator.
fn first_prefix_test_root_unterminated(src: &[u8], lang: &str, ts_lang: Language) -> bool {
    let file_cfg = parse_to_file_cfg(src, lang, ts_lang);
    for body in &file_cfg.bodies {
        for n in body.graph.node_indices() {
            let info = &body.graph[n];
            if info.condition_text.as_deref().is_some_and(|t| {
                crate::abstract_interp::path_domain::starts_with_root_arg(t).is_some()
            }) {
                return info.root_unterminated;
            }
        }
    }
    panic!("no prefix-test condition in source");
}

/// Whether any node of the snippet carries a DESERIALIZE sink label.
fn rust_has_deserialize_sink(src: &[u8]) -> bool {
    let file_cfg = parse_to_file_cfg(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));
    file_cfg.bodies.iter().any(|b| {
        b.graph.node_indices().any(|n| {
            b.graph[n]
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(Cap::DESERIALIZE)))
        })
    })
}

/// Whether any node of the Ruby snippet carries a sink label with `cap`.
fn ruby_has_sink(src: &[u8], cap: Cap) -> bool {
    let file_cfg = parse_to_file_cfg(src, "ruby", Language::from(tree_sitter_ruby::LANGUAGE));
    file_cfg.bodies.iter().any(|b| {
        b.graph.node_indices().any(|n| {
            b.graph[n]
                .taint
                .labels
                .iter()
                .any(|l| matches!(l, DataLabel::Sink(c) if c.contains(cap)))
        })
    })
}

/// Declared receiver type recorded on the Rust call nodes of a snippet, keyed
/// by callee text.
fn rust_receiver_decl_types(src: &[u8]) -> Vec<(String, Option<crate::ssa::type_facts::TypeKind>)> {
    let file_cfg = parse_to_file_cfg(src, "rust", Language::from(tree_sitter_rust::LANGUAGE));
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| {
            b.graph
                .node_indices()
                .filter_map(|n| {
                    let callee = b.graph[n].call.callee.clone()?;
                    Some((callee, b.graph[n].call.receiver_decl_type.clone()))
                })
                .collect::<Vec<_>>()
        })
        .collect()
}

/// Callee texts of the nested-call tree of the Ruby call node `callee`.
fn ruby_nested_callees(src: &[u8], callee: &str) -> Option<Vec<String>> {
    let file_cfg = parse_to_file_cfg(src, "ruby", Language::from(tree_sitter_ruby::LANGUAGE));
    for b in &file_cfg.bodies {
        for n in b.graph.node_indices() {
            let info = &b.graph[n];
            if info.call.callee.as_deref() == Some(callee) {
                return Some(
                    info.call
                        .nested_calls
                        .as_deref()
                        .map(|t| t.calls.iter().map(|c| c.callee.clone()).collect())
                        .unwrap_or_default(),
                );
            }
        }
    }
    None
}

fn ruby_call_node(file_cfg: &FileCfg, body: usize, callee_suffix: &str) -> NodeInfo {
    file_cfg.bodies[body]
        .graph
        .node_weights()
        .find(|n| {
            n.kind == StmtKind::Call
                && n.call
                    .callee
                    .as_deref()
                    .is_some_and(|c| c.ends_with(callee_suffix))
        })
        .unwrap_or_else(|| panic!("call to {callee_suffix} should exist"))
        .clone()
}

fn go_elem_reads_of(src: &[u8]) -> Vec<Vec<String>> {
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src, "go", ts_lang);
    file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| !n.elem_reads.is_empty())
        // The synthetic element read of a call argument is not a statement.
        .filter(|n| n.call.callee.as_deref() != Some("__index_get__"))
        .map(|n| n.elem_reads.iter().map(|e| e.to_string()).collect())
        .collect()
}

/// Whether the node reading `parts[0]` in `src` is marked unstable.
fn go_elem_base_unstable_in(src: &str) -> bool {
    let ts_lang = Language::from(tree_sitter_go::LANGUAGE);
    let file_cfg = parse_to_file_cfg(src.as_bytes(), "go", ts_lang);
    let nodes: Vec<_> = file_cfg
        .bodies
        .iter()
        .flat_map(|b| b.graph.node_weights())
        .filter(|n| !n.elem_reads.is_empty())
        .collect();
    assert!(!nodes.is_empty(), "no element read in {src}");
    nodes.iter().any(|n| n.elem_base_unstable)
}

#[cfg(not(feature = "dynamic"))]
/// Source caps the CFG gives the statement whose text starts with `stmt`:
/// the node's own Source labels plus the Source caps of the calls in its
/// nested-call tree.
fn env_source_caps(fc: &FileCfg, src: &[u8], stmt: &str) -> crate::labels::Cap {
    let mut caps = crate::labels::Cap::empty();
    let mut found = false;
    for body in &fc.bodies {
        for info in body.graph.node_weights() {
            let (s, e) = info.ast.span;
            if !src[s..e].starts_with(stmt.as_bytes()) {
                continue;
            }
            found = true;
            for l in &info.taint.labels {
                if let DataLabel::Source(c) = l {
                    caps |= *c;
                }
            }
            for c in info.call.nested_calls.iter().flat_map(|t| t.calls.iter()) {
                caps |= c.label_source;
            }
        }
    }
    assert!(found, "no CFG node for `{stmt}`");
    caps
}

#[cfg(not(feature = "dynamic"))]
/// Exception targets of `n`.
fn exception_targets(cfg: &Cfg, n: NodeIndex) -> Vec<NodeIndex> {
    cfg.edges(n)
        .filter(|e| *e.weight() == EdgeKind::Exception)
        .map(|e| e.target())
        .collect()
}

#[cfg(not(feature = "dynamic"))]
/// Java source of `levels` tries nested in `finally` clauses, each with a
/// rethrowing handler, inside an outer catching try.
fn nested_rethrowing_finally(levels: usize) -> String {
    let mut body = String::from("x.close();");
    for i in 1..=levels {
        body = format!(
            "try {{ a{i}(); }} catch (Exception e{i}) {{ throw new RuntimeException(e{i}); }} finally {{ {body} }}"
        );
    }
    format!(
        "class N {{ void f(java.io.InputStream x) {{ try {{ {body} }} catch (Exception z) {{ log(z); }} }} }}"
    )
}

#[cfg(not(feature = "dynamic"))]
/// Whether the explicit throw whose source text starts with `prefix` has a
/// plain edge to the body's exit (it may leave the function).
fn throw_reaches_exit(cfg: &Cfg, src: &[u8], prefix: &str) -> bool {
    let throw = cfg
        .node_indices()
        .find(|&n| {
            let (s, e) = cfg[n].ast.span;
            cfg[n].kind == StmtKind::Throw
                && e > s
                && std::str::from_utf8(&src[s..e]).is_ok_and(|t| t.starts_with(prefix))
        })
        .expect("throw node");
    cfg.edges(throw)
        .any(|e| *e.weight() == EdgeKind::Seq && cfg[e.target()].kind == StmtKind::Exit)
}
