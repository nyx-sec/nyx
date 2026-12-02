//! Block-level SSA taint worklist — the sole taint engine for all 10 languages.
//!
//! Drives a forward dataflow fixpoint over [`crate::ssa::SsaBody`] blocks
//! (`run_ssa_taint` / `run_ssa_taint_full`), propagating `SsaTaintState` through
//! `transfer_inst` with branch-aware narrowing, k=1 context-sensitive inlining
//! (`inline`), gated-sink detection (`events`), and interprocedural summary
//! extraction (`summary_extract`). Submodules: `events`, `inline`, `state`,
//! `summary_extract`.

#![allow(
    clippy::if_same_then_else,
    clippy::manual_flatten,
    clippy::needless_range_loop,
    clippy::only_used_in_recursion,
    clippy::single_match,
    clippy::too_many_arguments,
    clippy::unnecessary_map_or
)]
mod call_text;
mod events;
#[cfg(not(feature = "dynamic"))]
mod field_flow;
mod inline;
mod object_root;
mod operands;
#[cfg(not(feature = "dynamic"))]
mod public_address;
mod python_config;
mod state;
mod summary_extract;
#[cfg(test)]
mod tests;
use crate::abstract_interp::AbstractState;
use crate::callgraph::{callee_container_hint, callee_leaf_name};
use crate::cfg::{BodyId, CalleeNesting, Cfg, FuncSummaries, NodeInfo};
use crate::constraint;
use crate::interop::InteropEdge;
use crate::labels::{Cap, DataLabel, RuntimeLabelRule, SourceKind};
use crate::ssa::heap::{HeapObjectId, HeapSlot, PointsToResult, PointsToSet};
use crate::ssa::ir::*;
use crate::ssa::type_facts::InputValidatorPolarity;
use crate::state::lattice::Lattice;
use crate::state::symbol::SymbolInterner;
use crate::summary::{CallReceiver, CalleeQuery, GlobalSummaries, SinkSite};
use crate::symbol::{FuncKey, Lang};
use crate::taint::domain::{PredicateSummary, TaintOrigin, VarTaint, predicate_kind_bit};
use crate::taint::path_state::{PredicateKind, classify_condition_with_target};
use call_text::{CallTextFacts, call_text_facts};
pub use events::{SsaTaintEvent, ssa_events_to_findings};
pub(crate) use inline::{ArgTaintSig, InlineCache};
use inline::{CachedInlineShape, InlineResult, MAX_INLINE_BLOCKS, ReturnShape};
pub use inline::{CalleeSsaBody, CrossFileNodeMeta, populate_node_meta, rebuild_body_graph};
#[allow(unused_imports)] // retained for future shared-cache refactor / tests
pub(crate) use inline::{inline_cache_clear_epoch, inline_cache_fingerprint};
use petgraph::graph::NodeIndex;
use smallvec::SmallVec;
#[cfg(not(feature = "dynamic"))]
pub use state::{
    BindingKey, OperatorSinkFact, SsaTaintState, max_worklist_iterations, operator_sink_facts,
    origins_truncation_count, reset_all_validated_spans, reset_origins_observability,
    reset_path_safe_suppressed_spans, reset_worklist_observability, seed_lookup,
    set_max_origins_override, set_worklist_cap_override, take_all_validated_spans,
    take_path_safe_suppressed_spans, worklist_cap_hit_count,
};
#[cfg(feature = "dynamic")]
pub use state::{
    BindingKey, SsaTaintState, max_worklist_iterations, origins_truncation_count,
    reset_all_validated_spans, reset_origins_observability, reset_path_safe_suppressed_spans,
    reset_worklist_observability, seed_lookup, set_max_origins_override, set_worklist_cap_override,
    take_all_validated_spans, take_path_safe_suppressed_spans, worklist_cap_hit_count,
};
use state::{
    MAX_WORKLIST_ITERATIONS, ORIGINS_TRUNCATION_COUNT, WORKLIST_CAP_HITS, effective_max_origins,
    effective_worklist_cap,
};
pub(crate) use state::{
    push_origin_bounded, record_engine_note, reset_body_engine_notes, take_body_engine_notes,
};
use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet, VecDeque};
use std::rc::Rc;
use std::sync::Arc;
pub(crate) use summary_extract::{MAX_PROBE_PARAMS, detect_path_confined_return};
pub use summary_extract::{extract_ssa_func_summary, extract_ssa_func_summary_full};

mod branch;
mod calls;
mod flow;
mod sinks;
mod worklist;
use branch::classification::{
    PathBranchClass, classify_branch_cond_cached, root_checked_path_class,
};
#[cfg(test)]
use branch::classification::{classify_branch_cond, classify_path_branch};
#[cfg(test)]
use branch::path_safety::apply_path_fact_branch_narrowing;
use branch::path_safety::apply_path_fact_branch_narrowing_with_aliases;
#[cfg(test)]
use branch::successors::apply_branch_predicates;
use branch::successors::compute_succ_states;
#[cfg(test)]
use branch::validation::null_check_true_branch_is_success;
use branch::validation::reaching_def_at_block_end;
pub(crate) use calls::confinement::ConfinementGatesScope;
pub(super) use calls::confinement::{ConfinementGates, compute_confinement_gates};
use calls::inline_analysis::apply_field_points_to_writes;
pub(super) use calls::inline_analysis::detect_variant_inner_fact;
#[cfg(test)]
use calls::inline_analysis::{apply_cached_shape, is_non_data_return};
pub(crate) use calls::local_names::{
    FuncNameIndex, LocalNameIndexGuard, resolve_local_func_key, resolve_local_func_key_query,
    split_qualifier,
};
pub(super) use calls::resolve::ResolveMemoScope;
use calls::resolve::resolve_callee_hinted;
use calls::resolve::resolve_callee_typed;
#[cfg(not(feature = "dynamic"))]
use calls::resolve::{ReceiverDecl, resolve_callee_full};
use calls::resolved_summary::{
    ResolvedSummary, effective_param_sanitizer, merge_resolved_summaries_fanout,
};
use flow::abstract_values::{bare_name_arg, node_describes_call};
use flow::aliases::find_inst_for_value;
pub(super) use flow::containers::op_for_value;
use flow::containers::{java_literal_slot, ssa_value_validated_bits};
use flow::instruction::inst_use_values;
pub(super) use flow::instruction::{transfer_block, transfer_inst};
#[cfg(test)]
use sinks::emission::distinct_summary_sink_caps;
#[cfg(any(test, not(feature = "dynamic")))]
use sinks::emission::{emit_ssa_taint_events, pick_primary_sink_sites};
use sinks::labels::receiver_candidates_for_type_lookup;
pub(crate) use sinks::labels::receiver_incompatible_sink_caps;
use sinks::operands::is_noreturn_call;
use sinks::safety::is_string_safe_for_ssrf;
pub(crate) use sinks::safety::{
    node_is_hardcoded_network_fetch_source, url_sink_origin_locked_by_facts,
};
pub use worklist::{
    extract_ssa_exit_state, filter_seed_to_toplevel, join_seed_maps, run_ssa_taint,
    run_ssa_taint_full, run_ssa_taint_full_with_exits,
};

// ── SSA Taint Transfer ──────────────────────────────────────────────────

/// Configuration for SSA taint analysis.
pub struct SsaTaintTransfer<'a> {
    pub lang: Lang,
    pub namespace: &'a str,
    pub interner: &'a SymbolInterner,
    pub local_summaries: &'a FuncSummaries,
    pub global_summaries: Option<&'a GlobalSummaries>,
    pub interop_edges: &'a [InteropEdge],
    /// The [`BodyId`] of the body currently being analysed.  Used as the
    /// owning scope when writing seed entries that leave this body
    /// (e.g. [`extract_ssa_exit_state`]) and as the identity recorded on
    /// engine notes.  Defaults to `BodyId(0)` (top-level) for inline
    /// probes and unit tests that analyse a single synthetic body.
    pub owner_body_id: BodyId,
    /// The [`BodyId`] of this body's lexical parent, if any.  Drives the
    /// `Param`-op reader's lookup into [`Self::global_seed`]: we read
    /// from the parent's scope first (the seed entries produced by
    /// [`extract_ssa_exit_state`] on the parent body), then fall back to
    /// `BodyId(0)` to pick up JS/TS two-level re-keyed entries (see
    /// [`filter_seed_to_toplevel`]).  `None` for the top-level body and
    /// for probes with no surrounding scope.
    pub parent_body_id: Option<BodyId>,
    /// Taint from enclosing/parent body scope, keyed by [`BindingKey`].
    /// Read-only fallback for `Param` ops representing captured or
    /// module-scope variables.  Used in multi-body analysis for lexical
    /// containment propagation (top-level → function → closure).
    pub global_seed: Option<&'a HashMap<BindingKey, VarTaint>>,
    /// Per-call-site parameter seed for context-sensitive inline
    /// analysis.  Indexed by callee's formal [`SsaOp::Param`] index: a
    /// `Some(taint)` at index `i` seeds the callee's formal param `i`
    /// with the caller's argument taint.  Out-of-range indices (e.g.
    /// synthetic capture params emitted by scoped lowering) fall back
    /// to [`Self::global_seed`].
    pub param_seed: Option<&'a [Option<VarTaint>]>,
    /// Per-call-site receiver seed for context-sensitive inline
    /// analysis.  Mirrors [`Self::param_seed`] for [`SsaOp::SelfParam`]
    /// reads, seeds the callee's implicit `this` / `self` slot with
    /// the caller's method-receiver taint.
    pub receiver_seed: Option<&'a VarTaint>,
    /// Per-SSA-value constant lattice from constant propagation.
    /// Used for SSA-level literal suppression at sinks.
    pub const_values: Option<&'a crate::ssa::const_prop::ConstValues>,
    /// Type facts from type analysis.
    /// Used for type-aware sink filtering (e.g., suppress SQL injection for int-typed values).
    pub type_facts: Option<&'a crate::ssa::type_facts::TypeFactResult>,
    /// XML-parser config facts. Used to suppress XXE bits at parse-class
    /// sinks whose receiver was provably hardened
    /// (`setFeature(FEATURE_SECURE_PROCESSING, true)`, etc.).  Strictly
    /// additive: `None` falls back to the existing flat / gated XXE
    /// classification.
    pub xml_parser_config: Option<&'a crate::ssa::xml_config::XmlParserConfigResult>,
    /// XPath-receiver config facts.  Used to suppress XPATH_INJECTION at
    /// `evaluate` / `compile` sinks whose receiver was provably bound to
    /// an `XPathVariableResolver` (parameterised-XPath shape).  Strictly
    /// additive: `None` falls back to the existing flat / gated XPATH
    /// classification.
    pub xpath_config: Option<&'a crate::ssa::xpath_config::XPathConfigResult>,
    /// Precise per-function SSA summaries for intra-file callee resolution.
    /// Checked before legacy FuncSummary resolution.
    ///
    /// Keyed by canonical [`FuncKey`], never bare function name, so
    /// same-name functions in the same file cannot silently overwrite one
    /// another.
    pub ssa_summaries: Option<&'a HashMap<FuncKey, crate::summary::ssa_summary::SsaFuncSummary>>,
    /// Extra label rules from user config (custom sources/sanitizers/sinks).
    /// Used as fallback when `resolve_callee` finds no summary for an inner
    /// arg callee, so label-only sanitizers still reduce sink caps.
    pub extra_labels: Option<&'a [RuntimeLabelRule]>,
    /// Pre-lowered + optimized SSA bodies for intra-file functions.
    /// When present, enables context-sensitive inline analysis at call sites.
    ///
    /// Keyed by canonical [`FuncKey`] (same identity model as `ssa_summaries`).
    pub callee_bodies: Option<&'a HashMap<FuncKey, CalleeSsaBody>>,
    /// Cache for context-sensitive inline results. Uses `RefCell` for interior
    /// mutability (safe: k=1 depth limit prevents re-entrancy during borrow).
    pub(crate) inline_cache: Option<&'a RefCell<InlineCache>>,
    /// Base-variable alias groups for alias-aware sanitization propagation.
    /// When present, sanitization of `alias.field` also sanitizes `base.field`
    /// for all must-aliased base names.
    pub base_aliases: Option<&'a crate::ssa::alias::BaseAliasResult>,
    /// Current inline analysis depth (0 = top-level caller). When >= 1,
    /// inline analysis falls back to summary resolution (k=1 bound).
    pub context_depth: u8,
    /// Callback bindings: maps callee parameter name → resolved callee
    /// [`FuncKey`].
    ///
    /// Populated during inline analysis when the caller passes a function
    /// reference as an argument.  The value is a full `FuncKey` so that when
    /// the callee invokes the parameter the call resolves back to the exact
    /// same definition without re-entering bare-name lookup.
    pub callback_bindings: Option<&'a HashMap<String, FuncKey>>,
    /// Points-to analysis result: per-SSA-value abstract heap object sets.
    /// When present, container taint flows through heap objects instead of
    /// being merged directly into SSA values.
    pub points_to: Option<&'a PointsToResult>,
    /// Dynamic points-to set: populated at call sites by inter-procedural
    /// container identity propagation from `param_container_to_return` summaries.
    /// Uses `RefCell` for interior mutability (same pattern as `inline_cache`).
    pub dynamic_pts: Option<&'a RefCell<HashMap<SsaValue, PointsToSet>>>,
    /// Import alias bindings: local alias → (original name, module path).
    /// Used in `resolve_callee` to map aliased import names back to their
    /// original exported symbol before summary lookup.
    pub import_bindings: Option<&'a crate::cfg::ImportBindings>,
    /// Promisify alias bindings: `const alias = util.promisify(wrapped)` for
    /// JS/TS.  Used in `resolve_callee` so summary lookup for `alias(...)` falls
    /// back to `wrapped`'s summary.  Label-based sink/source detection is
    /// handled by a CFG post-pass that unions the wrapped callee's labels into
    /// every matching call-site's `info.taint.labels`.
    pub promisify_aliases: Option<&'a crate::cfg::PromisifyAliases>,
    /// Module aliases from `require()` calls: SSA value → possible module names.
    /// Used to resolve dynamic dispatch (e.g., `lib.request()` where
    /// `lib = require("http")`) for sink label matching.
    pub module_aliases: Option<&'a HashMap<SsaValue, smallvec::SmallVec<[String; 2]>>>,
    /// Static-map analysis result: SSA values whose concrete string value is
    /// provably bounded to a finite set of literals (e.g. the result of
    /// `map.get(x).unwrap_or("fallback")` over an all-literal-insert map).
    /// When present, seeded into [`AbstractState`] at entry so downstream sink
    /// suppression can clear command-injection findings whose payload is
    /// provably metacharacter-free.
    pub static_map: Option<&'a crate::ssa::static_map::StaticMapResult>,
    /// When `true`, JS/TS formal parameters whose names strongly imply user
    /// input (see [`crate::labels::is_js_ts_handler_param_name`]) are
    /// auto-seeded with a `UserInput` source on entry.  Defaults to `false`
    /// so summary probes and non-JS/TS pipelines keep their existing
    /// baseline-subtraction semantics; the findings pipeline flips this on
    /// to detect handler-style flows that have no registered caller, and
    /// leaves it off for bodies with a known caller, whose inbound taint
    /// arrives through summaries and inlining instead.
    pub auto_seed_handler_params: bool,
    /// Cross-file callee bodies sourced from
    /// [`GlobalSummaries`].  Populated in pass 2 to enable
    /// context-sensitive inline re-analysis across file boundaries the
    /// same way `callee_bodies` enables it intra-file.  `None` preserves
    /// non-cross-file behaviour for unit tests and non-cross-file
    /// construction sites.
    pub cross_file_bodies: Option<&'a crate::summary::GlobalSummaries>,
    /// per-body field-sensitive points-to facts.
    /// Populated only when [`crate::pointer::is_enabled()`].  When
    /// present, [`SsaOp::FieldProj`] reads consult
    /// [`SsaTaintState::field_taint`] for each `loc ∈ pt(receiver)`,
    /// unioning the field-cell taint into the projected value.  Field
    /// writes (synthetic base-update [`SsaOp::Assign`] instructions
    /// emitted by SSA lowering) likewise record argument taint into
    /// the matching cells.  Strict-additive: `None` reproduces today's
    /// pointer-unaware behaviour.
    pub pointer_facts: Option<&'a crate::pointer::PointsToFacts>,
    /// Phase-09 cross-package import lookup: maps the caller-file's local
    /// binding name (e.g. `escapeHtml`) to the canonical [`FuncKey`] of
    /// the imported function in its own package's namespace.
    ///
    /// Populated by [`crate::taint::build_cross_package_func_keys`] from
    /// each file's [`crate::cfg::FileCfg::resolved_imports`] before pass-2
    /// taint analysis. Consumed by `resolve_callee_full` at step 0.7 to
    /// look up the cross-package callee's SSA summary directly via
    /// [`crate::summary::GlobalSummaries::get_ssa`].
    ///
    /// `None` (or empty map) when the file has no resolver-resolved
    /// imports (non-JS/TS, no `ModuleGraph`, no resolved package boundary).
    /// In that case step 0.7 is a no-op and resolution falls through to
    /// the existing flat-name paths.
    pub cross_package_imports: Option<&'a HashMap<String, FuncKey>>,
    /// Phase-10 Next.js entry-point classification for the body
    /// currently under analysis.  When `Some(_)`, every formal
    /// [`SsaOp::Param`] in the entry block is seeded with
    /// `Cap::all()` taint and a `TaintOrigin` whose
    /// [`SourceKind`] is derived from the entry kind, mirroring an
    /// HTTP request handler's adversary-controlled inputs.  `None`
    /// preserves today's per-callsite seeding (`global_seed`,
    /// `param_seed`, `auto_seed_handler_params`).
    pub entry_kind: Option<crate::entry_points::EntryKind>,
    /// Per-formal "bound from the request" flag, indexed by
    /// `SsaOp::Param.index` (see `BodyMeta::param_route_capture`).
    /// Used by the entry-kind seeding pass for Flask, Sinatra, FastAPI,
    /// Spring and JAX-RS to restrict `Source(UserInput)` painting to
    /// formals that are path captures (Python, Ruby) or request-bound
    /// (Java).  `None` preserves the "seed every Param" behaviour for entry
    /// kinds without per-formal gating (Express, Gin, AppRoute, ...).
    pub param_route_capture: Option<&'a [bool]>,
    /// True when the transfer is driving a per-parameter probe inside
    /// [`crate::taint::ssa_transfer::summary_extract::extract_ssa_func_summary`]
    /// rather than the pass-2 emission path.  The probes record chain-hop
    /// sites onto the function's [`crate::summary::ssa_summary::SsaFuncSummary`];
    /// pass-2 emission gates the same sites against the
    /// `from_chain || file_rel != caller_namespace` predicate so single-hop
    /// intra-file helpers keep call-site emission.  Probes set this flag
    /// so `pick_primary_sink_sites` always promotes a deeper-callee site
    /// into `event.primary_sink_site`, regardless of file boundary, so
    /// `crate::taint::ssa_transfer::summary_extract` can flip
    /// `from_chain=true` and persist the chain hop.  Default: false.
    pub recording_summary: bool,
    #[cfg(not(feature = "dynamic"))]
    /// Summary probes only: seed the accessor field cell of formal
    /// `.0` for field `.1` with probe taint, so the probe sees where a
    /// getter read of that field on the parameter object flows.  See
    /// [`crate::summary::field_flow`].
    pub field_seed: Option<(usize, &'a str)>,
}

#[cfg(test)]
mod engine_audit_fixes_tests {
    use super::*;

    // Finding #9: `!== null` must NOT be read as an equality null-check.
    #[test]
    fn null_check_strict_inequality_is_not_success_branch() {
        // Equality forms: null/none/no-error outcome is the TRUE branch.
        assert!(null_check_true_branch_is_success("err == null"));
        assert!(null_check_true_branch_is_success("err === null"));
        assert!(null_check_true_branch_is_success("err == nil"));
        assert!(null_check_true_branch_is_success("err == none"));
        assert!(null_check_true_branch_is_success("err is none"));
        assert!(null_check_true_branch_is_success("is_ok(err)"));

        // Inequality forms: null outcome is the FALSE branch.  The strict
        // `!==` form previously matched `== null` as a substring.
        assert!(!null_check_true_branch_is_success("err !== null"));
        assert!(!null_check_true_branch_is_success("err != null"));
        assert!(!null_check_true_branch_is_success("err != nil"));
        assert!(!null_check_true_branch_is_success("err != none"));
        assert!(!null_check_true_branch_is_success("is_err(err)"));
    }

    // Finding #6: only free-function exit/abort wipes taint state; a
    // receiver-qualified method with the same trailing segment must not.
    #[test]
    fn noreturn_only_matches_free_functions() {
        // Free functions in C/C++ terminate the process.
        assert!(is_noreturn_call(Lang::C, "exit"));
        assert!(is_noreturn_call(Lang::Cpp, "abort"));
        assert!(is_noreturn_call(Lang::C, "_Exit"));
        assert!(is_noreturn_call(Lang::Cpp, "quick_exit"));

        // Method calls (dot or arrow receiver) are ordinary calls.
        assert!(!is_noreturn_call(Lang::Cpp, "transaction.abort"));
        assert!(!is_noreturn_call(Lang::Cpp, "app.exit"));
        assert!(!is_noreturn_call(Lang::C, "handlers->abort"));
        assert!(!is_noreturn_call(Lang::Cpp, "state_machine.abort"));

        // Other languages never treat these as noreturn.
        assert!(!is_noreturn_call(Lang::JavaScript, "exit"));
    }

    // Finding #7: protocol-relative `//host` bypass of the leading-slash
    // SSRF origin lock.
    #[test]
    fn ssrf_safe_rejects_protocol_relative_prefix() {
        use crate::abstract_interp::StringFact;

        // A real same-origin path lock is safe.
        assert!(is_string_safe_for_ssrf(
            &StringFact::from_prefix("/api/"),
            None
        ));
        assert!(is_string_safe_for_ssrf(
            &StringFact::from_prefix("/projects"),
            None
        ));

        // A bare "/" lock is NOT safe: a tainted "/evil.com" suffix yields
        // a protocol-relative "//evil.com" URL.
        assert!(!is_string_safe_for_ssrf(
            &StringFact::from_prefix("/"),
            None
        ));

        // An already protocol-relative prefix is not safe either.
        assert!(!is_string_safe_for_ssrf(
            &StringFact::from_prefix("//"),
            None
        ));
        assert!(!is_string_safe_for_ssrf(
            &StringFact::from_prefix("//evil.com"),
            None
        ));

        // Scheme-locked absolute URL with a path separator stays safe.
        assert!(is_string_safe_for_ssrf(
            &StringFact::from_prefix("https://api.internal/"),
            None
        ));
    }
}

#[cfg(test)]
mod namespace_qualifier_authority_tests {
    //! Regression pins for the `::`-qualified callee authority rule in
    //! [`resolve_local_func_key_query`].  Distilled from meilisearch
    //! `crates/dump/src/reader/v5/mod.rs`, where the stdlib `File::open`
    //! (leaf `open`) and `BufReader::new` (leaf `new`) share their leaf
    //! names with the user methods `Reader::open` / `IndexReader::new`.  A
    //! qualified callee whose qualifier matches no local container must not
    //! bind a same-leaf method from an unrelated container.
    use super::*;
    use crate::cfg::{FuncSummaries, LocalFuncSummary};
    use crate::summary::CalleeQuery;
    use crate::symbol::{FuncKey, FuncKind};
    use petgraph::graph::NodeIndex;

    fn method_key(container: &str, name: &str, arity: usize) -> FuncKey {
        FuncKey::from_parts(
            Lang::Rust,
            "mod.rs",
            container,
            name,
            Some(arity),
            None,
            FuncKind::Method,
        )
    }

    fn stub_summary(arity: usize) -> LocalFuncSummary {
        // The query only reads `local_summaries` keys; the value is inert.
        LocalFuncSummary {
            entry: NodeIndex::new(0),
            source_caps: Cap::empty(),
            sanitizer_caps: Cap::empty(),
            sink_caps: Cap::empty(),
            param_count: arity,
            param_names: Vec::new(),
            propagating_params: Vec::new(),
            tainted_sink_params: Vec::new(),
            callees: Vec::new(),
            container: String::new(),
            disambig: None,
            kind: FuncKind::Method,
        }
    }

    fn summaries() -> FuncSummaries {
        // `Reader::open(dump)` and `IndexReader::new(path)` — both non-empty
        // containers, both arity 1, plus a free `sanitize(s)` helper.
        let mut m = FuncSummaries::default();
        m.insert(method_key("Reader", "open", 1), stub_summary(1));
        m.insert(method_key("IndexReader", "new", 1), stub_summary(1));
        m.insert(
            FuncKey::new_function(Lang::Rust, "mod.rs", "sanitize", Some(1)),
            stub_summary(1),
        );
        m
    }

    fn q<'a>(
        name: &'a str,
        qualifier: Option<&'a str>,
        caller_container: Option<&'a str>,
    ) -> CalleeQuery<'a> {
        #[cfg(feature = "dynamic")]
        {
            CalleeQuery {
                name,
                caller_lang: Lang::Rust,
                caller_namespace: "mod.rs",
                caller_container,
                receiver_type: None,
                namespace_qualifier: qualifier,
                receiver_var: None,
                arity: Some(1),
            }
        }

        #[cfg(not(feature = "dynamic"))]
        {
            CalleeQuery {
                name,
                caller_lang: Lang::Rust,
                caller_namespace: "mod.rs",
                caller_container,
                receiver_type: None,
                namespace_qualifier: qualifier,
                receiver_var: None,
                arity: Some(1),
                caller_name: None,
                receiver_class: None,
            }
        }
    }

    #[test]
    fn file_open_does_not_bind_caller_container_open_method() {
        // `File::open(...)` inside `impl Reader { fn open }`: qualifier
        // `File` has no local container, and the caller-container fallback
        // must NOT bind the enclosing `Reader::open`.
        let s = summaries();
        let r = resolve_local_func_key_query(&s, &q("open", Some("File"), Some("Reader")));
        assert!(
            r.is_none(),
            "File::open must not resolve to caller-container Reader::open, got {r:?}"
        );
    }

    #[test]
    fn bufreader_new_does_not_bind_unique_arity_new_method() {
        // `BufReader::new(x)` with a unique arity-1 `IndexReader::new`: the
        // arity-only leaf fallback must not bind it.
        let s = summaries();
        let r = resolve_local_func_key_query(&s, &q("new", Some("BufReader"), Some("Reader")));
        assert!(
            r.is_none(),
            "BufReader::new must not resolve to IndexReader::new, got {r:?}"
        );
    }

    #[test]
    fn qualifier_matching_container_still_resolves() {
        // A genuine `Reader::open(...)` (qualifier == container) resolves.
        let s = summaries();
        let r = resolve_local_func_key_query(&s, &q("open", Some("Reader"), None));
        assert_eq!(r, Some(method_key("Reader", "open", 1)));
    }

    #[test]
    fn self_qualifier_defers_to_caller_container() {
        // `Self::open(...)` inside `impl Reader` is a real self-call and must
        // still resolve to `Reader::open`.
        let s = summaries();
        let r = resolve_local_func_key_query(&s, &q("open", Some("Self"), Some("Reader")));
        assert_eq!(r, Some(method_key("Reader", "open", 1)));
    }

    #[test]
    fn module_path_free_function_still_resolves() {
        // `crate::util::sanitize(x)` (qualifier `util`) must still bind the
        // unique same-leaf FREE function.
        let s = summaries();
        let r = resolve_local_func_key_query(&s, &q("sanitize", Some("util"), Some("Reader")));
        assert_eq!(
            r,
            Some(FuncKey::new_function(
                Lang::Rust,
                "mod.rs",
                "sanitize",
                Some(1)
            ))
        );
    }
}
