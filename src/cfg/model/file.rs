use crate::cfg::*;

/// Intra‑file function summary with graph‑local node indices.
///
/// Keeps all three cap dimensions independently so that a function that is
/// *both* a source and a sink (e.g. reads env then shells out) does not
/// lose information.
#[derive(Debug, Clone)]
pub struct LocalFuncSummary {
    pub entry: NodeIndex,
    pub source_caps: Cap,
    pub sanitizer_caps: Cap,
    pub sink_caps: Cap,
    pub param_count: usize,
    pub param_names: Vec<String>,
    #[cfg(not(feature = "dynamic"))]
    pub python_predicate_signature: Option<Box<crate::cfg::python_predicate::Signature>>,
    /// Which parameter indices (0‑based) flow through to the return value.
    pub propagating_params: Vec<usize>,
    /// Which parameter indices flow to internal sinks.
    pub tainted_sink_params: Vec<usize>,
    /// Per-call-site metadata for every call inside this function body.
    /// Each entry carries the callee's raw name plus arity, receiver,
    /// qualifier, and ordinal so callers can resolve overloads and
    /// method-call targets without re-parsing.
    pub callees: Vec<crate::summary::CalleeSite>,
    /// Identity discriminator: enclosing container path, `""` for free
    /// top-level functions.  Copied into `FuncSummary.container` at export.
    pub container: String,
    /// Identity discriminator: byte offset / occurrence index for disambiguating
    /// same-name siblings (closures, duplicate defs).
    pub disambig: Option<u32>,
    /// Structural role of this definition.
    pub kind: crate::symbol::FuncKind,
}

pub type Cfg = Graph<NodeInfo, EdgeKind>;

pub type FuncSummaries = HashMap<FuncKey, LocalFuncSummary>;

// Per-body CFG types

/// Opaque identifier for an executable body within a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BodyId(pub u32);

/// Identifies the kind of executable body.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyKind {
    TopLevel,
    NamedFunction,
    AnonymousFunction,
}

/// Metadata for a single executable body.
#[derive(Debug, Clone)]
pub struct BodyMeta {
    /// Direct request data interpolated into a returned template.
    pub returned_request_text: Option<Box<crate::cfg::rust_returned_text::ReturnedRequestText>>,
    pub id: BodyId,
    pub kind: BodyKind,
    pub name: Option<String>,
    pub params: Vec<String>,
    /// Per-parameter [`crate::ssa::type_facts::TypeKind`] inferred from
    /// decorators / annotations / static type text at CFG construction
    /// time.  Same length as `params`; positions with no recoverable
    /// type info are `None`.  Strictly additive, when every entry is
    /// `None`, downstream behaviour is identical to the type-unaware path.
    pub param_types: Vec<Option<crate::ssa::type_facts::TypeKind>>,
    /// Per-parameter destructured-binding sibling names.  Same length
    /// as `params`; entry `i` lists field names bound by the same
    /// argument slot as `params[i]`, excluding the primary name itself.
    /// Empty for non-destructured params.  Today populated only for
    /// JS/TS object-pattern formals (`({ a, b, c })` → params=["a"],
    /// destructured=[["b","c"]]).  Used by per-parameter taint-summary
    /// probing in `extract_ssa_func_summary` so destructured bindings
    /// inside the body share the slot's seeded caps and any of them
    /// being in `validated_must` at a return path counts as the slot
    /// being validated.  Closes the residual gap behind CVE-2026-25544.
    pub param_destructured_fields: Vec<Vec<String>>,
    pub param_count: usize,
    pub span: (usize, usize),
    pub parent_body_id: Option<BodyId>,
    /// Canonical identity for this body.
    ///
    /// `Some(..)` for named/anonymous function bodies, carrying the same
    /// `FuncKey` under which `FileCfg::summaries` stores its
    /// `LocalFuncSummary`.  `None` for the synthetic top-level body.
    ///
    /// All intra-file maps keyed on function identity (SSA summaries, callee
    /// bodies, inline cache, callback bindings) use this key, never the bare
    /// leaf `name`, which is collision-prone across (container, arity,
    /// disambig, kind).
    pub func_key: Option<FuncKey>,
    /// Normalized auth-decorator/annotation/attribute names attached to this
    /// function (Python `@login_required`, Java `@PreAuthorize`, Ruby class
    /// `before_action :authenticate_user!`, etc.). Lowercased, bare names
    /// without `@`, `#[..]`, `[[..]]` wrappers or argument tails. The state
    /// machine consumes this to seed the entry `AuthLevel` for privileged-sink
    /// checks. Empty for top-level and for functions without auth markers.
    pub auth_decorators: Vec<String>,
    /// Per-formal request-binding flag. Same length as `params`.
    /// For Python and Ruby, `true` at position `i` iff the formal name
    /// appears as a path capture in a framework routing decorator on this
    /// function (Flask `@app.route("/users/<name>")`, blueprint-prefixed
    /// `@bp.get("/u/<int:id>")`, FastAPI / Starlette verb decorators,
    /// Sinatra `:name` segments), or a Flask parser supplies that keyword
    /// from a request field in a static scan. For Java, `true` iff the formal carries a
    /// Spring / JAX-RS binding annotation or has a non-infrastructure type
    /// (see `params::java_formal_is_request_bound`). For TypeScript, `true`
    /// iff the formal carries a request-binding parameter decorator (NestJS
    /// `@Query('q') q`, `@Body() dto`). The entry-kind seeding pass consults
    /// this so only request-bound formals (not implicit globals, DI handles
    /// or injected response / session objects) are painted as adversary
    /// input, and the JS/TS handler-param auto-seed paints the decorated
    /// TypeScript formals. Empty for top-level bodies.
    pub param_route_capture: Vec<bool>,
    /// JS/TS only: names this body binds itself, namely its formals plus
    /// every `var` / `let` / `const` / destructured binding, function or
    /// class declaration, `catch` parameter and `for-in` / `for-of` loop
    /// variable in its own scope (nested functions excluded, their bindings
    /// belong to them).  The two-level JS/TS solve consults it to keep a
    /// body's locals out of the top-level seed: only writes to names the
    /// body does not bind (module-level or captured variables) leave the
    /// body.  Sorted and deduplicated; empty for other languages.
    pub declared_names: Vec<String>,
    #[cfg(not(feature = "dynamic"))]
    /// Accessor shape of a method (a setter storing parameters into receiver
    /// fields, a getter returning one).  PHP only; `None` elsewhere and for
    /// other bodies.  See `accessors::php_accessor`.
    pub field_accessor: Option<accessors::FieldAccessor>,
    #[cfg(not(feature = "dynamic"))]
    /// Declared class of each formal, PHP only (empty elsewhere).  See
    /// `accessors::php_param_classes`.
    pub param_classes: Vec<Option<String>>,
}

/// A single executable body's CFG plus metadata.
#[derive(Debug)]
#[cfg_attr(not(feature = "dynamic"), derive(Clone))]
pub struct BodyCfg {
    pub meta: BodyMeta,
    pub graph: Cfg,
    pub entry: NodeIndex,
}

/// A single import alias binding: local alias → original exported name + module.
#[derive(Debug, Clone)]
pub struct ImportBinding {
    /// The original exported symbol name (e.g. `getInput`).
    pub original: String,
    /// The module path (e.g. `./source`), if extractable.
    pub module_path: Option<String>,
}

/// Per-file map from locally-bound alias name to its import origin.
/// Populated during CFG construction for ES6 `import { A as B }` and
/// CommonJS `const { A: B } = require(...)` patterns.
pub type ImportBindings = HashMap<String, ImportBinding>;

/// A single promisify alias binding: local name bound to `util.promisify(X)`
/// carries the labels of its wrapped callee `X`.
#[derive(Debug, Clone)]
pub struct PromisifyAlias {
    /// The wrapped callee's canonical textual name (e.g. `child_process.exec`
    /// or `fs.readFile`).  Used directly for label classification so downstream
    /// sink / source detection treats the alias the same as the original.
    pub wrapped: String,
}

/// Per-file map from local binding name to its promisify wrap origin.
/// Populated for JS/TS files at CFG construction time for patterns like
/// `const alias = util.promisify(wrapped)` or `const alias = promisify(wrapped)`.
pub type PromisifyAliases = HashMap<String, PromisifyAlias>;

/// All CFGs for a file.
#[derive(Debug)]
#[cfg_attr(not(feature = "dynamic"), derive(Clone))]
pub struct FileCfg {
    #[cfg(not(feature = "dynamic"))]
    pub(crate) rust_credential_comparisons: Vec<crate::cfg::rust_credential::Comparison>,
    pub bodies: Vec<BodyCfg>,
    pub summaries: FuncSummaries,
    /// Import alias bindings: local alias → (original name, module path).
    pub import_bindings: ImportBindings,
    /// Promisify wrapper aliases: local name → wrapped callee name.
    /// Only populated for JS/TS files.
    pub promisify_aliases: PromisifyAliases,
    /// per-file class / trait / interface hierarchy edges.
    /// Each entry is `(sub_container, super_container)` after
    /// language-specific normalisation.  See
    /// `crate::cfg::hierarchy` for the per-language extraction
    /// rules and [`crate::callgraph::TypeHierarchyIndex`] for the
    /// downstream consumer.  Empty for languages without an
    /// extractor (Go, C) and for files with no inheritance / impl
    /// declarations.
    pub hierarchy_edges: Vec<(String, String)>,
    /// Phase-04 resolver output: per-file import bindings resolved
    /// against the project [`crate::resolve::ModuleGraph`]. Populated
    /// post-`build_cfg` by `crate::ast::ParsedFile::from_source` when
    /// a [`crate::resolve::ModuleGraph`] is available on the active
    /// `Config`. Empty for non-JS/TS files, scans without a configured
    /// resolver, and unit tests that build a CFG directly.
    pub resolved_imports: Vec<crate::resolve::ImportBinding>,
    /// Phase 10 — Next.js entry-point classification keyed by the
    /// function definition's tree-sitter byte span. Populated for
    /// JS/TS files, empty otherwise. The summary-extraction pipeline
    /// matches against [`BodyMeta::span`] to attach the
    /// [`crate::entry_points::EntryKind`] to the resulting summary.
    pub entry_kinds: std::collections::HashMap<(usize, usize), crate::entry_points::EntryKind>,
    /// Per-file local import view: local-name → source-module specifier.
    /// Built once during JS/TS CFG construction. For Python it maps a bound
    /// name to the dotted path it names instead (`from M import n as a`
    /// gives `a` → `M.n`), which label classification uses to also try the
    /// qualified callee. Empty for other langs.
    /// Consumed by gated label rules and by the ORM TypeKind import gate
    /// in `crate::ssa::type_facts::constructor_type` (via the
    /// `FILE_IMPORTS_TLS` thread-local set around per-body SSA passes).
    pub local_imports: HashMap<String, String>,
    /// JS/TS module-local object bindings with independently tracked own fields.
    pub(crate) isolated_module_record_fields: HashMap<String, Vec<String>>,
    /// Class fields whose `.get(...)` lookups are bounded to a finite
    /// set of literal string values.  Populated for Java
    /// `final ... = Map.of(literal, literal, ...)` declarations; empty
    /// for other languages and shapes.  Consumed by the SSA taint
    /// engine's container-Load fallback (via the
    /// `JAVA_SAFE_FIELDS_TLS` thread-local) so a tainted lookup key
    /// does not light up downstream sinks when the receiver is a
    /// known-safe map field.
    pub safe_lookup_fields: HashMap<String, Vec<String>>,
    /// Class-level constant scalars: field name → literal text.
    /// Populated for Java `static final TYPE NAME = LITERAL;` declarations
    /// where the RHS is a primitive scalar literal (string, integer,
    /// floating-point, char, boolean, null).  Consumed by
    /// `cfg_analysis::guards` to recognise sink arguments that resolve to
    /// class-level constants (the per-function SSA const-prop sees a free
    /// identifier and would otherwise treat the binding as runtime-dynamic).
    /// Empty for non-Java files.
    pub class_constant_scalars: HashMap<String, String>,
    /// C functions whose explicit return statements all select string literals.
    pub(crate) c_literal_returns: std::collections::HashSet<BodyId>,
    /// Qualified owners of Java methods proven to return fixed string text.
    pub(crate) java_constant_return_owners: HashMap<BodyId, String>,
}

impl FileCfg {
    /// The top-level / module body (always `BodyId(0)`).
    pub fn toplevel(&self) -> &BodyCfg {
        &self.bodies[0]
    }
    /// Look up a body by its `BodyId`.
    pub fn body(&self, id: BodyId) -> &BodyCfg {
        &self.bodies[id.0 as usize]
    }
    /// All non-top-level bodies (functions, closures, callbacks).
    pub fn function_bodies(&self) -> &[BodyCfg] {
        &self.bodies[1..]
    }
    /// The first function body, or top-level if no functions exist.
    /// Useful for tests where source is wrapped in a single function.
    pub fn first_body(&self) -> &BodyCfg {
        if self.bodies.len() > 1 {
            &self.bodies[1]
        } else {
            &self.bodies[0]
        }
    }
    /// Total CFG node count across all bodies.
    pub fn total_node_count(&self) -> usize {
        self.bodies.iter().map(|b| b.graph.node_count()).sum()
    }
}

impl BodyCfg {
    /// Insert a synthetic definition before continuing along the original outgoing edges.
    pub(in crate::cfg) fn insert_after(&mut self, after: NodeIndex, store: NodeInfo) {
        use petgraph::visit::EdgeRef;
        let store = self.graph.add_node(store);
        while let Some((edge, next, kind)) = self
            .graph
            .edges(after)
            .next()
            .map(|e| (e.id(), e.target(), *e.weight()))
        {
            self.graph.remove_edge(edge);
            self.graph.add_edge(store, next, kind);
        }
        self.graph.add_edge(after, store, EdgeKind::Seq);
    }
}
