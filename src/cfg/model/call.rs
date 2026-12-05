use crate::cfg::*;

/// Call-related metadata for CFG nodes.
/// Relation between a node's recorded `callee` and the call the node is.
///
/// `callee` can be promoted from a call nested in the node, so the resource
/// passes need to know whether it still describes the call whose result the
/// node's definition holds.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum CalleeNesting {
    /// The callee is the node's own call, or a chain head used as a receiver
    /// (`createReadStream(p).on(..)`), whose result is the acquired value.
    #[default]
    Own,
    /// Promoted from the arguments of another call (`wrap(open(p))`): the
    /// definition holds the outer call's result, not the nested value.
    InArg,
    /// As `InArg`, but through an object / array / map literal in the
    /// arguments (`rq({ files: createReadStream(p) })`): the value is stored
    /// into an aggregate that the outer call receives.
    InAggregateArg,
    /// A member read hoisted out of a callback argument over the node's own
    /// callee (`describe(.., () => { fs.createReadStream(p) })`).  Names no
    /// call of this node.
    Hoisted,
}

/// Resolution of the fetch URL argument for a local wrapper or named import.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum JsResponseCall {
    Local,
    Imported {
        module: String,
        export: String,
        #[serde(rename = "own_args")]
        arg_mask: u32,
    },
}

/// URL template operands that occur exclusively after its literal query delimiter.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct JsResponseQuery {
    pub fetch: JsResponseCall,
    pub prefix: Vec<String>,
    pub suffix: Vec<String>,
}

/// Exact-key operations on a parser from Python's standard library.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PythonConfigAccess {
    Get {
        key: PythonConfigKey,
        interpolate: bool,
    },
    Set {
        key: PythonConfigKey,
        interpolation: PythonConfigInterpolation,
    },
    AddSection(Box<str>),
    RemoveOption(PythonConfigKey),
    RemoveSection(Box<str>),
    Clear,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PythonConfigInterpolation {
    References(std::collections::BTreeSet<Box<str>>),
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, serde::Serialize, serde::Deserialize)]
pub struct PythonConfigKey {
    pub section: Box<str>,
    pub option: Box<str>,
}

/// An instance call whose receiver was built at an exact imported class path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PythonImportedMethod {
    pub class: Box<str>,
    pub method: Box<str>,
}

/// A zero-argument call to a nested function returned by a same-file factory.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PythonReturnedClosure {
    pub(crate) callee: FuncKey,
    pub(crate) factory_span: (usize, usize),
    pub(crate) factory_params: Vec<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CallMeta {
    pub callee: Option<String>,
    /// Format position of a resolved va_list call whose output can carry input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub c_va_format: Option<u8>,
    /// Original textual callee path (e.g. `"c.mu.Lock"`) preserved for legacy
    /// consumers when SSA lowering decomposes a chained-receiver call into a
    /// `FieldProj` chain plus a bare-method `Call`.
    ///
    /// CFG construction does NOT populate this field today (callee already
    /// carries the full path). It is the canonical place to read the original
    /// textual callee for **debug/display only**, analysis code should walk
    /// SSA `FieldProj` receivers or use the
    /// [`crate::labels::bare_method_name`] textual fallback.
    #[doc(hidden)]
    #[serde(default)]
    pub callee_text: Option<String>,
    /// When `find_classifiable_inner_call` overrides the primary callee
    /// (e.g. `parts.add(req.getParameter("input"))` → callee becomes
    /// "req.getParameter"), this field preserves the original outer callee
    /// ("parts.add") so container propagation can still recognise it.
    pub outer_callee: Option<String>,
    /// Byte span of the inner call that supplied the classification, when
    /// `find_classifiable_inner_call` overrode the outer callee.  `None` when
    /// the classification came from the outer AST node directly, in that
    /// case `AstMeta.span` already points at the classified expression.
    ///
    /// Consumers that want the location of the *labeled* call (sink/source/
    /// sanitizer display, flow-step rendering, taint origin attribution)
    /// should use [`NodeInfo::classification_span`] rather than reading this
    /// field directly.  `AstMeta.span` remains the authoritative "whole
    /// statement" span, used by structural passes (unreachability,
    /// resource lifecycle, guard byte scans, CFG/taint span dedup).
    #[serde(default)]
    pub callee_span: Option<(usize, usize)>,
    /// Per-function call ordinal (0-based, only meaningful for Call nodes).
    pub call_ordinal: u32,
    /// Per-argument identifiers for Call nodes. Each inner Vec holds the
    /// identifiers from one argument expression, in parameter-position order.
    /// Empty for non-call nodes or when argument boundaries can't be determined.
    pub arg_uses: Vec<Vec<String>>,
    /// For `CallMethod` nodes: the receiver identifier (e.g. `tainted` in
    /// `tainted.foo()`).  `None` for non-method calls or complex receivers
    /// (member expressions, call expressions, etc.).
    pub receiver: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_config_access: Option<Box<PythonConfigAccess>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_imported_method: Option<Box<PythonImportedMethod>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub python_returned_closure: Option<Box<PythonReturnedClosure>>,
    /// Body identifiers of a literal tuple passed to Flask make_response.
    /// The HTML sink uses these names while other consumers keep all arguments.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flask_html_body_uses: Option<Vec<String>>,
    /// For gated sinks: which argument positions carry the tainted payload.
    /// When `Some`, only variables from these `arg_uses` positions are checked
    /// for taint.  `None` = all arguments are payload (default).
    pub sink_payload_args: Option<Vec<usize>>,
    /// Identifiers syntactically contained in a nested inner sink call when the
    /// node's `Sink` label was contributed by
    /// `find_classifiable_inner_call` /
    /// `find_inner_sink_call` overriding the outer callee.
    ///
    /// A flattened aggregate node (`Ok(Reader { meta: <tainted>, h:
    /// File::open(const) })`) collapses the whole expression into one CFG
    /// node whose `Sink` label applies only to the inner `File::open`
    /// sub-expression, yet whose def-use set (and hence the SSA Call's
    /// implicit args) includes the tainted sibling field `meta`.  Without a
    /// filter the sink scan's aggregate fallback would treat that sibling as
    /// reaching the sink.  When `Some`, the SSA sink scan drops any tainted
    /// value whose `var_name` is present but NOT in this set; unnamed
    /// temporaries are kept (conservative for recall).  `None` for the common
    /// case where the classified call IS the outer AST node.
    #[serde(default)]
    pub sink_reaching_uses: Option<Vec<String>>,
    /// Keyword/named arguments attached to this call, in source order.
    ///
    /// Each entry is `(keyword_name, uses)` where `uses` are the identifier
    /// references from the keyword's value expression (same shape as an entry
    /// in `arg_uses`).  Populated for languages that expose named arguments
    /// at the call site (e.g. Python `func(shell=True)`, Ruby hash-arg style).
    /// Empty for languages without named arguments and for calls that use
    /// only positional arguments.
    pub kwargs: Vec<(String, Vec<String>)>,
    /// Ruby keyword arguments as `(name, position in arg_uses)`.  Ruby passes
    /// them as `pair` entries in the argument list, so each sits in a
    /// positional slot; `keyword_args::reorder_keyword_args` moves the ones
    /// aimed at a same-file method to that method's parameter slot.  Empty for
    /// other languages and for calls without keywords.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub kw_arg_positions: Vec<(String, usize)>,
    /// String-literal value at each positional argument of this call, parallel
    /// to `arg_uses`, `Some(s)` when the argument is a syntactic string
    /// literal, `None` otherwise.  Empty for non-call nodes or when positional
    /// boundaries can't be determined.  Consumed by the static-map abstract
    /// analysis (and future literal-aware passes) so they don't need the
    /// source bytes.
    pub arg_string_literals: Vec<Option<String>>,
    /// Constant leading text of each positional argument that is a string
    /// built from a literal head (`"https://h/" + id`, a template literal, an
    /// f-string, `fmt.Sprintf("https://h/%s", id)`), parallel to
    /// `arg_string_literals`.  `None` for plain literals (see above) and for
    /// arguments with no literal head.  Empty when no argument has one.
    /// Lets sinks and URL builders that take the URL at a position other
    /// than the first read the prefix of the argument they care about.
    #[serde(default)]
    pub arg_string_prefixes: Vec<Option<String>>,
    #[cfg(not(feature = "dynamic"))]
    /// Named constant at each positional argument, parallel to `arg_uses`:
    /// `Some(name)` when the argument is a bare PHP constant (`PHP_URL_HOST`;
    /// the global form `\PHP_URL_HOST` is recorded without its leading
    /// separator), a boolean literal (lower case) or an integer literal,
    /// `None` otherwise.  Such a constant selects what
    /// a builtin does but is no variable, so `arg_uses` leaves it out.  Empty
    /// when no argument is a constant, when a named or unpacked argument hides
    /// the positions, and for other languages.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub arg_const_names: Vec<Option<String>>,
    /// Bit `i` is set when positional argument `i` is exactly a name: an
    /// identifier, or a member path of identifiers (`clean`, `cfg.root`),
    /// with parentheses and PHP's `argument` wrapper peeled.  The SSA use of
    /// such an argument is its whole value, so a fact on that use describes
    /// the argument.  An expression over one name (`x + "/.."`, `x[1:]`) has
    /// the same single SSA use but leaves its bit clear.  Positions past 63
    /// are never set.
    #[serde(default)]
    pub arg_bare_names: u64,
    /// Positional arguments that are Go raw string literals (bit `i` for
    /// argument `i`).  `arg_string_literals[i]` is then the literal's value,
    /// where for an interpreted literal it is the source text between the
    /// quotes, escapes unread.  Go only; positions past 63 are never set.
    #[serde(default)]
    pub arg_raw_string_mask: u64,
    #[cfg(not(feature = "dynamic"))]
    /// PHP only: the [`crate::summary::field_flow::PhpFilterEffect`] code of each positional argument
    /// that is a `FILTER_*` constant, 4 bits per argument for the first
    /// [`crate::summary::field_flow::PHP_FILTER_ARG_SLOTS`] arguments
    /// (`0`: not a filter constant).  A call to a wrapper whose summary
    /// forwards its filter parameter to `filter_input` / `filter_var` reads
    /// the filter it passes from here.
    #[serde(default)]
    pub php_filter_args: u32,
    /// C / C++ only.  Bit `i` is set when positional argument `i` is a part
    /// of the object a name points to rather than the name's own value: a
    /// field (`c->buf`, `c.buf`) or an element (`v[i]`, `n->l[j].p`), with
    /// parentheses and pointer casts peeled.  Freeing such an argument frees
    /// that part, not the object.  Positions past 63 are never set.
    #[serde(default)]
    pub arg_projection_mask: u64,
    /// C / C++ only.  Plain names whose address (`&p`) is an argument of
    /// this call or of a call nested in its arguments
    /// (`check(posix_memalign(&p, a, n))`): the callee may store a new value
    /// into `p`.
    #[serde(default)]
    pub out_param_names: Vec<String>,
    /// C / C++ only.  Names the arguments mention only inside an operand
    /// that is never evaluated (`sizeof(*p)`, `decltype(p)`): the call
    /// reads no value or memory through them.
    #[serde(default)]
    pub unevaluated_names: Vec<String>,
    #[cfg(not(feature = "dynamic"))]
    /// Positional arguments that are the integer literal zero (bit `i` for
    /// argument `i`), so the resource pass can read `realloc(p, 0)` as a
    /// release.  C and C++ only; positions past 63 are never set.
    #[serde(default)]
    pub arg_zero_literal_mask: u64,
    /// Destination-aware sink filter for outbound-HTTP gates.
    ///
    /// When `Some(names)`, the SSA sink scan restricts taint checks to
    /// identifiers whose `var_name` matches one of `names`.  Populated by
    /// gated sinks whose activation is [`crate::labels::GateActivation::Destination`]
    /// with `object_destination_fields` set and whose positional destination
    /// arg is an object literal: CFG walks the object literal, collects
    /// identifiers from the named destination fields (url, host, path, …),
    /// and stores them here so `fetch({url: taintedUrl, body: fixed})` fires
    /// while `fetch({url: fixed, body: taintedData})` does not.
    ///
    /// Takes priority over `sink_payload_args` in the SSA sink scan: when a
    /// call has an object-literal destination arg, only idents under the
    /// listed fields may contribute sink findings, not every ident in the
    /// positional slot.
    ///
    /// Legacy single-gate path: populated only when this call site matched
    /// exactly one gate.  When a callee carries multiple gates (e.g. `fetch`
    /// is both an SSRF and a `DATA_EXFIL` gate), per-gate filters live in
    /// [`Self::gate_filters`] and this field is left `None`.
    #[serde(default)]
    pub destination_uses: Option<Vec<String>>,
    /// Per-gate filters for callees that carry multiple gated-sink rules.
    ///
    /// Each entry preserves one matching gate's `(label_caps, payload_args,
    /// destination_uses)` so the SSA sink scan can attribute findings
    /// per-cap.  Empty when the call site matches zero or exactly one gate
    /// (the single-gate case continues to use [`Self::sink_payload_args`] +
    /// [`Self::destination_uses`]).
    #[serde(default)]
    pub gate_filters: Vec<GateFilter>,
    /// True when this call expression is a constructor invocation
    /// (e.g. JS/TS `new Stripe(key)`, PHP `new PDO(...)`).  The SSA Call
    /// transfer uses this to narrow the constructed value's caps: a wrapper
    /// object instance is structurally not a path string, format string,
    /// URL component, or JSON input, so out-of-process side-effect bits
    /// (FILE_IO, FMT_STRING, URL_ENCODE, JSON_PARSE) on the arguments
    /// must not survive into the constructed object.
    #[serde(default)]
    pub is_constructor: bool,
    /// The default constructor of a generic JDK map, without an anonymous subclass.
    #[serde(default)]
    pub java_empty_generic_map: bool,
    /// Where `callee` sits relative to the node's own call.  See
    /// [`CalleeNesting`].
    #[serde(default)]
    pub callee_nesting: CalleeNesting,
    /// Bare variables whose ownership this constructor takes over: the
    /// arguments of a Java wrapper constructor (`new BufferedInputStream(in)`,
    /// nested wrappers included) and the initialiser of a C++ smart-pointer
    /// declaration (`std::unique_ptr<T> p(raw)`).  Whether the handoff
    /// happens is decided by the resource passes; see
    /// `state::transfer::DefaultTransfer::apply_call`.
    #[serde(default)]
    pub ctor_owned_args: Vec<String>,
    /// True when this call is `Object.create(null)` (or alias). The returned
    /// value has no prototype chain.  Consumed by TypeFacts to tag the
    /// SsaValue with [`crate::ssa::type_facts::TypeKind::NullPrototypeObject`]
    /// so PROTOTYPE_POLLUTION suppression can fire flow-sensitively at the
    /// synthetic `__index_set__` sink.  Set during CFG node construction so
    /// SSA does not need to re-walk the AST.
    #[serde(default)]
    pub produces_null_proto: bool,
    /// Rust: every process this node starts runs a fixed program that takes
    /// caller data only as argv words and cannot run commands through its
    /// options (`Command::new("ping").arg(host).output()`).  Such a word is
    /// only dangerous when it can begin with `-`; see `cfg::rust_spawn`.
    #[serde(default)]
    pub argv_only_spawn: bool,
    /// Rust: this node binds a value composed only of its uses and literals:
    /// an immutable `let` of a `format!` with a literal template whose
    /// arguments are names, literals and arithmetic (`let sql =
    /// format!("LIMIT {}", n)`), or arithmetic and comparisons over names and
    /// number literals (`let offset = (page - 1) * size`).  Its printed form
    /// carries nothing beyond its operands' printed forms.  A cast or a call
    /// never qualifies, since `n as u8 as char` turns a number into any
    /// character.
    #[serde(default)]
    pub rust_composes_uses: bool,
    /// Rust: this node is an immutable `let` of one name whose value cannot
    /// begin with `-`: a string literal, a `format!` whose template begins
    /// with other literal text, or a canonicalised path.  See
    /// `cfg::rust_spawn::let_binding_facts`.
    #[serde(default)]
    pub rust_dash_free_binding: bool,
    /// Rust: this node is an immutable `let` of one name whose value is
    /// another name or a reference to one (`let q = &p;`), so it holds the
    /// same text.
    #[serde(default)]
    pub rust_copy_binding: bool,
    /// Rust: this node turns a number into other text, so a declared number
    /// among its operands says nothing about what it prints: a cast to
    /// `char`, a `char` or UTF-8 constructor, or a `format!` hole right
    /// after `-`, where a negative value starts a `--` SQL comment.
    #[serde(default)]
    pub rust_reshapes_scalars: bool,
    /// Provenance for a `Sink` label that was HOISTED onto this wrapper call
    /// from an inner call nested inside a callback-argument function literal.
    ///
    /// `first_member_label` descends through function literals, so a wrapper
    /// like `queryInterface.sequelize.transaction(async (t) => {
    /// queryInterface.sequelize.query(`…const DDL…`, { transaction: t }) })`
    /// inherits the inner `sequelize.query` `Sink` label — but the wrapper's
    /// own arguments are the callback, not the SQL payload.  This records the
    /// INNER sink call's own payload-arg positions + per-argument string
    /// literals so the `cfg-unguarded-sink` syntactic payload-const check
    /// (`sink_payload_args_syntactic_const`) can prove the *inner* payload is
    /// a constant (suppress the phantom wrapper finding) while a tainted inner
    /// payload still fires.  JS/TS also record a constant sink call nested in
    /// an argument, and Go every sink call nested in an argument
    /// (`check(os.MkdirAll(dir, mode))`), whose positions the outer call's
    /// operand groups do not describe.  `None` for the common case (no
    /// hoist, or the hoisted label did not come from inside a callback body).
    #[serde(default)]
    pub hoisted_sink: Option<Box<HoistedSink>>,
    /// How the calls inside this node's expression nest and which operands
    /// each one wraps (see [`NestedCallTree`]).  `None` when the node holds a
    /// single call with every operand inside it, the shape the flat
    /// `arg_uses` / `taint.uses` view already describes exactly.
    #[serde(default)]
    pub nested_calls: Option<Box<NestedCallTree>>,
    /// Rust: names whose every occurrence in this node lies inside a call to
    /// a function of the same file that returns a literal on every path (see
    /// `cfg::language::rust_returns`).  They cannot reach the node's value.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constant_call_uses: Vec<String>,
    /// Rust: what this call does to the local collection named by
    /// `receiver` (see [`RustCollectionCall`]).  `None` for every other node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_collection: Option<RustCollectionCall>,
    /// Java: service kind of the call's receiver taken from its declared
    /// type (a field, formal or local such as `private JdbcTemplate jdbc;`).
    /// Spring injects these receivers, so no constructor in the method body
    /// types them for SSA type facts.  Type-qualified label resolution uses
    /// it after the SSA type facts and path environment.  Only set when the
    /// call carries no `Sink` label of its own; see
    /// `java_declared_receiver_kind` for the kinds that qualify.
    #[serde(default)]
    pub receiver_decl_type: Option<crate::ssa::type_facts::TypeKind>,
    /// JS/TS: the callbacks the `.then(cb)` links of a promise chain pass
    /// when the node was rebound from that chain to the call at its head
    /// (`axios.get(u).then(cb)` takes `axios.get` as its callee), in chain
    /// order.  The head's resolved value reaches their first parameter.
    /// Named the way `NodeInfo::arg_callees` names an inline function.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub resolved_value_callbacks: Vec<String>,
    /// A typed HTTP client was created with a known same-origin base, and
    /// this invocation's URL and request options preserve that base.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub same_origin_http_instance: bool,
    /// Direct standard Fetch response binding, before body extraction.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub raw_fetch_response: bool,
    /// Set on the entry of a verified single-source fetch wrapper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returned_fetch_parameter: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_response_call: Option<Box<JsResponseCall>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub js_response_query: Option<Box<JsResponseQuery>>,
    /// Writes page markup through an assignment, DOM call or JSX attribute.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub page_markup: bool,
    /// Assignment reads only a standard numeric or boolean Fetch field.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fetch_metadata_read: bool,
    /// Concrete Go method receiver established by a declared struct or pointer field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_receiver_type: Option<String>,
    /// Go: this call's `DESERIALIZE` sink is a decode into a dynamic target,
    /// and which kind (see `cfg::go_decode_target`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_decode_target: Option<GoDecodeTarget>,
    #[cfg(not(feature = "dynamic"))]
    /// Java: simple name of the receiver's declared class or interface
    /// (`LogServer` for `private LogServer logServer;`), generics and
    /// package stripped.  Lets callee resolution dispatch a call it cannot
    /// pin by name to the implementations of that type.  Set under the
    /// same condition as `receiver_decl_type`; `None` for `var` locals,
    /// type variables and receivers the file does not declare.
    #[serde(default)]
    pub receiver_decl_class: Option<String>,
}

/// Shape of a Rust call node that the points-to pass for local maps and
/// vectors reads (`ssa::rust_collections`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RustCollectionCall {
    /// `recv.method(..)`, alone or under `.unwrap()` / `.expect(..)`, as the
    /// whole value of its statement, where `recv` is the plain identifier in
    /// `receiver` and `arg_uses` / `arg_string_literals` describe this call's
    /// own arguments.
    Method(Box<str>),
    /// `vec![a, b, ..]` with this many elements (never the `vec![x; n]`
    /// form, whose length is not known).
    VecLiteral(u32),
    /// A branch or loop header, condition operand or match guard whose
    /// expression may change these locals (`if v.remove(0).is_empty()`); an
    /// empty list when it changes none.  Such a node has no SSA instruction
    /// of its own, so the pass reads its writes from here.
    HeaderWrites(Box<[Box<str>]>),
}

/// The dynamic target of a Go decode sink.  Either way the decode is a
/// weakness only for untrusted input, so it is reported only on a taint flow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum GoDecodeTarget {
    /// `interface{}`, `any` or a container of them.  json and yaml build
    /// generic values (maps, slices, strings, numbers) and xml skips an
    /// `interface{}`; none instantiates a type the input picks, so findings
    /// are reported at low severity.
    Untyped,
    /// `reflect.New(t)` with `t` looked up by key at run time: the input
    /// selects the type that is instantiated.
    TypeSelected,
}

/// Recorded provenance of a callback-nested inner sink call whose `Sink` label
/// was hoisted onto an outer wrapper node by `first_member_label`.  See
/// [`CallMeta::hoisted_sink`].
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct HoistedSink {
    /// The inner sink call's payload-arg positions (its gate's `payload_args`,
    /// with the dynamic `ALL_ARGS_PAYLOAD` sentinel already expanded to the
    /// inner call's arity).  `None` when the inner sink carries no gate (an
    /// unrestricted sink — every argument is a payload position).
    pub payload_args: Option<Vec<usize>>,
    /// The inner sink call's per-positional-argument string literals, parallel
    /// to the inner call's positional arguments (same shape as
    /// [`CallMeta::arg_string_literals`]).
    pub arg_string_literals: Vec<Option<String>>,
}

impl HoistedSink {
    /// Whether every payload position of the inner sink call holds a captured
    /// constant string literal.  `payload_args = Some(non-empty)` lists the
    /// positions to check; `None` or empty means every argument is a payload,
    /// so every recorded argument must be a literal and there must be at least
    /// one (an empty list is unproven).
    pub fn is_constant(&self) -> bool {
        crate::cfg_analysis::guards::payload_positions_all_literal(
            &self.payload_args,
            &self.arg_string_literals,
        )
    }
}
