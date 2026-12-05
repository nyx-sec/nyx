//! Label, capability, and activation types shared by language registries.

use crate::utils::analysis_options::EnvSourcePolicy;
use bitflags::bitflags;

/// A single rule: if the AST text equals (or ends with) one of the `matchers`,
/// the node gets `label`.
#[derive(Debug, Clone, Copy)]
pub struct LabelRule {
    pub matchers: &'static [&'static str],
    pub label: DataLabel,
    pub case_sensitive: bool,
}

/// A language's rules for reads of the process environment, one set per
/// [`EnvSourcePolicy`].  The registry puts the set the active policy picks
/// in front of the language's other rules.
#[derive(Debug, Clone, Copy)]
pub struct EnvSourceRules {
    /// Environment reads are attacker sources ([`EnvSourcePolicy::Attacker`]).
    pub attacker: &'static [LabelRule],
    /// Environment reads are operator config, `Source(Cap::OPERATOR_CONFIG)`,
    /// which `cfg::env_reads` widens back to every cap for a read it cannot
    /// prove names operator config ([`EnvSourcePolicy::Operator`]).
    pub operator: &'static [LabelRule],
}

impl EnvSourceRules {
    pub fn for_policy(&self, policy: EnvSourcePolicy) -> &'static [LabelRule] {
        match policy {
            EnvSourcePolicy::Attacker => self.attacker,
            EnvSourcePolicy::Operator => self.operator,
        }
    }
}

/// Activation gate carried by a [`GatedLabelRule`]. Phase 05 introduces the
/// import-derived gate so JS/TS bare-name `fs/promises` sinks (`readFile`,
/// `writeFile`, ...) only fire when the call resolves to that module — a
/// flat bare-name match would over-fire on user-defined `readFile` helpers.
#[derive(Debug, Clone, Copy)]
pub enum LabelGate {
    /// Fires only when the call's leading identifier is locally bound by an
    /// import / `require` whose `source_module` equals one of the listed
    /// specifiers. The synthetic prefix `FileSystemPromisesNs.` produced by
    /// receiver-type qualification also satisfies the gate (see Phase 05's
    /// `TypeKind::FileSystemPromisesNs`).
    ImportedFromModule(&'static [&'static str]),
    /// Fires when *any* local-name in the file's import view resolves to one
    /// of the listed specifiers, regardless of which identifier leads the
    /// call. Used for Phase 07 ORM bare-name method sinks (Knex's `whereRaw`
    /// / `orderByRaw` / `havingRaw`) where the receiver is a query-builder
    /// instance whose binding name is arbitrary (`db`, `qb`, `users`, ...)
    /// and the import witness is the package itself.
    FileImportsModule(&'static [&'static str]),
    /// Fires when the file's import view binds at least one of `local_names`
    /// to one of `modules`. Tighter than [`Self::FileImportsModule`]: type-only
    /// or peripheral named-import shapes (e.g. `import { Knex } from 'knex'`
    /// for type-only use of `Knex.QueryBuilder`) do not satisfy the gate
    /// unless the conventional value-binding name (`knex`, lowercase) is also
    /// present. Used for Phase 07 deferred-item 10's tightening of the Knex
    /// `whereRaw` / `orderByRaw` / `havingRaw` gate.
    FileImportsModuleAsLocalName {
        modules: &'static [&'static str],
        local_names: &'static [&'static str],
    },
    /// Always satisfied.  The rule is gated only so it applies in the CFG
    /// post-pass, after the builder has picked each node's callee: a label
    /// that must not steer that choice (the global `fetch` response
    /// source, whose node is still rebound to the URL sink at the head of
    /// a `.then` chain) uses it.
    Always,
}

/// A label rule that only fires when its [`LabelGate`] is satisfied at the
/// call site. The matcher / label / case-sensitivity semantics mirror
/// [`LabelRule`]; the gate is checked by [`classify_all_ctx`](super::classify_all_ctx) using the
/// caller-supplied [`ClassificationContext`].
#[derive(Debug, Clone, Copy)]
pub struct GatedLabelRule {
    pub matchers: &'static [&'static str],
    pub label: DataLabel,
    pub case_sensitive: bool,
    pub gate: LabelGate,
    /// Positional args that carry the payload when `label` is a `Sink`.
    /// Same meaning as [`SinkGate::payload_args`]: the CFG post-pass copies
    /// these onto the call node's `sink_payload_args`, so taint on the
    /// receiver or on an options / callback argument does not reach the
    /// sink.  `&[]` leaves every argument a payload.
    pub payload_args: &'static [usize],
}

/// A [`GatedLabelRule`] hit: the label it contributes and the payload
/// positions it restricts a `Sink` to (`&[]` for every argument).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GatedLabelMatch {
    pub label: DataLabel,
    pub payload_args: &'static [usize],
    /// The rule matched only the head of a chained callee
    /// (`execSync(cmd).toString` matching `execSync`), so `payload_args`
    /// index the head call's arguments, not the outer call's.
    pub chain_head: bool,
}

/// Per-file context consulted by [`classify_all_ctx`](super::classify_all_ctx) when evaluating
/// gated rules. Threaded from the CFG layer's gated post-pass; `None`
/// elsewhere keeps existing classification paths intact.
#[derive(Debug, Default, Clone, Copy)]
pub struct ClassificationContext<'a> {
    /// Local-name → source-module view of the file's imports. The map is
    /// computed at CFG build time (see `cfg::imports::extract_local_import_view`)
    /// so the gate fires before the project-wide resolver runs.
    pub local_imports: Option<&'a std::collections::HashMap<String, String>>,
}

/// Sentinel returned by [`classify_gated_sink`](super::classify_gated_sink) for the dynamic/unknown-activation
/// branch: the gate fires conservatively and every positional argument must be
/// considered a potential tainted payload, not just the explicit `payload_args`.
/// Downstream code (`cfg.rs` node construction) detects this sentinel and
/// expands it to `(0..arity)` using the actual call arity.
///
/// The value `usize::MAX` is used because `args.get(usize::MAX)` is a guaranteed
/// miss for any real argument list, an accidental direct-lookup would be a no-op
/// rather than silently aliasing position 0.
pub const ALL_ARGS_PAYLOAD: &[usize] = &[usize::MAX];

/// How a gate decides to activate.
///
/// A gate's activation determines whether the callee is treated as a sink at
/// a given call site. `ValueMatch` inspects a literal/kwarg for dangerous
/// values; `Destination` fires unconditionally on taint reaching declared
/// destination-bearing positions or fields.
#[derive(Debug, Clone, Copy)]
pub enum GateActivation {
    /// Legacy literal-value activation.  The gate fires when the constant
    /// value at `arg_index` (or keyword arg, if `keyword_name`/`dangerous_kwargs`
    /// is set) matches `dangerous_values` / `dangerous_prefixes`, or when that
    /// value is dynamic/unknown (conservative).
    ///
    /// Used for argument-role-aware sinks like `setAttribute` (activation arg
    /// selects which attribute is being set) and `parseFromString` (activation
    /// arg selects the MIME type).
    ValueMatch,
    /// Strict literal-value activation.  The gate fires only when the
    /// activation arg is a literal that matches `dangerous_values` /
    /// `dangerous_prefixes`.  Unknown/dynamic activation arg suppresses
    /// (no conservative ALL_ARGS_PAYLOAD push).
    ///
    /// Used for ambiguously-named matchers where the dangerous shape is
    /// only identifiable by an explicit literal flag — e.g. bare `extend`
    /// where the deep-merge form is `extend(true, target, src)` but
    /// Backbone's `Model.extend({proto})` shares the suffix.  Conservative
    /// fallback would over-fire on the class-extension form.
    LiteralOnly,
    /// Destination-bearing flow activation.  The gate fires when taint reaches
    /// a declared destination location at the call site, no literal
    /// inspection, no prefix heuristic.
    ///
    /// For callees whose destination is a positional argument (e.g. `fetch`'s
    /// first arg, `axios.post`'s first arg), set `object_destination_fields`
    /// to `&[]`: the whole positional argument at each index in the gate's
    /// `payload_args` is treated as the destination.
    ///
    /// For callees that accept a config/options object whose fields designate
    /// the destination (`axios({url,baseURL,...})`, `http.request({host,path,port})`,
    /// `got({url,prefixUrl,...})`, `undici.request({origin,path,...})`), list
    /// the destination-bearing field names here.  When the positional arg is
    /// an object literal at call time, sink taint checks are restricted to
    /// identifiers found under those fields; non-destination fields (`body`,
    /// `data`, `json`, `headers`, ...) are silenced.
    ///
    /// When the positional arg is not an object literal (plain string / ident
    /// / expression), the whole arg is treated as the destination (same as
    /// the empty-field case).  This keeps `http.request(urlString, cb)` and
    /// `http.request({host,path}, cb)` both covered by a single gate.
    Destination {
        object_destination_fields: &'static [&'static str],
    },
}

/// Argument-sensitive sink activation.  Whether a call becomes a sink is
/// determined by the gate's [`GateActivation`] mode, literal-value matching
/// for traditional role-selector APIs, or destination-flow activation for
/// outbound HTTP clients and other APIs where a specific location in the
/// call carries the attacker-controlled destination.
///
/// `payload_args` specifies which argument positions carry the tainted payload.
/// When non-empty, only variables from those argument positions are checked for
/// taint at the sink.  When empty, all arguments are considered payloads
/// (backward-compatible default for `ValueMatch`).
#[derive(Debug, Clone, Copy)]
pub struct SinkGate {
    pub callee_matcher: &'static str,
    pub arg_index: usize,
    pub dangerous_values: &'static [&'static str],
    pub dangerous_prefixes: &'static [&'static str],
    pub label: DataLabel,
    pub case_sensitive: bool,
    pub payload_args: &'static [usize],
    /// Optional keyword argument name for languages that support keyword args
    /// (e.g. Python `shell=True` in `subprocess.Popen`).  When set, the
    /// activation value is extracted from the named keyword argument instead
    /// of the positional argument at `arg_index`.
    pub keyword_name: Option<&'static str>,
    /// Multi-keyword activation rules.  Each entry is `(kwarg_name, values)`
    /// where any listed value makes the call dangerous.  Gate semantics when
    /// non-empty:
    ///   * A listed kwarg with a matching literal value → activate.
    ///   * A listed kwarg present with a non-literal (dynamic) value →
    ///     activate conservatively.
    ///   * A listed kwarg present but with an explicitly safe literal → does
    ///     not by itself activate.
    ///   * No listed kwarg present → does not activate (matches the language
    ///     default, e.g. Python `shell=False` implicit for `subprocess.run`).
    ///
    /// When both `keyword_name` and `dangerous_kwargs` are set, `keyword_name`
    /// wins (back-compat for existing single-kwarg gates).  `&[]` is the
    /// default and disables this branch.
    pub dangerous_kwargs: &'static [(&'static str, &'static [&'static str])],
    /// Activation mode.  [`GateActivation::ValueMatch`] is the legacy default;
    /// [`GateActivation::Destination`] is used for destination-flow modeling
    /// (outbound HTTP clients etc.).
    pub activation: GateActivation,
}

impl SinkGate {
    /// A gate that always fires and restricts the sink to the listed
    /// positional args.  The common shape for an API whose receiver,
    /// options object or callback is never the injected value
    /// (`res.send(body)`, `vm.runInNewContext(code, sandbox)`): the gate's
    /// `payload_args` propagate onto a matching flat sink, so the receiver
    /// and the trailing arguments are not taint-checked.
    pub const fn payload_positions(
        callee_matcher: &'static str,
        label: DataLabel,
        case_sensitive: bool,
        payload_args: &'static [usize],
    ) -> Self {
        SinkGate {
            callee_matcher,
            arg_index: 0,
            dangerous_values: &[],
            dangerous_prefixes: &[],
            label,
            case_sensitive,
            payload_args,
            keyword_name: None,
            dangerous_kwargs: &[],
            activation: GateActivation::Destination {
                object_destination_fields: &[],
            },
        }
    }
}

bitflags! {
    /// Security capability bits for sources, sanitizers, and sinks.
    ///
    /// Each bit represents a security-relevant property. The meaning depends on
    /// which role the [`Cap`] value is attached to:
    ///
    /// - **Source**: which attack classes this tainted value can potentially
    ///   trigger. Sources usually carry [`Cap::all()`] so they match any sink.
    ///   [`ENV_VAR`](Cap::ENV_VAR) is an exception — it marks origin rather
    ///   than reach.
    /// - **Sanitizer**: which attack classes this function strips. A sanitizer
    ///   labelled with [`HTML_ESCAPE`](Cap::HTML_ESCAPE) clears the XSS-relevant
    ///   bits from tainted values that flow through it.
    /// - **Sink**: which capability bits must be present on the incoming tainted
    ///   value for a finding to fire. A SQL sink requires [`SQL_QUERY`](Cap::SQL_QUERY).
    ///
    /// In practice: a finding fires when a tainted value reaches a sink and
    /// `(value_caps & sink_caps) != 0`.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Cap: u32 {
        /// Taint that originated from an environment variable read.
        /// Used as a source-origin marker for env-injection rules.
        const ENV_VAR              = 1 << 0;
        /// Sanitizer: the value has passed through HTML entity escaping.
        /// Strips XSS risk from values that reach HTML output sinks.
        const HTML_ESCAPE          = 1 << 1;
        /// Sanitizer: the value has been shell-argument escaped.
        /// Strips command-injection risk before shell sinks.
        const SHELL_ESCAPE         = 1 << 2;
        /// Sanitizer: the value has been percent-encoded for use in a URL.
        const URL_ENCODE           = 1 << 3;
        /// Sanitizer: the value was parsed through a structured JSON decoder
        /// (as opposed to `eval`-based or regex parsing).
        const JSON_PARSE           = 1 << 4;
        /// Sink: file system read or write operation (path traversal, arbitrary
        /// file read/write).
        const FILE_IO              = 1 << 5;
        /// Sink: format string injection (e.g. `printf`-family, `String.format`).
        const FMT_STRING           = 1 << 6;
        /// Sink: SQL query construction. Fires for string-concatenated queries
        /// and parameterized-query builders where the query text itself is tainted.
        const SQL_QUERY            = 1 << 7;
        /// Sink: unsafe object deserialization (Java `ObjectInputStream`,
        /// Python `pickle`, Ruby `Marshal`, PHP `unserialize`, etc.).
        const DESERIALIZE          = 1 << 8;
        /// Sink: server-side request forgery. Fires when attacker-controlled
        /// data reaches the destination URL of an outbound HTTP request.
        const SSRF                 = 1 << 9;
        /// Sink: code or command execution (shell injection, `eval`, `exec`,
        /// dynamic `require`/`import`, template injection).
        const CODE_EXEC            = 1 << 10;
        /// Sink: cryptographic operation with a tainted algorithm name or seed
        /// (weak-crypto / predictable-randomness patterns).
        const CRYPTO               = 1 << 11;
        /// Request-bound, caller-supplied identifier that has not yet been
        /// validated against an ownership/membership check.  Used as the
        /// carrier cap for folding `auth_analysis` into the SSA/taint
        /// engine.
        const UNAUTHORIZED_ID      = 1 << 12;
        /// Cross-boundary data-exfiltration: tainted sensitive data flowing
        /// into outbound request bodies, headers, or other payload-bearing
        /// fields of network egress APIs.  Distinct from `SSRF` (attacker
        /// control over the destination URL), `DATA_EXFIL` fires when the
        /// destination is fixed but attacker-influenced data leaves the
        /// process via the request payload.
        const DATA_EXFIL           = 1 << 13;
        /// Sink: LDAP search/query construction. Fires when attacker-controlled
        /// data reaches a directory-service filter or DN argument without
        /// LDAP-filter escaping.
        const LDAP_INJECTION       = 1 << 14;
        /// Sink: XPath expression construction. Fires when attacker-controlled
        /// data is concatenated into an XPath query rather than passed via
        /// XPath variable bindings.
        const XPATH_INJECTION      = 1 << 15;
        /// Sink: HTTP response header value (or any CRLF-sensitive output).
        /// Fires when attacker-controlled data lands in a `Set-Header` /
        /// header-add call without `\r\n` stripping (response splitting).
        const HEADER_INJECTION     = 1 << 16;
        /// Sink: redirect / `Location` header destination. Fires when an
        /// attacker-controlled URL reaches a redirect call without an
        /// allowlist or relative-URL check.
        const OPEN_REDIRECT        = 1 << 17;
        /// Sink: server-side template injection. Fires when the **template
        /// source string** itself is attacker-controlled (e.g.
        /// `Template(user_input).render()`), distinct from rendering a
        /// trusted template with tainted variables.
        const SSTI                 = 1 << 18;
        /// Sink: XML external entity resolution. Fires when attacker-controlled
        /// XML reaches a parser configured to resolve external entities (or
        /// missing the secure-processing feature).
        const XXE                  = 1 << 19;
        /// Sink: prototype pollution. Fires when an attacker-controlled key
        /// reaches an object property assignment that can mutate
        /// `Object.prototype` (`__proto__`, `constructor.prototype`, deep-merge
        /// helpers).
        const PROTOTYPE_POLLUTION  = 1 << 20;
        /// Request input selects which entry in a web session the program writes (CWE-501).
        const TRUST_BOUNDARY = 1 << 21;
        /// Request input controls MongoDB query structure.
        const NOSQL_QUERY = 1 << 23;
        /// Origin tag for HTTP response sources. No sink requires this bit.
        const RESPONSE_ORIGIN      = 1 << 24;
    }
}

impl Default for Cap {
    fn default() -> Self {
        Cap::empty()
    }
}

impl serde::Serialize for Cap {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_u32(self.bits())
    }
}

impl<'de> serde::Deserialize<'de> for Cap {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        // Accept any unsigned integer width (existing JSON written with the
        // u16 representation must continue to deserialise into the widened
        // u32 cap field). serde-json hands these through `deserialize_u64`;
        // the truncating cast preserves all currently-defined cap bits.
        let bits = u64::deserialize(d)?;
        Ok(Cap::from_bits_truncate(bits as u32))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    If,
    InfiniteLoop,
    While,
    For,
    CallFn,
    CallMethod,
    CallMacro,
    Break,
    Continue,
    Return,
    Block,
    SourceFile,
    Function,
    Assignment,
    CallWrapper,
    Try,
    Throw,
    /// Multi-way dispatch (switch/match): a discriminant evaluates and routes
    /// control to one of many case bodies. Cases with no terminating jump fall
    /// through to the next case (where the surface language allows). The CFG
    /// builder gives each case body the dispatch header as a predecessor so
    /// reachability does not depend on sibling-case execution order.
    Switch,
    Trivia,
    /// Simple sequential expression (e.g. cast/type-assertion), treated like
    /// any other sequential statement in the CFG but explicitly classified so
    /// code that inspects `Kind` can recognise it.
    Seq,
    /// Async-await unary forward.  An `await x` expression evaluates `x` and
    /// resolves to the same value/taint, modelled as a 1:1 copy.  Lowered to
    /// SSA as `SsaOp::Assign(operand)` so taint, origins, and abstract value
    /// pass through unchanged.
    AwaitForward,
    /// JSX attribute (`<Tag name={value} />`).  Dispatched in the CFG so the
    /// builder can recognise React-specific shapes such as
    /// `dangerouslySetInnerHTML={{ __html: x }}` and synthesise a sink call.
    /// The attribute name is read from the AST at CFG-build time, not carried
    /// in this enum (which must remain `Copy` for `phf_map` storage).
    JsxAttr,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum DataLabel {
    Source(Cap),
    Sanitizer(Cap),
    Sink(Cap),
}

impl DataLabel {
    /// True for a source whose value an attacker can choose: one that can
    /// reach some sink other than a leak sink.  A [`Cap::OPERATOR_CONFIG`]
    /// source is an environment read the CFG builder proved names a
    /// variable whoever runs the program sets, so it is not evidence of
    /// untrusted data for structural rules.  Under the attacker policy
    /// every source is.
    #[inline]
    pub fn is_attacker_source(&self) -> bool {
        match self {
            DataLabel::Source(caps) => {
                !caps.difference(Cap::OPERATOR_CONFIG).is_empty()
                    || !crate::utils::analysis_options::env_reads_are_operator_input()
            }
            _ => false,
        }
    }
}

/// A runtime (config-derived) label rule with owned matchers.
#[derive(Debug, Clone)]
pub struct RuntimeLabelRule {
    pub matchers: Vec<String>,
    pub label: DataLabel,
    pub case_sensitive: bool,
}
