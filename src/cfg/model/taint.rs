use crate::cfg::*;

/// One gate's contribution at a call site whose callee matches multiple
/// gates.  The SSA taint engine processes each filter independently so a
/// `fetch({url: tainted}, {body: tainted})` flow surfaces as one SSRF
/// finding (URL filter) plus one `DATA_EXFIL` finding (body filter), each
/// carrying its own cap mask rather than a conflated union.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct GateFilter {
    /// Sink caps emitted by this gate (e.g. `Cap::SSRF`, `Cap::DATA_EXFIL`).
    pub label_caps: crate::labels::Cap,
    /// Argument positions that carry the tainted payload for this gate.
    pub payload_args: Vec<usize>,
    /// Destination-aware filter: when `Some(names)`, the sink check only
    /// considers SSA values whose `var_name` matches one of `names` (object-
    /// literal destination fields lifted at CFG time).  `None` ⇒ whole arg.
    pub destination_uses: Option<Vec<String>>,
    /// Parallel to [`Self::destination_uses`]: for each entry, the
    /// destination object-literal field name (e.g. `"body"`, `"headers"`,
    /// `"json"`) where the corresponding ident was bound.  Empty when
    /// `destination_uses` is `None` or the gate had no
    /// `object_destination_fields` configured.  Consumed by diag rendering
    /// to embed the destination field in `DATA_EXFIL` messages and SARIF
    /// `properties.data_exfil_field`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub destination_fields: Vec<String>,
}

/// Taint-classification and variable-flow metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct TaintMeta {
    pub labels: SmallVec<[DataLabel; 2]>, // taint classifications (multi-label)
    /// Raw text of a constant/literal RHS when this node defines a variable
    /// from a syntactic literal with no uses. Used by SSA constant propagation.
    pub const_text: Option<String>,
    /// The node binds `defines` to an array / list / tuple literal whose
    /// elements are all string or number literals, with no uses
    /// (`const NAMES = ["a", "b"]`).  A loop over such a collection only ever
    /// binds those literals.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub const_collection: bool,
    pub defines: Option<String>, // variable written by this stmt
    pub uses: Vec<String>,       // variables read
    /// Additional variable definitions from destructuring patterns.
    /// E.g. `const { a, b, c } = source()` → defines="a", extra_defines=["b", "c"].
    pub extra_defines: Vec<String>,
    /// Pattern-position indices for array-pattern destructure bindings.
    /// When non-empty, `array_pattern_indices[0]` is the position index for
    /// `defines`, and `array_pattern_indices[1..]` are the indices for each
    /// element of `extra_defines` in order. Populated only when the LHS is
    /// an `array_pattern` (or tuple_pattern) so consumers can map binding
    /// positions back to source-order arguments — e.g. `const [, b] =
    /// Promise.all([safe, tainted])` records `array_pattern_indices=[1]`
    /// so the SSA destructure-promise rewrite picks index 1 (tainted)
    /// instead of index 0 (safe). Empty for object-destructure, plain
    /// single-binding assignments, and non-array patterns.
    #[serde(default, skip_serializing_if = "SmallVec::is_empty")]
    pub array_pattern_indices: SmallVec<[usize; 4]>,
    /// Source-order RHS array-literal slots for destructure assignments.
    /// Populated only when the LHS is a destructure pattern (`array_pattern`,
    /// `tuple_pattern`, `pattern_list`, `left_assignment_list`) AND the RHS
    /// is an array-literal shape (JS/TS `array`, Python `list`/`tuple`/
    /// `expression_list`, Ruby `array`, Rust `tuple_expression`). Each slot
    /// carries one of: a bare identifier (`Ident`), a syntactic literal
    /// (`Literal`), or a complex expression with its inner identifier uses
    /// (`Complex`). Empty when the RHS shape doesn't match OR a slot is
    /// unrepresentable (spread / list splat) — callers fall back to the
    /// existing scalar-union behavior in that case.
    ///
    /// Used by the SSA destructure rewrite in `lower.rs` so each binding sees
    /// only its index's element instead of the scalar union of every ident on
    /// the RHS. Closes FPs like `const [a, b] = [safe, tainted]; exec(b);`
    /// (Ident shape) as well as `const [c, d] = [fn(req.x), 'lit']; exec(d);`
    /// (Complex shape) where the legacy union painted `d` with `req.x`.
    #[serde(default, skip_serializing_if = "SmallVec::is_empty")]
    pub rhs_array_elements: SmallVec<[RhsArraySlot; 4]>,
    /// Property shape of a JS/TS object-literal RHS when this node binds the
    /// single variable in `defines` to one (`const cfg = { bin: "ls", arg:
    /// req.query.a }`).  `None` for every other RHS.
    ///
    /// Lowering gives the whole literal one SSA value, so a read of a
    /// property the body never writes (`cfg.bin`) only exists as an unbacked
    /// phantom value with no taint of its own.  Field-aware sink suppression
    /// uses this shape to tell a property that is provably clean (a literal,
    /// or absent from a closed literal) from a read of an object that is
    /// tainted as a whole.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rhs_object_literal: Option<Box<RhsObjectLiteral>>,
}

/// Property shape of a JS/TS object literal.  See
/// [`TaintMeta::rhs_object_literal`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct RhsObjectLiteral {
    /// Properties in source order.  A key written twice keeps both entries;
    /// readers take the last one, as JS does.
    pub fields: SmallVec<[(String, RhsObjectSlot); 4]>,
    /// True when the literal can hold keys that `fields` does not list or
    /// can overwrite listed ones: a spread (`...rest`), a computed key
    /// (`[k]: v`), or a method / accessor.
    pub open: bool,
}

/// Value of one property in an [`RhsObjectLiteral`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RhsObjectSlot {
    /// Syntactic literal: string or template without substitutions, number,
    /// boolean, `null`, `undefined`, regex.
    Literal,
    /// Bare identifier value, including shorthand properties (`{ name }`).
    Ident(String),
    /// Nested object literal.
    Object(Box<RhsObjectLiteral>),
    /// Any other expression (call, member access, binary, interpolated
    /// template, ...).
    Complex,
}

/// Source-order slot for an RHS array-literal element in a destructure
/// assignment. See [`TaintMeta::rhs_array_elements`] for context.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RhsArraySlot {
    /// Bare identifier (`safe`, `$user`, `req`). The SSA lowering looks up
    /// the reaching def via `var_stacks` and emits an `Assign` of that value.
    Ident(String),
    /// Syntactic literal (string, number, bool, null/nil/None). The SSA
    /// lowering emits a `Const(None)` so the binding carries no taint.
    Literal,
    /// Complex expression (call, binary, subscript, member access, nested
    /// array literal). Carries the inner identifier uses harvested from the
    /// slot's subtree plus a per-slot `source_cap` recognised by classifying
    /// the slot's own subtree (via `first_member_label`).
    ///
    /// When `source_cap` is non-empty the SSA lowering knows the source
    /// pattern lives in THIS slot and emits `SsaOp::Source` for the binding.
    /// Sibling Complex slots whose `source_cap` is empty fall through to the
    /// slot-scoped `Assign(inner reaching defs)` path, so a safe Complex
    /// sibling stops inheriting the outer node's Source label.
    Complex {
        uses: SmallVec<[String; 4]>,
        #[serde(default, skip_serializing_if = "crate::labels::Cap::is_empty")]
        source_cap: crate::labels::Cap,
    },
}
