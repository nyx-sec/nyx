use crate::cfg::*;

/// -------------------------------------------------------------------------
///  Public AST‑to‑CFG data structures
/// -------------------------------------------------------------------------
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
pub enum StmtKind {
    Entry,
    Exit,
    #[default]
    Seq,
    If,
    Loop,
    Break,
    Continue,
    Return,
    Throw,
    Call,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EdgeKind {
    Seq,       // ordinary fall‑through
    True,      // `cond == true` branch
    False,     // `cond == false` branch
    Back,      // back‑edge that closes a loop
    Exception, // from call/throw inside try body → catch entry
}

/// AST origin/location metadata.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AstMeta {
    pub span: (usize, usize), // byte offsets in the original file
    /// Name of the enclosing function (set during CFG construction).
    pub enclosing_func: Option<String>,
}

/// Whether the match pattern tests the local itself or a standard string method on it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum LiteralArmValue {
    Scalar,
    StringReceiver,
}

/// What a C / C++ assignment's value is, for the resource passes: whether it
/// copies a whole handle.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum RhsShape {
    /// An identifier, or any shape not listed below: the new
    /// name may hold the handle.
    #[default]
    Whole,
    /// The address of a sub-object (`c = &ac->c`) or arithmetic
    /// (`q = p + 1`): a different value that a tracked handle read by it
    /// does not move into.
    SubObject,
    /// An aggregate initializer (`cc = {.names = names}`, `(S){f}`): a handle
    /// listed in it is now owned by the aggregate, which is not itself a
    /// handle.
    Aggregate,
    /// A field, element or dereference read (`cur = cur->next`): the value
    /// is another object reached from the handle.
    Projection,
    /// A cast of a plain name (`lp = (T **)src`): a second view of the same
    /// object.  The original name keeps the handle, and releasing either
    /// name releases it.
    CastView,
}

/// How a C / C++ node touches the memory its pointer names point to, for the
/// use-after-free check.  Built from the node's own expression; operands of
/// `sizeof`, `alignof`, `offsetof` and `decltype` and the bodies of lambdas
/// are not part of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PointerReads {
    /// Names read or written through in an evaluated position: `*p`, `p[i]`,
    /// `p->f`, `*(p + i)`.  `&p->f` and `&p[i]` only compute an address and
    /// are not listed.
    pub deref: Vec<String>,
    /// Exact source and destination of a simple C assignment, when present.
    #[serde(default)]
    pub copied: Option<String>,
    #[serde(default)]
    pub loaded: Option<AggregateSlot>,
    #[serde(default)]
    pub stored: Option<AggregateSlot>,
    /// Projected arguments of a call, keyed by callee and position.
    #[serde(default)]
    pub projected_args: Vec<(String, usize, AggregateSlot)>,
    /// Each call of the node that receives a pointer into a named block;
    /// see [`PassedPointer`].
    pub passed: Vec<PassedPointer>,
    /// Names whose address is taken (`&p`): a write through that address is
    /// a new value the node's own definitions do not show.
    pub addressed: Vec<String>,
    /// For a Return node: the name returned whole (`return p;`).
    pub returned: Option<String>,
}

/// A single projection of a named C value. A variable index has no exact key.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct AggregateSlot {
    pub owner: String,
    pub key: Option<String>,
}

/// A call argument that points into the block `name` points to: `f(p)`
/// (`whole`), or `f(p + i)`, `f(&p[i])`, `f(&p->m)`, through parentheses and
/// pointer casts.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PassedPointer {
    /// Spelled like `CallMeta::callee`.
    pub callee: String,
    pub name: String,
    pub whole: bool,
    /// Zero-based argument position.
    pub arg: usize,
}

/// Shape of the whole value assigned or returned by a Python expression.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PythonValue {
    Name,
    LocalCall(Box<str>),
    ImportedCall(Box<str>),
    LdapConstructor,
    LdapSearch(Box<PythonLdapSearch>),
    Other,
    /// A scalar read from a known key of a fresh local dictionary.
    ConstantDictRead,
    /// Synthetic argument slot for the proven pathlib receiver expression.
    PathlibSink(usize),
    Ldap3Constructor,
    #[cfg(not(feature = "dynamic"))]
    Predicate(Box<super::super::python_predicate::Call>),
}

impl PythonValue {
    pub(crate) fn ldap_constructor_type(&self) -> Option<crate::ssa::type_facts::TypeKind> {
        use crate::ssa::type_facts::TypeKind;
        match self {
            Self::LdapConstructor => Some(TypeKind::LdapClient),
            Self::Ldap3Constructor => Some(TypeKind::Ldap3Connection),
            _ => None,
        }
    }
}

/// Exact search argument positions when no dynamic splat obscures the call.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PythonLdapSearch {
    pub factory: Option<PythonValue>,
    pub arity: Option<usize>,
    pub ldap3_filter_arg: Option<usize>,
    pub python_ldap_filter_arg: Option<usize>,
    pub arguments_unknown: bool,
}

/// Contiguous CFG node ranges emitted while lowering the two arms of an if.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct IfArms {
    pub then_start: u32,
    pub else_start: u32,
    pub end: u32,
    pub unless: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum JsRecordInput {
    Value(NodeIndex),
    Binding(NodeIndex, Box<str>),
    Arguments(NodeIndex, Option<usize>),
}

/// A same-file call whose local result is consumed through one own data property.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct JsRecordRead {
    pub(crate) factory_start: usize,
    /// A known literal has an empty, exact set of operands.
    pub(crate) exact: bool,
    pub(crate) inputs: Vec<JsRecordInput>,
}

/// Named SSA values shared between function bodies.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum CrossBodyOperand {
    #[default]
    None,
    Export,
    StateRead,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct NodeInfo {
    #[serde(skip)]
    pub(crate) js_record_read: Option<Box<JsRecordRead>>,
    /// A named value read by another body through a lexical seed or a field summary.
    #[serde(skip)]
    pub(crate) cross_body_operand: CrossBodyOperand,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) if_arms: Option<Box<IfArms>>,
    pub kind: StmtKind,
    pub call: CallMeta,
    pub taint: TaintMeta,
    pub ast: AstMeta,
    /// Retains the expression shape after SSA lowering flattens operands.
    #[serde(default)]
    pub python_value: Option<PythonValue>,
    /// Only these operands can control BSON document structure in this definition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bson_structure: Option<Vec<String>>,
    /// Position written by a resolved JSON or BSON document decoder.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(crate) bson_decode_destination: Option<usize>,
    /// For If nodes: raw condition text (truncated to 256 chars). None for non-If nodes.
    pub condition_text: Option<String>,
    /// For If nodes: identifiers referenced in the condition (sorted, deduped, max 8).
    pub condition_vars: Vec<String>,
    /// For If nodes: whether the condition has a leading negation (`!` / `not`).
    pub condition_negated: bool,
    /// Primitive string constrained to literal HTML-safe tokens by this condition.
    #[serde(default)]
    pub html_token_guard: Option<Box<str>>,
    #[cfg(not(feature = "dynamic"))]
    /// For If nodes: the subset of `condition_vars` the condition tests as a
    /// value (see `helpers::collect_tested_idents`).  `err != nil` and
    /// `c->err` test `err`; `IsNotExist(err)` and `err.code == 404` do not.
    /// `None` where the builder did not compute it (switch dispatch
    /// headers); readers then fall back to `condition_vars`.
    #[serde(default)]
    pub condition_tested_vars: Option<Vec<String>>,
    /// For If nodes whose condition is a single-variable null / failure test
    /// (`if (!f)`, `f == NULL`, `fd < 0`, `err != nil`): the variable and
    /// which edge is its null edge.  `None` for any other condition shape.
    /// Consumed by the resource-lifecycle passes to prune the branch on which
    /// an acquire produced nothing.
    #[serde(default)]
    pub null_check: Option<NullCheck>,
    #[cfg(not(feature = "dynamic"))]
    /// For C / C++ If nodes whose condition compares two plain names
    /// (`if (out != buf)`): the names and which edge proves them equal.
    /// Read by the resource-lifecycle pass, where two names proven equal
    /// stand for one handle.
    #[serde(default)]
    pub ptr_equality: Option<Box<PtrEquality>>,
    /// For If headers whose condition is a call (`if (fclose(f))`): that call
    /// as structured data.  The header node
    /// is not a `StmtKind::Call`, so the resource passes read this to apply
    /// the call's release effect, which runs before either branch.
    #[serde(default)]
    pub cond_call: Option<Box<CondCall>>,
    /// For Return nodes: variables (and member paths) the returned expression
    /// hands to the caller, in escape positions only (see
    /// `helpers::collect_return_escapes`).  `return f`, `return f, nil`,
    /// `return &W{f: f}` and `return new BufferedReader(r)` list `f` / `r`;
    /// `return f.read()` and `return io.ReadAll(f)` list nothing.  Consumed by
    /// the resource-leak passes as "ownership moved to the caller".
    #[serde(default)]
    pub returned_idents: Vec<String>,
    /// For Return nodes: callee text of each call / constructor whose result
    /// is itself the returned value (`return os.Open(p)`,
    /// `return new Foo()`), spelled like `CallMeta::callee`.
    #[serde(default)]
    pub returned_call_callees: Vec<String>,
    /// True for the node built from the last statement of a Ruby method
    /// body, whose value the method implicitly returns.  `returned_idents` /
    /// `returned_call_callees` then describe that value, exactly as they do
    /// for an explicit Return node.  The node keeps its own `StmtKind`.
    #[serde(default)]
    pub implicit_return: bool,
    /// True when this node's assignment stores into storage the body does
    /// not own as a plain local: through a pointer (`*out = v`), into a
    /// container element (`a[k] = v`, `$a[] = v`), or (C / C++ / Go / Java,
    /// where locals must be declared) into a name that is neither a
    /// parameter nor declared anywhere in the function: a global, a package
    /// variable, or an unqualified field / member.  The resource passes
    /// treat a handle stored this way as handed off, not as a new local
    /// resource that must be released before the function returns.
    #[serde(default)]
    pub escaping_store: bool,
    /// Shape of this C / C++ assignment's value; see [`RhsShape`].
    #[serde(default)]
    pub rhs_shape: RhsShape,
    /// C / C++ only: the pointers this node reads through, passes on or
    /// returns; see [`PointerReads`].  `None` when it has none.
    #[serde(default)]
    pub pointer_reads: Option<Box<PointerReads>>,
    /// Go: the variable this node defines has its address taken (`&p`) or is
    /// assigned inside a nested function literal, so it can change without
    /// an assignment the SSA form sees.  Abstract string facts that rest on
    /// the exclusion of characters (`Trim`, `ReplaceAll`) are not trusted for
    /// such a variable.
    #[serde(default)]
    pub aliased_def: bool,
    /// Rust: this node is the tail expression of an `if` or `match` arm and
    /// defines the name the expression is bound to (`let x = if c { a } else
    /// { b };`, `let x = match s { p => a, _ => b };`).  It is
    /// one of the values the arms join, so on its own it proves nothing
    /// about what the name holds at a later use.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub value_arm: bool,
    /// A literal-only Rust match arm yields the matched scalar or its string view.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub literal_arm_value: Option<LiteralArmValue>,
    /// For If / conditional (ternary) nodes: the condition as a pure
    /// integer-arithmetic + comparison expression tree, when the whole
    /// condition is built only from integer literals, identifiers, arithmetic
    /// / comparison operators, and parentheses.  `None` for any condition that
    /// touches a call, field access, string, compound boolean (`&&`/`||`), or
    /// any shape this evaluator cannot prove constant.  Consumed by
    /// [`crate::ssa::const_prop::fold_constant_branches`] to prune branches
    /// whose condition folds to a definite boolean once its variables are
    /// resolved to constants - closing the synthetic "dead branch keeps the
    /// tainted phi operand alive" false positive without any text re-parsing.
    pub cond_arith: Option<CondArith>,
    /// True when this is a Call node whose argument list contains only
    /// syntactic literal values (strings, numbers, booleans, null/nil,
    /// arrays/lists/tuples of literals). Also true for zero-argument calls
    /// (no argument-carried taint vector).
    ///
    /// This flag is scoped to taint-style sink suppression: it indicates
    /// that no attacker-controlled data enters through the immediate
    /// arguments. It does NOT mean the call is "safe" in general, other
    /// detectors (resource lifecycle, structural analysis) may still
    /// legitimately flag these calls.
    pub all_args_literal: bool,
    /// True for synthetic catch-parameter nodes injected at catch clause entry.
    /// The taint transfer function uses this to conservatively taint the
    /// caught exception variable.
    pub catch_param: bool,
    /// For Call nodes: the callee name of the call expression wrapping each
    /// argument (per-position, matching arg_uses). For Assignment sink nodes:
    /// the RHS call callee at position 0 (if the RHS is a call expression).
    /// Used by SSA sink detection for interprocedural sanitizer resolution.
    pub arg_callees: Vec<Option<String>>,
    /// For cast/type-assertion expressions: the target type name extracted
    /// from the AST.  E.g. `(String) x` → `"String"`, `x as number` → `"number"`,
    /// `x.(io.Reader)` → `"io.Reader"`.  Used by type-flow constraint solving
    /// to refine the type environment at the SSA level.
    pub cast_target_type: Option<String>,
    /// Arithmetic operator for binary expression assignments.
    /// Only set when the CFG node is a single binary expression with a
    /// clear one-to-one operator mapping. `None` for nested, compound,
    /// boolean, or ambiguous expressions.
    pub bin_op: Option<BinOp>,
    /// Parsed literal operand from a binary expression.
    /// When `bin_op` is set and one operand is a numeric literal (the other
    /// being an identifier captured in `uses`), this holds the parsed value.
    /// Enables abstract-domain transfer even when the SSA instruction has
    /// only one use (the literal isn't an identifier and isn't in `uses`).
    pub bin_op_const: Option<i64>,
    /// Read-modify-write assignment (`x += y`, `$x .= $y`, `x ||= y`): the
    /// node defines its target and `taint.uses` starts with the target's own
    /// reads, so the new value depends on the old one.  SSA lowering uses
    /// this to keep the node from collapsing into a copy of its first
    /// operand when the right-hand side contributes no SSA value.
    #[serde(default)]
    pub rmw_assign: bool,
    /// Set on the combine node `x = x <op> <call result>` that
    /// `split_rmw_call` splits off a read-modify-write assignment whose
    /// right-hand side is a call.  The call result is the SSA value of the
    /// node's single CFG predecessor (the call node).
    #[serde(default)]
    pub rmw_rhs_from_pred: bool,
    /// On a Rust function exit, fall-through can return an unmodeled value
    /// from an opaque macro, error propagation, or a shadowed tail binding.
    /// Keep this exit in its own SSA block so its implicit return is unknown.
    #[serde(default)]
    pub rust_unknown_tail_return: bool,
    /// Return node that leaves its function through the `finally` / `ensure`
    /// clause of an enclosing try.  It keeps one Seq edge into the clause's
    /// early-exit copy instead of the usual edge to the function exit, and
    /// SSA lowering keeps that edge as a block successor of the return.
    /// See `blocks::build_finally_paths`.
    #[serde(default)]
    pub finally_return: bool,
    /// Synthetic Return that ends an early-exit copy of a `finally` /
    /// `ensure` clause.  It stands for the returns the copy was entered from
    /// and carries the union of their uses.  SSA lowers it as
    /// `Terminator::Unreachable`: the value was already returned at the
    /// original Return block.
    #[serde(default)]
    pub finally_tail: bool,
    #[cfg(not(feature = "dynamic"))]
    /// Synthetic entry of the copy of a `finally` clause that runs when an
    /// exception leaves its try.  Raising nodes of the try reach it through
    /// `Exception` edges, so an enclosing try does not wire them to its own
    /// handlers a second time.  See `blocks::build_finally_exception_copy`.
    #[serde(default)]
    pub finally_exc_entry: bool,
    /// True when this acquisition node is inside a language-managed cleanup
    /// scope (Python `with`, Java try-with-resources, C# `using`).
    /// Only meaningful on Call nodes that define a resource variable.
    /// Leak detectors check this flag on the acquire site, not the variable.
    pub managed_resource: bool,
    /// True when this is a Java `X.getConnection()` acquire whose receiver
    /// `X` has a statically-declared *borrowed-owner* type - a managed
    /// session / DB abstraction (Liquibase `Database`, Hibernate `Session`,
    /// MyBatis `SqlSession`, JPA `EntityManager`) that closes the connection
    /// as part of its own lifecycle.  The borrowing body must NOT close it,
    /// so a leak-at-exit finding on such an acquire is a false positive.
    /// `DataSource` / static `DriverManager` `getConnection(...)` return an
    /// OWNED connection the caller must close (this stays `false` - those
    /// leaks are real).  Set only at CFG build for Java (see
    /// `java_getconnection_receiver_is_borrowed`); consumed by the
    /// `state-resource-leak` and `cfg-resource-leak` passes.
    #[serde(default)]
    pub borrowed_resource: bool,
    /// True when this Call node is a deferred release (Go `defer f.Close()`).
    /// Deferred releases are not processed as immediate closes; instead they
    /// suppress leak findings (defer guarantees cleanup at function exit).
    /// Only set on Call nodes, not on all nodes within a defer_statement.
    pub in_defer: bool,
    /// True when this is a SQL_QUERY sink whose first argument is a string
    /// literal containing parameterized-query placeholders (`$1`, `?`, `%s`,
    /// `:name`) AND the call has >= 2 arguments (the params array/tuple).
    /// Both CFG analysis and SSA taint suppress findings on such nodes.
    pub parameterized_query: bool,
    /// Same call shape as [`Self::parameterized_query`] (SQL_QUERY sink, query
    /// text plus a params argument, a placeholder in the text), but the query
    /// text is itself interpolated (`f"... {sort} LIMIT ?"`, Ruby
    /// `"... #{q} ... = ?"`, JS `` `... ${t} ... $1` ``).  The sink is kept
    /// and `sink_payload_args` narrows to the query text, since the bound
    /// params are never the injection vector.  The structural
    /// `cfg-unguarded-sink` pass only reports these when taint reaches arg 0.
    #[serde(default)]
    pub parameterized_query_interpolated: bool,
    /// Constant leading string prefix recovered from the node's RHS when it
    /// is a template literal (JS/TS) with a leading `string_fragment` or an
    /// equivalent constant-string-then-interpolation shape.  Populated for
    /// assignment-like nodes (`variable_declarator`, `assignment_expression`,
    /// `lexical_declaration`).  Consumed by the abstract string domain in
    /// `transfer_abstract` to seed a `StringFact::from_prefix` on the result
    /// SSA value so SSRF prefix-suppression can fire for values constructed
    /// from template literals.
    pub string_prefix: Option<String>,
    /// True when this node's RHS is exactly `<string literal> + <operand>`
    /// with a bare identifier or a single call as the operand, and
    /// [`Self::string_prefix`] is that whole literal.  The result's string
    /// fact is then the literal concatenated with the operand's fact (a
    /// `"/" + strings.Trim(p, "/\\")` tail still says which character
    /// follows the `/`), not just the literal prefix.  Go only for now.
    #[serde(default)]
    pub string_concat_tail: bool,
    /// Rust only: this node binds exactly a `format!` whose every placeholder
    /// fills whole path components under a rooted literal directory
    /// (`format!("/srv/files/{}", name)`); holds that directory, the
    /// template's literal head up to its first placeholder (`/srv/files/`).
    /// Set after lowering by `literals::mark_rust_path_shapes`; the taint
    /// transfer reads it.
    #[serde(default)]
    pub format_path_root: Option<String>,
    /// Rust format of a trusted directory followed by one checked string operand.
    #[serde(default)]
    pub directory_format: Option<Box<crate::cfg::rust_format_dirs::DirectoryFormat>>,
    /// On a Rust entry, an explicitly declared standard string return.
    #[serde(default)]
    pub declares_string_return: bool,
    /// An inherent Rust method returns request field text or stores its text argument.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rust_forwards_text: bool,
    /// A string-preserving constructor stores its argument as the response body.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rust_stores_response_body: bool,
    /// Exact behavior of a keyed header getter or HTTP rejection constructor.
    #[cfg(not(feature = "dynamic"))]
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_credential_role: Option<crate::cfg::rust_credential::ResponseOrHeader>,
    /// Rust only: this node binds the final component of a `std::path::Path`
    /// (`Path::new(s).file_name()`), at most converted to a string or
    /// defaulted to a plain-name literal.  Set by
    /// `literals::mark_rust_path_shapes`; the abstract path transfer reads
    /// it.
    #[serde(default)]
    pub path_leaf_value: bool,
    /// `(identifier, literal tail)` when the string this node builds starts
    /// with a bare identifier instead of a literal (`API + p`,
    /// `` `${API}/x/${id}` ``).  Resolved into [`Self::string_prefix`] at the
    /// end of `build_cfg` when the identifier is a module-level string
    /// constant; cleared there either way, so it is never serialized.
    #[serde(skip)]
    pub string_prefix_ident: Option<(String, String)>,
    /// For If nodes whose condition is a prefix test against a bare
    /// identifier (`p.startswith(ROOT)`): true when that identifier resolves
    /// to a constant that is provably not separator-terminated, so the test
    /// also admits a sibling directory sharing the prefix.  Set at the end of
    /// `build_cfg` by `module_consts::resolve_root_idents`.
    #[serde(skip)]
    pub root_unterminated: bool,
    /// True when this node is a binary equality/inequality expression whose
    /// operator is `==` / `!=` / `===` / `!==` and exactly one operand is a
    /// syntactic literal (string / number / null / boolean). The SSA taint
    /// transfer uses this to suppress boolean-result taint propagation: the
    /// boolean outcome of `x === 'literal'` carries no attacker-controlled
    /// data, so downstream branches on it should not inherit x's caps.
    pub is_eq_with_const: bool,
    /// True when this assignment's right-hand side is a PHP numeric
    /// conversion (`(int)`, `(float)`, `(bool)` cast) or an arithmetic
    /// expression (`-`, `*`, `/`, `%`, `**`). PHP evaluates those to a
    /// number (or throws), so the stored value cannot carry injection
    /// payload and the SSA taint transfer clears its caps, like `intval`.
    #[serde(default)]
    pub yields_number: bool,
    /// True when this node reads a numeric-length property on a container:
    /// `arr.length`, `map.size`, `buf.byteLength`, `items.count`, `vec.len()`
    ///, either as a pure property access or as a zero-arg method call.
    /// Populated by inspecting the AST in `push_node` across JS/TS, Python,
    /// Ruby, Java, Rust, PHP, and C/C++ idioms where these accessors return
    /// an integer.  Consumed by the type-fact analysis (`ssa::type_facts`)
    /// to infer `TypeKind::Int`, which drives HTML_ESCAPE / SQL_QUERY /
    /// FILE_IO / SHELL_ESCAPE sink suppression for provably numeric
    /// payloads.
    pub is_numeric_length_access: bool,
    /// the field name read on the RHS of an assignment whose
    /// RHS is a single member-access expression (e.g. `let x = dto.email`).
    /// Set to `Some("email")` for that shape; left `None` otherwise.
    /// Consumed by the type-fact analysis (`ssa::type_facts`) so reads
    /// against a [`crate::ssa::type_facts::TypeKind::Dto`] receiver pick
    /// up the field's declared `TypeKind`.  Strictly additive, when
    /// `None`, the legacy copy-prop semantics apply.
    pub member_field: Option<String>,
    /// True when this assignment / declaration's RHS is a function or
    /// lambda literal (`obj.handler = (e) => {...}`, `let f = function(){}`).
    /// State analysis uses this to suppress resource-ownership transfer:
    /// storing a function reference into a property does not move the
    /// resources captured by the closure body, so the lifecycle of those
    /// captures must remain unchanged on the assignment node.
    pub rhs_is_function_literal: bool,
    /// True when this CFG node was produced from a tree-sitter
    /// `await_expression` (JS/TS `Kind::AwaitForward`).  The SSA lowering
    /// emits `SsaOp::Assign(operand)` for such nodes so taint, origins,
    /// and abstract-domain facts forward 1:1 across the await boundary.
    /// Strictly additive: when `false`, legacy lowering applies.
    #[serde(default)]
    pub is_await_forward: bool,
    /// Declared type annotation of a `let x: T = <rhs>` binding, lowered to
    /// the lattice [`crate::ssa::type_facts::TypeKind`] it denotes.  Rust
    /// only (the sole language whose binding RHS - `str::parse` - is
    /// ambiguous between numeric and non-numeric `FromStr` targets).
    /// Consumed by [`crate::ssa::type_facts`] as a high-priority override on
    /// the bound value's type: `let p: PathBuf = s.parse()?` → `Object`
    /// (recall - FILE_IO fires) while `let port: u16 = s.parse()?` → `Int`
    /// (precision - numeric shell arg stays suppressed).  `None` for
    /// un-annotated bindings, non-`let` nodes, and unrecognised annotation
    /// types, so the conservative bare-`parse` → `Int` default is preserved.
    #[serde(default)]
    pub decl_type: Option<crate::ssa::type_facts::TypeKind>,
    /// Value-use identifiers in this (sink) node whose **every** syntactic
    /// occurrence is consumed by a numeric- or safe-string-producing call
    /// (`x.parse::<u16>()`, `parseInt(x)`, `Atoi(x)`, `Integer.toString(x)`,
    /// …).  Such an identifier reaches the node only as a number (or a
    /// number stringified by an injection-free converter), so it cannot
    /// carry CRLF / `..` / quote / shell metacharacters at a
    /// type-suppressible sink.
    ///
    /// This is the inline-chain analogue of the value-level
    /// [`crate::ssa::type_facts::TypeKind::Int`] suppression: an expression
    /// like `sink(s.parse::<u16>().unwrap().to_string())` /
    /// `read(format!("/d/{}", s.parse::<u32>()))` never lowers its inner
    /// numeric chain to a dedicated SSA value (the outer call/macro flattens
    /// the tainted source leaf `s` directly into its use set), so there is no
    /// intermediate value to carry the `Int` fact.  Recovered here at CFG
    /// construction by an AST walk (`collect_numeric_confined_value_idents`)
    /// and consumed by the SSA taint sink-event collector to drop the
    /// confined leaf.  Soundness: an identifier that *also* appears raw
    /// anywhere in the node is **not** listed (a single un-wrapped occurrence
    /// blocks confinement), so a real injection through the same variable
    /// still fires.
    #[serde(default)]
    pub numeric_confined_uses: Vec<String>,

    /// Syntactic phantom identifiers lifted from a Rust `format!`-family
    /// macro's flattened `token_tree` - the macro name (`format`) and the
    /// method-name tokens (`parse`, `unwrap`, …) of a *numeric-confined*
    /// interpolation argument.  tree-sitter-rust models macro arguments as a
    /// flat token run, so `g.parse::<u32>().unwrap()` contributes `g`, `parse`,
    /// and `unwrap` as bare-identifier uses; only `g` is a real value.  Recorded
    /// here so the structural `cfg-unguarded-sink` confinement check
    /// ([`crate::cfg_analysis`]) can skip these non-value SSA `Param`
    /// operands (the SSA-taint side ignores them automatically - they are never
    /// tainted).  Empty unless [`Self::numeric_confined_uses`] is non-empty for
    /// a Rust format-macro sink, so non-format nodes are unperturbed.
    #[serde(default)]
    pub format_macro_method_idents: Vec<String>,
    /// Direct standard format macro with a plain placeholder and one named operand.
    #[serde(default)]
    pub plain_rust_format_macro: bool,

    /// Go map-membership lookup bound to a boolean result: `_, ok := m[k]`,
    /// `v, ok := m[k]`, or `ok := m[k]` on a `map[K]bool`.  Lets the taint
    /// engine treat `if !ok { return }` as the same allowlist check as the
    /// inline `if !m[k] { return }`.  `None` everywhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub membership_lookup: Option<MembershipLookup>,

    /// Rust: this `let` binds a boolean to a per-character allow-list over a
    /// plain variable (`let ok = name.chars().all(|c| ...)`), so a later
    /// `if !ok { return }` is the same check as the inline form.  `None`
    /// everywhere else.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub charset_binding: Option<Box<CharsetBinding>>,
    /// Rust match-guard If node of `let name = match x { v if <guard> => v,
    /// .. }`: the names the guarded arm's pattern binds and, when the arm
    /// yields its binding unchanged, which `let` name holds that value on
    /// the guarded edge.  `None` on every other node.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub match_guard_alias: Option<Box<MatchGuardBindings>>,

    /// True for the `If` node `build_ternary_diamond` creates for the
    /// condition of `x = c ? a : b` / `x = a if c else b`.  Both arms yield
    /// a value, so rules about a branch that should have returned
    /// (`cfg-error-fallthrough`) do not apply to it.
    #[serde(default)]
    pub is_ternary_condition: bool,
    /// For an assignment whose whole right-hand side is a subscript read
    /// `container[key]` of a plain-identifier container (`user = repos[name]`):
    /// the text of the key.  The key picks which element is read; it is not
    /// part of the value, so the taint transfer leaves the key operand out of
    /// the result and takes taint from the container only.  `None` for every
    /// other node.
    #[serde(default)]
    pub index_read_key: Option<Box<str>>,
    /// Go only: constant-index element reads `base[3]` this node performs on a
    /// plain identifier, spelled `base[3]`, where `base` is read nowhere else
    /// in the node.  SSA lowering gives each one a value of its own (one per
    /// version of `base`), so a check on `parts[0]` and a later read of
    /// `parts[0]` talk about the same value, as they would for `k := parts[0]`.
    /// Empty for every other node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub elem_reads: Vec<Box<str>>,
    /// Go only: some base named in [`Self::elem_reads`] can be written other
    /// than by redefining it (an indexed store, `sort.Strings(b)`, `copy(b, x)`,
    /// `f(b)`, `p := &b`, `q := b`, a closure doing any of these), so a check
    /// on one of its elements does not hold for a later read of the same
    /// element and no element value is made for it.  Set after the whole file
    /// is built (see `mark_unstable_elem_bases`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub elem_base_unstable: bool,
    /// Go only: the map keys this statement adds to a named map, by
    /// `m[k] = v`, `m[k]++`, or a composite literal with variable keys
    /// (`m := map[string]bool{k: true}`).  The taint engine reads it to tell
    /// whether a map used as an allowlist can hold request-controlled keys.
    /// Empty for every other node.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub map_stores: Vec<MapStore>,
}

/// One named map receiving keys; see [`NodeInfo::map_stores`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MapStore {
    /// The map; a bare identifier.
    pub base: String,
    /// Identifiers read by the key expression (empty for a literal key).
    pub key_idents: Vec<String>,
}

/// See [`NodeInfo::charset_binding`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct CharsetBinding {
    /// Variable holding the boolean result.
    pub result_var: String,
    /// The variable whose characters were tested.
    pub subject: String,
    /// Caps the admitted character set makes safe.
    pub caps: crate::labels::Cap,
    /// Caps the structural guard credits (see
    /// [`crate::taint::charset_allowlist::CharsetCheck`]).
    pub guard_caps: crate::labels::Cap,
    /// The boolean holds when the scan fails (`let bad = !x.chars().all(..)`).
    pub negated: bool,
}

/// See [`NodeInfo::match_guard_alias`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MatchGuardBindings {
    /// Identifiers in the guarded arm's pattern.  The guard reads these, not
    /// outer variables of the same name.
    pub bound: Vec<String>,
    /// `(binding, let name)` when the guarded arm is the first arm and its
    /// value is the binding itself or a plain owned copy of it.
    pub alias: Option<(String, String)>,
}

/// A `map[key]` read whose presence result lands in `result_var`.  See
/// [`NodeInfo::membership_lookup`].
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MembershipLookup {
    /// Variable holding the presence boolean (`ok`).
    pub result_var: String,
    /// The map being indexed; a bare identifier.
    pub base: String,
    /// The key under test: a bare identifier, or a constant-index element
    /// read spelled `parts[0]`.
    pub key: String,
    /// The value binding of the two-target form (`v` in `v, ok := m[k]`).
    pub value_var: Option<String>,
    /// Go: the map is not defined by the function holding the lookup (a
    /// package-level map) and another function of the file stores a
    /// non-literal key into it, so it may hold request-controlled keys.  Set
    /// after every body is built (see `mark_shared_map_lookups`).
    #[serde(default)]
    pub filled_elsewhere: bool,
}

impl NodeInfo {
    pub(crate) fn arg_propagation(
        &self,
        lang: &str,
        callee: &str,
    ) -> Option<&'static crate::labels::ArgPropagation> {
        let prop = crate::labels::arg_propagation(lang, callee)?;
        let format = self.call.c_va_format.filter(|_| {
            self.call
                .callee
                .as_deref()
                .and_then(|name| name.rsplit("::").next())
                .is_some_and(|name| name.eq_ignore_ascii_case(prop.callee))
        });
        crate::labels::format_builder_at(prop, format)
    }

    pub(crate) fn bson_inline_structure_source(&self, roles: &[String]) -> bool {
        self.taint
            .labels
            .iter()
            .any(|l| matches!(l, DataLabel::Source(c) if c.contains(Cap::NOSQL_QUERY)))
            && self
                .call
                .callee
                .as_deref()
                .is_some_and(|n| roles.binary_search_by(|s| s.as_str().cmp(n)).is_ok())
    }

    /// Byte span of the *labeled* sub-expression in this CFG node.
    ///
    /// When `find_classifiable_inner_call` found the source/sink/sanitizer
    /// deep inside an enclosing statement (e.g. `escapeHtml(...)` buried in
    /// a template literal whose outer node is the `overlay.innerHTML = ...`
    /// assignment), `call.callee_span` pinpoints the inner call; otherwise
    /// the whole node's span is the classification span.
    ///
    /// Use this for **display and source-attribution**: taint finding sink
    /// lines, flow-step rendering, symbolic witness extraction, debug views.
    ///
    /// Use `ast.span` directly for **structural grain**: unreachability,
    /// resource lifecycle, guard byte scans, CFG/taint span dedup, anywhere
    /// the enclosing statement is the meaningful unit.
    #[inline]
    pub fn classification_span(&self) -> (usize, usize) {
        self.call.callee_span.unwrap_or(self.ast.span)
    }
}
