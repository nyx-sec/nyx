# Advanced Analysis

Nyx layers several analysis passes on top of the core SSA taint engine.
The default configuration enables abstract interpretation, context sensitivity, symbolic execution, and constraint solving. Each has a configuration setting and CLI switches. Backwards analysis is opt-in. Field-sensitive points-to analysis defaults on and has its own environment switch. The hierarchy index is automatic. Library users who have not installed analysis options can use the legacy environment variables listed below. [Engine configuration](configuration.md#analysisengine)

---

## Abstract interpretation

**What it does.** Propagates interval and string abstract domains through the
SSA worklist alongside taint. Integer values carry `[lo, hi]` bounds;
string values carry a prefix and suffix (plus a bit domain for known-zero /
known-one bits). Values are joined at merge points and widened at loop
heads so the worklist always terminates.

**Why it helps.** Lets Nyx suppress some findings that are obviously safe
given the abstract value; a proven-bounded integer does not flow into a
SQL sink as an injection risk; an SSRF sink whose URL prefix is locked to a
trusted host stays quiet. This turns a large class of FPs on numeric and
locked-prefix paths into true negatives.

**Path traversal.** The path domain accepts canonicalised-and-rooted
shapes via `PathFact::is_path_traversal_safe`: a path that is
dotdot-free and either non-absolute or carries a verified prefix-lock has
its `Cap::FILE_IO` cleared. For a string prefix check against a known root, the root must end in a path separator. A component-aware check such as Java `Path.startsWith`, Rust `Path::starts_with`, or Python `is_relative_to` accepts a root with or without the separator. An unresolved root can be represented by an opaque lock, so review its value when assessing a finding. Lexical normalisers (`normpath`, `path.normalize`,
`filepath.Clean`, `Path.normalize`, `cleanpath`) only mark a path
normalized: a leading `..` of a relative path survives them, so they clear
`..` only on a rooted input, or after a prefix lock or a `startswith("..")`
rejection on the normalized value. `basename` takes the final component and
is the one path primitive that is also a plain sanitiser.
Branch narrowing flips lock attachment under condition negation
(`if !target.startsWith(ROOT) { return; }` attaches the lock to the
surviving block, not the rejection arm).

**How to turn it off.**

| Surface | Value |
|---|---|
| Config | `abstract_interpretation = false` under `[analysis.engine]` |
| CLI flag | `--no-abstract-interp` |
| Env var (legacy) | `NYX_ABSTRACT_INTERP=0` |

**Limitations.** The interval domain is 64-bit signed; very wide or
overflow-producing arithmetic degrades to `⊤` (unbounded). String prefix /
suffix tracking is concat-only; it does not model reordering, reversal, or
character-level regex constraints. Loop widening deliberately drops
changing bounds rather than chasing fixpoints.

**Source**: [`src/abstract_interp/`](https://github.com/nyx-sec/nyx/tree/master/src/abstract_interp/).

---

## Context-sensitive analysis

**What it does.** Adds one level of call-site-sensitive taint propagation. Nyx first looks for the callee body in the same file, then tries a uniquely resolved body in the cross-file index. When the body is available, Nyx reanalyzes the callee
body with the actual per-argument taint signature of the call site,
producing call-site-specific return taint. Nyx caches the return shape by function key and argument capability signature, then attributes the result to the current caller.

**Why it helps.** A helper called with tainted input at one site and sanitized input at another can return distinct taint states. This avoids reporting a flow at the sanitized site solely because the other caller supplied untrusted input.

**How to turn it off.**

| Surface | Value |
|---|---|
| Config | `context_sensitive = false` under `[analysis.engine]` |
| CLI flag | `--no-context-sensitive` |
| Env var (legacy) | `NYX_CONTEXT_SENSITIVE=0` |

**Limitations.** Inlining stops after one call level. A missing, ambiguous, or oversized callee body falls back to summary-based analysis. The body-size limit is 500 SSA blocks.

**Helper-validator propagation.** SSA summaries carry a
`validated_params_to_return` field listing parameter indices whose
taint flow to the return value is fully validated by a dominating
predicate (regex allowlist, type check, validation call) on every
return path. At call sites, each tainted argument passed to a
validated position, and the call's own return value, are marked
`validated_must` / `validated_may` in the caller's SSA taint state,
the same way an inline `if (!regex.test(x)) throw …` would validate
the surviving branch. Sound because the summary is recorded only when
the parameter's name is in `validated_must` at *every* return block; a
normal-returning call therefore proves the validating arm. JS/TS
object-pattern formals (`({ column, operator, value }) => …`) seed
every destructured sibling in the per-parameter probe, so flow through
any of them counts toward the slot being validated.

**Source**: [`src/taint/ssa_transfer/`](https://github.com/nyx-sec/nyx/tree/master/src/taint/ssa_transfer/)
(`ArgTaintSig`, `InlineCache`, `inline_analyse_callee`,
`propagate_validated_params_to_return`).

---

## Field-sensitive points-to

**What it does.** Runs a Steensgaard-style alias analysis that interns field
accesses as their own abstract locations. `c.mu` becomes `Field(c, mu)`,
distinct from `c` itself; a write to `obj.cache` and a read from
`obj.cache` in different methods both land on the same abstract location;
subscript reads and writes (`arr[i]`, `map[k] = v`) lower to synthetic
`__index_get__` / `__index_set__` calls so the engine can model them
through the same container store/load primitives used for STL containers,
Python lists, JS arrays, and similar.

**Why it helps.** It splits a class of false positives that the
whole-variable taint model produced. Before this pass, `obj.field =
tainted; sink(obj.other_field)` would taint `obj` as a whole and fire on
the safe field; the receiver-type / sub-field distinction is also what
lets the resource-lifecycle pass attribute a `c.mu.Lock()` to the lock
field rather than to its container. Cross-method field flow (writer in
one method, reader in another) shows up only when fields have stable
identity independent of the parent value.

**How to turn it off.**

| Surface | Value |
|---|---|
| Env var | `NYX_POINTER_ANALYSIS=0` |

The pass is **on by default**. The env-var override exists so you can
compare against the pre-pointer baseline.

**Limitations.** This is not a general escape analysis. Function pointers
and arbitrary indirect calls still resolve to no callee, and deep alias
chains through `*p` / `p->field` in C/C++ are not tracked beyond the
direct field case. The points-to set per value is capped at
`--max-pointsto` (default 32); when truncation happens, an engine note
records the precision loss.

**Source**: [`src/pointer/`](https://github.com/nyx-sec/nyx/tree/master/src/pointer/).

---

## Hierarchy fan-out for virtual dispatch

**What it does.** Nyx collects declared type relationships in pass 1. During pass 2, a call on a superclass, trait, or interface can resolve to several known implementations across files. The taint engine combines their summaries.

**Limits.** Nyx considers up to eight implementers per call site. A flow through an omitted implementation can be missed. The extractor covers Java, Rust, TypeScript, JavaScript, Python, Ruby, PHP, and C++. Go’s implicitly satisfied interfaces use the ordinary call resolver.

**Source**: [`src/cfg/hierarchy.rs`](https://github.com/nyx-sec/nyx/blob/master/src/cfg/hierarchy.rs)
and [`src/summary/mod.rs`](https://github.com/nyx-sec/nyx/blob/master/src/summary/mod.rs)
(`TypeHierarchyIndex`, `resolve_callee_widened`).

---

## Symbolic execution

**What it does.** Tracks expressions and branch conditions at a taint finding so reviewers can see whether the modeled path is feasible. It models string operations, arithmetic, concatenation, SSA merges, and opaque calls. Builds with the default features can include a symbolic witness when enough of the expression is known. Static-only builds retain feasibility evidence and omit concrete witnesses.

**How to turn it off.**

| Surface | Value |
|---|---|
| Config | `symex.enabled = false` under `[analysis.engine]` |
| CLI flag | `--no-symex` |
| Env var (legacy) | `NYX_SYMEX=0` |

Two nested switches refine the scope without disabling symex entirely:

| Setting | CLI | Env | Default | Effect |
|---|---|---|---|---|
| `symex.cross_file` | `--no-cross-file-symex` | `NYX_CROSS_FILE_SYMEX=0` | on | Consult cross-file SSA bodies so symex can reason about callees defined in other files |
| `symex.interprocedural` | `--no-symex-interproc` | `NYX_SYMEX_INTERPROC=0` | on | Intra-file interprocedural symex (k ≥ 2 via frame stack) |

**Limitations.** Expression trees are bounded at `MAX_EXPR_DEPTH=32`;
deeper expressions degrade to `Unknown` rather than growing unboundedly.
The symbolic string theory does not clear taint through `replace`. The
taint engine does credit a literal `replace` at the call site, but only a
complete escape: angle brackets removed or entity-escaped, a quote rewritten
to its HTML entity, or a quote doubled or backslash-escaped for SQL. Removing
one shell or SQL metacharacter (`replace(";", "")`, `replace("'", "")`) is a
partial filter and clears nothing.

**Source**: [`src/symex/`](https://github.com/nyx-sec/nyx/tree/master/src/symex/).

---

## Demand-driven analysis

**What it does.** After the forward pass-2 taint analysis finishes, runs a
*backwards* walk from each sink's tainted SSA operands.  The walk follows
reverse SSA-edge transfer (phi fan-out, `Assign` operand-fanout, `Call`
body-expansion or arg-fanout) until it reaches a taint source, proves
the flow infeasible via an accumulated path predicate, or exhausts its
budget.  Each forward finding is then annotated with the aggregate verdict:

- `backwards-confirmed`; a matching source was reached.  Finding picks
  up a small confidence boost and the note appears in
  `evidence.symbolic.cutoff_notes`.
- `backwards-infeasible`; every walk proved the flow unreachable.
  Finding is capped to Low confidence and a user-readable limiter is
  attached.
- `backwards-budget-exhausted`; the walk hit `BACKWARDS_VALUE_BUDGET`
  without a verdict.  Recorded as a limiter so operators can see when
  the pass could not keep up.
- Inconclusive outcomes are a no-op: the forward finding is untouched.

Because the backwards walk can consult `GlobalSummaries.bodies_by_key`
(populated by the cross-file callee body persistence layer) it closes
across file boundaries; when a callee body is not loadable the walk
falls back to fanning out over the call's arguments so local reach-back
is still possible.

**Why it helps.** Inverts the analysis direction so budget follows
questions the scanner actually cares about; "does any source reach
*this* sink?"; instead of proving every potential source-to-sink
path.  Corroborated findings are a stronger signal than forward-only
ones, and proven-infeasible flows provide a principled way to lower
confidence on forward false positives without silently dropping them.

**How to turn it on.** Defaults off so the benchmark floor is preserved
while the pass stabilises.

| Surface | Value |
|---|---|
| Config | `backwards_analysis = true` under `[analysis.engine]` |
| CLI flag | `--backwards-analysis` / `--no-backwards-analysis` |
| Env var (legacy) | `NYX_BACKWARDS=1` |

**Limitations.** Reverse call-graph expansion stops at `ReachedParam`; the walk
terminates at function parameters rather than crossing back into callers.
Path-constraint pruning is conservative: only the accumulated
`PredicateSummary` bits are consulted, not the full symbolic predicate stack.
Depth-bounded at k=2 for
cross-function body expansion.  See `DEFAULT_BACKWARDS_DEPTH`,
`BACKWARDS_VALUE_BUDGET`, and `MAX_BACKWARDS_CALLEE_BLOCKS` in
`src/taint/backwards.rs` for the exact bounds.

**Cap parity.** The walk treats `DemandState.caps` as opaque bitflags,
every cap defined in `src/labels/mod.rs` round-trips identically through
the demand transfer.  Including `Cap::DATA_EXFIL` (bit 13): a
`taint-data-exfiltration` forward finding receives `backwards-confirmed`
exactly like a `taint-unsanitised-flow` SQL/CMD/SSRF finding when its
demand walk reaches a Sensitive source.  The cap-routing logic in
`src/ast.rs` then surfaces the rule id correctly regardless of which
direction confirmed the flow.  See
`tests/backwards_analysis_tests.rs::demand_driven_suite` (the
`data_exfil` sub-case) and
`taint::backwards::tests::driver_walks_data_exfil_source_to_sink` for
the regression guards.

**Source**: [`src/taint/backwards.rs`](https://github.com/nyx-sec/nyx/blob/master/src/taint/backwards.rs).

---

## Constraint solving

**What it does.** Collects path constraints at each branch in SSA and
propagates them alongside taint. Prunes paths whose accumulated constraint
set is unsatisfiable; a taint flow guarded by `if x < 0 && x > 10` is
dropped rather than surfaced. Optionally delegates the satisfiability
check to Z3 with either the `smt` Cargo feature (vendored Z3) or `smt-system-z3` (system Z3 4.13.3 or newer).

**Why it helps.** Removes a class of FPs rooted in clearly-infeasible
control-flow combinations. Without path constraints, a taint flow that
only occurs when mutually-exclusive branches are simultaneously taken can
still produce a finding.

**How to turn it off.**

| Surface | Value |
|---|---|
| Config | `constraint_solving = false` under `[analysis.engine]` |
| CLI flag | `--no-constraint-solving` |
| Env var (legacy) | `NYX_CONSTRAINT=0` |

The SMT backend is a separate switch:

| Setting | CLI | Env | Default | Effect |
|---|---|---|---|---|
| `symex.smt` | `--no-smt` | `NYX_SMT=0` | on in Z3-enabled builds | Use Z3 for satisfiability checks |

**Limitations.** The default path-constraint domain is syntactic;
trivially-inconsistent pairs are caught without an SMT solver, but richer
algebraic unsatisfiability requires a Z3-enabled build. Without Z3,
Nyx ships a lightweight satisfiability check that catches literal
contradictions but not deeper reasoning.

**Source**: [`src/constraint/`](https://github.com/nyx-sec/nyx/tree/master/src/constraint/).

---

## Combining the switches

With no explicit profile, Nyx keeps the configured engine settings. `--engine-profile balanced` enables constraint solving, abstract interpretation, and context sensitivity. It disables symbolic execution, backwards analysis, and SMT. `fast` also disables those first three passes. `deep` enables them along with symbolic execution and backwards analysis. All explicit profiles turn SMT off unless you add `--smt` in a Z3-enabled build. Use `--mode ast` for pattern and standalone authorization checks. It skips forward taint, CFG structural findings, and the state analysis. [Detector modes](detectors.md#modes)
