# How Nyx works

If you're going to act on a finding, it helps to know how the scanner got there. Source paths link to where the exact behaviour lives in the code.

## The pipeline

Full, CFG, and taint scans use two passes. With the default index, later scans can reuse results for files whose contents and cross-file dependencies still match. AST mode runs a single pass without cross-file taint analysis.

```mermaid
flowchart TD
    Walk["Walk file tree"] --> Pass1["Pass 1 per file<br/>tree-sitter parse, CFG, SSA"]
    Pass1 --> Summaries["Per-function summaries<br/>sources, sinks, sanitizers, returns, points-to"]
    Pass1 --> Hierarchy["Type hierarchy index<br/>extends, implements, impl-for, includes"]
    Summaries --> Global["GlobalSummaries map<br/>plus optional SQLite cache"]
    Hierarchy --> Global
    Global --> Pass2["Pass 2 per file<br/>cross-file context"]
    Pass2 --> Taint["Forward SSA taint worklist<br/>finite lattice, guaranteed convergence"]
    Pass2 --> Calls["Call precision<br/>k=1 inline, summaries, SCC fixed-point"]
    Taint --> Findings["Findings with evidence<br/>source, path, sink, engine notes"]
    Calls --> Findings
    Findings --> Rank["Rank and dedupe<br/>severity, confidence, score"]
    Rank --> Verify["Optional dynamic verification<br/>eligible findings"]
    Rank --> Emit
    Verify --> Emit["Emit<br/>console, JSON, SARIF, UI"]
```

Pass 1 runs per file. Tree-sitter parses it, then Nyx builds an intra-procedural control-flow graph, lowers it to SSA, and extracts a per-function summary of what the function does at its boundary: which arguments flow to sinks, which sources it reads, which sinks it calls, what taint it strips, what it returns. With indexing enabled, summaries persist to SQLite ([`src/summary/`](https://github.com/nyx-sec/nyx/tree/master/src/summary/), [`src/database.rs`](https://github.com/nyx-sec/nyx/blob/master/src/database.rs)).

The merge step combines per-file summaries into a global lookup. In pass 2, Nyx processes callees before their callers and can analyze independent files in parallel.

Pass 2 reanalyses each file with the global summaries available. The taint engine runs a forward dataflow worklist over the SSA. At a call it consults summaries to decide whether the call propagates taint, sanitizes it, or terminates the flow. A finding is produced when tainted data reaches a sink whose required capability is still set on the value.

With the index on, each pass-2 analysis also records which summaries it looked up and what it found ([`src/summary/deps.rs`](https://github.com/nyx-sec/nyx/blob/master/src/summary/deps.rs)). On the next scan a file is analysed again only when its bytes changed or one of those lookups now gives a different answer; otherwise its findings and summary updates are replayed from the index in the same call-graph order. Lookups that found nothing are recorded too, so adding a function in one file re-opens the callers that could not resolve it before. A call is recorded by what it resolved to rather than by every function sharing its name, so a new `Close` method in one package only re-opens the calls that now resolve to it. A callee body inlined from another file is compared with its positions taken relative to the function, so an edit that only moves the function down its file keeps its callers' results, unless a finding of theirs points inside it. A group of mutually recursive files is cached as one unit. Cross-file callee bodies are stored with their fingerprints and stay encoded in memory until an analysed file reads one, so a rescan that replays every file never decodes them.

Two extra layers tune precision around calls. Context-sensitive inlining (k=1) re-runs available callee bodies, including uniquely resolved cross-file callees, with the actual argument taint at the call site, so a helper called once with tainted input and once with sanitized input gets the right result for each call. The SCC fixed-point handles mutual recursion: when a group of functions forms a strongly-connected component in the call graph, the engine iterates summaries to a joint fixed-point (capped at 64 iterations). SCCs that span files are also handled.

When a method call has a receiver typed as a super-class, trait, or interface, hierarchy fan-out widens the resolved callee set to known implementations. A class diagram extracted in pass 1 (Java extends/implements, Rust impl-for, TS/JS extends, Python bases, Ruby includes, PHP extends/implements, C++ inheritance) feeds the index the call resolver consults during pass 2. Nyx keeps up to eight implementers at a call site. A flow through an omitted implementation can be missed.

A separate field-sensitive points-to pass tracks abstract locations down to the field level, so `c.mu.Lock()` is a lock on `Field(c, mu)` rather than on `c` as a whole. That distinction lets the resource-lifecycle and taint passes tell `obj.field = tainted; sink(obj.other_field)` apart from the conservative whole-variable approximation. Subscript reads and writes (`arr[i]`, `map[k] = v`) lower to synthetic `__index_get__` / `__index_set__` calls so the same container model handles them. Set `NYX_POINTER_ANALYSIS=0` to fall back to the pre-pointer-pass behaviour for baseline comparison.

Dynamic verification comes last. After ranking and deduplication, default builds request verification for eligible Medium- and High-confidence findings. Use `--no-verify` to run a static-only scan. The verifier runs a derived harness and records the result in `evidence.dynamic_verdict`. Each verdict describes the behavior observed under the harness conditions. A `NotConfirmed` finding stays open for review. [Verdict meanings](dynamic.md#verdicts)

## Optional analyses on top

The engine profile controls abstract interpretation, context sensitivity, constraint solving, symbolic execution, and backwards analysis. Field-sensitive points-to analysis has a separate environment switch. The hierarchy index is automatic. [Advanced analysis](advanced-analysis.md)

| Pass | Purpose | Default |
|---|---|---|
| Abstract interpretation | Carries interval and string prefix/suffix bounds alongside taint. Suppresses findings on proven-bounded integers and locked-prefix URLs | on |
| Context sensitivity | One level of inlining for locally or uniquely resolved cross-file callees | on |
| Field-sensitive points-to | Distinguishes `obj.field` from `obj` itself, so a tainted write to one field does not poison reads from another. Also gives the resource-lifecycle pass per-field locks | on |
| Hierarchy fan-out | When a method call's receiver is typed as a super-class, trait, or interface, considers up to eight known implementers | on |
| Constraint solving | Drops paths whose accumulated branch predicates are unsatisfiable. Optional Z3 backend with `smt` or `smt-system-z3` | on |
| Symbolic execution | Checks path feasibility. Default builds can include a symbolic witness when the sink value can be reconstructed | on |
| Backwards analysis | After the forward pass, walks backwards from each sink to confirm or invalidate the flow. Annotates findings as `backwards-confirmed`, `backwards-infeasible`, or `backwards-budget-exhausted` | off |

The defaults above apply when no engine profile overrides the configuration. An explicit `--engine-profile balanced` turns off symbolic execution. `deep` enables symbolic execution and backwards analysis. Individual CLI switches override the selected profile. [Engine profiles](advanced-analysis.md#combining-the-switches)

## Where bounds live

Static analysis at scale means choosing where to stop. Nyx's bounds are explicit:

| Bound | Limit | When it is hit |
|---|---|---|
| Inline depth | k=1 | Callees larger than the inline body-size cap fall back to summary-based resolution |
| SCC fixed-point | 64 iterations | The engine emits the best summary it has and records an `engine_note` on affected findings |
| Taint origin sets | 32 entries per SSA value (`--max-origins`) | Truncation is recorded as `OriginsTruncated` so you can see when precision was lost |
| Points-to sets | 32 heap objects (`--max-pointsto`) | Truncation is recorded as `PointsToTruncated` |
| Symbolic expression depth | 32 | Deeper expressions degrade to `Unknown` rather than growing without bound |

Findings whose engine notes indicate a bound was hit can be filtered with `--require-converged` for strict CI gates. The flag drops over-reports and bails; under-reports (where the emitted finding is still real but the result set is a lower bound) are kept.

## What you get out

Each finding identifies a rule and a code location. Taint findings can include source and sink locations and the recorded flow between them. State findings can describe a resource transition. Ranking, verification, and analysis limits contribute additional fields when available.

[Output formats](output.md) describes the JSON and SARIF schemas. [Known limitations](limitations.md) describes where coverage can be incomplete.
