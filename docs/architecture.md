# Nyx Scanner architecture

Nyx is a Rust static analysis engine with a command-line interface and an embedded browser app. `nyx scan` and browser-initiated scans run the same analysis. The browser adds project history and interactive triage. [Browser UI](serve.md)

| Stage | What it produces |
| --- | --- |
| Source discovery | Files within the target and configured scan scope, classified by language. |
| Per-file analysis | Tree-sitter syntax trees, control-flow graphs, static single assignment (SSA) values, and summaries of function inputs, outputs, and effects. |
| Cross-file analysis | A call graph and refined summaries. Callees are analyzed before callers where possible. Mutually recursive groups are refined within an iteration limit. |
| Finding assembly | Ranked and deduplicated findings. Data-flow findings can carry source and sink locations, intermediate steps, and engine notes. |
| Runtime verification | When enabled, a verdict for an eligible finding based on behavior observed in a derived harness. |

Full, CFG, and taint scans use the two-pass pipeline. AST mode uses syntax patterns and standalone framework authorization checks. Run `nyx scan --explain-engine` to see which analyses your flags and build enable. [Scan modes](detectors.md#modes) · [Pipeline and call resolution](how-it-works.md#the-pipeline)

## Summary reuse

With the index enabled, SQLite stores file summaries, findings, and the lookups each second-pass analysis used. Reuse depends on source contents, analysis settings, and the results of those lookups. Adding a function can cause Nyx to recheck a caller that previously could not resolve it, even when the caller’s bytes are unchanged. [Incremental scanning](features/incremental-scanning.md) · [Dependency recording](https://github.com/nyx-sec/nyx/blob/master/src/summary/deps.rs)

## Engine source map

| Component | Source |
| --- | --- |
| File parsing and per-language lowering | [AST processing](https://github.com/nyx-sec/nyx/blob/master/src/ast.rs), [CFG](https://github.com/nyx-sec/nyx/tree/master/src/cfg), [SSA](https://github.com/nyx-sec/nyx/tree/master/src/ssa) |
| Scan orchestration and call ordering | [Scan command](https://github.com/nyx-sec/nyx/blob/master/src/commands/scan.rs), [call graph](https://github.com/nyx-sec/nyx/blob/master/src/callgraph.rs) |
| Flow evidence and findings | [Taint engine](https://github.com/nyx-sec/nyx/tree/master/src/taint), [evidence model](https://github.com/nyx-sec/nyx/blob/master/src/evidence.rs), [output](https://github.com/nyx-sec/nyx/tree/master/src/output) |
| Optional runtime checks | [Dynamic verification](https://github.com/nyx-sec/nyx/tree/master/src/dynamic) |

[Advanced analysis](advanced-analysis.md) explains path feasibility, abstract interpretation, and context sensitivity. [Known limitations](limitations.md) describes what can interrupt an analysis or make evidence incomplete.
