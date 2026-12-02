# Bounded symbolic execution for static findings

Nyx can reason about constraints on values along a candidate flow. For
example, a branch that requires mutually inconsistent conditions can make a
reported sink unreachable along that path. The analysis uses bounded static
models, including modeled string and numeric operations.

```sh
nyx scan . --explain-engine
nyx scan . --no-verify --symex --cross-file-symex --symex-interproc
```

Review engine settings with the first command. The second explicitly enables
symbolic analysis for eligible paths. An optional build with SMT support can
use Z3 when enabled. Unsupported operations, unresolved calls and budgets can
leave the result uncertain. Runtime verification is a separate stage.

[Analysis domains and budgets](../advanced-analysis.md) ·
[Engine flags](../cli.md#analysis-engine-toggles) · [Architecture](../architecture.md)
