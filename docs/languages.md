# Nyx Scanner language coverage

Choose a language to see recognized source extensions, example frameworks,
analysis strengths, and a static review workflow. These tiers describe the
scope of static analysis. Runtime verification has its own coverage.

<!-- capabilities:languages:start -->
| Support tier | Languages | What to expect |
| --- | --- | --- |
| Stable | [Python](languages/python.md), [JavaScript](languages/javascript.md), [TypeScript](languages/typescript.md), [Go](languages/go.md), [Java](languages/java.md), [PHP](languages/php.md), [Ruby](languages/ruby.md), [Rust](languages/rust.md) | Broad source and sink coverage, rules that distinguish argument roles, and regression tests for how values flow through functions. Framework coverage varies by language. |
| Preview | [C](languages/c.md), [C++](languages/cpp.md) | Common library calls and direct flows are covered. An indirect call or a write through an aliased pointer can break the trace. |
<!-- capabilities:languages:end -->

[How tiers are assigned](language-maturity.md) · [Machine-readable capabilities](capabilities.json) ·
[Analysis limitations](limitations.md)
