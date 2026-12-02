# Nyx and Joern

Joern represents code as a code property graph and exposes it through a query language. Teams can use the interactive shell to inspect program structure and data flow, extend Joern's data-flow semantics, or run bundled queries with `joern-scan`. Nyx ships built-in checks and starts from a list of findings, each with recorded evidence to review. [Joern quickstart](https://docs.joern.io/quickstart/) · [Joern data flow semantics](https://docs.joern.io/dataflow-semantics/) · [Nyx detectors](../detectors.md)

## Evaluate graph queries and scanner findings

Choose the Joern frontend for your source language. Start with the official `joern-scan` walkthrough or import a supported checkout using the interactive CLI. Try `nyx scan . --no-verify` from that checkout to see Nyx's default static checks. Use the same file scope where possible. Compare what each tool reveals about the source, operation, intermediate calls, and framework semantics. [Joern Scan](https://docs.joern.io/scan/) · [Joern frontends](https://docs.joern.io/frontends/) · [Nyx language maturity](../language-maturity.md)

Joern is suited to exploratory graph queries and has frontends for binary analysis. Nyx's published language tiers describe source analysis. Try Nyx when the review task starts with default checks, a saved triage queue, or a standalone CI report. [Nyx output](../output.md) · [Tool and version overview](../competitive-comparison.md)
