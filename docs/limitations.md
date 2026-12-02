# Known limitations

A Nyx report describes evidence in the source files, analysis modes, and rules used for that scan. A clean report means the scan returned no findings under those settings. Dependency advisories, deployed IAM policies, and runtime configuration require their own evidence. [Browser coverage summary](serve.md#overview-and-health-score)

## Static coverage

| Boundary | What to check when evidence is incomplete |
| --- | --- |
| Files and rules | Confirm the file has a supported extension, is in scope, and fits the size limit. Compare the selected mode and any exclusions or output filters. [Scan configuration](configuration.md#scanner) · [Detector modes](detectors.md#modes) |
| Call resolution | Reflection, dynamic dispatch, and foreign-function boundaries can interrupt source-to-sink traces. C and C++ are Preview because of gaps in indirect calls, deep pointer aliasing, and array-element tracking. [Language maturity](language-maturity.md) |
| Framework and project conventions | Coverage depends on recognized route shapes, guard functions, and API argument roles. Project-specific helpers can require configured source, sink, sanitizer, or authorization matchers. [Authorization](auth.md) · [Custom rules](configuration.md#custom-rules-for-a-nodejs-project) |
| Analysis budgets | The engine bounds work such as recursion refinement, symbolic expression depth, and points-to sets. Check engine notes on affected findings for truncation or lower confidence. [Engine bounds](how-it-works.md#where-bounds-live) |

## Runtime evidence

Verification coverage also depends on the finding class, language, toolchain, and entry point. Docker and the host process backend provide different isolation. `Confirmed` describes an observed effect in the harness. When the harness drives the sink directly, review the original application's entry point and guards separately. `NotConfirmed`, `Inconclusive`, and `Unsupported` leave the static evidence available for review. [Verification verdicts](dynamic.md#verdicts) · [Sandbox backends](dynamic.md#sandbox-backends)

## Benchmark results

The checked-in benchmark tests agreement with fixture expectations, including vulnerable and patched versions. Use its per-language and per-rule breakdowns to identify the constructs exercised in the corpus. [Benchmark results](https://github.com/nyx-sec/nyx/blob/master/tests/benchmark/RESULTS.md) · [Language coverage](language-maturity.md#rule-coverage)
