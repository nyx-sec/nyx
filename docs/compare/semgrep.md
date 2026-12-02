# Nyx and Semgrep

Semgrep Community Edition fits teams that already maintain YAML rules for structural checks and function-local taint. Semgrep Code uses the Pro Engine for cross-function analysis and adds configurable cross-file analysis where supported. Nyx's built-in static scan follows modeled flows across file boundaries and makes the recorded path available in its local browser UI or as SARIF. [Edition comparison](https://semgrep.dev/products/semgrep-vs-ce) · [Semgrep language matrix](https://docs.semgrep.dev/supported-languages) · [Nyx language coverage](../language-maturity.md)

## Evaluate on the same source tree

Run these commands from a repository root, with a local set of Semgrep rules you are permitted to use in `semgrep-rules/`.

```sh
semgrep scan --oss-only --config ./semgrep-rules --sarif --output semgrep.sarif .
nyx scan . --no-verify --format sarif > nyx.sarif
```

Record the version, rule revision, files scanned, and any skipped files or rules in each result. If you evaluate Pro, record its run separately with the exact engine settings, language, and cross-file mode. Compare results at the code location and behavior level since rule IDs and scope differ. Semgrep's LGPL-2.1 CE engine terms and its rule licenses are separate. Check the rule-pack terms before moving those files into a new tool or committing them to a repository. [Semgrep CLI reference](https://docs.semgrep.dev/cli-reference) · [Semgrep rules license](https://semgrep.dev/legal/rules-license/) · [Nyx output](../output.md)

Nyx 0.9.0 and Semgrep CE 1.169.0 have a pinned local Java benchmark. The Keycloak full-scan medians were 11.03 s and 30.67 s. The labeled OWASP Java subset showed higher precision for Nyx and higher recall for Semgrep CE with the configured rules. The report gives the counts, runtime settings, and corpus exclusions. [Full comparison and benchmark](../competitive-comparison.md#measured-results)
