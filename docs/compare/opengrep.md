# Nyx and Opengrep

Opengrep is a local LGPL 2.1 scanner with structural and type-aware YAML rules. A rule can opt into analysis across functions in one file. To follow calls across files, use `taint_interfile` on the rule and `--enable-interfile` on the invocation. Nyx's standard static scan follows covered cross-file flows with built-in language rules and can save findings for local browser triage. [Opengrep taint mode](https://www.opengrep.dev/docs/rule-syntax/taint-mode.html) · [Nyx analysis design](../how-it-works.md)

## Evaluate a cross-file rule

Use a repository and a locally authored or appropriately licensed Opengrep rule pack. The command below assumes rules in `opengrep-rules.yml` enable `taint_interfile` where appropriate.

```sh
opengrep scan --config ./opengrep-rules.yml --enable-interfile --dataflow-traces --json . > opengrep.json
nyx scan . --no-verify --format json > nyx.json
```

Check the language and framework models, then compare source and sink locations on a known finding and a safe control in the same language. Record Opengrep's depth and timeout settings when evaluating longer call chains. Nyx's cross-file path can be incomplete on ambiguous calls, reflection, and language boundaries. [Opengrep flags](https://www.opengrep.dev/docs/flags.html) · [Nyx language maturity](../language-maturity.md)

A team with a YAML rule library can begin with Opengrep and assess compatibility against its own rules. A team evaluating Nyx can start with built-in checks, then model project-specific source, sink, and sanitizer functions in `nyx.conf`. [Nyx configuration](../configuration.md) · [Tool and version overview](../competitive-comparison.md)
