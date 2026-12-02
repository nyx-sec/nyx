# Nyx and Corgea Sighthound

Sighthound is a standalone MIT-licensed Rust scanner with tree-sitter parsers, rule packs, and RON files for custom pattern and taint rules. Its 1.0 tag documents multi-file taint. The current project describes multi-file taint as an area to harden further. Nyx also ships tree-sitter-based static analysis, with call-graph summaries, indexed rescans, and local browser triage. [Sighthound 1.0](https://github.com/Corgea/Sighthound/blob/1.0/README.md) · [Sighthound main](https://github.com/Corgea/Sighthound) · [Nyx analysis design](../how-it-works.md)

## Evaluate the bundled rules

With each CLI installed, run from the same checkout and save JSON output for comparison.

```sh
sighthound --output-format json . > sighthound.json
nyx scan . --no-verify --format json > nyx.json
```

Check the scanned-file and bundled-rule coverage for your language. A parser can support a file type with little or no bundled rule coverage. For integration, confirm the Sighthound version you install supports the output you need. The 1.0 documentation lists JSON, text, and CSV, while current main documents SARIF. Choose a RON-based evaluation if maintaining Sighthound rule packs matters to your team. Try Nyx's local UI if you want to compare runs and keep review decisions alongside the repository. [Sighthound tag documentation](https://github.com/Corgea/Sighthound/blob/1.0/README.md) · [Nyx browser guide](../serve.md) · [Tool and version overview](../competitive-comparison.md)
