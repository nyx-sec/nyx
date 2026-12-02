<div align="center">
  <img src="assets/nyx-readme-header.png" alt="" width="640"/>
</div>

# Nyx Scanner

Nyx Scanner is an open-source, local-first SAST scanner written in Rust, with cross-file taint analysis for multiple languages.

Follow untrusted data through functions and files to the operation that uses it. Review the trace in a local browser dashboard or export findings as JSON or SARIF. The GPL-3.0-or-later scanner includes cross-file analysis without a cloud account or paid analysis tier.

[![crates.io](https://img.shields.io/crates/v/nyx-scanner.svg)](https://crates.io/crates/nyx-scanner)
[![License: GPL-3.0-or-later](https://img.shields.io/badge/license-GPL--3.0--or--later-blue)](LICENSE)
[![CI](https://img.shields.io/github/actions/workflow/status/nyx-sec/nyx/ci.yml?branch=master)](https://github.com/nyx-sec/nyx/actions/workflows/ci.yml)

[Website](https://nyxsec.dev/scanner) · [Documentation](https://nyxsec.dev/docs/nyx/) · [Releases](https://github.com/nyx-sec/nyx/releases) · [简体中文](README.zh-CN.md)

## Install and run your first scan

Download a [prebuilt binary](https://github.com/nyx-sec/nyx/releases) for Linux, macOS, or Windows and put `nyx` on your `PATH`. With [cargo-binstall](https://github.com/cargo-bins/cargo-binstall), use `cargo binstall nyx-scanner`. To compile with Cargo, use `cargo install --locked nyx-scanner`. The [installation guide](docs/installation.md) covers target archives, checksums, attestations and upgrades.

```sh
nyx --version
nyx scan . --no-verify
nyx serve .
```

Run the scan from a repository root. In the browser at `http://127.0.0.1:9700`, choose **Start scan** and open a finding to see its source context. The [60-second example](docs/quickstart.md#try-a-scan-in-60-seconds) gives you a known finding to check after installation.

```text
password.py
  ● [LOW] Hashlib.sha1() uses a weak hash algorithm
      5:12  py.crypto.sha1  ·  Score 11  ·  Confidence Medium
```

<img src="assets/screenshots/docs/serve-finding-detail.png" alt="Nyx dashboard showing a finding, its source and sink, and its triage controls." width="900" loading="lazy"/>

## Follow data across files

In a two-file test, a handler passes a request value to a renderer in another module. The handler contains the source and the renderer contains the sink. A cross-file trace gives reviewers both locations and the call that connects them.

```text
Source  handler.js:4  req.query.title
Call    handler.js:4  render(res, req.query.title)
Sink    view.js:2     res.send(…)
```

[Run the static-only example](docs/features/cross-file-analysis.md) · [How taint analysis works](docs/features/taint-analysis.md)

## Language coverage

<!-- capabilities:languages:start -->
| Support tier | Languages |
| --- | --- |
| Stable | Python, JavaScript, TypeScript, Go, Java, PHP, Ruby, Rust |
| Preview | C, C++ |
<!-- capabilities:languages:end -->

[Language guides](docs/languages.md) describe what is modeled in every supported language, including framework examples and known blind spots. The [machine-readable capability catalog](docs/capabilities.json) records extensions, tiers and evidence links.

## What Nyx finds

| Analysis | Examples |
| --- | --- |
| Cross-file taint | SQL injection, cross-site scripting, server-side request forgery, path traversal, command injection, and unsafe deserialization |
| Authorization | Missing ownership checks or authorization guards in modeled routes |
| Resource state | Use-after-close, double-close, and some resource leaks |
| Syntax and API patterns | Weak cryptography, hardcoded secrets, and unsafe library calls |

[Rules and coverage](docs/rules.md) · [Custom sources, sinks and sanitizers](docs/configuration.md#custom-rules-for-a-nodejs-project)

## Run in CI

```sh
nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
```

The scan writes the report before returning exit code 1 for a finding at or above the threshold. See [CI integrations](docs/integrations.md) for GitHub Actions, GitLab CI and pre-commit examples, [output formats](docs/output.md) for JSON and SARIF schemas, and [the GitHub Marketplace listing](https://github.com/marketplace/actions/nyx-security-scanner) for the prebuilt action.

## Architecture and limits

Nyx parses source with Tree-sitter, lowers functions to control-flow graphs and static single assignment (SSA), and propagates function summaries over resolved calls. Bounded abstract interpretation and symbolic analysis refine selected flows. A local SQLite index can reuse findings and summaries when their inputs and dependencies are unchanged.

[Architecture](docs/architecture.md) · [Symbolic analysis](docs/features/symbolic-execution.md) · [Incremental scans](docs/features/incremental-scanning.md) · [Known limitations](docs/limitations.md)

Nyx has uneven framework coverage and can lose precision through reflection, unresolved dispatch, foreign-language calls, and deep pointer aliases. Static findings need review. Eligible findings can also receive a runtime verdict when the build and platform support verification.

## Benchmarks and comparisons

[Reproduce the benchmarks](docs/benchmarks.md) · [Compare scanners](docs/competitive-comparison.md) · [Public advisory regressions](docs/security-research.md)

## Privacy, licensing and contributions

Static scans and browser triage run locally. Static-only runs with `--no-verify` read target files and may store scan data in a local index. The dashboard can save review state to `.nyx/triage.json`. Runtime verification can execute a generated harness and fetch a sandbox image. SARIF can contain paths and source context, so treat an upload as sharing scan data. [Privacy and trust](docs/privacy.md) · [Runtime verification](docs/dynamic.md)

Nyx is licensed under [GPL-3.0-or-later](LICENSE). The optional Z3 solver has a [third-party notice](THIRDPARTY-LICENSES.html). See [Contributing](CONTRIBUTING.md), the [roadmap](ROADMAP.md), [AI policy](AI-POLICY.md), and [security policy](SECURITY.md).
