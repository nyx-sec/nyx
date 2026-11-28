<div align="center">
  <img src="assets/nyx-readme-header.png" alt="NYX" width="640"/>

**A local-first security scanner with sandboxed dynamic verification and a browser UI. Scan your repo and triage in your browser, with no cloud and no account.**

[![crates.io](https://img.shields.io/crates/v/nyx-scanner.svg)](https://crates.io/crates/nyx-scanner)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)](https://www.rust-lang.org)
[![CI](https://img.shields.io/github/actions/workflow/status/nyx-sec/nyx/ci.yml?branch=master)](https://github.com/nyx-sec/nyx/actions)
[![Docs](https://img.shields.io/badge/docs-nyxscan.dev%2Fdocs-blue)](https://nyxscan.dev/docs/)

English · [简体中文](./README.zh-CN.md)
</div>


<p align="center"><img src="assets/screenshots/demo.gif" alt="Nyx browser walkthrough, from starting a scan to inspecting a finding and recording a triage decision" width="900"/></p>

## Scan a project

Install Nyx with Cargo, then run the static checks from the root of your repository.

```sh
cargo install --locked nyx-scanner
nyx scan . --no-verify
```

Cargo installs require Rust 1.89 or later. Prebuilt binaries are available for Linux, macOS and Windows. [Release downloads](https://github.com/nyx-sec/nyx/releases) · [Installation guide](docs/installation.md)

## Review a finding

Run `nyx serve .` to open the browser UI at `http://localhost:9700`. Start a scan in the UI, then open a finding to see the rule, its source location and the evidence behind it. For a data-flow finding, you can follow the value across files. If a request parameter reaches a database helper, for example, the path shows where to check whether the helper binds the value or incorporates it into the SQL text.

Severity describes the potential impact. Confidence describes how much evidence supports the finding. Eligible findings can also carry a runtime verification verdict. Record your decision and a note in the UI. With triage sync enabled (the default), Nyx writes decisions to `.nyx/triage.json`, which you can commit so teammates see the same review. [Browser UI guide](docs/serve.md)

## Terminal and CI

<p align="center"><img src="assets/screenshots/cli-scan.gif" alt="Nyx terminal scan showing finding locations and the path from source to sink" width="820"/></p>

Use the console for local review, JSON for scripts and SARIF for code-scanning dashboards. This command writes a SARIF report and exits with code 1 if an active finding has High severity.

```sh
nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
```

[GitHub Action](action.yml) · [CLI reference](docs/cli.md) · [Output formats](docs/output.md)

## How Nyx analyzes code

A full static scan uses two passes. The first parses files in parallel and summarizes what each function reads, returns and passes to other calls. The second uses those summaries to follow data across files. It works through the call graph in dependency order, analyzing independent files in parallel.

For example, `api.py` and `jobs.py` both call a helper in `storage.py`. Nyx can summarize all three files at once. Once the helper has been analyzed in the second pass, both callers can use its result.

```mermaid
---
config:
  flowchart:
    nodeSpacing: 20
    rankSpacing: 30
    padding: 12
    subGraphTitleMargin:
      top: 4
      bottom: 14
---
flowchart TB
    accTitle: Parallel work in a two-pass scan
    accDescr: Three files are summarized independently. Both callers can be analyzed in parallel after their shared helper.
    subgraph pass1["Pass 1 · parallel summaries"]
        readApi["api.py"]
        readDb["storage.py"]
        readJob["jobs.py"]
    end
    readApi --> callGraph["Build the call graph"]
    readDb --> callGraph
    readJob --> callGraph
    subgraph pass2["Pass 2 · check callees first"]
        helper["storage.py"] --> api["api.py"]
        helper --> job["jobs.py"]
    end
    callGraph --> pass2
    api --> findings["Rank findings for review"]
    job --> findings
```

For mutually recursive functions, Nyx refines the summaries until they stabilize or the analysis reaches its iteration limit. Alongside data flow, Nyx checks syntax patterns, control flow and resource lifetimes. [Detector guide](docs/detectors.md)

### Rescanning after an edit

Nyx builds a local SQLite index during the first scan. On the next scan, it can reuse a file’s findings when the contents and analysis settings match and the cross-file information it used is still valid.

In the example above, appending a comment to `storage.py` can leave both callers’ results reusable. If the helper starts passing an argument into a database query, Nyx rechecks callers that depended on that part of its summary, even when their own source files are untouched. Use `--index off` for a one-off scan or `--index rebuild` to rebuild the index.

## Language coverage

| Maturity | Languages |
| --- | --- |
| Stable | Python, JavaScript, TypeScript |
| Beta | Go, Java, PHP, Ruby, Rust |
| Preview | C, C++ |

Nyx follows calls within a supported language. Paths that cross a language boundary, depend on runtime reflection or involve deep pointer aliasing can be incomplete. The test corpus includes vulnerable and patched examples from published advisories. [Language coverage and limitations](docs/language-maturity.md) · [Benchmark results](tests/benchmark/RESULTS.md) · [CVE fixtures](tests/benchmark/cve_corpus/)

## Project

[Installation](docs/installation.md) · [Configuration](docs/configuration.md) · [Browser UI](docs/serve.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

<details>
<summary>Development and AI use</summary>

The core analysis engine is predominantly human-written. The project uses AI assistance for selected refactors, boilerplate, the frontend, documentation and test fixtures. Maintainers review changes and audit fixtures before merging.

</details>

Nyx is licensed under the GNU General Public License v3.0 or later. Distributors who enable the optional `smt` feature should include the MIT license for the bundled Z3 library. [License](LICENSE) · [Third-party notices](THIRDPARTY-LICENSES.html)
