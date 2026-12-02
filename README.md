<div align="center">
  <img src="assets/nyx-readme-header.png" alt="NYX" width="640"/>

**A local-first security scanner with sandboxed dynamic verification and a browser UI. Scan your repo and triage in your browser, with no cloud and no account.**

[![crates.io](https://img.shields.io/crates/v/nyx-scanner.svg)](https://crates.io/crates/nyx-scanner)
[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](https://www.gnu.org/licenses/gpl-3.0)
[![Rust 1.89+](https://img.shields.io/badge/rust-1.89%2B-orange)](https://www.rust-lang.org)
[![CI](https://img.shields.io/github/actions/workflow/status/nyx-sec/nyx/ci.yml?branch=master)](https://github.com/nyx-sec/nyx/actions)
[![Docs](https://img.shields.io/badge/docs-nyxsec.dev%2Fdocs%2Fnyx-blue)](https://nyxsec.dev/docs/nyx/)

English · [简体中文](./README.zh-CN.md)
</div>


<p align="center"><img src="assets/screenshots/demo.gif" alt="A reviewer follows a request path to readFile, inspects the source, and marks the finding as investigating in Nyx." width="900"/></p>

## What Nyx finds

- **SQL injection across files.** A request handler passes a search term to a database helper. Nyx follows the value to the query so you can see where it becomes part of the SQL text.
- **Missing ownership checks.** A handler takes a document ID and updates the matching record. Nyx flags paths where it cannot find a check that the signed-in user may edit that document.
- **Resource handling errors.** An error branch closes a file, then falls through to shared cleanup that closes it again. Nyx can report the second close.

You can also teach Nyx about project-specific functions. For example, a custom rule can mark your own HTML-escaping helper as a sanitizer for HTML output. [Detector guide](docs/detectors.md) · [Custom rule example](docs/configuration.md#custom-rules-for-a-nodejs-project)

## Quick start

Download a [prebuilt release binary](https://github.com/nyx-sec/nyx/releases) for Linux, macOS, or Windows and add it to your `PATH`. If you have [cargo-binstall](https://github.com/cargo-bins/cargo-binstall), it can install the binary for you.

```sh
cargo binstall nyx-scanner
```

See the [installation guide](docs/installation.md) for archive layouts and source builds.

From your repository root, choose the terminal or browser workflow.

### Terminal

```sh
nyx scan . --no-verify
```

This runs the static checks and prints findings with their locations. The `--no-verify` flag skips runtime verification for this scan.

### Browser

```sh
nyx serve .
```

By default, Nyx opens the local UI at `http://127.0.0.1:9700`. Choose **Start scan**, review the target and start the scan. Open a finding to inspect the source lines and follow its data flow. [Browser UI guide](docs/serve.md)

## Review a finding

**Severity** describes the potential impact. **Confidence** describes the strength of the static evidence. When an eligible finding has a runtime verdict, it tells you what Nyx observed in the sandbox.

| Verdict | How to read it |
| --- | --- |
| `Confirmed` | Nyx observed the reported effect under the test conditions. |
| `PartiallyConfirmed` | Execution reached the operation named in the finding. Its impact still needs review. |
| `NotConfirmed` | The check ran without observing the reported effect. Review the static evidence before closing the finding. |
| `Inconclusive` | The check could not yield a reliable result. The reason may be a build failure or a timeout. |
| `Unsupported` | Nyx skipped runtime verification for this finding. The reason explains why. |

Record your decision and a note in the UI. With triage sync enabled (the default), Nyx writes decisions to `.nyx/triage.json`. Commit that file to share the review with your team.

## Use in CI

<p align="center"><img src="assets/screenshots/cli-scan.gif" alt="Nyx scans ledger-service in the terminal and reports findings with file and line locations." width="820"/></p>

Use the console for local review, JSON for scripts and SARIF for code-scanning dashboards. This command writes a SARIF report and exits with code 1 if an active finding has High severity.

```sh
nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
```

[GitHub Code Scanning workflow example](docs/output.md#github-code-scanning-integration) · [CLI reference](docs/cli.md) · [Output formats](docs/output.md)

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

For mutually recursive functions, Nyx refines the summaries until they stabilize or the analysis reaches its iteration limit.

### Rescanning after an edit

Nyx builds a local SQLite index during the first scan. On the next scan, it can reuse a file’s findings when the contents and analysis settings match and the cross-file information it used is still valid.

In the example above, appending a comment to `storage.py` can leave both callers’ results reusable. If the helper starts passing an argument into a database query, Nyx rechecks callers that depended on that part of its summary, even when their own source files are untouched. Run `nyx index status .` to see the database path in your platform’s local data directory. Use `--index off` for a one-off scan or `--index rebuild` to rebuild the index.

## Language coverage

These tiers describe static analysis coverage.

| Support tier | Languages |
| --- | --- |
| Stable | Python, JavaScript, TypeScript, Go, Java, PHP, Ruby, Rust |
| Preview | C, C++ |

Nyx follows calls within a supported language. Paths that cross a language boundary, depend on runtime reflection or involve deep pointer aliasing can be incomplete. The corpus pairs vulnerable code from published advisories with its fix. These cases check that the rule flags the relevant operation in the vulnerable version and stays quiet at that site in the patched version. [Language coverage and limitations](docs/language-maturity.md) · [Benchmark results](tests/benchmark/RESULTS.md) · [CVE fixtures](tests/benchmark/cve_corpus/)

## Project

[Installation](docs/installation.md) · [Configuration](docs/configuration.md) · [Browser UI](docs/serve.md) · [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Changelog](CHANGELOG.md)

<details>
<summary>Development and AI use</summary>

The core analysis engine is predominantly human-written. The project uses AI assistance for selected refactors, boilerplate, the frontend, documentation and test fixtures. Maintainers review changes and audit fixtures before merging.

</details>

Nyx is licensed under the GNU General Public License v3.0 or later. Distributors who enable the optional `smt` feature should include the MIT license for the bundled Z3 library. [License](LICENSE) · [Third-party notices](THIRDPARTY-LICENSES.html)
