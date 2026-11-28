<h1 align="center"><img src="assets/nyx-readme-header.png" alt="Nyx" width="560"></h1>

<p align="center">
  <a href="https://crates.io/crates/nyx-scanner"><img alt="Crates.io version" src="https://img.shields.io/crates/v/nyx-scanner.svg"></a>
  <a href="https://github.com/nyx-sec/nyx/actions/workflows/ci.yml"><img alt="CI status" src="https://img.shields.io/github/actions/workflow/status/nyx-sec/nyx/ci.yml?branch=master"></a>
  <a href="LICENSE"><img alt="GPL v3 or later" src="https://img.shields.io/badge/license-GPLv3%2B-blue.svg"></a>
</p>

Nyx is a local security scanner for source code. It follows data across function calls and files, checks how resources are acquired and released, and points reviewers to the lines behind each finding. Use it from the terminal, in CI, or through the browser UI. Scans run on your machine and require no account.

[Documentation](https://nyxscan.dev/docs/) · [Releases](https://github.com/nyx-sec/nyx/releases) · [简体中文](README.zh-CN.md)

## Scan a project

Prebuilt binaries are available for Linux, macOS and Windows. To install from Cargo, use Rust 1.89 or later. [Release downloads](https://github.com/nyx-sec/nyx/releases)

```sh
cargo install --locked nyx-scanner
```

Run the static checks from the root of the repository you want to review.

```sh
nyx scan . --no-verify
```

A finding includes the rule, location, severity and confidence. For a data-flow finding, follow the reported path from the input to the operation that uses it. This lets you check, for example, whether a request parameter supplies SQL text or is passed separately as a bound value. In the default build, eligible findings also go through runtime verification unless you pass `--no-verify`.

To review a project in the browser, run `nyx serve .` and start a scan from the UI. The server opens on the loopback interface at `http://localhost:9700`. You can inspect the evidence, compare scans and record triage decisions. With the default triage sync setting, those decisions are written to `.nyx/triage.json` in the repository so teammates can share them through version control.

<p align="center"><img src="assets/screenshots/overview.png" alt="Nyx scan overview with findings grouped by severity, issue category and affected file" width="820"></p>

## How a full static scan works

Both passes use parallel workers. In the first pass, Nyx parses files independently and summarizes what each function reads, returns and passes to other calls. Once those summaries are available, the second pass follows calls across files in dependency order. In the example below, the API handler and background job can be checked together once their shared storage helper has been analyzed.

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

Callers see their callees’ updated summaries. For mutually recursive functions, Nyx repeats the analysis until the summaries stabilize or it reaches an iteration limit. The same scan also checks syntax patterns, control flow and resource lifetimes. [Detector guide](docs/detectors.md)

## What happens after an edit

The first indexed scan builds its SQLite index as it analyzes the project. On the next run, Nyx reuses a result when the file contents and settings still match and every cross-file lookup it used gives the same answer. Nyx restores both the findings and the summary updates that later callers need. An edit to a helper can change a caller’s finding even if the caller’s file is untouched. Appending a comment to the helper can leave all its callers’ results reusable.

```mermaid
---
config:
  flowchart:
    nodeSpacing: 20
    rankSpacing: 30
    padding: 12
---
flowchart TB
    accTitle: How an indexed rescan decides what to reuse
    accDescr: A cached file or recursive group is reused if its contents and analysis inputs still match. Otherwise its findings and summaries are recomputed.
    unit["File or recursive group"] --> check{"Cache still valid?"}
    check -->|Yes| reuse["Replay cached results"]
    check -->|No| analyze["Recheck and save"]
    reuse --> callers["Continue to callers"]
    analyze --> callers
```

The indexing benchmarks on `master` measured the following wall times for repeat scans. The unchanged columns compare the previous index with the index that also reuses cross-file results. [Benchmark details and edit scenarios](https://github.com/nyx-sec/nyx/pull/131)

| Repository | Unchanged, previous index | Unchanged, current index | One-file edits, current index |
| --- | ---: | ---: | ---: |
| Gitea | 9.65 s | 🟢 1.15 s | 1.2–1.8 s |
| Strapi | 12.1 s | 🟢 1.6 s | 1.8–2.1 s |

Indexing is automatic. Use `--index off` for a one-off scan or `--index rebuild` to rebuild the project index. Nyx keeps the database in the platform’s local application data directory.

## Use in CI

To use High severity as your CI threshold, write the findings to SARIF and let Nyx set the job status. This command returns exit code 1 when an active finding reaches the threshold.

```sh
nyx scan . --no-verify --format sarif --fail-on HIGH > nyx.sarif
```

For integrations that consume individual findings, use `--format json`. The repository also includes a GitHub Action. [Action inputs and outputs](action.yml) · [CLI reference](docs/cli.md) · [Output formats](docs/output.md)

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
