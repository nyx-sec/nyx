# Contributing to Nyx

Thank you for your interest in improving Nyx.

User-facing documentation lives at [nyxsec.dev/docs/nyx](https://nyxsec.dev/docs/nyx/); the source for those pages is in [`docs/`](docs/).

Please read our [Code of Conduct](CODE_OF_CONDUCT.md) before participating.

---

## Table of Contents

1. [Development Setup](#development-setup)
2. [Project Layout](#project-layout)
3. [How to Add a New AST Pattern](#how-to-add-a-new-ast-pattern)
4. [How to Add a New Taint Rule](#how-to-add-a-new-taint-rule)
5. [How to Add a New Language](#how-to-add-a-new-language)
6. [Testing](#testing)
7. [Pull Request Guidelines](#pull-request-guidelines)
8. [Bug Reports](#bug-reports)
9. [Feature Requests](#feature-requests)
10. [Release Process](#release-process)

---

## Development Setup

### Prerequisites

- Rust 1.89+ (edition 2024)
- Git
- Node.js and npm to build and test the browser UI under `frontend/`. CI uses Node 24. Use 24.15.0 or newer in that release line. The full supported range is in `frontend/package.json`.

Run `npm run typecheck` in `frontend/` for TypeScript 7. The `frontend/lint/` workspace supplies the TypeScript 6 API that ESLint’s parser requires.

### Building

```bash
git clone https://github.com/nyx-sec/nyx.git
cd nyx
(cd frontend && npm ci && npm run build)  # Build the UI embedded by nyx serve

cargo build            # Debug build
cargo build --release  # Release build
cargo install --path . # Install as `nyx` binary
```

### Running Quality Checks

The bundled script runs the local checks for each part of the project (fmt, Clippy, tests, and the
frontend checks), so it is the fastest local reproduction:

```bash
./scripts/check.sh              # Mirror CI: fmt + clippy + tests (+ frontend)
./scripts/check.sh --rust-only  # Skip the frontend checks
./scripts/fix.sh                # Auto-fix: cargo fmt + clippy --fix + prettier/eslint
```

Or run the steps individually:

```bash
cargo test --all-features                                  # Tests, incl. tests/ integration suite
cargo clippy --all-targets --all-features -- -D warnings   # Lint, warnings = errors
cargo fmt                                                  # Format code
cargo fmt -- --check                                       # Check formatting without modifying
```

> CI lints all targets and exercises the integration suite with all features.
> The older `cargo test --bin nyx` / `cargo clippy --all` commands skip the
> `tests/` integration suite and feature-gated code, so they can pass locally
> while CI fails. Prefer `./scripts/check.sh`.

> **Note**: The first build downloads and compiles tree-sitter grammars for all 10 languages. Subsequent builds are faster.

### Benchmarks

```bash
cargo bench --bench pipeline
cargo bench --bench scan_bench
```

The Performance PR check runs the `pipeline` phase benchmarks and times full static CLI scans of Express at the commit pinned in `.github/workflows/performance.yml`. It measures an unindexed scan, a first scan with an empty index, a first scan after `nyx index build`, an unchanged rescan, and a rescan after editing one source file. Index build time gets its own row. Cold and warm refer to the Nyx index. Each scan starts a new process. Phase timings include both individual stages and whole passes, so they overlap.

To compare two committed Nyx revisions locally, point the driver at a checkout of the pinned Express commit.

```bash
bash .github/scripts/performance-measure.sh origin/master HEAD results /path/to/express
```

The driver archives Express at its checkout's HEAD. By default it takes three samples per scan scenario in each of two rounds and reverses which Nyx revision runs first. Set `PERF_SCAN_SAMPLES` and `PERF_ROUNDS` to shorten a local run. The separate `scan_bench` target retains the focused regression benchmarks.

---

## Project Layout

> **New here?** [`docs/how-it-works.md`](docs/how-it-works.md) walks the analysis
> pipeline end to end (with a diagram), and [`docs/detectors/taint.md`](docs/detectors/taint.md)
> covers the taint engine. The easiest first contribution is usually a new AST
> pattern (see [below](#how-to-add-a-new-ast-pattern)): small, self-contained,
> and well templated.

```
src/
  main.rs                CLI entry point
  lib.rs                 Library re-exports (benchmarks, integration tests)
  cli.rs                 Clap command definitions
  commands/              Handlers for scan, index, surface, serve and other CLI commands
  ast.rs                 Entry points for both passes; tree-sitter parsing
  cfg/                   CFG construction from AST, type hierarchy
  cfg_analysis/          CFG structural detectors
    guards.rs            Unguarded sink detection (dominator analysis)
    auth.rs              Auth gap detection
    resources.rs         Resource leak detection
    error_handling.rs    Error fallthrough detection
    unreachable.rs       Unreachable security code detection
    rules.rs             Guard rules, auth rules, resource pairs
  ssa/                   SSA IR (lowering, optimization passes, const prop)
  taint/                 SSA-based taint engine (sole engine since 0.5.0)
    mod.rs               Facade + JS two-level solve
    domain.rs            Shared lattice types (VarTaint, Cap, TaintOrigin)
    ssa_transfer/        Block-level worklist, k=1 inline cache, gated sinks
    backwards.rs         Demand-driven backwards taint walk (opt-in)
    path_state.rs        Predicate tracking and contradiction pruning
  state/
    engine.rs            Generic monotone dataflow engine (Transfer<S: Lattice>)
    transfer.rs          DefaultTransfer: resource lifecycle + auth state
  summary/               FuncSummary, SsaFuncSummary, GlobalSummaries, hierarchy index
  abstract_interp/       Interval + string prefix/suffix domains
  pointer/               Field-sensitive points-to (Steensgaard-style)
  symex/                 Symbolic execution + witness generation
  constraint/            Path-constraint solving (optional Z3 via `smt` feature)
  auth_analysis/         Framework-specific authorization checks and route extraction
  suppress/              Inline `nyx:ignore` directive parsing
  labels/                Per-language label rules (one file per language)
  patterns/              Per-language AST pattern queries (one file per language)
  callgraph.rs           Call graph construction (petgraph), SCC, topo sort
  database.rs            SQLite indexing via r2d2 pool
  rank.rs                Attack-surface ranking
  fmt.rs                 Console output formatting
  output/                JSON and SARIF reports
  walk.rs                Parallel file walker (ignore crate, respects .gitignore)
  symbol/                Symbol interning (SymbolId)
  server/                `nyx serve` HTTP layer, routes, triage sync
  interop.rs             Cross-language interop edges
  engine_notes.rs        Direction-aware engine notes (UnderReport / OverReport / Bail)
  evidence.rs            Structured evidence emitted with each finding
  errors.rs              NyxError, NyxResult types
  utils/
    config.rs            TOML config loading, merging, Config struct
```

---

## How to Add a New AST Pattern

AST patterns are the simplest detector to add. Each pattern is a tree-sitter query that matches a structural code construct.

### Step-by-step

1. Pick the language file under `src/patterns/<lang>.rs`.

2. Choose the metadata:

   | Field | Options | Guidelines |
   |-------|---------|------------|
   | ID | `<lang>.<category>.<specific>` | e.g. `py.cmdi.os_popen` |
   | Tier | `A` or `B` | `A` = presence alone is high-signal; `B` = query includes a heuristic guard |
   | Severity | `High`, `Medium`, `Low` | High: command exec, deser, banned functions. Medium: SQL concat, reflection, XSS. Low: weak crypto, code quality. |
   | Category | See `PatternCategory` enum | `CommandExec`, `CodeExec`, `Deserialization`, `SqlInjection`, `PathTraversal`, `Xss`, `Crypto`, `Secrets`, `InsecureTransport`, `Reflection`, `MemorySafety`, `Prototype`, `CodeQuality` |

3. Write the tree-sitter query:

   ```rust
   Pattern {
       id: "py.cmdi.os_popen",
       description: "os.popen() shell command execution",
       query: r#"(call
                    function: (attribute
                      object: (identifier) @pkg (#eq? @pkg "os")
                      attribute: (identifier) @fn (#eq? @fn "popen")))
                  @vuln"#,
       severity: Severity::High,
       tier: PatternTier::A,
       category: PatternCategory::CommandExec,
       confidence: Confidence::High,
   },
   ```

   The query **must** capture a `@vuln` node. That node's span determines the reported location.

4. Test it:

   ```bash
   cargo test --all-features
   ```

5. Regenerate the rule tables with `cargo run --features docgen --bin nyx-docgen` and include the updated [rule reference](docs/rules.md).

### Tips

- Use the [tree-sitter playground](https://tree-sitter.github.io/tree-sitter/playground) to develop and test queries.
- Avoid duplicating taint coverage. If the same function is already a labeled sink in `src/labels/<lang>.rs`, the AST pattern is still useful for `--mode ast`, but use a distinct ID namespace. The dedup pass prevents exact-duplicate findings at the same location.
- Test against real-world code to check false positive rates before choosing a tier.

---

## How to Add a New Taint Rule

Taint rules define sources (where untrusted data enters), sinks (where dangerous operations happen), and sanitizers (where data is made safe).

### Step-by-step

1. Open the language file in `src/labels/<lang>.rs`.

2. Add an entry to the `RULES` slice:

   ```rust
   LabelRule {
       matchers: &["dangerouslySetInnerHTML"],
       label: DataLabel::Sink(Cap::HTML_ESCAPE),
       case_sensitive: true,
   },
   ```

3. Choose the right label type:

   | Type | Purpose | Example |
   |------|---------|---------|
   | `DataLabel::Source(cap)` | Introduces tainted data | `env::var`, `req.body` |
   | `DataLabel::Sanitizer(cap)` | Strips matching capability bits | `html_escape`, `encodeURIComponent` |
   | `DataLabel::Sink(cap)` | Dangerous operation requiring sanitization | `eval`, `innerHTML`, `Command::new` |

4. Choose capabilities:

   | Capability | When to use |
   |-----------|-------------|
   | `Cap::all()` | Sources that produce universally dangerous data |
   | `Cap::SHELL_ESCAPE` | Shell command injection sinks/sanitizers |
   | `Cap::HTML_ESCAPE` | XSS sinks/sanitizers |
   | `Cap::URL_ENCODE` | URL injection sinks/sanitizers |
   | `Cap::JSON_PARSE` | JSON parsing sanitizers |
   | `Cap::FILE_IO` | File I/O sinks |
   | `Cap::FMT_STRING` | Format string sinks |
   | `Cap::ENV_VAR` | Environment/config data sources |

5. Mind the matcher semantics:
   - Case-insensitive suffix matching by default.
   - If a matcher ends with `_`, it acts as a prefix match.
   - Multiple matchers in one rule are alternatives (any match triggers the rule).

### User-defined rules (no code change needed)

Users can add taint rules via config:

```toml
[[analysis.languages.javascript.rules]]
matchers = ["dangerouslySetInnerHTML"]
kind = "sink"
cap = "html_escape"
```

Or via CLI:

```bash
nyx config add-rule --lang javascript --matcher dangerouslySetInnerHTML --kind sink --cap html_escape
```

---

## How to Add a New Language

Adding a new language requires changes across several modules. Use an existing language (e.g. Go or Python) as a template.

### Checklist

1. Add `tree-sitter-<lang>` to `Cargo.toml`.

2. Register the parser in `ast.rs` (language detection from file extension, parser initialization).

3. Create `src/labels/<lang>.rs` with a `KINDS` map that maps tree-sitter node types to the internal `Kind` enum (`Block`, `If`, `While`, `For`, `Return`, `CallFn`, `CallMethod`, `Assignment`, etc.).

4. Add a `PARAM_CONFIG` constant specifying how to extract function parameters from the AST (field name for parameter list, node type for individual parameters, extraction field for parameter names).

5. Add `RULES` (sources, sinks, sanitizers) and `TERMINATORS` to the labels file.

6. Create `src/patterns/<lang>.rs` with a `PATTERNS` constant.

7. Update the registries:
   - `src/patterns/mod.rs`: add to the `REGISTRY` HashMap
   - `src/labels/mod.rs`: add to the `classify()` dispatch

8. Add the file extension mapping in `ast.rs`.

9. Write unit tests and add test fixtures.

---

## Testing

### Tests

Unit tests are inline `#[test]` blocks inside source modules; integration tests
live under `tests/`. Run everything the way CI does:

```bash
cargo test --all-features
```

### What to Test

- New AST patterns: the query matches the intended construct and does not match safe alternatives.
- New taint rules: source-to-sink flows are detected, and sanitizers neutralize findings.
- New CFG rules: guard dominance logic suppresses findings when guards are present.
- Edge cases: empty files, files with syntax errors (tree-sitter is error-tolerant), deeply nested structures.

### Linting

CI runs Clippy with strict settings. Before submitting:

```bash
cargo clippy --all-targets --all-features -- -D warnings
```

---

## Pull Request Guidelines

First-time contributors are welcome. If you are unsure where to start, open an issue and we can help identify a focused starter task.

1. Branch from `master`, with a descriptive branch name: `feat/add-kotlin-support`, `fix/false-positive-sql-concat`, `docs/update-rule-reference`.

2. Keep PRs focused: one logical change per PR.

3. Make sure CI passes. Run `./scripts/check.sh` (mirrors CI), or the steps individually:
   ```bash
   cargo test --all-features
   cargo clippy --all-targets --all-features -- -D warnings
   cargo fmt -- --check
   ```

4. Use [Conventional Commits](https://www.conventionalcommits.org/) for commit messages.
   ```
   feat(patterns): add Python subprocess.Popen pattern
   fix(taint): prevent false positive on sanitized innerHTML
   docs(rules): update JavaScript rule reference
   ```

5. Regenerate the [rule reference](docs/rules.md) after changing AST patterns. Update its hand-written descriptions when detector behavior changes.

6. Include test cases for any new detection rules.

7. Disclose material AI assistance in the PR description if the change was drafted, generated, or substantially refactored by an AI tool. One line is enough. See [AI-POLICY.md](AI-POLICY.md) for the full policy and the bar we hold AI-assisted contributions to.

---

## Bug Reports

Please [open an issue](https://github.com/nyx-sec/nyx/issues) for:

- Crashes or panics: include the backtrace (`RUST_BACKTRACE=1 nyx scan .`)
- False positives: include the minimal code snippet, rule ID, and Nyx version
- False negatives: describe what you expected Nyx to find and why
- Documentation errors: point to the specific page and what's wrong

---

## Feature Requests

We welcome well-motivated feature proposals. Please describe:

1. Problem statement: what pain point does this solve?
2. Proposed solution: high-level description, optionally with pseudo-code.
3. Alternatives considered: why existing functionality is not enough.

---

## Release Process

1. Update the crate version and lockfile, date the release entry in [CHANGELOG.md](CHANGELOG.md), and check that the Action's default scanner version in [action.yml](action.yml) matches the intended release.
2. Run `./scripts/check.sh` from a clean checkout. Build the embedded UI with `npm ci` and `npm run build` in `frontend/`, then run `cargo package --locked --allow-dirty --list` from the repository root. Verify the file list includes `src/server/assets/dist/index.html`. Cargo requires `--allow-dirty` to include the generated assets. Check that tracked source files still match the reviewed commit.
3. Tag the reviewed commit as `vX.Y.Z`, push the tag, and publish its GitHub Release. The [release workflow](.github/workflows/release-build.yml) starts when the release is published. It can also be dispatched manually for an existing release tag.
4. Verify the Linux, macOS and Windows archives, checksums, signatures and SBOM are attached to the release. Run `cargo publish --locked --allow-dirty` separately from the tagged source with its built UI.

---

## Security Issues

Please do **not** open public issues for security-sensitive bugs. See [SECURITY.md](SECURITY.md) for our responsible disclosure process.

---

## License

### Contributions are released under GPL-3.0-or-later

By submitting a pull request, patch, or other contribution to Nyx, you agree that your contribution will be released under the [GPL-3.0-or-later](./LICENSE), the same license as the project.

### Developer Certificate of Origin

We use the Developer Certificate of Origin (DCO). All commits must include a `Signed-off-by:` trailer, certifying that you wrote the code yourself or otherwise have the right to submit it under the project license.

Use `git commit -s` to add this automatically.

### Contributor License Agreement

Before your first contribution can be merged, you must sign the Nyx [Contributor License Agreement](./CLA.md).

The CLA does not transfer ownership of your work: you retain copyright to your contributions. It grants Nyx the rights needed to maintain, distribute, and evolve the project over time, including the flexibility to support long-term sustainability through future licensing or commercial offerings.

If you do not agree to these terms, please do not submit contributions to Nyx.
