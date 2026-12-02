# Quick start

After [installing Nyx](installation.md), point the scanner at a directory:

```bash
nyx scan ./my-project --no-verify
```

This runs the static checks and prints findings to the terminal. The first indexed scan builds a SQLite database in your platform's local data directory. Run `nyx index status ./my-project` to find its path. Later scans can reuse findings when the source, analysis settings, and cross-file dependencies still match. In a default build, omitting `--no-verify` also requests runtime verification for eligible Medium- and High-confidence findings.

## Try a scan in 60 seconds

After installation, copy this into a POSIX shell. The sample is scanned as
text and requires no Python interpreter or application dependencies.

```sh
demo=$(mktemp -d)
cat > "$demo/password.py" <<'PYTHON'
import hashlib


def hash_password(password):
    return hashlib.sha1(password.encode()).hexdigest()
PYTHON
nyx scan "$demo" --no-verify --index off --quiet
```

Expected output with Nyx 0.9.0, with the temporary directory name omitted:

```text
password.py
  ● [LOW] Hashlib.sha1() uses a weak hash algorithm
      5:12  py.crypto.sha1  ·  Score 11  ·  Confidence Medium
```

Use the [cross-file example](features/cross-file-analysis.md) to inspect
a source-to-sink trace next.

## What a finding looks like

<p align="center"><img src="assets/screenshots/cli-scan.png" alt="Nyx reports seven issues in ledger-service and shows that the output filters hid one Quality finding." width="900"/></p>

For a small example, consider a Rust function in `lib.rs`:

```rust
pub fn limit(value: Option<u32>) -> u32 {
    value.unwrap()
}
```

Run `nyx scan . --no-verify --mode ast --include-quality` in that directory. The finding appears under the file path:

```text
lib.rs
  ● [LOW] .unwrap() panics on None/Err
      2:11  rs.quality.unwrap  ·  Score 14  ·  Confidence High
```

The call at line 2, column 11 can panic if the caller passes `None`. Nyx has high confidence that the call is present. Its Low severity and Quality category describe its review priority. Taint findings can also show a source, a sink, and the path between them. [Output fields](output.md)

## Fail a CI job on High findings

```bash
nyx scan . --no-verify --fail-on HIGH --quiet
```

Exit 1 if any HIGH finding remains. `--quiet` keeps the report and errors while hiding routine status and progress.

## Emit SARIF for GitHub Code Scanning

```bash
nyx scan . --no-verify --format sarif > results.sarif
```

See the [GitHub Code Scanning workflow](output.md#github-code-scanning-integration).

## Filter findings

```bash
# Only HIGH findings
nyx scan . --no-verify --severity HIGH

# HIGH + MEDIUM
nyx scan . --no-verify --severity ">=MEDIUM"

# Drop anything below Medium confidence (useful for CI)
nyx scan . --no-verify --min-confidence medium

# Also drop findings the engine could not fully resolve (widened / bailed)
nyx scan . --no-verify --require-converged
```

`--require-converged` excludes findings marked with widening or an analysis failure. Findings marked only as under-reported remain eligible. Combine a filter with `--fail-on` to use the filtered findings as a CI gate.

## Skip work for a fast first pass

```bash
nyx scan . --mode ast --no-verify
```

AST mode runs tree-sitter patterns and framework authorization checks. It skips taint, state, and CFG findings. Use `--no-verify` to skip runtime verification in any analysis mode.

## Next

- [CLI reference](cli.md) for every flag and subcommand.
- [Configuration](configuration.md) for `nyx.local` overrides, profiles, and custom rules.
- [`nyx serve`](serve.md) for the browser UI, triage workflow, and scan history.
- [Language maturity](language-maturity.md) for per-language tier and known FP/FN patterns.
