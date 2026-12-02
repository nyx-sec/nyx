# Output Formats

Nyx supports three output formats, selected with `--format` or `output.default_format` in config.

## Console (default)

Human-readable, color-coded output to stdout. Status messages go to stderr.

File headings use paths relative to the scan root when possible. This finding appears when you run the quick start scan with `--include-quality`. [Quick start](quickstart.md#what-a-finding-looks-like)

```text
lib.rs
  ● [LOW] .unwrap() panics on None/Err
      2:11  rs.quality.unwrap  ·  Score 14  ·  Confidence High
```

### Severity indicators

| Tag | Color | Meaning |
|-----|-------|---------|
| `[HIGH]` | Red, bold | Critical, likely exploitable |
| `[MEDIUM]` | Orange, bold | Important, may be exploitable |
| `[LOW]` | Blue, bold | Informational: code quality or weak signal |

### Evidence fields

Taint and state findings carry structured evidence:

| Label | Meaning |
|-------|---------|
| Source | Where tainted data originated (function name + location) |
| Sink | Where the dangerous operation happens |
| Path guard | Type of validation predicate protecting the path |

### Dynamic verification

A failed harness derivation can appear as an inconclusive verdict.

```text
      Verification: inconclusive (could not derive a verification harness)
```

JSON includes the full verification result. [Dynamic verdict fields](#dynamic-verdict-object)

### Score

With attack-surface ranking enabled (the default), higher scores indicate higher review priority. The score combines severity with available evidence, including route exposure when known. [Detector overview](detectors.md)

### Rollup findings

High-frequency LOW Quality findings (e.g. `rs.quality.unwrap`) are grouped by `(file, rule)`:

```text
  ● [LOW] rs.quality.unwrap (38 occurrences)
      21:10  ·  Confidence High
      Examples: 21:10, 50:10, 79:10, 105:10, 134:10
      Run: nyx scan --show-instances rs.quality.unwrap
```

A rollup counts as one finding toward the LOW budgets. For a Quality rule, pass `--include-quality --show-instances <RULE>` to expand the group. The LOW budgets still apply. Use `--all` to disable both budgets and rollups.

### Scan summary

The final lines count displayed findings by severity and show how many findings the output filters hid.

```text
ledger: 3 issues  ·  1 high  ·  2 medium
Output filters  ·  195 hidden  ·  195 quality  ·  Show with --all
```

### Baseline comparison

With `--baseline`, the comparison counts each kind of change and lists changed findings by location. New findings and regressions appear in red, and resolutions appear in green. The text carries the same distinctions in plain output. JSON includes the full comparison under `verdict_diff`. SARIF sends the human-readable comparison to stderr.

```text
Baseline comparison  ·  1 new  ·  1 resolved  ·  4 unchanged
  src/import.rs:82  ·  rs.quality.unwrap  ·  + new (no verdict)
  src/ledger.rs  ·  rs.quality.unwrap  ·  - resolved (no verdict → removed)
```

---

## JSON

Machine-readable JSON object. The main keys are:

| Key | Type | Description |
|-----|------|-------------|
| `findings` | array | Finding objects |
| `chains` | array | Composed exploit chains, when emitted |
| `dynamic_verification` | object | Count of attached dynamic verdicts |
| `verdict_diff` | object | Baseline comparison, only when `--baseline` is used |

Selected fields from the same static scan:

```json
{
  "findings": [
    {
      "path": "/work/ledger/lib.rs",
      "line": 2,
      "col": 11,
      "severity": "Low",
      "id": "rs.quality.unwrap",
      "category": "Quality",
      "message": ".unwrap() panics on None/Err",
      "confidence": "High",
      "rank_score": 14.0,
      "rank_reason": [["severity", "10"], ["evidence", "1"], ["confidence", "3"]]
    }
  ],
  "chains": [],
  "dynamic_verification": {
    "total": 0,
    "confirmed": 0,
    "partially_confirmed": 0,
    "not_confirmed": 0,
    "inconclusive": 0,
    "unsupported": 0
  }
}
```

### Field descriptions

| Field | Type | Always present | Description |
|-------|------|----------------|-------------|
| `path` | string | yes | Reported file path. CLI scans can emit absolute paths |
| `line` | int | yes | 1-indexed line number |
| `col` | int | yes | 1-indexed column number |
| `severity` | string | yes | `"High"`, `"Medium"`, or `"Low"` |
| `id` | string | yes | Rule ID |
| `category` | string | yes | Finding category: `"Security"`, `"Reliability"`, or `"Quality"` |
| `path_validated` | bool | no | True if guarded by validation predicate |
| `guard_kind` | string | no | Predicate type (e.g. `"NullCheck"`, `"ValidationCall"`) |
| `message` | string | no | Human-readable description of the finding |
| `labels` | array | no | Array of `[label, value]` pairs for console display |
| `confidence` | string | no | Confidence level: `"Low"`, `"Medium"`, or `"High"` |
| `evidence` | object | no | Structured evidence (source/sink spans, state, notes) |
| `rank_score` | float | no | Attack-surface score (omitted when ranking disabled) |
| `rank_reason` | array | no | Score breakdown (omitted when ranking disabled) |
| `rollup` | object | no | Rollup data when findings are grouped (see below) |
| `stable_hash` | integer | no | 64-bit baseline key derived from rule ID, reported path, location, and sink capabilities |
| `finding_id` | string | no | Finding identifier used to reference taint paths |
| `alternative_finding_ids` | array | no | Identifiers of related taint paths |
| `exposure` | object | no | Route that can reach the finding |
| `triage_state`, `triage_note` | string | no | Repository review state and note, when present |
| `chain_member_of` | int | no | Stable hash of the emitted chain this finding belongs to |

Fields marked "no" are omitted when empty/null/false to keep output compact.

### Confidence levels

| Level | Meaning |
|-------|---------|
| `High` | Strong evidence for the reported condition, such as a definite state violation |
| `Medium` | Moderate signal: resource leak, path-validated taint, CFG structural |
| `Low` | Weak or degraded evidence, such as a possible resource leak |

### Evidence object

`evidence` carries structured provenance data:

| Field | Type | Description |
|-------|------|-------------|
| `source` | object | Source span (path, line, col, kind, snippet) |
| `sink` | object | Sink span (path, line, col, kind, snippet) |
| `guards` | array | Validation guard spans |
| `sanitizers` | array | Sanitizer spans |
| `state` | object | State-machine evidence (machine, subject, from_state, to_state) |
| `source_kind` | string | Classification of the taint source when known |
| `flow_steps` | array | Recorded steps from the source to the sink |
| `engine_notes` | array | Analysis events such as widening, truncation, or parse timeout |
| `notes` | array | Free-form notes (e.g. `"source_kind:UserInput"`, `"path_validated"`) |
| `dynamic_verdict` | object | Dynamic verification result, when verification ran or was skipped for a typed reason |

All fields are omitted when empty/null.

### Dynamic verdict object

`evidence.dynamic_verdict` uses this shape:

| Field | Type | Description |
|-------|------|-------------|
| `finding_id` | string | Stable 16-character hex finding id |
| `status` | string | `Confirmed`, `PartiallyConfirmed`, `NotConfirmed`, `Inconclusive`, or `Unsupported` |
| `triggered_payload` | string | Payload label for `Confirmed` verdicts |
| `reason` | object/string | Typed reason for `Unsupported` |
| `inconclusive_reason` | object/string | Typed reason for `Inconclusive` |
| `detail` | string | Extra build, sandbox, or policy detail |
| `attempts` | array | Per-payload attempt summaries |
| `toolchain_match` | string | `exact` or `drift` |
| `differential` | object | Vulnerable versus benign control result, when both ran |
| `hardening_outcome` | object | Process-backend hardening result, when recorded |

The top-level `dynamic_verification` object counts verdict statuses across the emitted findings:

```json
{
  "total": 4,
  "confirmed": 2,
  "partially_confirmed": 0,
  "not_confirmed": 1,
  "inconclusive": 0,
  "unsupported": 1
}
```

### Rollup object

Findings grouped from multiple occurrences carry a `rollup` field:

```json
{
  "rollup": {
    "count": 38,
    "occurrences": [
      { "line": 21, "col": 10 },
      { "line": 50, "col": 10 },
      { "line": 79, "col": 10 }
    ]
  }
}
```

| Field | Type | Description |
|-------|------|-------------|
| `count` | int | Total number of occurrences |
| `occurrences` | array | First N example locations (controlled by `rollup_examples`) |

---

## SARIF (Static Analysis Results Interchange Format)

SARIF 2.1.0 JSON, suitable for GitHub Code Scanning and other SARIF-compatible tools.

```bash
nyx scan . --format sarif > results.sarif
```

SARIF uses project-relative artifact URIs when possible. The output carries tool metadata (Nyx name and version), a rule entry per rule
ID with description and severity mapping, and one result per finding with
location, message, and properties. Result properties include `category` and
optionally `confidence`, `rollup.count`, and `nyx_dynamic_verdict`. A dynamic
verdict status, when present, is added as
`partialFingerprints.dynamic_verdict_status`. Rollup findings list example
locations in `relatedLocations`, and file paths referenced by findings are
emitted as artifacts.

### GitHub Code Scanning integration

Save this workflow as `.github/workflows/nyx.yml` in a repository with GitHub Code Scanning enabled. The Nyx action downloads the prebuilt release binary, runs the scan, and exposes the SARIF file for the upload step.

```yaml
name: Nyx
on: [push, pull_request]

permissions:
  actions: read
  contents: read
  security-events: write

jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - name: Scan with Nyx
        id: nyx
        uses: nyx-sec/nyx@v0.9.0
        with:
          args: --no-verify
      - name: Upload SARIF
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.nyx.outputs.sarif-file }}
```

If you set the action input `fail-on: HIGH`, the scan step can fail after
writing the SARIF file. To upload that report while keeping the severity
gate, add `if: ${{ !cancelled() && steps.nyx.outputs.sarif-file != '' }}`
to the upload step.

---

## Exit Codes

| Code | Meaning |
|------|---------|
| `0` | Successful scan with no gate violations |
| `1` | An active finding met `--fail-on`, or the command failed (for example, an unreadable path or invalid config) |
| `2` | A baseline `--gate` policy was violated, or the CLI rejected the arguments |
| Other non-zero | Command failure |

Without `--fail-on` or `--gate`, Nyx always exits `0` on a successful scan regardless of findings count.

---

## Repository Triage

`nyx scan` and `nyx serve` share `.nyx/triage.json` in the scan root. Its
fingerprints are portable, so committed triage decisions survive different
checkout paths in local runs and CI.

When the file exists, CLI scans apply it automatically:

- `open` and `investigating` findings remain active.
- `false_positive`, `accepted_risk`, `suppressed`, and `fixed` findings are
  excluded from output and `--fail-on` checks by default.
- `--show-suppressed` includes terminal triage findings and emits
  `triage_state` plus `triage_note` when present. They remain excluded from `--fail-on`.

`nyx serve` reads and writes the same file when triage sync is enabled, so
browser triage and CI gating use the same decisions.

---

## Severity Levels

| Level | Description | Typical rules |
|-------|-------------|---------------|
| **High** | Critical vulnerabilities, likely exploitable | Command injection, unsafe deserialization, banned C functions, taint-confirmed flows with user input sources |
| **Medium** | Important issues, may be exploitable with additional context | SQL concatenation, XSS sinks, reflection, unguarded sinks, resource leaks |
| **Low** | Informational: code quality or weak signals | Weak crypto algorithms, insecure randomness, `unwrap()`/`panic!()`, type-safety escapes |

### Non-production severity downgrade

By default, findings in non-production files are downgraded by one tier:

- High → Medium
- Medium → Low
- Low → Low (unchanged)

A file counts as non-production when its path **relative to the scan root** has:

- a directory such as `tests/`, `test/`, `__tests__/`, `fixtures/`, `vendor/`, `build/`, `scripts/`, `docs/`, `examples/`, `benches/` or `benchmarks/`;
- for Ruby and JS/TS files, a `spec/` directory (RSpec, Jasmine); for Ruby files, Cucumber's `features/step_definitions/` or `features/support/`;
- a test file name: `_test.go`, `_spec.rb`, `_test.rb`, `*.test.ts`, `*.spec.js`, `test_*.py`, `*_test.py`, `conftest.py`, `*Test.java`, `*Test.php`, and the other language conventions.

Directories above the scan root do not count, so scanning a checkout under `/opt/build/repo` or `~/test/app` keeps full severity.

The downgrade follows the file the flow was found in: a flow whose source is in a test file keeps the downgrade even when its reported location is the callee's sink in a production file.

Go auth findings (`go.auth.*`) are not reported in `_test.go` files: Go never builds them into a non-test binary, so no request can reach them. `--keep-nonprod-severity` reports them as well.

Use `--keep-nonprod-severity` to disable this behavior.

---

## Inline Suppressions

Suppress specific findings in source with `nyx:ignore` comments. Suppressed findings are excluded from output, severity counts, and `--fail-on` checks by default.

### Comment syntax

| Language | Comment styles |
|----------|---------------|
| Rust, C, C++, Java, Go, JS, TS | `// nyx:ignore ...` or `/* nyx:ignore ... */` |
| Python, Ruby | `# nyx:ignore ...` |
| PHP | `// nyx:ignore ...`, `# nyx:ignore ...`, or `/* nyx:ignore ... */` |

Directives work in every file extension Nyx scans for the language (`.jsx`, `.tsx`, `.cc`, `.cxx`, `.hpp`, `.hh`, and so on). Rust lifetimes (`&'static str`) on the same line do not hide a directive.

Inline suppressions apply to every scan front end: `nyx scan` (indexed or not) and `nyx serve`, where suppressed findings show with the `suppressed` status.

### Directive forms

```rust
let a = first.unwrap(); // nyx:ignore rs.quality.unwrap
// nyx:ignore-next-line rs.quality.unwrap
let b = second.unwrap();
```

- `nyx:ignore <RULE_ID>` suppresses findings on the **same line** as the comment.
- `nyx:ignore-next-line <RULE_ID>` suppresses findings on the **next line**.
- For taint findings, the primary line is the **sink line** (the `line` field in output).

### Rule ID matching

Matching is case-sensitive and exact after canonicalization.

- Comma-separated: `nyx:ignore rule-a, rule-b`
- Wildcard suffix: `nyx:ignore rs.quality.*` matches any ID starting with `rs.quality.`
- Taint IDs are canonicalized: `nyx:ignore taint-unsanitised-flow` matches `taint-unsanitised-flow (source 5:1)` (parenthetical suffix stripped).

### Console behavior

Suppressed findings are hidden entirely by default. With `--show-suppressed` they appear with a `[SUPPRESSED]` tag, and the summary includes the suppressed/triaged count.

### JSON / SARIF behavior

Both formats omit inline-suppressed findings by default. With `--show-suppressed`, JSON includes the following metadata. SARIF includes the result without the inline suppression metadata.

```json
{
  "suppressed": true,
  "suppression": {
    "kind": "SameLine",
    "matched_pattern": "taint-unsanitised-flow",
    "directive_line": 42
  }
}
```

### Exit code

Suppressed findings do **not** trigger `--fail-on`. A scan with only suppressed findings exits `0`.

---

## Rule ID Format

| Prefix | Detector | Example |
|--------|----------|---------|
| `taint-*` | Taint analysis | `taint-unsanitised-flow (source 5:11)` |
| `cfg-*` | CFG structural | `cfg-unguarded-sink`, `cfg-auth-gap` |
| `state-*` | State model | `state-use-after-close`, `state-resource-leak` |
| `<lang>.*.*` | AST patterns | `rs.memory.transmute`, `js.code_exec.eval` |

See the [Rule Reference](rules.md) for a complete listing.
