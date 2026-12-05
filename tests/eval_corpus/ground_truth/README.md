# Ground truth files

The checked-in JSON files supply the expected labels for corpus evaluation. The optional SARD subset uses locally generated labels.

## OWASP Benchmark v1.2

The checked-in `owasp_benchmark_v1.2.json` has 2,740 records, one per BenchmarkTest file. Its first record is shown below.

```json
{"path": "src/main/java/org/owasp/benchmark/testcode/BenchmarkTest00001.java", "line": 0, "cap": "path_traversal", "vuln": true}
```

`path` is **relative to the corpus root** (the BenchmarkJava clone), with POSIX
separators. `tabulate.py` suffix-matches it against the absolute paths nyx
emits, so the committed JSON is portable: it matches whether the corpus lives at
`~/.cache/nyx/eval_corpus/owasp_benchmark_v1.2` on a laptop or at a CI checkout
path. `line` is `0` (the expected-results CSV does not pin a line; matching
falls back to file+cap).

Regenerate from `expectedresults-1.2beta.csv` shipped with the benchmark repo:
```sh
python3 tests/eval_corpus/owasp_gt_convert.py \
    --corpus-dir ~/.cache/nyx/eval_corpus/owasp_benchmark_v1.2 \
    --output     tests/eval_corpus/ground_truth/owasp_benchmark_v1.2.json
```

## NIST SARD subset

File: `nist_sard.json`

Same format. Source: SARD manifest XML converted with `python3 tests/eval_corpus/sard_gt_convert.py`.

## OWASP NodeGoat / OWASP Juice Shop (JS/TS — Track R.1)

Files: `nodegoat.json` (Express, `.js`), `juiceshop.json` (TypeScript, `.ts`).
Same four-field format as above; all records are `vuln: true`.

These two apps are intentionally vulnerable end to end, so — unlike OWASP
Benchmark — they ship no machine-readable per-file vuln labels and have no
benign-control files to pair against. The authoritative source is a curated
TOML manifest committed here, one `[[entry]]` per known-vulnerable handler
with a `note` citing why:

- `nodegoat.manifest.toml`
- `juiceshop.manifest.toml`

`manifest_gt_convert.py` turns a manifest into the committed `.json`:

```sh
python3 tests/eval_corpus/manifest_gt_convert.py \
    --manifest tests/eval_corpus/ground_truth/nodegoat.manifest.toml \
    --output   tests/eval_corpus/ground_truth/nodegoat.json
```

Pass `--corpus-dir <clone>` to validate every labelled path against a real
checkout. The converter exits non-zero if any path is missing, so a corpus
bump that moves a handler fails loudly instead of silently dropping recall.
The `nodegoat` and `juiceshop` jobs regenerate the labels against their configured corpus revisions and compare them with the checked-in JSON. [Evaluation workflow](../../../.github/workflows/eval.yml)

Because the manifests label canonical vulns only, recall (did nyx catch the
known vulns) is the meaningful metric; precision vs this partial ground
truth is informational. Gate 7 publishes per-cap precision/recall/confirmed
report-only by default (`NYX_JSTS_FLOOR_CAPS` empty), matching the OWASP
gate.

## Polyglot real corpora (Ruby/PHP/Python/Go/Rust — Track R.2)

Phase 29 wires the remaining language families into the same machinery, one
corpus per family, each with a curated `*.manifest.toml` → committed `*.json`:

- `railsgoat.{manifest.toml,json}` — OWASP RailsGoat (Rails, `.rb`).
- `dvwa.{manifest.toml,json}` — Damn Vulnerable Web Application (PHP). DVWA
  ships graded source variants (`source/{low,impossible}.php`), and the manifest labels four vulnerable examples and four benign controls.
- `dvpwa.{manifest.toml,json}` — Damn Vulnerable Python Web App (aiohttp,
  `.py`). Its parameterized DAO siblings are benign controls for the vulnerable queries. The manifest labels three positives and three controls.
- `gosec.{manifest.toml,json}` — the gosec Go SAST tool repo; the scannable,
  `// want`-annotated sample under `goanalysis/testdata` is the curated
  ground truth (gosec's string-embedded rule samples are not scannable, so
  they are deliberately unlabelled).
- `rustsec.{manifest.toml,json}` — RustSec advisory-db, a **negative
  control**. advisory-db ships advisory metadata, not vulnerable `.rs`
  source, so its committed ground truth is empty (`[]`) by construction. The
  manifest sets `negative_control = true` (mutually exclusive with
  `[[entry]]` tables); `manifest_gt_convert.py` emits the empty JSON and the
  row asserts the Rust scan/verify path runs at scale within wall-clock and
  Confirms nothing there (any Confirmed Rust finding is a false confirm).

Each corpus has its own job in the evaluation workflow. It converts the manifest, validates labeled paths, and compares the result with the committed JSON. Because each
corpus targets a single language, Gate 8 scopes tabulation to that language
(`tabulate.py --lang`) so the vendored third-party JavaScript these Ruby /
Python apps bundle does not pollute their per-cap metrics. Gate 8 publishes
per-cap precision/recall/confirmed report-only by default
(`NYX_POLYGLOT_FLOOR_CAPS` empty), matching the OWASP and JS/TS gates. See
`tests/eval_corpus/budget.toml` for the per-(cap,lang) gate policy.
