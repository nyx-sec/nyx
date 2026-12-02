# Independent scanner benchmarks

## OWASP BenchmarkJava 1.2beta

The benchmark uses OWASP's published positive and negative labels. Both scanners
received the same 2,793 Java files, including 2,740 labeled cases and 53 helper
files. The runner stages tracked Java sources and checks Nyx's file-walk count
and Semgrep's scanned path set. Semgrep completed with zero scan errors or
skipped rules. Nyx logged its 64-symbol tracking limit on some functions.
[OWASP Benchmark](https://owasp.org/projects/benchmark) ·
[Pinned corpus](https://github.com/OWASP-Benchmark/BenchmarkJava/tree/2734ae486356765ea4e45393a28e20bcb5047f8c)

Nyx used the published 0.9.0 macOS ARM64 binary with built-in detectors and
indexing and verification disabled. Semgrep Community Edition 1.169.0 ran in
OSS mode with 48 Java rules selected from the pinned catalog by CWE metadata.
Both tools used four workers on an Apple M2 Max with 32 GB RAM and macOS 26.5.1.
[Nyx release](https://github.com/nyx-sec/nyx/releases/tag/v0.9.0) ·
[Semgrep release](https://pypi.org/project/semgrep/1.169.0/) ·
[Pinned rule catalog](https://github.com/semgrep/semgrep-rules/tree/a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2)

Each labeled file counts once. A positive prediction requires a matching file
and CWE. Nyx findings are mapped using their rule ID, sink capability, or
algorithm at the diagnostic span. Semgrep findings use the selected rule's CWE
metadata. The full score includes all eleven OWASP categories. The shared score
uses the nine categories mapped for both tools.

| Scope | Scanner | TP | FP | FN | TN | Precision | Recall | F1 | False positive rate |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All 2,740 cases | Nyx | 853 | 195 | 562 | 1,130 | 81.4% | 60.3% | 69.3% | 14.7% |
| All 2,740 cases | Semgrep CE | 1,118 | 552 | 297 | 773 | 66.9% | 79.0% | 72.5% | 41.7% |
| Shared 2,547 cases | Nyx | 853 | 195 | 443 | 1,056 | 81.4% | 65.8% | 72.8% | 15.6% |
| Shared 2,547 cases | Semgrep CE | 1,039 | 534 | 257 | 717 | 66.1% | 80.2% | 72.4% | 42.7% |

The Nyx 0.9.0 scoring map has no entry for trust boundary violations (CWE-501)
or missing Secure cookie flags (CWE-614). The shared categories include mapped
rules that returned zero matching alerts, including Nyx on XPath injection and
Semgrep CE on weak cryptography. Rules within a CWE can cover different APIs.
These scores measure case-level static detection on this Java suite.
[Per-CWE counts](assets/benchmarks/owasp-java-1.2beta-summary.json) ·
[Raw reports, per-case decisions, configuration, and checksums](assets/benchmarks/owasp-java-1.2beta-evidence.tar.gz)

### Reproduce the OWASP comparison

Use macOS ARM64 and Python 3.12. Unpack the Nyx release's
`nyx-aarch64-apple-darwin.zip` and set `NYX_BIN` to its `nyx` executable.
The runner verifies the Nyx executable and the Semgrep native engine against
their release digests. From the Nyx repository root, download the pinned source
and rules into a scratch directory.

```sh
work=$(mktemp -d)
python3.12 -m venv "$work/semgrep"
"$work/semgrep/bin/python" -m pip install semgrep==1.169.0

git init -q "$work/owasp"
git -C "$work/owasp" fetch --depth 1 \
  https://github.com/OWASP-Benchmark/BenchmarkJava.git 2734ae486356765ea4e45393a28e20bcb5047f8c
git -C "$work/owasp" checkout -q --detach FETCH_HEAD

git init -q "$work/semgrep-rules"
git -C "$work/semgrep-rules" fetch --depth 1 \
  https://github.com/semgrep/semgrep-rules.git a5ad1714f00c9f7fde980cab0ea1d6dc6d414fd2
git -C "$work/semgrep-rules" checkout -q --detach FETCH_HEAD

"$work/semgrep/bin/python" benchmarks/owasp-java/run.py \
  --owasp "$work/owasp" --nyx "$NYX_BIN" \
  --semgrep "$work/semgrep/bin/semgrep" --semgrep-rules "$work/semgrep-rules" \
  --output "$work/results"
python3 -m unittest discover -s benchmarks/owasp-java
```

The result bundle includes scanner JSON and diagnostics, exact commands,
installed package versions, per-file input digests, per-case predictions, and
the generated rule configuration. The two wall times in the bundle represent
one run per tool. The coverage harness and release CI track Nyx's own fixtures
separately. [Corpus evaluation workflow](https://github.com/nyx-sec/nyx/blob/master/.github/workflows/eval.yml) ·
[Language maturity](language-maturity.md)

## Keycloak 26.7.3 scan times

Both tools scanned the same 5,258 production Java files, totaling 647,509
lines, on the Apple M2 Max. The full-scan measurement includes CLI startup,
static analysis, and JSON output. Five pairs alternated Nyx 0.9.0 and
Semgrep CE 1.169.0 with 12 workers each. Nyx used `--index off` and
`--no-verify`. Semgrep CE ran 46 pinned Java rules. OS file caches followed
normal operation.
[Pinned Keycloak revision](https://github.com/keycloak/keycloak/commit/6d238b6558037085cc25c915893c3d301a80243e)

| Series | Workload | Samples | Median | Min–max |
| --- | --- | ---: | ---: | ---: |
| Full-scan comparison | Nyx, unindexed | 5 | 11.03 s | 10.73–11.39 s |
| Full-scan comparison | Semgrep CE, full scan | 5 | 30.67 s | 28.42–31.09 s |
| Nyx rescan experiment | Nyx, unindexed | 5 | 10.93 s | 10.70–11.44 s |
| Nyx rescan experiment | Nyx, warm index after one comment edit | 5 | 2.24 s | 2.17–2.26 s |

🟢 Nyx used 64.0% less elapsed time in the full-scan comparison. The 110 Nyx and
15 Semgrep CE alerts per run were unadjudicated.

The rescan experiment used the same staged tree and enabled broader warning
logs. A separate 14.12 s run seeded the Nyx index before the five warm samples.
Each sample changed one file hash and reused 5,171 of 5,172 pass-2 analysis
units. The warm measurements apply to Nyx.

A separate unindexed Nyx scan on the same 5,258 files recorded **3.25 GiB
peak RSS** for the scanner process. This is one macOS ARM64 sample from
Darwin's `wait4` resource usage.
[Timing records, target manifest, rule configuration, and RSS measurement](assets/benchmarks/keycloak-26.7.3-evidence.tar.gz)

### Reproduce the Keycloak timings

Extract the evidence archive and set `KEYCLOAK_CHECKOUT` to a clean checkout at
the pinned revision. Use the Nyx binary and Semgrep environment from the OWASP
setup.

```sh
tar -xzf keycloak-26.7.3-evidence.tar.gz
evidence="$PWD/keycloak-26.7.3"
"$work/semgrep/bin/python" "$evidence/replay/run-speed.py" \
  --nyx "$NYX_BIN" --semgrep "$work/semgrep/bin/semgrep" \
  --keycloak "$KEYCLOAK_CHECKOUT" --rules "$evidence/semgrep-rules.json" \
  --scratch "$work/keycloak-scratch" --output "$work/keycloak-full" \
  --ca-file /etc/ssl/cert.pem --jobs 12 --runs 5 --skip-warm

python3.12 "$evidence/replay/measure-nyx-rss.py" \
  --nyx "$NYX_BIN" --keycloak "$KEYCLOAK_CHECKOUT" \
  --manifest "$evidence/targets.tsv" --output "$work/keycloak-rss"
```

For the rescan experiment, use `--output "$work/keycloak-rescan"` and replace
`--skip-warm` with `--nyx-log-filter 'warn,nyx_scanner::commands::scan=info'`.
