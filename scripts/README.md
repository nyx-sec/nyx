# scripts

Local helpers for repo-wide checks and a couple of one-off tools.

| Script                   | What it does                                                                                  |
| ------------------------ | --------------------------------------------------------------------------------------------- |
| `fix.sh`                 | Apply all auto-fixes (clippy, fmt, eslint, prettier), then run tests.                         |
| `check.sh`               | Run Rust and frontend checks locally. Add `--bench` for release benchmark checks.                               |
| `cached-cargo-test.sh`   | Wrap `cargo test` with a source-hash cache; concurrent invocations of the same args share one run. |
| `capture-screenshots.mjs`| Capture the README, docs and website media against three saved scans. |
| `frame-screenshots.py`   | Wrap a PNG in the brand mint-cyan gradient. Called by `capture-screenshots.mjs` as its final phase, but can be run standalone. |

Fixers stream their output (so you can see what changed); tests run quietly and
only show output if they fail. Both scripts print a green/red summary at the end
and exit non-zero if any step failed.

## Usage

```bash
./scripts/fix.sh                # fix everything + run tests
./scripts/fix.sh --no-tests     # just apply fixes
./scripts/fix.sh --rust-only    # skip frontend
./scripts/fix.sh --frontend-only

./scripts/check.sh              # check Rust and frontend formatting, lint, and tests
./scripts/check.sh --rust-only
./scripts/check.sh --rust-only --bench
```

Scripts can be run from any directory; they resolve the repo root from their
own location.

## Cached cargo test

Wraps `cargo test`. The first run executes normally and records its output
keyed by source and test inputs, Cargo arguments, and the `RUST_*`, `CARGO_*`, and `NYX_*` environment. Later runs with the same key return the cached output and exit status. Concurrent callers share a single
cargo run via a mkdir lock.

```bash
./scripts/cached-cargo-test.sh --lib
./scripts/cached-cargo-test.sh --tests
FORCE_CARGO=1 ./scripts/cached-cargo-test.sh --lib   # bypass cache
```

Use it for full-suite invocations. Narrow per-test runs (`cargo test
some_function`) are fast on their own and just clutter the cache.

## Capture screenshots

Build Nyx with the current frontend, install the preview's pinned Playwright and Chromium, and have Python 3 with Pillow, ffmpeg, and freeze on PATH.

```sh
npm ci --prefix frontend
npm run build --prefix frontend
cargo build --release --locked
npm ci --prefix .github/ui-preview
(cd .github/ui-preview && npx playwright install chromium)
node scripts/capture-screenshots.mjs --all
```

The recorder starts a loopback server in a temporary home and scans three revisions of `ledger-service`. Chromium records the walkthrough as it happens, including pointer movement, clicks and scrolling. The tour pauses on the finding’s source and sink and on the changed lines from two saved scans. The combo opens with `nyx scan` in a copy of the same project. It prints the results continuously, pauses on the completed scan summary, then types `nyx serve` and opens the browser tour.

Use `--stills` for the UI screenshots, `--gif` for the browser tour, `--cli` for the terminal assets, or `--combo` for the terminal-to-browser tour. The default output is `assets/screenshots`. Set `NYX_BIN` to use another Nyx build or `OUT_DIR` to stage a set before copying it.

To also generate the website's unframed PNGs, WebPs, videos and poster, set `NYXSCAN_DIR` to the destination media directory.

```sh
NYXSCAN_DIR=../nyxscan.dev/assets/screenshots node scripts/capture-screenshots.mjs --all
```
