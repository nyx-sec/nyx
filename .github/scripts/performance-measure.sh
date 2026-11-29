#!/usr/bin/env bash
# Usage: performance-measure.sh <base-sha> <head-sha> <out-dir> <express-checkout>
set -euo pipefail

base=$(git rev-parse --verify "$1^{commit}")
head=$(git rev-parse --verify "$2^{commit}")
out=$(mkdir -p "$3" && cd "$3" && pwd)
repo=$(git rev-parse --show-toplevel)
scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
bench=${PERF_BENCH:-pipeline}
rounds=${PERF_ROUNDS:-2}
[[ $rounds =~ ^[1-9][0-9]*$ ]] || { echo 'PERF_ROUNDS must be positive' >&2; exit 1; }
criterion=(--bench --noplot
  --warm-up-time "${PERF_WARMUP:-1}"
  --measurement-time "${PERF_MEASURE:-3}"
  --sample-size "${PERF_SAMPLES:-20}")
if [[ -n ${PERF_FILTER:-} ]]; then criterion+=("$PERF_FILTER"); fi

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/nyx-performance.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$repo/target}
rm -rf "$out/raw" "$out/logs"
mkdir -p "$out/raw" "$out/logs"

if [[ $bench == pipeline ]]; then
  corpus=${4:?supply the Express checkout used by the Performance workflow}
  mkdir "$work/corpus"
  git -C "$corpus" rev-parse HEAD > "$out/logs/express-revision.txt"
  git -C "$corpus" archive HEAD | tar -x -C "$work/corpus"
fi

extract() {
  git -C "$repo" archive "$1" "$2" | tar -x -C "$3"
}

build() {
  local role=$1
  # Both trees share a target dir and cargo tracks workspace crates by relative
  # path + mtime. Without fresh mtimes base can silently reuse head's build.
  find "$work/$role" -type f -exec touch {} +
  (cd "$work/$role" && cargo build --locked --profile bench --bin nyx --bench "$bench" \
    --message-format=json-render-diagnostics) \
    > "$work/$role-build.jsonl" 2> "$out/logs/$role-build.log" || return 1
  python3 - "$work/$role-build.jsonl" "$bench" "$work/$role" <<'PY'
import json, shutil, sys
path, bench, dest = sys.argv[1:]
wanted = {('bin', 'nyx'): dest + '.cli', ('bench', bench): dest + '.bin'}
for line in open(path, encoding='utf-8'):
    try:
        message = json.loads(line)
    except ValueError:
        continue
    target = message.get('target') or {}
    key = (next(iter(target.get('kind', [])), None), target.get('name'))
    if key in wanted and message.get('reason') == 'compiler-artifact' and message.get('executable'):
        shutil.copy2(message['executable'], wanted.pop(key))
if wanted:
    sys.exit(f'missing cargo executables: {list(wanted)}')
PY
}

for role in base head; do
  if [[ $role == base ]]; then revision=$base; else revision=$head; fi
  mkdir -p "$work/$role"
  extract "$revision" . "$work/$role"
  # build.rs stubs the web UI when frontend/ is missing instead of running npm.
  rm -rf "$work/$role/frontend"
done
rm -rf "$work/base/benches"
extract "$head" benches "$work/base"

if [[ $bench == pipeline ]]; then
  extract "$head" tests/dynamic_fixtures/chain_composer/python/flask_eval/app.py "$work/base"
  # Older bases predate the target and the adapter that exposes private AST
  # stages. Attach the same benchmark-only entry points to both engines.
  if ! grep -qx 'name = "pipeline"' "$work/base/Cargo.toml"; then
    printf '\n[[bench]]\nname = "pipeline"\nharness = false\n' >> "$work/base/Cargo.toml"
  fi
  if [[ ! -f "$work/base/src/ast/benchmark.rs" ]]; then
    printf '\n#[doc(hidden)]\npub mod benchmark;\n' >> "$work/base/src/ast.rs"
  fi
  mkdir -p "$work/base/src/ast"
  cp "$work/head/src/ast/benchmark.rs" "$work/base/src/ast/benchmark.rs"
fi

harness=shared
base_status=ok
head_status=ok
echo "::group::Build head"
build head || head_status=build-failed
echo "::endgroup::"
echo "::group::Build base"
if ! build base; then
  if [[ $bench == pipeline ]]; then
    base_status=build-failed
  else
    echo "head benches/ doesn't build against base, using base's own"
    mv "$out/logs/base-build.log" "$out/logs/base-shared-harness-build.log"
    harness=own
    rm -rf "$work/base/benches"
    extract "$base" benches "$work/base"
    build base || base_status=build-failed
  fi
fi
echo "::endgroup::"

if [[ $base_status != ok || $head_status != ok ]]; then rounds=0; fi
# Reverse pair order each round to balance the runner's warm-up and drift.
for ((round = 1; round <= rounds; round++)); do
  roles=(base head)
  if (( round % 2 == 0 )); then roles=(head base); fi
  for role in "${roles[@]}"; do
    echo "::group::Run $role, round $round"
    status=0
    raw="$out/raw/$role-$round"
    if [[ $bench == pipeline && $round == 1 ]]; then
      (cd "$work/$role" && "$work/$role.bin" --list ${PERF_FILTER:+"$PERF_FILTER"}) \
        > "$out/raw/$role-phases.txt" || status=$?
    fi
    if (( status == 0 )); then
      (cd "$work/$role" && CRITERION_HOME="$raw" "$work/$role.bin" "${criterion[@]}") \
        2>&1 | tee "$out/logs/$role-$round.log" || status=$?
    fi
    if [[ $bench == pipeline && $status == 0 ]]; then
      python3 "$scripts/performance_scans.py" --binary "$work/$role.cli" --corpus "$work/corpus" \
        --samples "${PERF_SCAN_SAMPLES:-3}" --output "$raw/scans.json" \
        2>&1 | tee -a "$out/logs/$role-$round.log" || status=$?
    fi
    if (( status != 0 )); then
      echo "::warning::$role round $round exited with $status"
      if [[ $role == base ]]; then base_status=run-failed; else head_status=run-failed; fi
    fi
    echo "::endgroup::"
  done
done

python3 "$scripts/performance-report.py" collect --raw "$out/raw" --output "$out/report.json" \
  --base "$base" --head "$head" --bench "$bench" --harness "$harness" --rounds "$rounds" \
  --base-status "$base_status" --head-status "$head_status"
