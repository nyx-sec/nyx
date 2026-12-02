#!/usr/bin/env bash
# Measure: performance-measure.sh <base> <head> <out-dir> <express-checkout>
# Build a transferable executable pair: performance-measure.sh --build {base|head} <base> <head> <out-dir>
# PERF_BUILDS points the measurement step at artifacts from both build jobs.
set -euo pipefail

build_only=
if [[ ${1:-} == --build ]]; then
  build_only=${2:?supply base or head}
  [[ $build_only == base || $build_only == head ]] || { echo 'expected base or head' >&2; exit 1; }
  shift 2
fi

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
worker=${PERF_WORKER:-all}
case "$worker" in
  all|phases-a|phases-b|scans) ;;
  *) echo "unknown PERF_WORKER: $worker" >&2; exit 1 ;;
esac
if [[ $worker != all && $bench != pipeline ]]; then
  echo 'PERF_WORKER requires the pipeline benchmark' >&2; exit 1
fi

work=$(mktemp -d "${RUNNER_TEMP:-${TMPDIR:-/tmp}}/nyx-performance.XXXXXX")
trap 'rm -rf -- "$work"' EXIT
export CARGO_TARGET_DIR=${CARGO_TARGET_DIR:-$repo/target}
mkdir -p "$out/logs"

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

prepare() {
  local role=$1 revision=$head
  if [[ $role == base ]]; then revision=$base; fi
  mkdir -p "$work/$role"
  extract "$revision" . "$work/$role"
  # build.rs stubs the web UI when frontend/ is missing instead of running npm.
  rm -rf "$work/$role/frontend"
  if [[ $role == head ]]; then return; fi

  rm -rf "$work/base/benches"
  extract "$head" benches "$work/base"
  if [[ $bench == pipeline ]]; then
    extract "$head" tests/dynamic_fixtures/chain_composer/python/flask_eval/app.py "$work/base"
    # Older bases predate the target and adapter for private AST stages.
    if ! grep -qx 'name = "pipeline"' "$work/base/Cargo.toml"; then
      printf '\n[[bench]]\nname = "pipeline"\nharness = false\n' >> "$work/base/Cargo.toml"
    fi
    # The shared harness uses the public hooks, but each adapter depends on
    # its revision's private AST layout and must stay with that source tree.
    if [[ ! -f "$work/base/src/ast/benchmark.rs" ]]; then
      printf '\n#[doc(hidden)]\npub mod benchmark;\n' >> "$work/base/src/ast.rs"
      extract "$head" src/ast/benchmark.rs "$work/base"
    fi
  fi
}

use_base_benches() {
  rm -rf "$work/base/benches"
  extract "$base" benches "$work/base" || return 1
  harness=own
}

build_role() {
  local role=$1
  if build "$role"; then return 0; fi
  if [[ $role == head || $bench == pipeline ]]; then return 1; fi
  echo "head benches/ doesn't build against base, using base's own"
  mv "$out/logs/base-build.log" "$out/logs/base-shared-harness-build.log" || return 1
  use_base_benches || return 1
  build base
}

harness=shared
if [[ -n $build_only ]]; then
  rm -f "$out/$build_only.build" "$out/$build_only.bin" "$out/$build_only.cli"
  prepare "$build_only"
  build_role "$build_only"
  # Actions artifacts do not preserve file modes. Restore them at measurement time.
  mv "$work/$build_only.bin" "$work/$build_only.cli" "$out"
  printf '%s %s %s %s\n' "$base" "$head" "$bench" "$harness" > "$out/$build_only.build"
  exit 0
fi

rm -rf "$out/raw" "$out/logs"
run_logs="$out/logs"
if [[ $worker != all ]]; then run_logs="$run_logs/$worker"; fi
mkdir -p "$out/raw" "$run_logs"

if [[ $bench == pipeline && ( $worker == all || $worker == scans ) ]]; then
  corpus=${4:?supply the Express checkout used by the Performance workflow}
  mkdir "$work/corpus"
  git -C "$corpus" rev-parse HEAD > "$run_logs/express-revision.txt"
  git -C "$corpus" archive HEAD | tar -x -C "$work/corpus"
fi

base_status=ok
head_status=ok
for role in head base; do
  prepare "$role"
  if [[ -n ${PERF_BUILDS:-} ]]; then
    bundle=$PERF_BUILDS
    if [[ -d "$bundle/logs" && ( $worker == all || $worker == phases-a ) ]]; then
      cp -R "$bundle/logs/." "$out/logs/"
    fi
    if [[ -f "$bundle/$role.build" ]] &&
        read -r built_base built_head built_bench built_harness < "$bundle/$role.build" &&
        [[ $built_base == "$base" && $built_head == "$head" && $built_bench == "$bench" ]] &&
        [[ $built_harness == shared || ( $role == base && $built_harness == own ) ]] &&
        [[ -f "$bundle/$role.bin" && -f "$bundle/$role.cli" ]]; then
      cp "$bundle/$role.bin" "$bundle/$role.cli" "$work/"
      chmod +x "$work/$role.bin" "$work/$role.cli"
      if [[ $built_harness == own ]]; then use_base_benches; fi
      continue
    fi
    echo "::error::Missing or mismatched $role build for $base..$head"
  else
    echo "::group::Build $role"
    if build_role "$role"; then echo "::endgroup::"; continue; fi
    echo "::endgroup::"
  fi
  if [[ $role == base ]]; then base_status=build-failed; else head_status=build-failed; fi
done

if [[ $base_status != ok || $head_status != ok ]]; then rounds=0; fi
# Reverse pair order each round to balance the runner's warm-up and drift.
for ((round = 1; round <= rounds; round++)); do
  roles=(base head)
  if (( round % 2 == 0 )); then roles=(head base); fi
  for role in "${roles[@]}"; do
    echo "::group::Run $role, round $round"
    status=0
    raw="$out/raw/$role-$round"
    mkdir -p "$raw"
    if [[ $worker != scans ]]; then
      filter=${PERF_FILTER:-}
      listing="$out/raw/$role-phases.txt"
      if [[ $worker == phases-b ]]; then listing="$out/raw/$role-phases-b.txt"; fi
      if [[ $bench == pipeline && $round == 1 ]]; then
        (cd "$work/$role" && "$work/$role.bin" --list ${filter:+"$filter"}) > "$listing" || status=$?
      fi
      criterion_dir=$raw
      if [[ $worker == phases-* ]]; then
        criterion_dir=$raw/$worker
        filter=$(python3 "$scripts/performance-report.py" phase-filter "$listing" "$worker") || status=$?
      fi
      if (( status == 0 )); then
        (cd "$work/$role" && CRITERION_HOME="$criterion_dir" "$work/$role.bin" "${criterion[@]}" ${filter:+"$filter"}) \
          2>&1 | tee "$run_logs/$role-$round.log" || status=$?
      fi
    fi
    if [[ $bench == pipeline && $status == 0 && ( $worker == all || $worker == scans ) ]]; then
      python3 "$scripts/performance_scans.py" --binary "$work/$role.cli" --corpus "$work/corpus" \
        --samples "${PERF_SCAN_SAMPLES:-3}" --output "$raw/scans.json" \
        2>&1 | tee -a "$run_logs/$role-$round.log" || status=$?
    fi
    if (( status != 0 )); then
      echo "::warning::$role round $round exited with $status"
      if [[ $role == base ]]; then base_status=run-failed; else head_status=run-failed; fi
    fi
    echo "::endgroup::"
  done
done

# All workers use disjoint raw paths. The reporting job validates the union
# against the full list of phases and all six Express scenarios for each round.
if [[ $worker != all ]]; then
  printf '%s %s %s %s\n' "$base" "$head" "$base_status" "$head_status" > "$out/raw/$worker.status"
  [[ $base_status == ok && $head_status == ok ]]
  exit
fi

python3 "$scripts/performance-report.py" collect --raw "$out/raw" --output "$out/report.json" \
  --base "$base" --head "$head" --bench "$bench" --harness "$harness" --rounds "$rounds" \
  --base-status "$base_status" --head-status "$head_status"
