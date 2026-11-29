#!/usr/bin/env python3
"""Measure full static CLI scans of the pinned Express checkout."""

import argparse
import json
import os
import re
import shutil
import sqlite3
import stat
import statistics
import subprocess
import sys
import tempfile
import time
from contextlib import closing
from pathlib import Path

UNINDEXED = 'Scan/Express/Unindexed'
EMPTY_INDEX = 'Scan/Express/Empty index'
PREBUILT_INDEX = 'Scan/Express/Prebuilt index'
WARM_UNCHANGED = 'Scan/Express/Warm unchanged'
WARM_EDIT = 'Scan/Express/Warm one-file edit'
INDEX_BUILD = 'Index/Express/Build'
CLI_CASES = (INDEX_BUILD, UNINDEXED, EMPTY_INDEX, PREBUILT_INDEX, WARM_UNCHANGED, WARM_EDIT)


def prepare_state(binary, project, state):
    state.mkdir()
    # ProjectDirs uses HOME on macOS and XDG directories on Linux.
    env = {k: v for k, v in os.environ.items() if not k.startswith('NYX_')}
    env.update(HOME=str(state), RUST_LOG='error', XDG_CONFIG_HOME=str(state / 'config'),
               XDG_DATA_HOME=str(state / 'data'), XDG_CACHE_HOME=str(state / 'cache'))
    # Create the default config before timing the index or scan.
    subprocess.run([binary, 'index', 'status', project], env=env, cwd=project,
                   stdout=subprocess.DEVNULL, check=True)
    return env


def scan(binary, project, env, index, *, report_reuse=False):
    command = [binary, 'scan', project, '--mode', 'full', '--no-verify',
               '--index', index, '--format', 'json']
    # Only the pass-2 summary event has a 'reused' field in this module.
    scan_env = dict(env, NO_COLOR='1', RUST_LOG='nyx_scanner::commands::scan[{reused}]=info')
    with tempfile.TemporaryFile() as output, tempfile.TemporaryFile(mode='w+') as diagnostics:
        start = time.perf_counter_ns()
        run = subprocess.run(command, env=scan_env, cwd=project, stdout=output, stderr=diagnostics)
        elapsed = time.perf_counter_ns() - start
        diagnostics.seek(0)
        if run.returncode:
            sys.stderr.write(diagnostics.read())
            run.check_returncode()
        if report_reuse:
            counts = dict(re.findall(r'\b(reused|analysed)\s*[:=]\s*(\d+)\b', diagnostics.read()))
            if counts.keys() >= {'reused', 'analysed'}:
                detail = f"{counts['reused']} units reused, {counts['analysed']} analysed"
                if int(counts['reused']) == 0:
                    detail += ' (no cache hits)'
            else:
                detail = 'reuse counters unavailable'
            print(f'{WARM_UNCHANGED} — {detail}', file=sys.stderr)
        output.seek(0)
        if not isinstance(json.load(output).get('findings'), list):
            raise ValueError('scan did not produce a findings list')
    return elapsed


def indexed_hash(state, source):
    # Confirm the edited file actually participated, even for a scan with zero findings.
    databases = list(state.rglob('express.sqlite'))
    if len(databases) != 1:
        raise RuntimeError(f'expected one Express index under {state}, found {len(databases)}')
    with closing(sqlite3.connect(databases[0].as_uri() + '?mode=ro', uri=True)) as db:
        row = db.execute('SELECT hash FROM files WHERE path = ?', (str(source),)).fetchone()
    if not row or not row[0]:
        raise RuntimeError(f'index contains no digest for {source}')
    return row[0]


def measure_sample(binary, project, work, source, original, edited):
    indexed_state = work / 'indexed'
    env = prepare_state(binary, project, indexed_state)
    result = {UNINDEXED: scan(binary, project, env, 'off')}
    if any(indexed_state.rglob('express.sqlite')):
        raise RuntimeError('expected an empty index before the first indexed scan')

    result[EMPTY_INDEX] = scan(binary, project, env, 'auto')
    original_hash = indexed_hash(indexed_state, source)
    result[WARM_UNCHANGED] = scan(binary, project, env, 'auto', report_reuse=True)
    source.write_bytes(edited)
    result[WARM_EDIT] = scan(binary, project, env, 'auto')
    if indexed_hash(indexed_state, source) == original_hash:
        raise RuntimeError('indexed scan did not record the source edit')
    source.write_bytes(original)

    prebuilt_state = work / 'prebuilt'
    prebuilt_env = prepare_state(binary, project, prebuilt_state)
    start = time.perf_counter_ns()
    subprocess.run([binary, 'index', 'build', project], env=prebuilt_env, cwd=project,
                   stdout=subprocess.DEVNULL, check=True)
    result[INDEX_BUILD] = time.perf_counter_ns() - start
    indexed_hash(prebuilt_state, source)
    result[PREBUILT_INDEX] = scan(binary, project, prebuilt_env, 'auto')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, required=True)
    parser.add_argument('--corpus', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, required=True)
    args = parser.parse_args()
    if args.samples < 1:
        parser.error('--samples must be positive')
    binary = args.binary.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='nyx-scan-bench-') as tmp:
        work = Path(tmp).resolve()
        project = work / 'express'
        shutil.copytree(args.corpus, project, ignore=shutil.ignore_patterns('.git'))
        source = project / 'lib' / 'utils.js'
        source.chmod(source.stat().st_mode | stat.S_IWUSR)
        original = source.read_bytes()
        # Let the media-type helper used by lib/response.js accept outer whitespace.
        old = b'exports.normalizeType = function(type){\n'
        new = old + b'  type = type.trim();\n'
        if original.count(old) != 1:
            raise ValueError('expected the pinned Express normalizeType implementation')
        edited = original.replace(old, new)
        samples = []
        for _ in range(args.samples):
            with tempfile.TemporaryDirectory(dir=work) as sample:
                samples.append(measure_sample(binary, project, Path(sample),
                                              source, original, edited))
    medians = {name: statistics.median(sample[name] for sample in samples)
               for name in CLI_CASES}
    args.output.write_text(json.dumps(medians, indent=2, allow_nan=False) + '\n')


if __name__ == '__main__':
    main()
