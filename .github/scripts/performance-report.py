#!/usr/bin/env python3
"""Collect phase and scan medians into report.json, or render the report as markdown."""

import argparse
import html
import json
import pathlib
import re
import sys

MARKER = '<!-- nyx-performance -->'
NOISE_FLOOR = 5.0
STATUSES = {'ok', 'build-failed', 'run-failed'}


def valid_median(value):
    return type(value) in (int, float) and 0 < value <= sys.float_info.max


def phase_names(path):
    return {line.removesuffix(': benchmark') for line in path.read_text().splitlines()
            if line.endswith(': benchmark')}


def phase_partition(phases, worker):
    # Stable ordering keeps each benchmark on the same runner for all four samples.
    offset = 0 if worker == 'phases-a' else 1
    return sorted(phases)[offset::2]


def phase_filter(path, worker):
    phases = phase_partition(phase_names(path), worker)
    # Escape only Rust regex metacharacters. Python's re.escape also escapes spaces.
    escaped = [re.sub(r'([\\.^$|?*+()\[\]{}])', r'\\\1', phase) for phase in phases]
    return '^(' + '|'.join(escaped) + ')$' if escaped else 'a^'


def worker_statuses(args):
    # A worker may fail after writing some samples or before uploading its artifact.
    statuses = {'base': [], 'head': []}
    for worker in ('phases-a', 'phases-b', 'scans'):
        path = args.raw / f'{worker}.status'
        try:
            base, head, base_status, head_status = path.read_text().split()
            if (base, head) != (args.base, args.head) or {base_status, head_status} - STATUSES:
                raise ValueError('mismatched worker result')
        except (OSError, ValueError) as error:
            print(f'{path}: {error}', file=sys.stderr)
            base_status = head_status = 'run-failed'
        statuses['base'].append(base_status)
        statuses['head'].append(head_status)
    return {role: next((s for s in ('build-failed', 'run-failed') if s in values), 'ok')
            for role, values in statuses.items()}


def criterion_medians(directory):
    medians = {}
    for path in sorted(directory.rglob('new/benchmark.json')):
        name = json.loads(path.read_text())['full_id']
        estimates = json.loads((path.parent / 'estimates.json').read_text())
        if name in medians:
            raise ValueError(f'duplicate benchmark: {name}')
        medians[name] = estimates['median']['point_estimate']
    return medians


def read_round(directory, phase_list=None, workers=False):
    if workers:
        phases = phase_names(phase_list)
        other_listing = phase_list.with_name(phase_list.stem + '-b.txt')
        if phases != phase_names(other_listing):
            raise ValueError('phase discovery differs across workers')
        medians = {}
        for worker in ('phases-a', 'phases-b'):
            values = criterion_medians(directory / worker)
            if values.keys() != set(phase_partition(phases, worker)):
                raise ValueError(f'incomplete or misplaced Criterion results from {worker}')
            medians.update(values)
    else:
        medians = criterion_medians(directory)
    if not medians:
        raise ValueError('no Criterion measurements')
    if phase_list is not None:
        from performance_scans import CLI_CASES

        phases = phase_names(phase_list)
        if medians.keys() != phases:
            raise ValueError(f'Criterion results differ from selected phases: {sorted(phases ^ medians.keys())}')
        scans = json.loads((directory / 'scans.json').read_text())
        if not isinstance(scans, dict) or set(scans) != set(CLI_CASES):
            raise ValueError('incomplete Express CLI measurements')
        if medians.keys() & scans.keys():
            raise ValueError('duplicate scan measurement')
        medians.update(scans)
    if not all(valid_median(value) for value in medians.values()):
        raise ValueError('expected positive, finite timings in nanoseconds')
    return medians


def collect(args):
    arms = {}
    statuses = worker_statuses(args) if args.workers else {'base': args.base_status, 'head': args.head_status}
    rounds = 0 if 'build-failed' in statuses.values() else args.rounds
    for role, status in statuses.items():
        runs = []
        for round_ in range(1, rounds + 1):
            directory = args.raw / f'{role}-{round_}'
            try:
                phase_list = args.raw / f'{role}-phases.txt' if args.bench == 'pipeline' else None
                medians = read_round(directory, phase_list, args.workers)
                if runs and medians.keys() != runs[0].keys():
                    raise ValueError('benchmark set changed between rounds')
                runs.append(medians)
            except (OSError, KeyError, ValueError, TypeError) as error:
                print(f'{directory}: {error}', file=sys.stderr)
                status = 'run-failed'
        arms[role] = dict(status=status, runs=runs)
    if args.harness == 'shared' and all(arm['status'] == 'ok' for arm in arms.values()):
        base, head = arms['base']['runs'], arms['head']['runs']
        if not base or not head or base[0].keys() != head[0].keys():
            print('shared benchmark sets are empty or differ across revisions', file=sys.stderr)
            for arm in arms.values():
                arm['status'] = 'run-failed'
    report = dict(base=args.base, head=args.head, bench=args.bench, harness=args.harness, arms=arms)
    args.output.write_text(json.dumps(report, indent=1, allow_nan=False))
    return all(arm['status'] == 'ok' for arm in arms.values())


def load(path, base, head):
    """Return a validated report, or None. The file comes from PR code, so trust nothing."""
    try:
        if path.is_symlink() or path.stat().st_size > 1_000_000:
            return None
        report = json.loads(path.read_text())
        if not all(re.fullmatch(r'[0-9a-f]{40}', str(report[role])) for role in ('base', 'head')):
            return None
        if (base and report['base'] != base) or (head and report['head'] != head):
            return None
        if report['harness'] not in ('shared', 'own'):
            return None
        for arm in report['arms']['base'], report['arms']['head']:
            if arm['status'] not in STATUSES or not isinstance(arm['runs'], list):
                return None
            for run in arm['runs']:
                if not all(isinstance(name, str) and len(name) <= 200 and valid_median(value)
                           for name, value in run.items()):
                    return None
        return report
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return None


def escape(value):
    text = html.escape(str(value), quote=False).replace('\r', ' ').replace('\n', ' ')
    text = text.replace('|', '&#124;').replace('`', '&#96;')
    return re.sub(r'([\\\[\]()*_!~])', r'\\\1', text)


def duration(ns):
    for unit, scale in (('s', 1e9), ('ms', 1e6), ('µs', 1e3)):
        if ns >= scale:
            return f'{ns / scale:#.4g} {unit}'
    return f'{ns:#.4g} ns'


def spread(values):
    return (max(values) / min(values) - 1) * 100 if len(values) > 1 else 0.0


def rows(report):
    base_runs, head_runs = report['arms']['base']['runs'], report['arms']['head']['runs']
    names = sorted({name for run in base_runs + head_runs for name in run})
    own = report['harness'] == 'own'
    for name in names:
        before = [run[name] for run in base_runs if name in run]
        after = [run[name] for run in head_runs if name in run]
        if not before or not after:
            change = ('New' if own else 'Failed in base') if after else ('Removed' if own else 'Failed in PR')
            yield name, before, after, change, None
            continue
        percent = (min(after) / min(before) - 1) * 100
        band = max(NOISE_FLOOR, spread(before), spread(after))
        words = f'{abs(percent):.1f}% {"more" if percent > 0 else "less"} time'
        if percent == 0:
            yield name, before, after, 'No measured change', 'same'
        elif abs(percent) < band:
            yield name, before, after, f'⚪ {words} (noise)', 'same'
        elif percent > 0:
            yield name, before, after, f'🔴 {words}', 'slower'
        else:
            yield name, before, after, f'🟢 {words}', 'faster'


def render(args):
    report = load(args.report, args.base, args.head)
    lines = [MARKER, f'<!-- base: {args.base}; head: {args.head} -->', ''] if args.comment else []
    lines += ['### Performance check ⚡', '']
    run = f' See the [run]({args.run_url}).' if args.run_url else ''
    if report is None:
        lines.append(f'No usable benchmark results.{run}')
        return lines
    base, head = report['base'][:7], report['head'][:7]
    failures = []
    for status, message in [('build-failed', 'did not build'), ('run-failed', 'did not finish')]:
        failed = [label for role, label in [('base', 'base'), ('head', 'PR')]
                  if report['arms'][role]['status'] == status]
        if failed:
            failures.append(f'Benchmarks {message} for {" and ".join(failed)}.')
    if failures:
        lines.append(' '.join(failures) + run)
        return lines

    lines += [f'| Benchmark | Base {base} | PR {head} | Measured change |', '|---|---:|---:|---|']
    counts = dict(slower=0, faster=0, same=0)
    for name, before, after, change, verdict in rows(report):
        cells = [duration(min(values)) if values else 'Failed' for values in (before, after)]
        lines.append(f'| {escape(name)} | {cells[0]} | {cells[1]} | {change} |')
        if verdict:
            counts[verdict] += 1
    rounds = len(report['arms']['head']['runs'])
    note = (f'{counts["slower"]} slower, {counts["faster"]} faster, {counts["same"]} unchanged. '
            f'Median time per iteration, best of {rounds} alternating runs per benchmark on the same runner. '
            f'⚪ means the change is under {NOISE_FLOOR:g}% or under the gap between runs of the same revision.')
    if report['harness'] == 'own':
        note += " The PR's benches/ didn't build against base, so each side ran its own."
    lines += ['', f'<sub>{note}{run}</sub>']
    return lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)

    f = commands.add_parser('phase-filter', help='select alternating sorted Criterion phase IDs')
    f.add_argument('listing', type=pathlib.Path)
    f.add_argument('worker', choices=('phases-a', 'phases-b'))

    c = commands.add_parser('collect')
    c.add_argument('--raw', type=pathlib.Path, required=True)
    c.add_argument('--output', type=pathlib.Path, required=True)
    c.add_argument('--base', required=True)
    c.add_argument('--head', required=True)
    c.add_argument('--bench', required=True)
    c.add_argument('--harness', choices=('shared', 'own'), required=True)
    c.add_argument('--rounds', type=int, required=True)
    c.add_argument('--workers', action='store_true')
    c.add_argument('--base-status', choices=sorted(STATUSES), default='ok')
    c.add_argument('--head-status', choices=sorted(STATUSES), default='ok')

    r = commands.add_parser('render')
    r.add_argument('report', type=pathlib.Path)
    r.add_argument('--base', default='')
    r.add_argument('--head', default='')
    r.add_argument('--comment', action='store_true')
    r.add_argument('--run-url', default='')

    args = parser.parse_args()
    if args.command == 'phase-filter':
        print(phase_filter(args.listing, args.worker))
    elif args.command == 'collect':
        sys.exit(0 if collect(args) else 1)
    else:
        print('\n'.join(render(args)))


if __name__ == '__main__':
    main()
