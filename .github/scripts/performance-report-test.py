import json
import os
import re
import shutil
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPORT = Path(__file__).with_name('performance-report.py')
COMMENT_RENDERER = Path(os.environ.get('PERF_COMMENT_RENDERER', REPORT))
PHASES = ('Phase/AST parsing', 'Phase/CFG construction')
SCANS = ('Index/Express/Build',) + tuple('Scan/Express/' + case for case in (
    'Unindexed', 'Empty index', 'Prebuilt index', 'Warm unchanged', 'Warm one-file edit',
))


class PerformanceReportTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.raw = Path(temp.name)
        self.report = self.raw / 'report.json'
        for role, timing in [('base', 200), ('head', 100)]:
            root = self.raw / f'{role}-1'
            (self.raw / f'{role}-phases.txt').write_text(
                ''.join(f'{phase}: benchmark\n' for phase in PHASES))
            for phase in PHASES:
                result = root / phase / 'new'
                result.mkdir(parents=True)
                (result / 'benchmark.json').write_text(json.dumps({'full_id': phase}))
                (result / 'estimates.json').write_text(json.dumps({'median': {'point_estimate': timing}}))
            (root / 'scans.json').write_text(json.dumps(dict.fromkeys(SCANS, timing)))

    def collect(self, *, head_status='ok', workers=False):
        proc = subprocess.run([
            sys.executable, '-B', REPORT, 'collect', '--raw', self.raw, '--output', self.report,
            '--base', 'a' * 40, '--head', 'b' * 40, '--bench', 'pipeline', '--harness', 'shared',
            '--rounds', '1', '--base-status', 'ok', '--head-status', head_status,
            *(['--workers'] if workers else []),
        ], capture_output=True, text=True)
        return proc.returncode, json.loads(self.report.read_text())['arms']

    def test_complete_shared_results(self):
        code, arms = self.collect()
        self.assertEqual(code, 0)
        comment = subprocess.check_output(
            [sys.executable, '-B', COMMENT_RENDERER, 'render', self.report, '--comment'], text=True)
        self.assertIn('Phase/AST parsing', comment)
        self.assertIn('🟢', comment)
        for role, timing in [('base', 200), ('head', 100)]:
            self.assertEqual(arms[role], {'status': 'ok', 'runs': [dict.fromkeys(PHASES + SCANS, timing)]})

    def test_missing_phase_on_both_arms(self):
        for role in ('base', 'head'):
            (self.raw / f'{role}-1' / PHASES[1] / 'new/benchmark.json').unlink()
        code, arms = self.collect()
        self.assertNotEqual(code, 0)
        self.assertEqual([arm['status'] for arm in arms.values()], ['run-failed', 'run-failed'])

    def test_missing_scan_on_both_arms(self):
        for role in ('base', 'head'):
            path = self.raw / f'{role}-1/scans.json'
            scans = json.loads(path.read_text())
            del scans[SCANS[-1]]
            path.write_text(json.dumps(scans))
        code, arms = self.collect()
        self.assertNotEqual(code, 0)
        self.assertEqual([arm['status'] for arm in arms.values()], ['run-failed', 'run-failed'])

    def distribute(self):
        for role in ('base', 'head'):
            root = self.raw / f'{role}-1'
            listing = self.raw / f'{role}-phases.txt'
            (self.raw / f'{role}-phases-b.txt').write_bytes(listing.read_bytes())
            for worker in ('phases-a', 'phases-b'):
                pattern = subprocess.check_output(
                    [sys.executable, '-B', REPORT, 'phase-filter', listing, worker], text=True).strip()
                for phase in PHASES:
                    if re.fullmatch(pattern, phase):
                        dest = root / worker / phase
                        dest.parent.mkdir(parents=True)
                        shutil.move(root / phase, dest)
        for worker in ('phases-a', 'phases-b', 'scans'):
            (self.raw / f'{worker}.status').write_text(f'{"a" * 40} {"b" * 40} ok ok\n')

    def test_distributed_results_match_single_runner_report(self):
        expected = self.collect()
        self.distribute()
        self.assertEqual(self.collect(workers=True), expected)

    def test_phase_filter_matches_literal_ids(self):
        names = ['Phase/A+B', 'Phase/A.B', 'Phase/B (test)', 'Phase/C[1]']
        listing = self.raw / 'names.txt'
        listing.write_text(''.join(f'{name}: benchmark\n' for name in reversed(names)))
        for offset, worker in enumerate(('phases-a', 'phases-b')):
            pattern = subprocess.check_output(
                [sys.executable, '-B', REPORT, 'phase-filter', listing, worker], text=True).strip()
            for name in names + ['Phase/AAAB', 'Phase/AAB', 'Phase/C1']:
                self.assertEqual(bool(re.fullmatch(pattern, name)), name in names[offset::2])

    def test_phase_measured_on_different_workers_is_rejected(self):
        self.distribute()
        root = self.raw / 'head-1'
        old, new = root / 'phases-a' / PHASES[0], root / 'phases-b' / PHASES[0]
        shutil.move(old, new)
        code, arms = self.collect(workers=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(arms['head']['status'], 'run-failed')

    def test_lost_worker_and_build_failure_are_reported(self):
        self.distribute()
        (self.raw / 'scans.status').unlink()
        (self.raw / 'phases-a.status').write_text(f'{"a" * 40} {"b" * 40} build-failed ok\n')
        code, arms = self.collect(workers=True)
        self.assertNotEqual(code, 0)
        self.assertEqual(arms['base'], {'status': 'build-failed', 'runs': []})
        self.assertEqual(arms['head'], {'status': 'run-failed', 'runs': []})

    def test_failed_run_hides_deltas_even_with_measurements(self):
        code, arms = self.collect(head_status='run-failed')
        self.assertNotEqual(code, 0)
        self.assertTrue(arms['head']['runs'])
        comment = subprocess.check_output(
            [sys.executable, '-B', COMMENT_RENDERER, 'render', self.report, '--comment'], text=True)
        self.assertIn('did not finish for PR', comment)
        self.assertNotIn('AST parsing', comment)
        self.assertNotIn('50.0%', comment)


if __name__ == '__main__':
    unittest.main()
