import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


REPORT = Path(__file__).with_name('performance-report.py')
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

    def collect(self, *, head_status='ok'):
        proc = subprocess.run([
            sys.executable, '-B', REPORT, 'collect', '--raw', self.raw, '--output', self.report,
            '--base', 'a' * 40, '--head', 'b' * 40, '--bench', 'pipeline', '--harness', 'shared',
            '--rounds', '1', '--base-status', 'ok', '--head-status', head_status,
        ], capture_output=True, text=True)
        return proc.returncode, json.loads(self.report.read_text())['arms']

    def test_complete_shared_results(self):
        code, arms = self.collect()
        self.assertEqual(code, 0)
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

    def test_failed_run_hides_deltas_even_with_measurements(self):
        code, arms = self.collect(head_status='run-failed')
        self.assertNotEqual(code, 0)
        self.assertTrue(arms['head']['runs'])
        comment = subprocess.check_output(
            [sys.executable, '-B', REPORT, 'render', self.report, '--comment'], text=True)
        self.assertIn('did not finish for PR', comment)
        self.assertNotIn('AST parsing', comment)
        self.assertNotIn('50.0%', comment)


if __name__ == '__main__':
    unittest.main()
