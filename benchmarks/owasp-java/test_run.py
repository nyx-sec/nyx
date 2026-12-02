"""Checks for report attribution, scoring, and target validation."""

import tempfile
import unittest
from pathlib import Path

import run


class ScoringTest(unittest.TestCase):
    def test_counts_each_file_once(self):
        cases = [("tp", {"positive": True}), ("fp", {"positive": False}),
                 ("missing", {"positive": True}), ("clean", {"positive": False})]
        scores = run.metrics(cases, {"tp": {"rule-one", "rule-two"}, "fp": {"rule-two"}})
        self.assertEqual(scores, {
            "tp": 1, "fp": 1, "fn": 1, "tn": 1,
            "precision": 0.5, "recall": 0.5, "false_positive_rate": 0.5,
        })

    def test_precision_is_null_without_positive_predictions(self):
        scores = run.metrics([("missing", {"positive": True})], {})
        self.assertIsNone(scores["precision"])
        self.assertIsNone(scores["false_positive_rate"])
        self.assertEqual(scores["recall"], 0)

    def test_generic_alert_maps_its_sink_bits(self):
        finding = {"id": "taint-unsanitised-flow (source 1:2)", "evidence": {"sink_caps": (1 << 1) | (1 << 7)}}
        self.assertEqual(run.nyx_cwes(finding, None), {79, 89})
        self.assertEqual(run.nyx_cwes({"id": "state-resource-leak", "evidence": finding["evidence"]}, None), set())

    def test_weak_algorithm_reports_distinct_cwes(self):
        with tempfile.TemporaryDirectory() as directory:
            source = Path(directory) / "Test.java"
            source.write_text('Cipher.getInstance(\n  "DES/CBC/PKCS5Padding");\n'
                              'Digest.getInstance("MD5");\n'
                              'Digest.getInstance("SHA1PRNG");\n', encoding="utf-8")
            alert = {"id": "java.crypto.weak_algorithm", "col": 8}
            self.assertEqual(run.nyx_cwes(alert | {"line": 1}, source), {327})
            self.assertEqual(run.nyx_cwes(alert | {"line": 3}, source), {328})
            self.assertEqual(run.nyx_cwes(alert | {"line": 4}, source), set())


class CoverageTest(unittest.TestCase):
    def setUp(self):
        self.stage = Path("/test-stage")
        self.log = "file walk complete, file_count: 1"
        self.targets = {"src/main/java/Only.java": "digest"}
        self.report = {
            "paths": {"scanned": ["/test-stage/src/main/java/Only.java"]},
            "errors": [],
            "skipped_rules": [],
        }

    def test_requires_identical_semgrep_path_set(self):
        run.validate_coverage(self.log, self.report, self.stage, self.targets)
        self.report["paths"]["scanned"] = ["src/main/java/Different.java"]
        with self.assertRaisesRegex(ValueError, "1 missing, 1 unexpected"):
            run.validate_coverage(self.log, self.report, self.stage, self.targets)

    def test_requires_matching_nyx_count(self):
        with self.assertRaisesRegex(ValueError, "Nyx file walk"):
            run.validate_coverage("file walk complete, file_count: 0", self.report, self.stage, self.targets)

    def test_rejects_semgrep_errors_and_skipped_rules(self):
        for key in ("errors", "skipped_rules"):
            with self.subTest(key=key), self.assertRaisesRegex(ValueError, "errors or skipped rules"):
                run.validate_coverage(self.log, self.report | {key: ["failed"]}, self.stage, self.targets)


if __name__ == "__main__":
    unittest.main()
