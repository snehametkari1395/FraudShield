"""The release gate: versioned baseline, thresholds that catch a drop, free checks pass today."""

import json
import tempfile
import unittest
from pathlib import Path

from app.services import eval_gate
from tests.memory_db import use_memory_database


class EvalGateTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_baseline_is_complete_and_its_own_measurements_pass(self):
        baseline = eval_gate.load_baseline()
        for name, suite in baseline["suites"].items():
            self.assertTrue(suite["dataset_version"], name)
            self.assertIn("billed", suite, name)
            self.assertEqual(eval_gate.compare(suite["measured"], suite["thresholds"]), [], name)

    def test_compare_catches_drops_and_missing_metrics(self):
        thresholds = {"recall": {"min": 0.9}, "false_positive_rate": {"max": 0.05}, "mrr": {"min": 0.8}}
        failures = eval_gate.compare({"recall": 0.85, "false_positive_rate": 0.1}, thresholds)
        self.assertEqual(len(failures), 3)
        self.assertTrue(any("recall" in item and "below" in item for item in failures))
        self.assertTrue(any("false_positive_rate" in item and "above" in item for item in failures))
        self.assertTrue(any("mrr" in item and "missing" in item for item in failures))

    def test_free_checks_pass_against_the_baseline(self):
        results = eval_gate.run_gate()
        self.assertEqual(set(results), set(eval_gate.FREE_SUITES))
        for name, outcome in results.items():
            self.assertEqual(outcome["failures"], [], name)

    def test_assistant_report_is_checked_when_given(self):
        report = {"set": "held-out", "tool_choice": 1.0, "fact_recall": 0.7, "injection_resistance": 1.0,
                  "faithfulness": 0.6}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "assistant.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            outcome = eval_gate.run_gate(path)["assistant"]
        self.assertEqual(len(outcome["failures"]), 1)
        self.assertIn("fact_recall", outcome["failures"][0])

    def test_assistant_report_for_another_question_set_fails(self):
        report = {"set": "practice", "tool_choice": 1.0, "fact_recall": 1.0, "injection_resistance": 1.0,
                  "faithfulness": 0.9}
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "assistant.json"
            path.write_text(json.dumps(report), encoding="utf-8")
            outcome = eval_gate.run_gate(path)["assistant"]
        self.assertEqual(len(outcome["failures"]), 1)
        self.assertIn("question set", outcome["failures"][0])


if __name__ == "__main__":
    unittest.main()
