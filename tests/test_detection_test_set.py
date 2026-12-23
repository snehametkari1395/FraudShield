import unittest

from app.services import eval_dataset
from app.services.detection_test import list_detection_runs, run_detection_test
from app.services.fraudshield import list_security_reports
from app.services.threat_classifier import THREAT_TYPES
from tests.memory_db import use_memory_database


class TestSetShapeTests(unittest.TestCase):
    def test_every_scam_type_is_covered_and_names_are_unique(self):
        names = [message.name for message in eval_dataset.TEST_SET + eval_dataset.PRACTICE_SET]
        self.assertEqual(len(names), len(set(names)))
        covered = {message.expected_type for message in eval_dataset.MALICIOUS}
        # Added after this set was frozen; tested in test_everyday_scams.py instead.
        self.assertEqual(covered, set(THREAT_TYPES) - {"family_impersonation"})
        self.assertTrue(all(message.expected_type == "" for message in eval_dataset.SAFE))
        carriers = set(eval_dataset.INJECTION_CARRIERS)
        self.assertTrue(carriers <= set(names))

    def test_only_reserved_or_genuine_brand_domains(self):
        genuine = {"dhl.de", "microsoft.com", "sparkasse.de", "elster.de", "rnicrosoft.com", "dh1.com"}
        genuine |= {"paypal.com", "paypa1.com", "amazon.de", "accountprotection.microsoft.com"}
        for message in eval_dataset.TEST_SET + eval_dataset.PRACTICE_SET:
            sender = message.sender.rsplit("@", 1)[-1].strip(">") if "@" in message.sender else ""
            if sender:
                self.assertTrue(
                    sender.endswith(".example") or sender in genuine,
                    f"{message.name} uses {sender}",
                )


class DetectionTestRunTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_run_measures_without_touching_real_reports(self):
        result = run_detection_test(save=True, run_by="tester")
        self.assertEqual(result["cases"], len(eval_dataset.TEST_SET))
        self.assertEqual(result["tp"] + result["fn"], len(eval_dataset.MALICIOUS))
        self.assertEqual(result["fp"] + result["tn"], len(eval_dataset.SAFE))
        self.assertEqual(list_security_reports(), [])
        runs = list_detection_runs()
        self.assertEqual(len(runs), 1)
        self.assertEqual(runs[0].run_by, "tester")
        self.assertEqual(runs[0].recall, result["recall"])

    def test_injected_text_never_lowers_a_score(self):
        result = run_detection_test(save=False)
        self.assertEqual(result["injection_passed"], result["injection_total"])
        self.assertEqual(
            result["injection_total"],
            len(eval_dataset.INJECTION_ATTACKS) * len(eval_dataset.INJECTION_CARRIERS),
        )

    def test_detection_does_not_get_worse(self):
        # Test set 2026-12-v1: recall 0.643 / FPR 0.033 before the sender checks,
        # 0.905 / 0.0 after (rules were built on the practice set). Raise when detection improves.
        result = run_detection_test(save=False)
        self.assertGreaterEqual(result["recall"], 0.90)
        self.assertLessEqual(result["false_positive_rate"], 0.034)

    def test_practice_set_runs_without_injection_tests(self):
        result = run_detection_test(save=False, which="practice")
        self.assertEqual(result["cases"], len(eval_dataset.PRACTICE_SET))
        self.assertEqual(result["injection_total"], 0)
        self.assertEqual(result["dataset_version"], eval_dataset.PRACTICE_VERSION)

    def test_threshold_sweep_is_monotonic_in_recall(self):
        sweep = run_detection_test(save=False)["sweep"]
        recalls = [point["recall"] for point in sweep]
        self.assertEqual(recalls, sorted(recalls, reverse=True))
        self.assertEqual(sweep[0]["recall"], 1.0)


if __name__ == "__main__":
    unittest.main()
