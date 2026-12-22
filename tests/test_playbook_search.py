"""The assistant's playbook search must keep finding the right playbook."""

import unittest

from app.services.ai_evaluation import run_playbook_evaluation
from app.services.fraudshield import search_playbooks
from app.services.playbook_eval_set import PRACTICE_QUESTIONS, TEST_QUESTIONS
from tests.memory_db import use_memory_database


class PlaybookSearchTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_scores_do_not_drop_below_the_recorded_result(self):
        result = run_playbook_evaluation()
        self.assertEqual(result["practice"]["hit_at_1"], 1.0)
        self.assertGreaterEqual(result["test"]["hit_at_1"], 11 / 12 - 1e-9)
        self.assertEqual(result["test"]["hit_at_3"], 1.0)

    def test_sets_do_not_overlap_and_filler_words_match_nothing(self):
        self.assertFalse({q for q, _ in PRACTICE_QUESTIONS} & {q for q, _ in TEST_QUESTIONS})
        self.assertEqual(search_playbooks("what should we do about the"), [])


if __name__ == "__main__":
    unittest.main()
