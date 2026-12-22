"""The assistant's playbook search must keep finding the right playbook."""

import unittest

from app.services.ai_evaluation import run_playbook_evaluation
from app.services.fraudshield import search_playbooks
from app.services.playbook_eval_set import PRACTICE_QUESTIONS, PRACTICE_QUESTIONS_2, TEST_QUESTIONS, TEST_QUESTIONS_2
from tests.memory_db import use_memory_database


class PlaybookSearchTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_scores_do_not_drop_below_the_recorded_result(self):
        result = run_playbook_evaluation()
        self.assertEqual(result["practice"]["hit_at_1"], 1.0)
        # Recorded on 22 Dec 2026 with 7 playbooks (docs/EVALUATION.md §2): 21/24 first, 23/24 in the top 3.
        self.assertGreaterEqual(result["test"]["hit_at_1"], round(21 / 24, 3))
        self.assertGreaterEqual(result["test"]["hit_at_3"], round(23 / 24, 3))

    def test_sets_do_not_overlap_and_filler_words_match_nothing(self):
        practice = {q for q, _ in PRACTICE_QUESTIONS + PRACTICE_QUESTIONS_2}
        self.assertFalse(practice & {q for q, _ in TEST_QUESTIONS + TEST_QUESTIONS_2})
        self.assertEqual(search_playbooks("what should we do about the"), [])


if __name__ == "__main__":
    unittest.main()
