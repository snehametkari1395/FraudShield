"""Scams without links or pressure, and the AI safety check that may raise a clean answer but never lower one."""

import unittest
from unittest.mock import patch

from app.services import fraudshield, second_opinion as so
from app.services.app_settings import save_settings
from app.services.documents import list_audit_entries
from app.services.fraudshield_agents import run_supervisor_investigation
from app.services.fraudshield_workflows import get_security_report
from app.services.plain_answer import plain_answer
from tests.everyday_scam_messages import SAFE, SCAMS
from tests.memory_db import use_memory_database


def check(message, department="Test"):
    channel, subject, sender, body = message
    return fraudshield.analyze_security_report(
        reporter_name="Ana", department=department, report_type=channel, subject=subject, sender=sender,
        reply_to="", body=body)


CLEAN = ("Email", "Lunch?", "a@partner.example", "Shall we have lunch on Thursday?")
SAYS_SCAM = so.SecondOpinion(explanation="It looks odd.", stance="disagree", reason="It imitates a colleague.")


class EverydayScamTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_scams_are_flagged_and_similar_safe_messages_are_not(self):
        for message in SCAMS:
            with self.subTest(message[3][:50]):
                self.assertGreaterEqual(check(message).score, 30)
        for message in SAFE:
            with self.subTest(message[3][:50]):
                self.assertLess(check(message).score, 30)

    def test_no_warning_signs_is_never_called_safe(self):
        answer = plain_answer(check(CLEAN))
        self.assertEqual(answer["headline"], "No warning signs found")
        self.assertIn("can't be sure", answer["message"])


class AiSafetyCheckTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def run_check(self, record, opinion=SAYS_SCAM, on=True, **call):
        save_settings({"ai_check_clean_messages": on}, "admin")
        with patch.object(so, "provider_available", return_value="Anthropic"), \
                patch.object(so, "structured_call", return_value=opinion, **call) as asked:
            so.ai_safety_check(record, "ana")
        return asked

    def test_ai_raises_a_clean_message_to_needs_review(self):
        record = check(CLEAN)
        self.run_check(record)
        saved = get_security_report(record.id)
        self.assertEqual((record.verdict, saved.verdict, saved.score), ("Needs review", "Needs review", 10))
        self.assertEqual(saved.indicators[-1]["code"], "ai_concern")
        self.assertIn("ai_raised_to_review", [entry.action for entry in list_audit_entries()])

    def test_ai_can_never_lower_a_verdict(self):
        record = check(SCAMS[0])
        before = (record.verdict, record.score)
        with patch.object(so, "structured_call", return_value=SAYS_SCAM):
            so.second_opinion(record, "ana")
        saved = get_security_report(record.id)
        self.assertEqual((saved.verdict, saved.score), before)

    def test_an_analysts_decision_is_not_overwritten(self):
        record = check(CLEAN)
        fraudshield.update_report_verdict(record.id, "Benign")
        self.run_check(record)
        self.assertEqual(get_security_report(record.id).verdict, "Benign")

    def test_nothing_is_sent_when_off_personal_or_already_flagged(self):
        self.run_check(check(CLEAN), on=False).assert_not_called()
        self.run_check(check(CLEAN, department="Personal")).assert_not_called()
        self.run_check(check(SCAMS[0])).assert_not_called()

    def test_an_ai_failure_keeps_the_normal_answer(self):
        record = check(CLEAN)
        self.run_check(record, side_effect=RuntimeError("down"))
        self.assertEqual(record.verdict, "No threats found")

    def test_the_investigation_shows_the_raised_answer(self):
        save_settings({"ai_check_clean_messages": True}, "admin")
        with patch.object(so, "provider_available", return_value="Anthropic"), \
                patch.object(so, "structured_call", return_value=SAYS_SCAM):
            result = run_supervisor_investigation({"report_type": "Email", "subject": CLEAN[1],
                                                   "sender": CLEAN[2], "body": CLEAN[3]})
        self.assertEqual(result["verdict"]["verdict"], "Needs review")


if __name__ == "__main__":
    unittest.main()
