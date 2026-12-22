"""Report buttons (Outlook/Gmail), Gmail inbox scan, Google/Microsoft sign-in mapping, training."""

import base64
import json
import os
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.api.main import app
from app.services import gmail_scan
from app.services.auth import create_user, find_user_by_email, set_user_email, update_user_access
from app.services.awareness import ACTION_QUESTIONS, build_quiz
from app.services.documents import list_audit_entries
from app.services.fraudshield import list_security_reports
from tests.memory_db import use_memory_database

SCAM = {
    "source": "outlook", "subject": "Your password expires today",
    "sender": "IT Service <it@helpdesk-reset.example>",
    "body": "Your password expires today. Log in now: https://helpdesk-reset.example/login",
    "raw_headers": "Authentication-Results: spf=fail dkim=none dmarc=fail", "reporter": "Nurse A",
}


class AddinReportTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        self.client = TestClient(app)

    def post(self, body, key="secret-key", configured="secret-key"):
        with patch.dict(os.environ, {"FRAUDSHIELD_API_KEY": configured}):
            return self.client.post("/fraudshield/addin/report", json=body,
                                    headers={"X-FraudShield-API-Key": key} if key else {})

    def test_refuses_until_a_key_is_configured_and_checks_the_key(self):
        self.assertEqual(self.post(SCAM, configured="").status_code, 503)
        self.assertEqual(self.post(SCAM, key="wrong").status_code, 401)
        self.assertEqual(self.post(SCAM, key=None).status_code, 401)

    def test_report_returns_a_plain_answer_and_is_saved(self):
        response = self.post(SCAM)
        self.assertEqual(response.status_code, 200)
        answer = response.json()
        self.assertIn(answer["verdict"], {"Malicious", "Suspicious"})
        self.assertTrue(answer["headline"] and answer["message"] and answer["advice"])
        self.assertTrue(answer["warning_signs"])
        saved = list_security_reports()[0]
        self.assertEqual((saved.report_type, saved.reporter_name), ("Outlook add-in", "Nurse A"))
        self.assertEqual(self.post({**SCAM, "source": "gmail"}).status_code, 200)
        self.assertEqual(list_security_reports()[0].report_type, "Gmail add-on")

    def test_empty_email_is_rejected_and_long_fields_are_cut(self):
        self.assertEqual(self.post({"source": "outlook", "subject": " ", "body": ""}).status_code, 422)
        self.assertEqual(self.post({**SCAM, "subject": "x" * 5000}).status_code, 200)
        self.assertLessEqual(len(list_security_reports()[0].subject), 500)

    def test_outlook_files_can_be_framed_by_outlook_only_and_manifest_points_here(self):
        pane = self.client.get("/addin/outlook/taskpane.html")
        self.assertEqual(pane.status_code, 200)
        self.assertNotIn("X-Frame-Options", pane.headers)
        self.assertIn("frame-ancestors", pane.headers["Content-Security-Policy"])
        self.assertIn("appsforoffice.microsoft.com", pane.headers["Content-Security-Policy"])
        self.assertEqual(self.client.get("/health").headers["X-Frame-Options"], "DENY")
        self.assertEqual(self.client.get("/addin/outlook/icon-80.png").status_code, 200)
        self.assertEqual(self.client.get("/addin/outlook/icon-7.png").status_code, 404)
        manifest = self.client.get("/addin/outlook/manifest.xml").text
        self.assertNotIn("{BASE_URL}", manifest)
        self.assertIn("/addin/outlook/taskpane.html", manifest)


def raw_message(subject, sender, body):
    message = EmailMessage()
    message["Subject"], message["From"], message["To"] = subject, sender, "me@example.com"
    message.set_content(body)
    return {"raw": base64.urlsafe_b64encode(message.as_bytes()).decode("ascii")}


class FakeGmail:
    """Just enough of the Gmail API client: users().messages().list/get().execute()."""

    def __init__(self, messages):
        self.messages_by_id = messages
        self.calls = []

    def users(self):
        return self

    def messages(self):
        return self

    def list(self, **kwargs):
        self.calls.append(("list", kwargs))
        self._result = {"messages": [{"id": key} for key in self.messages_by_id]}
        return self

    def get(self, **kwargs):
        self.calls.append(("get", kwargs))
        self._result = self.messages_by_id[kwargs["id"]]
        return self

    def execute(self):
        return self._result


class GmailScanTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        patcher = patch.object(gmail_scan, "TOKEN_DIR", Path(folder.name))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.gmail = FakeGmail({
            "m1": raw_message("Your password expires today", "IT <it@helpdesk-reset.example>",
                              "Your password expires today. Log in now: https://helpdesk-reset.example/login"),
            "m2": raw_message("Lunch on Friday?", "Anna <anna@example.com>", "Are you free for lunch on Friday?"),
        })

    def test_scan_checks_new_messages_as_personal_and_skips_them_next_time(self):
        results = gmail_scan.scan_inbox("leyla", "Leyla K.", days=7, limit=20, service=self.gmail)
        self.assertEqual(len(results), 2)
        verdicts = {item["subject"]: item["verdict"] for item in results}
        self.assertIn(verdicts["Your password expires today"], {"Malicious", "Suspicious"})
        self.assertEqual(verdicts["Lunch on Friday?"], "No threats found")
        self.assertTrue(all(item["gmail_link"].startswith("https://mail.google.com/") for item in results))
        reports = list_security_reports()
        self.assertEqual({r.department for r in reports}, {"Personal"})
        self.assertEqual({r.report_type for r in reports}, {"Gmail scan"})
        self.assertEqual(gmail_scan.scan_inbox("leyla", "Leyla K.", service=self.gmail), [])
        self.assertEqual(len(list_security_reports()), 2)

    def test_query_limits_days_and_count_and_usernames_cannot_escape_the_folder(self):
        gmail_scan.scan_inbox("leyla", "Leyla K.", days=365, limit=999, service=self.gmail)
        listing = self.gmail.calls[0][1]
        self.assertEqual(listing["q"], "in:inbox newer_than:30d")
        self.assertEqual(listing["maxResults"], gmail_scan.MAX_SCAN)
        self.assertEqual(gmail_scan._token_path("../../evil").parent, gmail_scan.TOKEN_DIR)
        with self.assertRaises(ValueError):
            gmail_scan._token_path("..")

    def test_disconnect_forgets_the_token(self):
        gmail_scan.TOKEN_DIR.mkdir(exist_ok=True)
        gmail_scan._token_path("leyla").write_text("{}", encoding="utf-8")
        gmail_scan.disconnect("leyla")
        self.assertFalse(gmail_scan._token_path("leyla").exists())
        self.assertFalse(gmail_scan.is_connected("leyla"))


class SsoAccountTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        self.admin = create_user("boss", "long-password-1", role="Admin")
        self.staff = create_user("nurse", "long-password-2")

    def test_only_a_linked_active_account_signs_in(self):
        self.assertIsNone(find_user_by_email("nurse@hospital.example"))
        set_user_email(self.staff.id, " Nurse@Hospital.example ", self.admin.id)
        self.assertEqual(find_user_by_email("NURSE@hospital.example").username, "nurse")
        update_user_access(self.staff.id, "Staff", False, self.admin.id)
        self.assertIsNone(find_user_by_email("nurse@hospital.example"))
        self.assertIsNone(find_user_by_email("not-an-email"))

    def test_email_must_be_valid_and_unique_and_changes_are_audited(self):
        set_user_email(self.staff.id, "nurse@hospital.example", self.admin.id)
        with self.assertRaises(ValueError):
            set_user_email(self.admin.id, "nurse@hospital.example", self.admin.id)
        with self.assertRaises(ValueError):
            set_user_email(self.admin.id, "no-at-sign", self.admin.id)
        entry = next(e for e in list_audit_entries() if e.action == "user_email_changed")
        self.assertEqual(entry.actor, "boss")
        self.assertNotIn("@", entry.detail)  # the audit log doesn't copy the address


class TrainingTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_quiz_answers_are_shuffled_and_still_correct(self):
        positions = set()
        for seed in range(30):
            for question in build_quiz(seed, length=5):
                original = next((q for q in ACTION_QUESTIONS if q["prompt"] == question["prompt"]), None)
                if original:
                    self.assertEqual(question["options"][question["answer"]], original["options"][original["answer"]])
                    positions.add(question["answer"])
        self.assertGreater(len(positions), 1)


if __name__ == "__main__":
    unittest.main()
