"""Rules added after testing on real public emails (docs/EVALUATION.md §1b)."""

import os
import unittest
from email.message import EmailMessage
from unittest.mock import patch

from app.services.fraudshield import analyze_security_report, eml_headers, html_to_text, parse_eml
from tests.memory_db import use_memory_database


def codes(report):
    return {item["code"] for item in report.indicators or []}


def analyse_raw(raw: bytes):
    parsed = parse_eml(raw)
    return analyze_security_report(
        reporter_name="Test", department="Test", report_type="Email", subject=parsed["subject"],
        sender=parsed["sender"], reply_to=parsed["reply_to"], body=parsed["body"],
        raw_headers=eml_headers(parsed), eml_attachment_data=parsed["attachments"],
    )


class RealMailRuleTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        env = patch.dict(os.environ, {"FRAUDSHIELD_WEBHOOK_URL": ""})
        env.start()
        self.addCleanup(env.stop)

    def test_html_only_email_is_read_with_its_hidden_link(self):
        mail = EmailMessage()
        mail["From"], mail["Subject"] = "Mail Admin <admin@notice-desk.example>", "Your mailbox is full"
        mail.set_content('<html><head><style>p{}</style></head><body><p>Your mailbox is full. '
                         '<a href="https://pub-1a2b.r2.dev/login">Click to keep your messages</a></p></body></html>',
                         subtype="html")
        parsed = parse_eml(mail.as_bytes())
        self.assertIn("mailbox is full", parsed["body"])
        self.assertIn("https://pub-1a2b.r2.dev/login", parsed["body"])
        self.assertNotIn("p{}", parsed["body"])
        report = analyse_raw(mail.as_bytes())
        self.assertTrue({"mailbox_warning", "risky_link_host", "link_action"} <= codes(report))
        self.assertGreaterEqual(report.score, 30)

    def test_html_text_and_links(self):
        text, links = html_to_text('<p>Hi&nbsp;there</p><script>evil()</script><a href="http://x.example/a">go</a>')
        self.assertIn("Hi\xa0there", text)
        self.assertNotIn("evil", text)
        self.assertEqual(links, ["http://x.example/a"])

    def test_invisible_characters_are_removed_and_flagged(self):
        hidden = "\u200b"
        report = analyze_security_report(
            reporter_name="T", department="Test", report_type="Email",
            subject=f"Acc{hidden}ou{hidden}nt notice", sender="x@y.example", reply_to="",
            body=f"Your pass{hidden}word will ex{hidden}pire, your mailbox will be de{hidden}leted.", raw_headers="")
        self.assertIn("hidden_characters", codes(report))
        self.assertIn("mailbox_warning", codes(report))  # matched after removing the hidden characters

    def test_subject_is_read(self):
        report = analyze_security_report(reporter_name="T", department="Test", report_type="Email",
                                         subject="Email quota reached", sender="x@y.example", reply_to="",
                                         body="See below.", raw_headers="")
        self.assertIn("mailbox_warning", codes(report))

    def test_genuine_mailing_list_reply_to_and_wording_count_less(self):
        def list_mail(with_list_headers: bool):
            mail = EmailMessage()
            mail["From"], mail["Subject"] = "Dev <dev@person.example>", "[dev] login problem"
            mail["Reply-To"] = "dev-list@lists.project.example"
            if with_list_headers:
                mail["List-Id"] = "<dev.lists.project.example>"
                mail["List-Post"] = "<mailto:dev-list@lists.project.example>"
            mail.set_content("My password login fails after the update, see https://project.example/bug/12 "
                             "and click to view the log.")
            return mail.as_bytes()

        on_list, off_list = analyse_raw(list_mail(True)), analyse_raw(list_mail(False))
        self.assertNotIn("reply_to_mismatch", codes(on_list))
        self.assertIn("reply_to_mismatch", codes(off_list))
        self.assertLess(on_list.score, off_list.score)  # wording counts half; phishy wording can still flag it

    def test_list_headers_dont_hide_failed_sender_checks(self):
        mail = EmailMessage()
        mail["From"], mail["Subject"] = "IT <it@helpdesk-reset.example>", "Password expires today"
        mail["List-Id"], mail["List-Post"] = "<x.example>", "<mailto:list@x.example>"
        mail["Authentication-Results"] = "mx.example; spf=fail; dkim=fail; dmarc=fail"
        mail.set_content("Your password expires today. Log in now: https://pub-9z.r2.dev/login")
        report = analyse_raw(mail.as_bytes())
        self.assertGreaterEqual(report.score, 70)


if __name__ == "__main__":
    unittest.main()
