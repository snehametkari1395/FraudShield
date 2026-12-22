"""Outgoing webhook, Telegram bot and the static attachment check."""

import hashlib
import hmac
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
import zipfile
from email.message import EmailMessage
from unittest.mock import patch

import httpx

from app.services import google_workspace_scan, m365_scan, telegram_bot, webhooks
from app.services.attachment_inspect import inspect_attachment
from app.services.fraudshield import analyze_security_report, list_security_reports, parse_eml
from tests.memory_db import use_memory_database

SCAM_TEXT = ("Your password expires today. Log in now to keep your account: "
             "https://helpdesk-reset.example/login or your mailbox will be closed.")


def codes(findings):
    return {finding["code"] for finding in findings}


def make_zip(files: dict[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in files.items():
            archive.writestr(name, data)
    return buffer.getvalue()


class Response:
    def __init__(self, status):
        self.status_code = status
        self.is_success = 200 <= status < 300


class WebhookTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        webhooks.RECENT.clear()
        self.env = patch.dict(os.environ, {"FRAUDSHIELD_WEBHOOK_URL": "https://hooks.example/in",
                                           "FRAUDSHIELD_WEBHOOK_SECRET": "s3cret"})
        self.env.start()
        self.addCleanup(self.env.stop)
        sleep = patch("app.services.webhooks.time.sleep")
        sleep.start()
        self.addCleanup(sleep.stop)

    def test_signed_so_the_receiver_can_check_it(self):
        with patch("app.services.webhooks.httpx.post", return_value=Response(200)) as post:
            result = webhooks.send("test", {"hello": "world"}, wait=True)
        self.assertTrue(result["ok"])
        headers, body = post.call_args.kwargs["headers"], post.call_args.kwargs["content"]
        expected = hmac.new(b"s3cret", headers["X-FraudShield-Timestamp"].encode() + b"." + body,
                            hashlib.sha256).hexdigest()
        self.assertEqual(headers["X-FraudShield-Signature"], "sha256=" + expected)
        self.assertEqual(json.loads(body)["data"], {"hello": "world"})
        self.assertEqual(webhooks.RECENT[0]["detail"], "HTTP 200")

    def test_retries_server_errors_but_not_refusals(self):
        with patch("app.services.webhooks.httpx.post", side_effect=[Response(503), Response(200)]) as post:
            self.assertTrue(webhooks.send("test", {}, wait=True)["ok"])
        self.assertEqual(post.call_count, 2)
        with patch("app.services.webhooks.httpx.post", return_value=Response(400)) as post:
            self.assertFalse(webhooks.send("test", {}, wait=True)["ok"])
        self.assertEqual(post.call_count, 1)
        with patch("app.services.webhooks.httpx.post", side_effect=httpx.ConnectError("down")) as post:
            result = webhooks.send("test", {}, wait=True)
        self.assertEqual((result["ok"], result["detail"], post.call_count), (False, "ConnectError", 3))

    def test_only_flagged_work_reports_are_sent_without_the_email_text(self):
        sent = []
        with patch("app.services.webhooks.send", side_effect=lambda kind, data, wait=False: sent.append((kind, data))):
            for department in ("Finance", "Personal"):
                analyze_security_report(reporter_name="A", department=department, report_type="Email",
                                        subject="Password expires", sender="IT <it@helpdesk-reset.example>",
                                        reply_to="", body=SCAM_TEXT,
                                        raw_headers="Authentication-Results: spf=fail dkim=none dmarc=fail")
            analyze_security_report(reporter_name="A", department="Finance", report_type="Email",
                                    subject="Lunch on Friday", sender="Sam <sam@hospital.example>", reply_to="",
                                    body="Shall we have lunch on Friday?", raw_headers="")
        flagged = [data for kind, data in sent if kind == "report.flagged"]
        self.assertEqual(len(flagged), 1)
        self.assertEqual(flagged[0]["department"], "Finance")
        self.assertNotIn("helpdesk-reset.example/login", json.dumps(flagged[0], default=str))

    def test_nothing_is_sent_when_not_configured(self):
        with patch.dict(os.environ, {"FRAUDSHIELD_WEBHOOK_URL": "", "SIEM_WEBHOOK_URL": ""}), \
                patch("app.services.webhooks.httpx.post") as post:
            self.assertIsNone(webhooks.send("test", {}, wait=True))
        post.assert_not_called()


class FakeTelegram:
    def __init__(self, updates=None):
        self.sent, self.updates = [], updates or []

    def send(self, chat_id, text):
        self.sent.append((chat_id, text))

    def call(self, method, **params):
        if method == "getUpdates":
            updates, self.updates = self.updates, []
            return updates
        return {}


def message(text, user_id=111):
    return {"chat": {"id": 5}, "from": {"id": user_id, "first_name": "Ana"}, "text": text}


class TelegramTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        self.env = patch.dict(os.environ, {"TELEGRAM_ALLOWED_USERS": "111, 222", "FRAUDSHIELD_WEBHOOK_URL": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_strangers_get_their_id_and_nothing_is_checked(self):
        client = FakeTelegram()
        reply = telegram_bot.handle_message(message(SCAM_TEXT, user_id=999), client)
        self.assertIn("999", reply)
        self.assertEqual(list_security_reports(), [])

    def test_help_and_a_scam_answer(self):
        client = FakeTelegram()
        self.assertEqual(telegram_bot.handle_message(message("/start"), client), telegram_bot.HELP)
        reply = telegram_bot.handle_message(message(SCAM_TEXT), client)
        reports = list_security_reports()
        self.assertEqual(len(reports), 1)
        self.assertEqual(reports[0].report_type, "Telegram")
        self.assertIn(reports[0].verdict, {"Malicious", "Suspicious"})
        self.assertEqual(client.sent[-1], (5, reply))

    def test_polling_handles_a_batch_and_survives_a_bad_message(self):
        client = FakeTelegram([{"update_id": 1, "message": {"chat": {"id": 5}}},  # no sender: ignored
                               {"update_id": 2, "message": {"from": {"id": 111}}},  # broken: no chat
                               {"update_id": 3, "message": message("/help")}])
        telegram_bot.run(client=client, once=True)
        self.assertEqual(client.sent, [(5, telegram_bot.HELP)])


def mime(sender, subject, body):
    mail = EmailMessage()
    mail["From"], mail["To"], mail["Subject"] = sender, "staff@hospital.example", subject
    mail.set_content(body)
    return mail.as_bytes()


class FakeGraph:
    """Two pages of users, one mailbox that is blocked by policy."""

    def __init__(self):
        self.mail = {"u1": {"m1": mime("IT <it@helpdesk-reset.example>", "Password expires", SCAM_TEXT),
                            "m2": mime("Sam <sam@hospital.example>", "Lunch", "Shall we have lunch on Friday?")}}

    def get_json(self, url, params=None):
        if url == "/users":
            return {"value": [{"id": "u1", "displayName": "Ana", "mail": "Ana@hospital.example",
                               "department": "Finance", "accountEnabled": True},
                              {"id": "u9", "displayName": "Old", "mail": "old@hospital.example",
                               "accountEnabled": False}],
                    "@odata.nextLink": "https://graph.microsoft.com/v1.0/users?$skiptoken=2"}
        if "skiptoken" in url:
            return {"value": [{"id": "u2", "displayName": "Ben", "mail": "ben@hospital.example", "department": ""},
                              {"id": "u3", "displayName": "Room", "mail": None}]}
        user = url.split("/")[2]
        if user == "u2":
            raise httpx.HTTPStatusError("403", request=httpx.Request("GET", "https://x"), response=httpx.Response(403))
        return {"value": [{"id": key} for key in self.mail.get(user, {})]}

    def get_bytes(self, path):
        parts = path.split("/")
        return self.mail[parts[2]][parts[4]]


class MicrosoftScanTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        state = patch.object(m365_scan, "STATE_FILE", Path(folder.name) / "seen.json")
        state.start()
        self.addCleanup(state.stop)
        self.env = patch.dict(os.environ, {"M365_MAILBOXES": "", "FRAUDSHIELD_WEBHOOK_URL": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_scans_each_mailbox_once_under_the_persons_department(self):
        summary = m365_scan.scan_mailboxes(client=FakeGraph())
        self.assertEqual((summary["mailboxes"], summary["checked"]), (2, 2))
        self.assertEqual([item["mailbox"] for item in summary["flagged"]], ["ana@hospital.example"])
        self.assertEqual(summary["errors"], ["ben@hospital.example: HTTPStatusError"])
        reports = list_security_reports()
        self.assertEqual({report.department for report in reports}, {"Finance"})
        self.assertEqual({report.report_type for report in reports}, {"Microsoft 365 scan"})
        again = m365_scan.scan_mailboxes(client=FakeGraph())
        self.assertEqual(again["checked"], 0)
        self.assertEqual(len(list_security_reports()), 2)

    def test_only_the_named_mailboxes_and_a_clear_error_when_not_set_up(self):
        with patch.dict(os.environ, {"M365_MAILBOXES": "ben@hospital.example"}):
            people = m365_scan.list_mailboxes(FakeGraph())
        self.assertEqual([(p["mail"], p["department"]) for p in people], [("ben@hospital.example", "Unassigned")])
        with patch.dict(os.environ, {"M365_TENANT_ID": "", "M365_CLIENT_ID": "", "MICROSOFT_CLIENT_ID": ""}):
            with self.assertRaises(RuntimeError):
                m365_scan.scan_mailboxes()


class FakeWorkspace:
    def __init__(self):
        self.mail = {"ana@hospital.example": {"g1": mime("IT <it@helpdesk-reset.example>", "Password expires", SCAM_TEXT),
                                              "g2": mime("Sam <sam@hospital.example>", "Lunch", "Lunch on Friday?")}}

    def users(self):
        return [{"primaryEmail": "Ana@hospital.example", "name": {"fullName": "Ana"},
                 "organizations": [{"department": "Radiology"}]},
                {"primaryEmail": "gone@hospital.example", "suspended": True},
                {"primaryEmail": "ben@hospital.example", "name": {"fullName": "Ben"}}]

    def message_ids(self, email, days, limit):
        if email == "ben@hospital.example":
            raise PermissionError("delegation not allowed")
        return list(self.mail.get(email, {}))

    def raw_message(self, email, message_id):
        return self.mail[email][message_id]


class GoogleWorkspaceScanTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        state = patch.object(google_workspace_scan, "STATE_FILE", Path(folder.name) / "seen.json")
        state.start()
        self.addCleanup(state.stop)
        self.env = patch.dict(os.environ, {"GOOGLE_WORKSPACE_MAILBOXES": "", "FRAUDSHIELD_WEBHOOK_URL": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_scans_once_under_the_directory_department(self):
        summary = google_workspace_scan.scan_mailboxes(client=FakeWorkspace())
        self.assertEqual((summary["mailboxes"], summary["checked"]), (2, 2))
        self.assertEqual([item["mailbox"] for item in summary["flagged"]], ["ana@hospital.example"])
        self.assertEqual(summary["errors"], ["ben@hospital.example: PermissionError"])
        reports = list_security_reports()
        self.assertEqual({(r.department, r.report_type) for r in reports}, {("Radiology", "Google Workspace scan")})
        self.assertEqual(google_workspace_scan.scan_mailboxes(client=FakeWorkspace())["checked"], 0)

    def test_named_mailboxes_and_not_set_up(self):
        with patch.dict(os.environ, {"GOOGLE_WORKSPACE_MAILBOXES": "ben@hospital.example"}):
            people = google_workspace_scan.list_mailboxes(FakeWorkspace())
        self.assertEqual([(p["mail"], p["department"]) for p in people], [("ben@hospital.example", "Unassigned")])
        with patch.dict(os.environ, {"GOOGLE_WORKSPACE_SERVICE_ACCOUNT_FILE": "", "GOOGLE_WORKSPACE_ADMIN": ""}):
            with self.assertRaises(RuntimeError):
                google_workspace_scan.scan_mailboxes()


class AttachmentInspectionTests(unittest.TestCase):
    def test_finds_what_hides_in_scam_attachments(self):
        office = make_zip({"[Content_Types].xml": b"<Types/>", "word/vbaProject.bin": b"x"})
        self.assertEqual(codes(inspect_attachment("invoice.docm", office)), {"attachment_macros"})
        template = make_zip({"[Content_Types].xml": b"<Types/>", "word/_rels/settings.xml.rels":
                             b'<Relationship Type="http://x/attachedTemplate" Target="http://evil.example/t.dotm"'
                             b' TargetMode="External"/>'})
        self.assertEqual(codes(inspect_attachment("cv.docx", template)), {"attachment_remote_template"})
        self.assertEqual(codes(inspect_attachment("docs.zip", make_zip({"scan.pdf.exe": b"MZ"}))),
                         {"attachment_archive_program"})
        locked = bytearray(make_zip({"report.pdf": b"%PDF-1.4"}))
        locked[6] |= 0x1  # "encrypted" flag in the local header
        locked[locked.find(b"PK\x01\x02") + 8] |= 0x1  # and in the central directory
        self.assertIn("attachment_encrypted_archive", codes(inspect_attachment("report.zip", bytes(locked))))
        pdf = b"%PDF-1.7\n1 0 obj << /OpenAction 2 0 R /JS (app.alert(1)) /Launch >> endobj"
        self.assertEqual(codes(inspect_attachment("letter.pdf", pdf)),
                         {"attachment_pdf_script", "attachment_pdf_launch", "attachment_pdf_autorun"})
        login = b"<html><form action='https://x.example'><input type='password' name='p'></form></html>"
        self.assertEqual(codes(inspect_attachment("Voicemail.html", login)), {"attachment_html_login"})
        self.assertEqual(codes(inspect_attachment("invoice.pdf", b"MZ\x90\x00rest")), {"attachment_disguised_program"})
        self.assertEqual(codes(inspect_attachment("broken.zip", b"PK\x03\x04garbage")), {"attachment_broken"})

    def test_ordinary_files_are_quiet(self):
        normal_docx = make_zip({"[Content_Types].xml": b"<Types/>", "word/document.xml": b"<w:document/>"})
        self.assertEqual(inspect_attachment("minutes.docx", normal_docx), [])
        self.assertEqual(inspect_attachment("rota.pdf", b"%PDF-1.7\n1 0 obj << /Type /Page >> endobj"), [])
        self.assertEqual(inspect_attachment("photo.jpg", b"\xff\xd8\xff\xe0 jpeg"), [])

    def test_findings_raise_the_score_of_a_reported_email(self):
        use_memory_database(self)
        mail = EmailMessage()
        mail["From"], mail["To"], mail["Subject"] = "Billing <billing@supplier.example>", "a@b.example", "Invoice"
        mail.set_content("Please see the attached invoice.")
        mail.add_attachment(b"MZ\x90\x00program", maintype="application", subtype="pdf", filename="invoice.pdf")
        parsed = parse_eml(mail.as_bytes())
        self.assertEqual(codes(parsed["attachments"][0]["findings"]), {"attachment_disguised_program"})
        common = dict(reporter_name="A", department="Finance", report_type="Email", subject="Invoice",
                      sender="Billing <billing@supplier.example>", reply_to="",
                      body="Please see the attached invoice.", raw_headers="")
        with patch.dict(os.environ, {"FRAUDSHIELD_WEBHOOK_URL": ""}):
            plain = analyze_security_report(**common, eml_attachment_data=[
                {**parsed["attachments"][0], "findings": []}])
            flagged = analyze_security_report(**common, eml_attachment_data=parsed["attachments"])
        self.assertGreaterEqual(flagged.score, plain.score + 60)
        self.assertIn("attachment_disguised_program", json.dumps(flagged.indicators))


if __name__ == "__main__":
    unittest.main()


class FileReputationTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        from app.services import file_reputation

        self.reputation = file_reputation
        file_reputation._cache.clear()
        self.env = patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": "test-key", "FRAUDSHIELD_WEBHOOK_URL": ""})
        self.env.start()
        self.addCleanup(self.env.stop)

    def attachment(self, sha="a" * 64):
        return {"filename": "invoice.pdf", "mime_type": "application/pdf", "sha256": sha, "size": "10", "findings": []}

    def test_known_malware_raises_the_score_and_only_the_hash_is_sent(self):
        answer = {"queried": True, "found": True, "malicious": 40, "suspicious": 1}
        common = dict(reporter_name="A", department="Finance", report_type="Email", subject="Invoice",
                      sender="Billing <billing@supplier.example>", reply_to="", body="See attached.", raw_headers="")
        with patch("app.services.production_adapters.lookup_virustotal_hash", return_value=answer) as lookup:
            flagged = analyze_security_report(**common, eml_attachment_data=[self.attachment()])
            again = analyze_security_report(**common, eml_attachment_data=[self.attachment()])
        lookup.assert_called_once_with("a" * 64)  # remembered for the second message
        self.assertIn("attachment_known_malware", json.dumps(flagged.indicators))
        self.assertEqual(flagged.score, again.score)
        with patch.dict(os.environ, {"VIRUSTOTAL_API_KEY": ""}):
            plain = analyze_security_report(**common, eml_attachment_data=[self.attachment("b" * 64)])
        self.assertGreaterEqual(flagged.score, plain.score + 60)

    def test_unknown_clean_and_failed_lookups_add_nothing(self):
        for answer in ({"queried": True, "found": False}, {"queried": True, "found": True, "malicious": 0},
                       {"queried": False, "reason": "HTTPStatusError"}):
            self.reputation._cache.clear()
            with patch("app.services.production_adapters.lookup_virustotal_hash", return_value=answer):
                self.assertEqual(self.reputation.reputation_findings("x.pdf", "c" * 64), [])

    def test_evaluation_runs_never_look_up(self):
        from app.services.fraudshield_evaluation import isolated_security_database

        with patch("app.services.production_adapters.lookup_virustotal_hash") as lookup, isolated_security_database():
            self.reputation.add_reputation([self.attachment()])
        lookup.assert_not_called()
        self.assertFalse(self.reputation.OFFLINE)
