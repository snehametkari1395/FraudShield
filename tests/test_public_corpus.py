"""The real-email test reads mbox and tar.bz2 files in memory and only reports counts."""

import io
import mailbox
import os
import tarfile
import tempfile
import unittest
from email.message import EmailMessage
from pathlib import Path
from unittest.mock import patch

from app.services.public_corpus_test import load_mbox, load_tar, report_markdown, run_public_corpus_test
from tests.memory_db import use_memory_database


def mail(subject, body, sender="Someone <a@b.example>"):
    message = EmailMessage()
    message["From"], message["To"], message["Subject"] = sender, "you@example.org", subject
    message.set_content(body)
    return message


class PublicCorpusTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)

    def test_reads_both_formats_and_reports_only_counts(self):
        box = mailbox.mbox(str(self.folder / "phish.mbox"))
        placeholder = mail("DON'T DELETE THIS MESSAGE -- FOLDER INTERNAL DATA", "internal",
                           "Mail System Internal Data <MAILER-DAEMON@x.example>")
        box.add(placeholder)
        box.add(mail("Your password expires today", "Log in now: https://reset-now.example/login and send the "
                     "verification code immediately or your account is suspended."))
        box.flush()
        box.close()
        archive_path = self.folder / "ham.tar.bz2"
        with tarfile.open(archive_path, "w:bz2") as archive:
            for name, message in (("easy_ham/0001", mail("Minutes", "Minutes from today's meeting.")),
                                  ("easy_ham/cmds", None)):
                data = message.as_bytes() if message else b"mv 1 2"
                info = tarfile.TarInfo(name)
                info.size = len(data)
                archive.addfile(info, io.BytesIO(data))

        phishing, normal = load_mbox(str(self.folder / "phish.mbox")), load_tar(str(archive_path))
        self.assertEqual((len(phishing), len(normal)), (1, 1))  # placeholder and "cmds" skipped
        with patch.dict(os.environ, {"FRAUDSHIELD_WEBHOOK_URL": ""}):
            result = run_public_corpus_test(phishing, normal)
        self.assertEqual((result["phishing"], result["normal"], result["tp"], result["fp"]), (1, 1, 1, 0))
        text = report_markdown(result, "phish.mbox", "ham.tar.bz2")
        self.assertNotIn("reset-now", text)
        self.assertNotIn("Minutes from today", text)


if __name__ == "__main__":
    unittest.main()
