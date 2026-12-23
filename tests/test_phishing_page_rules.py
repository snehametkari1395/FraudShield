"""Rules learned from real phishing: mismatched names, hosted pages, document lures, and long newsletters."""

import unittest

from app.services import fraudshield
from app.services.sender_signals import hosted_page
from tests.memory_db import use_memory_database


class PhishingPageRuleTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def codes(self, sender, body, subject="Hello"):
        report = fraudshield.analyze_security_report(
            reporter_name="t", department="t", report_type="Email", subject=subject, sender=sender, reply_to="", body=body)
        return report, {item["code"] for item in report.indicators}

    def test_name_shows_another_domain(self):
        self.assertIn("name_domain_mismatch", self.codes('"clinic.com support" <a@k-sale.example>', "Hi")[1])
        self.assertNotIn("name_domain_mismatch", self.codes('"clinic.com" <a@clinic.com>', "Hi")[1])
        self.assertNotIn("name_domain_mismatch", self.codes('"Clinic.com" <news@clinic.mailer.example>', "Hi")[1])

    def test_web_pages_on_cloud_storage_but_not_pictures(self):
        self.assertTrue(hosted_page("https://s3.us-east-1.amazonaws.com/abc/index.html#x"))
        self.assertFalse(hosted_page("https://s3.us-east-1.amazonaws.com/abc/logo.png"))
        self.assertFalse(hosted_page("https://notamazonaws.com/index.html"))

    def test_document_lure_with_prefilled_address_is_flagged(self):
        report, codes = self.codes("Files <a@files.example>", "You have received a document to sign. REVIEW DOCUMENT "
                                   "https://bad-host.example/x.html?email=ana@clinic.example")
        self.assertLessEqual({"document_lure", "email_in_link"}, codes)
        self.assertGreaterEqual(report.score, 30)
        self.assertNotIn("document_lure", self.codes("Ana <a@partner.example>", "Please review the document I attached.")[1])

    def test_long_newsletter_counts_wording_half_but_bad_signs_in_full(self):
        text = "Log in to read more at https://news.example/a. "
        short = self.codes("News <n@news.example>", text)[0].score
        long = self.codes("News <n@news.example>", text + "Local news and events. " * 200)[0].score
        self.assertLess(long, short)
        fake = self.codes("DHL <n@dhl-zoll.example>", text + "Local news and events. " * 200)[0]
        self.assertIn("brand_impersonation", {item["code"] for item in fake.indicators})
        self.assertGreaterEqual(fake.score, 30)


if __name__ == "__main__":
    unittest.main()
