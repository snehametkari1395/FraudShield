import unittest

from app.services import fraudshield
from app.services.exposure_monitor import save_target
from app.services.sender_signals import attachment_signals, context_signals, link_hosts
from tests.memory_db import use_memory_database

PASS = "spf=pass dkim=pass dmarc=pass"


def codes(**overrides):
    args = dict(
        channel="Email", sender="", sender_domain="", body="", subject="", hosts=[],
        trusted={"dhl.de", "hospital.example"}, org_domains={"hospital.example"}, sender_trusted=False,
    )
    args.update(overrides)
    return {indicator["code"] for indicator, _ in context_signals(**args)}


class LinkHostTests(unittest.TestCase):
    def test_bare_domains_count_but_files_and_addresses_do_not(self):
        hosts = link_hosts("Pay here: dhl-paket.example/pay or https://x.example/a. "
                           "See INV-2301.pdf, mail me at a@b.example, costs 0.85 EUR.")
        self.assertEqual(hosts, ["x.example", "dhl-paket.example"])


class ContextSignalTests(unittest.TestCase):
    def test_brand_on_wrong_domain_is_flagged_but_real_brand_is_not(self):
        self.assertIn("brand_impersonation", codes(sender="DHL Paket <a@dhl-zoll.example>", sender_domain="dhl-zoll.example"))
        self.assertNotIn("brand_impersonation", codes(sender="DHL Paket <noreply@dhl.de>", sender_domain="dhl.de"))
        self.assertIn("brand_impersonation", codes(channel="SMS", sender="DHL", hosts=["dhl-pay.example"]))
        self.assertNotIn("brand_impersonation", codes(channel="SMS", sender="DHL"))

    def test_internal_team_from_outside_and_boss_on_freemail(self):
        self.assertIn("internal_role_spoof", codes(sender="IT Support <x@it-help.example>", sender_domain="it-help.example"))
        self.assertNotIn("internal_role_spoof", codes(sender="IT Support <x@hospital.example>", sender_domain="hospital.example"))
        self.assertIn("freemail_executive", codes(sender="Dr. Weber <w@gmail.com>", sender_domain="gmail.com"))
        self.assertNotIn("freemail_executive", codes(sender="Anna <a@gmail.com>", sender_domain="gmail.com"))

    def test_strangers_asking_for_qr_scan_or_remote_access(self):
        self.assertIn("qr_request", codes(body="Scan the QR code to keep access."))
        self.assertNotIn("qr_request", codes(body="Scan the QR code to keep access.", sender_trusted=True))
        self.assertIn("remote_access_request", codes(body="Please install AnyDesk."))
        self.assertIn("sms_link", codes(channel="SMS", hosts=["pay.example"]))

    def test_attachment_types(self):
        risky = attachment_signals([{"filename": "a.xlsm", "mime_type": ""}, {"filename": "b.iso", "mime_type": ""}], False)
        self.assertEqual(len(risky), 2)
        self.assertEqual(attachment_signals([{"filename": "p.zip", "mime_type": ""}], True), [])
        self.assertEqual(len(attachment_signals([{"filename": "p.zip", "mime_type": ""}], False)), 1)
        self.assertEqual(attachment_signals([{"filename": "x.pdf", "mime_type": "application/pdf"}], False), [])


class VerifiedSenderTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        save_target("hospital.example", [])

    def test_verified_internal_mail_about_passwords_is_not_flagged(self):
        body = "Passwords need 14 characters from January. You'll change your password at next login."
        verified = fraudshield.analyze_security_report(
            reporter_name="t", department="IT", report_type="Email", subject="Password rules",
            sender="IT <it@hospital.example>", reply_to="", body=body, raw_headers=PASS,
        )
        spoofed = fraudshield.analyze_security_report(
            reporter_name="t", department="IT", report_type="Email", subject="Password rules",
            sender="IT <it@hospital-it.example>", reply_to="", body=body,
        )
        self.assertLess(verified.score, 30)
        self.assertGreater(spoofed.score, verified.score)

    def test_hidden_own_name_in_other_domain_is_a_lookalike(self):
        found = fraudshield.find_lookalike_domains(["hospital-portal.example"], ["hospital.example"])
        self.assertEqual(found[0]["imitates"], "hospital.example")


if __name__ == "__main__":
    unittest.main()
