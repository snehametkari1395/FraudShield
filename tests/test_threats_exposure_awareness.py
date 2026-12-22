import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from app.services import awareness, exposure_monitor as em, fraudshield
from app.services.security_score import compute_security_score
from app.services.fraudshield import find_lookalike_domains
from app.services.threat_classifier import WELL_KNOWN_DOMAINS, classify_threat
from tests.memory_db import use_memory_database


def report(subject, body, sender="x@unknown-sender.example", department="Nursing"):
    return fraudshield.analyze_security_report(
        reporter_name="Tester", department=department, report_type="Email",
        subject=subject, sender=sender, reply_to="", body=body,
    )


class ThreatClassifierTests(unittest.TestCase):
    def test_named_scam_types(self):
        cases = {
            "delivery_scam": ("Your parcel could not be delivered", "Pay the customs fee for redelivery."),
            "ceo_fraud": ("Quick favour", "Are you available? I'm in a meeting. Buy gift cards and keep this confidential."),
            "job_scam": ("Job offer", "Work from home, hiring now, salary 500 per week, part-time."),
            "invoice_fraud": ("Updated bank details", "Our bank details changed, use the new IBAN for the invoice."),
            "extortion": ("I know your password", "I recorded you with your webcam. Send bitcoin within 48 hours."),
        }
        for expected, (subject, body) in cases.items():
            with self.subTest(expected):
                self.assertEqual(classify_threat(subject, body)["key"], expected)
        self.assertEqual(classify_threat("Lunch", "See you at noon")["key"], "unclassified")

    def test_lookalike_domains_without_common_false_alarms(self):
        known = [*WELL_KNOWN_DOMAINS, "northstar-medical.com"]
        flagged = {item["domain"] for item in find_lookalike_domains(
            ["micros0ft.com", "paypa1.com", "northstar-rnedical.com", "microsoft-support-help.com"], known)}
        self.assertEqual(flagged, {"micros0ft.com", "paypa1.com", "northstar-rnedical.com", "microsoft-support-help.com"})
        safe = ["login.microsoft.com", "google.de", "delivery.com", "hotmail.com", "outlook.office365.com", "northstar-medical.com"]
        self.assertEqual(find_lookalike_domains(safe, known), [])


class AnalysisIntegrationTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_report_stores_scam_type_and_flags_lookalike_of_watched_domain(self):
        with patch.object(em, "CHECKS", {}):
            em.save_target("hospital-berlin.de", [])
        record = report(
            "Password expires today",
            "Log in at http://hospltal-berlin.de/login to keep your password.",
            sender="it@hospltal-berlin.de",
        )
        self.assertEqual(record.threat_category, "credential_phishing")
        codes = [item["code"] for item in record.indicators]
        self.assertIn("lookalike_domain", codes)
        self.assertEqual(record.risk_level, "high")


class ExposureMonitorTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_domain_validation(self):
        self.assertEqual(em.normalise_domain("https://www.Hospital-Berlin.de/path"), "hospital-berlin.de")
        with self.assertRaises(ValueError):
            em.normalise_domain("not a domain")

    def test_email_checks(self):
        records = {
            "weak.example": [], "_dmarc.weak.example": [],
            "monitor.example": ["v=spf1 include:mail.example ?all"], "_dmarc.monitor.example": ["v=DMARC1; p=none"],
            "good.example": ["v=spf1 -all"], "_dmarc.good.example": ["v=DMARC1; p=reject"],
        }
        with patch.object(em, "dns_txt", lambda name: records.get(name, [])), patch.object(em, "dns_has_mx", lambda name: True):
            weak = {item["title"] for item in em.check_email_security("weak.example")}
            monitor = {item["title"] for item in em.check_email_security("monitor.example")}
            good = em.check_email_security("good.example")
        self.assertEqual(weak, {"No SPF record", "No DMARC record"})
        self.assertEqual(monitor, {"SPF is neutral", "DMARC only monitors"})
        self.assertEqual(good, [])

    def test_certificate_expiry_levels(self):
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        for days, expected in ((-3, "high"), (5, "high"), (20, "medium"), (90, None)):
            with self.subTest(days), patch.object(em, "certificate_expiry", lambda d, days=days: now + timedelta(days=days)):
                findings = em.check_certificate("good.example", now=now)
                self.assertEqual(findings[0]["severity"] if findings else None, expected)
        with patch.object(em, "certificate_expiry", lambda d: None):
            self.assertEqual(em.check_certificate("none.example")[0]["severity"], "info")

    def test_lookalike_candidates_and_registered_ones(self):
        candidates = em.lookalike_candidates("hospital.de")
        self.assertIn("hospita1.de", candidates)
        self.assertIn("hospital.com", candidates)
        self.assertNotIn("hospital.de", candidates)
        with patch.object(em, "domain_resolves", lambda name: name in {"hospita1.de", "hospital.com"}):
            findings = em.check_lookalikes("hospital.de")
        self.assertIn("2 lookalike", findings[0]["title"])

    def test_vulnerability_matching(self):
        recent = (datetime.now(timezone.utc) - timedelta(days=10)).date().isoformat()
        catalogue = [
            {"cveID": "CVE-1", "vendorProject": "Citrix", "product": "NetScaler ADC", "dateAdded": recent,
             "vulnerabilityName": "Citrix bug", "knownRansomwareCampaignUse": "Known"},
            {"cveID": "CVE-2", "vendorProject": "Acme", "product": "Widget", "dateAdded": "2020-01-01",
             "vulnerabilityName": "Old bug", "knownRansomwareCampaignUse": "Unknown"},
        ]
        findings = em.check_vulnerabilities(["Citrix NetScaler", "Unknown thing"], lambda: catalogue)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["severity"], "high")
        self.assertIn("CVE-1", findings[0]["fix"])
        self.assertEqual(em.check_vulnerabilities([], lambda: catalogue)[0]["severity"], "info")

        def broken():
            raise OSError("offline")

        self.assertEqual(em.check_vulnerabilities(["Citrix"], broken)[0]["title"], "Vulnerability list unavailable")

    def test_scan_streams_steps_scores_and_saves(self):
        fake = {
            "email": lambda d, s: [em._finding("email", "high", "No DMARC record", "", "")],
            "certificate": lambda d, s: [],
            "broken": lambda d, s: 1 / 0,
        }
        em.CHECK_LABELS["broken"] = "Broken"
        self.addCleanup(em.CHECK_LABELS.pop, "broken")
        with patch.object(em, "CHECKS", fake):
            em.save_target("clinic.example", ["Exchange"])
            events = list(em.stream_exposure_scan("clinic.example", []))
        self.assertEqual([e["type"] for e in events], ["step", "step", "step", "done"])
        self.assertEqual(events[-1]["score"], 80)
        self.assertEqual(events[2]["summary"], "Check couldn't run")
        self.assertEqual(em.latest_scans()[0].score, 80)


class ScoreAndAwarenessTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_security_score_explains_every_lost_point(self):
        empty = compute_security_score()
        self.assertEqual(empty["score"], 85)  # No scan (-10), no phishing test (-5).
        report("Password expires", "Urgent: log in now to verify your password", sender="it@micros0ft.com")
        scored = compute_security_score()
        self.assertEqual(scored["score"], 80)
        self.assertEqual(sum(part["lost"] for part in scored["parts"]), 20)
        self.assertTrue(all(part["reason"] for part in scored["parts"]))

    def test_scam_of_the_week_and_quiz(self):
        self.assertIsNone(awareness.scam_of_the_week())
        for _ in range(2):
            report("Your parcel could not be delivered", "Pay the customs fee at http://parcel-redelivery.example/pay")
        report("Quick favour", "Are you available? Buy gift cards, keep this confidential. CEO")
        scam = awareness.scam_of_the_week()
        self.assertEqual(scam["label"], "Delivery scam")
        self.assertEqual(scam["count"], 2)
        quiz = awareness.build_quiz(seed=7)
        self.assertEqual(len(quiz), 5)
        self.assertEqual(quiz, awareness.build_quiz(seed=7))
        for question in quiz:
            self.assertLess(question["answer"], len(question["options"]))
            body = (question.get("message") or {}).get("body", "")
            self.assertNotIn("http://", body)
        awareness.record_quiz_attempt("ana", "Nursing", 4, 5)
        awareness.record_quiz_attempt("ben", "Nursing", 2, 5)
        self.assertEqual(awareness.department_quiz_scores(), [{"department": "Nursing", "score": 0.6, "attempts": 2}])


if __name__ == "__main__":
    unittest.main()
