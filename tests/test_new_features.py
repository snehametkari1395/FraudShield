"""Tests for the incident, notification, report, threat-graph and personal-mode services."""

import unittest
from datetime import date, datetime, timedelta, timezone

from app.db import SessionLocal  # noqa: F401  (patched by use_memory_database)
from app.models import ObligationRecord
from app.services import fraudshield
from app.services.demo_scenario import seed_hospital_demo
from app.services.detection_test import list_detection_runs  # noqa: F401
from tests.memory_db import use_memory_database


def scam(department="Nursing", body=None, sender="it-support@helpdesk-reset.example"):
    return fraudshield.analyze_security_report(
        reporter_name="Test", department=department, report_type="Email",
        subject="Password expires today", sender=sender, reply_to="",
        body=body or "URGENT: your password expires today. Log in at https://helpdesk-reset.example/login now.",
        raw_headers="spf=fail dkim=none dmarc=fail", eml_attachment_data=[],
    )


class Nis2DraftTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_deadlines_follow_article_23(self):
        from app.services.nis2 import nis2_deadlines

        report = scam()
        incident = fraudshield.create_incident("Phishing", "Staff got a fake login page.", "high", [report.id])
        stages = nis2_deadlines(incident)
        created = stages[0]["due"] - timedelta(hours=24)
        self.assertEqual([s["stage"] for s in stages], ["Early warning", "Incident notification", "Final report"])
        self.assertEqual(stages[1]["due"] - created, timedelta(hours=72))
        self.assertEqual(stages[2]["due"] - stages[1]["due"], timedelta(days=30))

    def test_draft_is_marked_draft_defangs_domains_and_masks_ibans(self):
        from app.services.nis2 import draft_nis2_report

        report = scam(body="URGENT: pay to IBAN LT121000011101001000 today via https://helpdesk-reset.example/pay")
        incident = fraudshield.create_incident("Payment fraud", "Changed bank details LT121000011101001000.", "high", [report.id])
        text = draft_nis2_report(incident)
        self.assertIn("DRAFT", text)
        self.assertIn("helpdesk-reset[.]example", text)
        self.assertNotIn("https://helpdesk-reset.example", text)
        self.assertNotIn("LT121000011101001000", text)
        self.assertIn("Departments affected: Nursing", text)


class NotificationTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_campaign_alert_needs_two_reports_and_approvals_are_listed(self):
        from app.services.notifications import notifications_for

        first = scam()
        self.assertEqual([i for i in notifications_for("ana", "Staff") if i["kind"] == "campaign"], [])
        scam(department="Radiology")
        kinds = {item["kind"] for item in notifications_for("ana", "Staff")}
        self.assertEqual(kinds, {"campaign"})
        fraudshield.create_incident("Phishing", "Fake login page.", "high", [first.id])
        kinds = {item["kind"] for item in notifications_for("ana", "Security analyst")}
        self.assertIn("approval", kinds)
        self.assertNotIn("approval", {item["kind"] for item in notifications_for("ana", "Staff")})

    def test_recall_drop_between_test_runs_is_a_drift_alert(self):
        from app.models import DetectionTestRunRecord
        from app.services import detection_test
        from app.services.notifications import drift_alerts

        with detection_test.SessionLocal() as session:
            session.add(DetectionTestRunRecord(dataset_version="v1", recall=0.9,
                                               created_at=datetime.now(timezone.utc) - timedelta(days=1)))
            session.add(DetectionTestRunRecord(dataset_version="v1", recall=0.8))
            session.commit()
        self.assertEqual([item["title"] for item in drift_alerts()], ["Detection got worse"])


class ExecutiveReportTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_monthly_summary_counts_this_month_and_builds_a_pdf(self):
        from app.services.executive_report import build_executive_pdf, kpis, monthly_summary

        seed_hospital_demo()
        summary = monthly_summary()
        self.assertGreater(summary["now"]["threats"], 0)
        self.assertEqual(summary["before"]["threats"], 0)
        self.assertEqual(len(kpis(summary)), 4)
        self.assertLessEqual(len(summary["asks"]), 3)
        pdf = build_executive_pdf(summary)
        self.assertTrue(pdf.startswith(b"%PDF"))

    def test_empty_month_says_so(self):
        from app.services.executive_report import monthly_summary

        summary = monthly_summary(date(2020, 1, 1))
        self.assertEqual(summary["headline"], "No scams were reported this month.")


class ThreatGraphTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_graph_links_scam_iban_to_its_reports_and_skips_trusted_domains(self):
        from app.services.threat_graph import build_threat_graph

        seed_hospital_demo()
        graph = build_threat_graph()
        kinds = {node["kind"] for node in graph["nodes"]}
        self.assertTrue({"campaign", "domain", "iban", "report"} <= kinds)
        names = {node["name"] for node in graph["nodes"]}
        self.assertNotIn("medsupply.example", names)


class ReportClickTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_typing_a_password_opens_an_incident_but_a_plain_click_does_not(self):
        from app.services.fraudshield_workflows import report_click

        report = scam()
        self.assertIsNone(report_click(report.id, []))
        incident = report_click(report.id, ["typed a password"], author="nurse")
        self.assertIsNotNone(incident)
        with self.assertRaises(ValueError):
            report_click(report.id, ["sold the car"])


class FamilyGuardianTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_alerts_are_recorded_only_with_a_contact(self):
        from app.services.family_guardian import get_guardian, list_guardian_alerts, record_guardian_alert, set_guardian

        self.assertIsNone(record_guardian_alert("hans", "Hans Weber", "met a scam."))
        set_guardian("hans", "Anna", "Daughter")
        self.assertEqual(get_guardian("hans")["name"], "Anna")
        record_guardian_alert("hans", "Hans Weber", "met a scam.")
        self.assertEqual([a.title for a in list_guardian_alerts("hans")], ["Anna would be told: Hans met a scam."])
        self.assertEqual(list_guardian_alerts("someone_else"), [])
        set_guardian("hans", "")
        self.assertIsNone(get_guardian("hans"))

    def test_bills_due_include_overdue_but_not_paid_or_far_away(self):
        from app.services import family_guardian

        today = date(2026, 12, 21)
        with family_guardian.SessionLocal() as session:
            session.add_all([
                ObligationRecord(provider="Late", obligation_type="invoice", due_date=today - timedelta(days=3), owner="hans"),
                ObligationRecord(provider="Soon", obligation_type="invoice", due_date=today + timedelta(days=5), owner="hans"),
                ObligationRecord(provider="Paid", obligation_type="invoice", due_date=today, status="Paid", owner="hans"),
                ObligationRecord(provider="Far", obligation_type="invoice", due_date=today + timedelta(days=90), owner="hans"),
                ObligationRecord(provider="Supplier", obligation_type="invoice", due_date=today),
                ObligationRecord(provider="Someone else", obligation_type="invoice", due_date=today, owner="anna"),
            ])
            session.commit()
        due = family_guardian.bills_due("hans", today=today)
        self.assertEqual([(b["provider"], b["days_left"]) for b in due], [("Late", -3), ("Soon", 5)])


class OwnershipTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_example_bills_only_show_in_that_persons_workspace(self):
        from app.services.documents import list_obligations
        from app.services.family_guardian import load_example_bills

        load_example_bills("hans")
        self.assertEqual(len(list_obligations(owner="hans")), 3)
        self.assertEqual(list_obligations(owner=""), [])
        self.assertEqual(list_obligations(owner="anna"), [])
        self.assertEqual(len(list_obligations()), 3)


class SeenNotificationTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_read_notifications_are_remembered_per_person(self):
        from app.services.notifications import mark_seen, seen_keys

        mark_seen("ana", {"campaign-1", "approval-2-3"})
        mark_seen("ana", {"campaign-1"})
        self.assertEqual(seen_keys("ana"), {"campaign-1", "approval-2-3"})
        self.assertEqual(seen_keys("ben"), set())


if __name__ == "__main__":
    unittest.main()
