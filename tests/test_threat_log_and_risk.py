"""Tests for the Threat Log, supplier risk score, department risk and audit 'who'."""

import unittest
from datetime import date, timedelta
from unittest.mock import patch

from app.db import SessionLocal  # noqa: F401  (patched by use_memory_database)
from app.models import SupplierRecord
from app.services import department_risk, fraudshield, supplier_risk, threat_log
from app.services.documents import list_audit_entries
from tests.memory_db import use_memory_database


def scam(department="Nursing", body=None, sender="it-support@helpdesk-reset.example", subject="Password expires today"):
    return fraudshield.analyze_security_report(
        reporter_name="Test", department=department, report_type="Email",
        subject=subject, sender=sender, reply_to="",
        body=body or "URGENT: your password expires today. Log in at https://helpdesk-reset.example/login now.",
        raw_headers="spf=fail dkim=none dmarc=fail", eml_attachment_data=[],
    )


class ThreatLogTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_iban_search_ignores_spaces_and_filters_combine(self):
        scam(department="Finance", body="URGENT: new bank details, pay to LT12 1000 0111 0100 1000 today.")
        scam(department="Nursing")
        rows = threat_log.threat_log_rows()
        self.assertEqual(len(rows), 2)
        hits = threat_log.filter_threat_log(rows, keyword="LT121000011101001000")
        self.assertEqual([r["Department"] for r in hits], ["Finance"])
        self.assertEqual(len(threat_log.filter_threat_log(rows, keyword="helpdesk-reset")), 2)
        self.assertEqual(len(threat_log.filter_threat_log(rows, departments=["Nursing"])), 1)
        self.assertEqual(len(threat_log.filter_threat_log(rows, campaigns=["No campaign"], departments=["IT"])), 0)
        tomorrow = date.today() + timedelta(days=1)
        self.assertEqual(threat_log.filter_threat_log(rows, start=tomorrow), [])

    def test_csv_blocks_formula_injection(self):
        scam(subject="=HYPERLINK(\"http://evil.example\")")
        text = threat_log.threat_log_csv(threat_log.threat_log_rows())
        self.assertIn("'=HYPERLINK", text)
        self.assertNotIn(",=HYPERLINK", text)
        self.assertEqual(threat_log.safe_cell("@cmd"), "'@cmd")
        self.assertEqual(threat_log.safe_cell("normal"), "normal")


class SupplierRiskTests(unittest.TestCase):
    def setUp(self):
        self.factory = use_memory_database(self)

    def add(self, **fields):
        with self.factory() as session:
            record = SupplierRecord(**fields)
            session.add(record)
            session.commit()
            session.refresh(record)
            return record

    def test_steady_supplier_with_phone_is_low_risk(self):
        record = self.add(name="MedSupply", known_domains=["medsupply.example"], known_ibans=["DE89370400440532013000"],
                          known_contacts=["+49 30 1234567"],
                          amount_history=[{"amount": a} for a in (1000, 1050, 980, 1010)])
        risk = supplier_risk.supplier_risk(record, reports=[])
        self.assertEqual(risk["score"], 0)
        self.assertEqual(risk["level"], "Low")
        self.assertIn("Invoice amounts stable", [r["reason"] for r in risk["reasons"]])

    def test_changed_iban_and_lookalike_raise_the_score(self):
        record = self.add(name="MedSupply", known_domains=["medsupply.example"],
                          known_ibans=["DE89370400440532013000", "DE02120300000000202051"],
                          known_contacts=["billing@medsupply.example"], amount_history=[])
        report = scam(sender="billing@rnedsupply.example", body="Please pay the invoice to our new account.")
        risk = supplier_risk.supplier_risk(record, reports=[report])
        reasons = " | ".join(r["reason"] for r in risk["reasons"])
        self.assertIn("Bank details changed once", reasons)
        self.assertIn("Lookalike domain seen (rnedsupply[.]example)", reasons)
        self.assertIn("No phone number", reasons)
        self.assertGreaterEqual(risk["score"], 50)
        self.assertEqual(risk["level"], "High")
        self.assertLessEqual(risk["score"], 100)


class DepartmentRiskTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_counts_per_department_hide_small_groups_and_skip_personal(self):
        scam(department="Nursing")
        scam(department="Nursing")
        scam(department="Personal")
        tests = [
            {"department": "Nursing", "people": 5, "click_rate": 0.4, "report_rate": 0.2},
            {"department": "Radiology", "people": 2, "click_rate": 1.0, "report_rate": 0.0},
        ]
        with patch.object(department_risk, "department_test_results", return_value=tests):
            rows = {r["department"]: r for r in department_risk.department_risk(days=30)}
        self.assertNotIn("Personal", rows)
        self.assertEqual(rows["Nursing"]["reports"], 2)
        self.assertEqual(rows["Nursing"]["test_click_rate"], 0.4)
        self.assertIsNone(rows["Radiology"]["test_click_rate"])  # only 2 people: hidden

        weekly = department_risk.weekly_scams(weeks=4)
        self.assertEqual(len(weekly["weeks"]), 4)
        self.assertNotIn("Personal", weekly["departments"])


class AuditWhoTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_action_decision_records_who(self):
        report = scam()
        incident = fraudshield.create_incident("Phishing", "Fake login page.", "high", [report.id])
        self.assertTrue(incident.proposed_actions, "incident should come with playbook actions")
        self.assertTrue(fraudshield.update_incident_action(incident.id, 0, "Approved", author="alice"))
        entry = next(e for e in list_audit_entries() if e.action == "action_approved")
        self.assertEqual(entry.actor, "alice")

    def test_user_access_change_records_who(self):
        from app.services.auth import create_user, update_user_access

        admin = create_user("boss", "long-password-1", role="Admin")
        staff = create_user("staffer", "long-password-2")
        update_user_access(staff.id, "Finance", True, acting_user_id=admin.id)
        entry = next(e for e in list_audit_entries() if e.action == "user_access_changed")
        self.assertEqual(entry.actor, "boss")
        self.assertIn("staffer", entry.detail)


if __name__ == "__main__":
    unittest.main()
