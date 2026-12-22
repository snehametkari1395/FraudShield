import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from tests.memory_db import use_memory_database
from app.services import documents, fraudshield


class FraudShieldTests(unittest.TestCase):
    def setUp(self):
        self.session_factory = use_memory_database(self)

    def test_deterministic_report_analysis_and_campaign_correlation(self):
        first = fraudshield.analyze_security_report(
            reporter_name="Nurse",
            department="Nursing",
            report_type="Email",
            subject="Urgent payroll verification",
            sender="security@northstarr.example",
            reply_to="reply@different.example",
            body="URGENT: verify your OTP and wire transfer immediately.",
            raw_headers="spf=fail dkim=fail dmarc=fail",
        )
        second = fraudshield.analyze_security_report(
            reporter_name="Admin",
            department="Administration",
            report_type="Email",
            subject="Urgent payroll verification",
            sender="security@northstarr.example",
            reply_to="reply@different.example",
            body="URGENT: verify your OTP and wire transfer immediately.",
            raw_headers="spf=fail dkim=fail dmarc=fail",
        )

        self.assertGreaterEqual(first.score, 70)
        self.assertEqual(first.risk_level, "high")
        codes = {item["code"] for item in first.indicators}
        self.assertIn("spf_failed", codes)
        self.assertIn("reply_to_mismatch", codes)
        self.assertIn("urgency", codes)
        self.assertEqual(first.campaign_id, second.campaign_id)
        campaigns = fraudshield.list_security_campaigns()
        self.assertEqual(len(campaigns), 1)
        self.assertEqual(campaigns[0].report_count, 2)
        self.assertEqual(campaigns[0].department_count, 2)

    def test_eml_parser_and_static_attachment_metadata(self):
        eml = (
            b"From: Security <security@northstar.example>\r\n"
            b"To: Staff <staff@example.com>\r\n"
            b"Subject: Verify account\r\n"
            b"Authentication-Results: mx; spf=pass dkim=pass dmarc=pass\r\n"
            b"\r\n"
            b"URGENT: verify your account immediately."
        )
        parsed = fraudshield.parse_eml(eml)
        self.assertEqual(parsed["subject"], "Verify account")
        self.assertIn("spf=pass", parsed["authentication_results"])
        self.assertIn("URGENT", parsed["body"])

    def test_supplier_threat_playbook_and_incident_workflow(self):
        supplier = fraudshield.save_supplier(
            "Northstar Medical",
            ["northstar.example"],
            ["DE89370400440532013000"],
            ["finance@northstar.example"],
        )
        self.assertEqual(supplier.document_count, 0)
        threat = fraudshield.add_threat_indicator(
            "domain",
            "evil.example",
            "URLhaus",
            95,
        )
        self.assertEqual(threat.status, "Active")
        created = fraudshield.seed_playbooks()
        self.assertGreaterEqual(created, 0)
        incident = fraudshield.create_incident(
            "Phishing campaign",
            "Multiple staff received urgent messages.",
            "high",
            [1, 2],
        )
        self.assertEqual(incident.status, "Open")
        self.assertTrue(incident.proposed_actions)

    def test_demo_seed_populates_fraudshield_views(self):
        result = fraudshield.seed_fraudshield_demo()
        self.assertEqual(result["reports"], 3)
        self.assertGreaterEqual(result["campaigns"], 1)
        self.assertGreaterEqual(len(fraudshield.list_suppliers()), 1)
        self.assertGreaterEqual(len(fraudshield.list_threat_indicators()), 1)
        self.assertGreaterEqual(len(fraudshield.list_incidents()), 1)

    def test_analyst_feedback_action_approval_and_pdf_report(self):
        report = fraudshield.analyze_security_report(
            reporter_name="Analyst",
            department="IT",
            report_type="Email",
            subject="Payment request",
            sender="finance@example.test",
            reply_to="",
            body="Send a wire transfer immediately.",
            raw_headers="spf=pass dkim=pass dmarc=pass",
        )
        feedback = fraudshield.record_analyst_feedback(
            report.id,
            "Suspicious",
            "Requires independent verification.",
        )
        self.assertEqual(feedback.analyst_verdict, "Suspicious")

        incident = fraudshield.create_incident(
            "Payment investigation",
            "Potential financial theft report.",
            "high",
            [report.id],
        )
        self.assertTrue(
            fraudshield.update_incident_action(
                incident.id,
                0,
                "Approved",
            )
        )

        from app.services.fraudshield_reporting import (
            build_fraudshield_json_report,
            build_fraudshield_pdf_report,
        )

        json_report = build_fraudshield_json_report()
        self.assertIn(b'"reports"', json_report)
        pdf_report = build_fraudshield_pdf_report()
        self.assertTrue(pdf_report.startswith(b"%PDF"))

    def test_langgraph_supervisor_runs_specialist_pipeline(self):
        from app.services.fraudshield_agents import run_supervisor_investigation

        result = run_supervisor_investigation({
            "reporter_name": "Nurse",
            "department": "Nursing",
            "report_type": "Email",
            "subject": "Urgent password request",
            "sender": "security@hospital-support.example",
            "reply_to": "reply@different.example",
            "body": "URGENT: send your OTP immediately.",
            "raw_headers": "spf=fail dkim=fail dmarc=fail",
            "eml_attachment_data": [],
        })
        agents = [step["agent"] for step in result["steps"]]
        # The five specialists run in parallel, then verdict and campaign.
        self.assertCountEqual(agents[:5], ["sender", "links", "attachments", "language", "scam_type"])
        self.assertEqual(agents[5:], ["verdict", "campaign"])
        sender_step = next(step for step in result["steps"] if step["agent"] == "sender")
        self.assertTrue(sender_step["flagged"])
        self.assertIn("SPF failed", sender_step["summary"])
        self.assertEqual(result["verdict"]["risk_level"], "high")
        self.assertEqual(result["verdict"]["threat_category"], "credential_phishing")

    def test_campaign_step_does_not_double_count(self):
        from app.services.fraudshield_agents import run_supervisor_investigation

        message = {
            "department": "Nursing",
            "subject": "Password expires today",
            "sender": "it@helpdesk-portal.example",
            "body": "Log in now or your password expires: http://helpdesk-portal.example/x",
        }
        run_supervisor_investigation(dict(message))
        second = run_supervisor_investigation(dict(message))
        campaign = next(c for c in fraudshield.list_security_campaigns() if c.id == second["campaign_id"])
        self.assertEqual(campaign.report_count, 2)
        self.assertIn("2 similar reports", second["steps"][-1]["summary"])

    def test_playbook_search_evaluation_siem_and_observability(self):
        fraudshield.seed_playbooks()
        self.assertTrue(
            fraudshield.search_playbooks("payment fraud")
        )
        fraudshield.analyze_security_report(
            reporter_name="Analyst",
            department="Finance",
            report_type="Invoice",
            subject="Payment request",
            sender="finance@example.test",
            reply_to="",
            body="Wire transfer is required immediately.",
            raw_headers="spf=pass dkim=pass dmarc=pass",
        )
        evaluation = fraudshield.get_security_evaluation()
        self.assertIn("precision", evaluation)
        observability = fraudshield.get_observability_summary()
        self.assertGreaterEqual(observability["reports"], 1)
        siem = fraudshield.build_siem_events()
        self.assertTrue(siem)


if __name__ == "__main__":
    unittest.main()
