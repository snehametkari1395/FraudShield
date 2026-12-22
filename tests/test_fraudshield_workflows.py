import json
import unittest
from unittest.mock import patch

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from tests.memory_db import use_memory_database
from app.services import auth, documents, fraudshield, fraudshield_workflows as workflows


class FraudShieldWorkflowTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        fraudshield.seed_fraudshield_demo()

    def test_incident_status_and_notes_are_added_to_timeline(self):
        incident = fraudshield.list_incidents()[0]
        self.assertTrue(workflows.update_incident_status(incident.id, "Contained", "Ana"))
        self.assertTrue(workflows.add_incident_note(incident.id, "Blocked the domain.", "Ana"))
        updated = workflows.get_incident(incident.id)
        self.assertEqual(updated.status, "Contained")
        events = [item["event"] for item in updated.timeline]
        self.assertIn("Status changed from Open to Contained by Ana", events)
        self.assertIn("Note from Ana: Blocked the domain.", events)
        with self.assertRaises(ValueError):
            workflows.update_incident_status(incident.id, "Done")
        with self.assertRaises(ValueError):
            workflows.add_incident_note(incident.id, "   ")

    def test_report_and_campaign_escalation_create_linked_incidents(self):
        report = fraudshield.list_security_reports()[0]
        incident = workflows.create_incident_from_report(report.id, "Ana")
        self.assertEqual(incident.report_ids, [report.id])
        self.assertEqual(incident.severity, report.risk_level)
        self.assertEqual(workflows.get_security_report(report.id).status, "Escalated")

        campaign = fraudshield.list_security_campaigns()[0]
        from_campaign = workflows.create_incident_from_campaign(campaign.id)
        self.assertEqual(len(from_campaign.report_ids), campaign.report_count)
        refreshed = next(
            item for item in fraudshield.list_security_campaigns() if item.id == campaign.id
        )
        self.assertEqual(refreshed.status, "Escalated")

    def test_report_filters_and_staff_status_messages(self):
        reports = fraudshield.list_security_reports()
        high = workflows.filter_security_reports(reports, risk_levels=["high"])
        self.assertTrue(all(item.risk_level == "high" for item in high))
        self.assertEqual(
            len(workflows.filter_security_reports(reports, reporter="demo reporter")),
            len(reports),
        )
        self.assertEqual(workflows.filter_security_reports(reports, text="no such text"), [])
        fraudshield.update_report_verdict(reports[0].id, "Benign")
        closed = workflows.get_security_report(reports[0].id)
        self.assertIn("safe", workflows.report_status_message(closed))

    def test_payment_verification_flags_changed_iban_and_lookalike_domain(self):
        known = workflows.verify_payment_request(
            "Northstar Medical Supply",
            iban="DE89 3704 0044 0532 0130 00",
            sender="Finance <finance@northstar-medical.example>",
        )
        self.assertEqual(known["verdict"], "verified")

        fraud = workflows.verify_payment_request(
            "Northstar",
            iban="GB82WEST12345698765432",
            sender="billing@northstar-medica1.example",
        )
        self.assertEqual(fraud["verdict"], "high_risk")
        titles = {item["title"] for item in fraud["findings"]}
        self.assertIn("Changed bank details", titles)
        self.assertIn("Lookalike sender domain", titles)

        unknown = workflows.verify_payment_request("Totally New Ltd", iban="DE00123")
        titles = {item["title"] for item in unknown["findings"]}
        self.assertIn("Unknown supplier", titles)
        self.assertIn("Invalid IBAN", titles)

    def test_supplier_update_validates_iban_and_delete_removes_it(self):
        supplier = fraudshield.list_suppliers()[0]
        with self.assertRaises(ValueError):
            workflows.update_supplier(supplier.id, supplier.name, [], ["DE00123456"], [])
        updated = workflows.update_supplier(
            supplier.id, "Northstar Medical", ["northstar.example"], [], ["ap@northstar.example"]
        )
        self.assertEqual(updated.name, "Northstar Medical")
        self.assertEqual(updated.known_domains, ["northstar.example"])
        self.assertTrue(workflows.delete_supplier(supplier.id))
        self.assertEqual(fraudshield.list_suppliers(), [])

    def test_trends_cover_thirty_days(self):
        trends = workflows.security_trends(fraudshield.list_security_reports())
        self.assertEqual(len(trends["daily"]), 30)
        self.assertEqual(sum(item["reports"] for item in trends["daily"]), 3)
        self.assertEqual(trends["this_week"], 3)

    def test_copilot_security_tools_return_workspace_data(self):
        from app.services.chat_agent import TOOLS

        tools = {item.name: item for item in TOOLS}
        overview = json.loads(tools["get_security_overview"].invoke({}))
        self.assertEqual(overview["reports_total"], 3)
        listed = json.loads(tools["list_recent_security_reports"].invoke({"limit": 2}))
        self.assertEqual(len(listed), 2)
        self.assertIn("untrusted_subject", listed[0])
        details = json.loads(
            tools["get_security_report_details"].invoke({"report_id": listed[0]["report_id"]})
        )
        self.assertTrue(all("hxxp" in link for link in details["defanged_links"]))
        payment = json.loads(
            tools["verify_supplier_payment"].invoke(
                {"supplier_name": "Northstar Medical Supply", "iban": "GB82WEST12345698765432"}
            )
        )
        self.assertEqual(payment["verdict"], "high_risk")
        incidents = json.loads(tools["list_security_incidents"].invoke({}))
        self.assertEqual(len(incidents), 1)


class SignUpRoleTests(unittest.TestCase):
    def setUp(self):
        engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )
        Base.metadata.create_all(engine)
        patcher = patch.object(
            auth, "SessionLocal", sessionmaker(bind=engine, autoflush=False, autocommit=False)
        )
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(engine.dispose)

    def test_only_first_account_becomes_admin_and_last_admin_is_kept(self):
        first = auth.register_user("owner", "strong-password")
        second = auth.register_user("someone", "strong-password")
        self.assertEqual(first.role, "Admin")
        self.assertEqual(second.role, "Staff")
        with self.assertRaises(ValueError):
            auth.update_user_access(first.id, "Staff", True, acting_user_id=second.id)
        with self.assertRaises(ValueError):
            auth.update_user_access(first.id, "Admin", False, acting_user_id=first.id)
        auth.update_user_access(second.id, "Security analyst", True, acting_user_id=first.id)
        roles = {item["username"]: item["role"] for item in auth.list_users()}
        self.assertEqual(roles["someone"], "Security analyst")


if __name__ == "__main__":
    unittest.main()
