import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from tests.memory_db import use_memory_database
from app.services import (
    documents,
    fraudshield,
    fraudshield_simulations as simulations,
    fraudshield_workflows as workflows,
)


class IncidentAndSimulationTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    # --- Incidents -------------------------------------------------------

    def test_new_incident_gets_deadline_and_default_checklist(self):
        before = datetime.now(timezone.utc)
        incident = fraudshield.create_incident("Phish wave", "", "high", [])
        due = incident.due_at.replace(tzinfo=incident.due_at.tzinfo or timezone.utc)
        self.assertAlmostEqual((due - before).total_seconds(), 24 * 3600, delta=60)
        self.assertEqual(len(incident.tasks), len(fraudshield.DEFAULT_INCIDENT_TASKS))
        self.assertEqual(workflows.task_progress(incident), (0, 5))
        self.assertEqual(workflows.incident_deadline_status(incident)["state"], "on_track")

    def test_assign_and_deadline_states(self):
        incident = fraudshield.create_incident("Invoice fraud", "", "medium", [])
        due = datetime.now(timezone.utc) + timedelta(hours=2)
        self.assertTrue(workflows.assign_incident(incident.id, "ana", due, "Admin"))
        updated = workflows.get_incident(incident.id)
        self.assertEqual(updated.assignee, "ana")
        self.assertIn("assigned to ana", updated.timeline[-1]["event"])
        self.assertEqual(workflows.incident_deadline_status(updated)["state"], "due_soon")
        later = datetime.now(timezone.utc) + timedelta(hours=5)
        self.assertEqual(workflows.incident_deadline_status(updated, now=later)["state"], "overdue")
        workflows.update_incident_status(incident.id, "Resolved")
        self.assertEqual(
            workflows.incident_deadline_status(workflows.get_incident(incident.id), now=later)["state"],
            "done",
        )
        # Saving the same values adds no timeline noise.
        count = len(workflows.get_incident(incident.id).timeline)
        workflows.assign_incident(incident.id, "ana", due)
        self.assertEqual(len(workflows.get_incident(incident.id).timeline), count)

    def test_checklist_add_complete_reopen_remove(self):
        incident = fraudshield.create_incident("Credential theft", "", "low", [])
        workflows.add_incident_task(incident.id, "Reset password for J. Doe", "Ana")
        tasks = workflows.get_incident(incident.id).tasks
        self.assertEqual(tasks[-1], {"text": "Reset password for J. Doe", "done": False})
        last = len(tasks) - 1
        workflows.set_incident_task_done(incident.id, last, True, "Ana")
        updated = workflows.get_incident(incident.id)
        self.assertEqual(updated.tasks[last]["done_by"], "Ana")
        self.assertEqual(workflows.task_progress(updated), (1, 6))
        self.assertIn("Task completed", updated.timeline[-1]["event"])
        workflows.set_incident_task_done(incident.id, last, False)
        workflows.remove_incident_task(incident.id, 0)
        self.assertEqual(workflows.task_progress(workflows.get_incident(incident.id)), (0, 5))
        with self.assertRaises(ValueError):
            workflows.add_incident_task(incident.id, "   ")
        with self.assertRaises(ValueError):
            workflows.set_incident_task_done(incident.id, 99, True)

    def test_old_incident_without_tasks_still_works(self):
        incident = fraudshield.create_incident("Legacy", "", "low", [])
        with fraudshield.SessionLocal() as session:
            record = session.get(fraudshield.IncidentRecord, incident.id)
            record.tasks = None
            record.due_at = None
            session.commit()
        legacy = workflows.get_incident(incident.id)
        self.assertEqual(workflows.task_progress(legacy), (0, 0))
        self.assertEqual(workflows.incident_deadline_status(legacy)["state"], "none")
        workflows.add_incident_task(incident.id, "First task")
        self.assertEqual(workflows.task_progress(workflows.get_incident(incident.id)), (0, 1))

    # --- Phishing tests --------------------------------------------------

    def _simulation(self):
        return simulations.create_simulation(
            "December test",
            "password_expiry",
            [
                {"name": "Ana Silva", "email": "ana@hospital.example", "department": "Ward 3"},
                {"name": "Ben Ode", "email": "ben@hospital.example", "department": "Ward 3"},
                {"name": "Cy Lee", "email": "cy@hospital.example", "department": "Finance"},
                {"name": "Ana Silva", "email": "ana@hospital.example", "department": "Ward 3"},
                {"name": "", "email": "", "department": ""},
            ],
            "Admin",
        )

    def test_create_validates_and_deduplicates(self):
        simulation = self._simulation()
        self.assertEqual(len(simulations.list_simulation_targets(simulation.id)), 3)
        with self.assertRaises(ValueError):
            simulations.create_simulation("", "password_expiry", [{"name": "A"}])
        with self.assertRaises(ValueError):
            simulations.create_simulation("X", "nope", [{"name": "A"}])
        with self.assertRaises(ValueError):
            simulations.create_simulation("X", "password_expiry", [{"name": "A", "email": "bad"}])

    def test_clicks_count_only_while_running(self):
        simulation = self._simulation()
        ana = simulations.list_simulation_targets(simulation.id)[1]
        simulations.record_simulation_click(ana.token)  # draft: ignored
        self.assertEqual(simulations.simulation_results(simulation.id)["clicked"], 0)
        simulations.set_simulation_status(simulation.id, "Running")
        info = simulations.record_simulation_click(ana.token)
        self.assertEqual(info["template_key"], "password_expiry")
        simulations.record_simulation_click(ana.token)  # second click: no double count
        results = simulations.simulation_results(simulation.id)
        self.assertEqual(results["clicked"], 1)
        ward = next(item for item in results["departments"] if item["department"] == "Ward 3")
        self.assertEqual(ward["click_rate"], 0.5)
        self.assertIsNone(simulations.record_simulation_click("not-a-real-token-123"))

    def test_reporting_the_test_email_counts_and_skips_campaigns(self):
        simulation = self._simulation()
        simulations.set_simulation_status(simulation.id, "Running")
        cy = next(t for t in simulations.list_simulation_targets(simulation.id) if t.name == "Cy Lee")
        message = simulations.render_simulation_email("password_expiry", cy)
        self.assertIn(cy.token, message["body"])
        report = fraudshield.analyze_security_report(
            reporter_name="Cy Lee",
            department="Finance",
            report_type="Email",
            subject=message["subject"],
            sender=message["sender"],
            reply_to="",
            body=message["body"],
        )
        self.assertEqual(report.verdict, "Phishing test")
        self.assertEqual(report.status, "Closed")
        self.assertIsNone(report.campaign_id)
        self.assertIn("phishing test", workflows.report_status_message(report))
        results = simulations.simulation_results(simulation.id)
        self.assertEqual(results["reported"], 1)
        finance = next(item for item in simulations.department_test_results() if item["department"] == "Finance")
        self.assertEqual(finance["report_rate"], 1.0)

    def test_training_page_route(self):
        from app.api import main

        simulation = self._simulation()
        simulations.set_simulation_status(simulation.id, "Running")
        token = simulations.list_simulation_targets(simulation.id)[0].token
        client = TestClient(main.app)
        response = client.get(f"/simulation/{token}")
        self.assertEqual(response.status_code, 200)
        self.assertIn("phishing test from your security team", response.text)
        self.assertIn("default-src 'none'", response.headers["content-security-policy"])
        self.assertEqual(simulations.simulation_results(simulation.id)["clicked"], 1)
        self.assertEqual(client.get("/simulation/unknown-token-0000").status_code, 404)
        page = simulations.training_page_html(None)
        self.assertNotIn("<script", page)


if __name__ == "__main__":
    unittest.main()
