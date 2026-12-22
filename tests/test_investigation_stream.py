"""Live investigation events: order, plain sentences, states, 'Why?', failures, and the SSE endpoint."""

import json
import unittest
from unittest.mock import patch

from app.services import fraudshield_agents
from app.services.fraudshield_agents import STEP_ORDER, stream_investigation
from tests.memory_db import use_memory_database

PHISH = {
    "reporter_name": "Test", "department": "Nursing", "report_type": "Email",
    "subject": "Your password expires today", "sender": "IT Service <it@helpdesk-reset.example>",
    "reply_to": "", "body": "Your password expires today. Log in now: https://helpdesk-reset.example/login",
    "raw_headers": "spf=fail dkim=none dmarc=fail", "eml_attachment_data": [],
}


class StreamEventTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_every_step_starts_then_finishes_with_a_sentence_and_state(self):
        events = list(stream_investigation(PHISH))
        starts = [e["agent"] for e in events if e["type"] == "start"]
        steps = [e for e in events if e["type"] == "step"]
        self.assertEqual(sorted(starts), sorted(STEP_ORDER))
        self.assertEqual(sorted(e["agent"] for e in steps), sorted(STEP_ORDER))
        for step in steps:
            started = next(i for i, e in enumerate(events) if e["type"] == "start" and e["agent"] == step["agent"])
            self.assertLess(started, events.index(step))
            self.assertIn(step["status"], {"done", "warning", "problem"})
            self.assertTrue(step["plain"].endswith("."), step["plain"])
            self.assertTrue(step["tool"])
            self.assertGreaterEqual(step["ms"], 0)
        self.assertEqual([e["position"] for e in steps], list(range(1, len(STEP_ORDER) + 1)))
        self.assertEqual(events[-1]["type"], "done")

    def test_verdict_points_to_the_step_that_mattered_most(self):
        done = list(stream_investigation(PHISH))[-1]
        verdict = done["verdict"]
        self.assertIn(verdict["why_agent"], STEP_ORDER)
        self.assertTrue(verdict["why"])
        verdict_step = next(s for s in done["steps"] if s["agent"] == "verdict")
        self.assertEqual(verdict_step["status"], "problem")  # Malicious

    def test_safe_message_is_all_done(self):
        safe = {**PHISH, "subject": "Team meeting", "sender": "Ana <ana@st-marien-klinik.example>",
                "body": "The team meeting moves to Thursday at 2pm.", "raw_headers": ""}
        done = list(stream_investigation(safe))[-1]
        self.assertEqual(done["verdict"]["why_agent"], "")
        self.assertTrue(all(s["status"] in {"done", "warning"} for s in done["steps"]))

    def test_a_crashing_check_shows_a_problem_but_the_investigation_finishes(self):
        def broken(state):
            raise OSError("disk")

        with patch.dict(fraudshield_agents.SPECIALISTS, {"links": broken}):
            done = list(stream_investigation(PHISH))[-1]
        links = next(s for s in done["steps"] if s["agent"] == "links")
        self.assertEqual(links["status"], "problem")
        self.assertIn("couldn't run", links["plain"])
        self.assertEqual(done["verdict"]["verdict"], "Malicious")


class StreamEndpointTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_api_sends_server_sent_events(self):
        from fastapi.testclient import TestClient

        from app.api.main import app

        with TestClient(app) as client:
            response = client.post("/fraudshield/investigations/stream", json=PHISH)
            empty = client.post("/fraudshield/investigations/stream", json={"body": " "})
        self.assertEqual(response.status_code, 200)
        self.assertTrue(response.headers["content-type"].startswith("text/event-stream"))
        blocks = [b for b in response.text.split("\n\n") if b.strip()]
        kinds = [b.split("\n")[0].removeprefix("event: ") for b in blocks]
        self.assertEqual(kinds[-1], "done")
        self.assertEqual(kinds.count("step"), len(STEP_ORDER))
        last = json.loads(blocks[-1].split("data: ", 1)[1])
        self.assertEqual(last["verdict"]["verdict"], "Malicious")
        self.assertEqual(empty.status_code, 422)


if __name__ == "__main__":
    unittest.main()
