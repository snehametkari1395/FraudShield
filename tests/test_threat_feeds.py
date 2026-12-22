"""Public threat feeds: parsing, storing and matching links in checked messages."""

import unittest
from unittest.mock import patch

from app.services import threat_feeds
from app.services.fraudshield import analyze_security_report
from tests.memory_db import use_memory_database

OPENPHISH = (
    "https://login-hospita1-portal.example/verify\n"
    "http://docs.google.com/forms/d/e/BADFORM/viewform\n"
    "not a link\n"
)


def report(body):
    return analyze_security_report(
        reporter_name="Test", department="Nursing", report_type="Email", subject="Hello",
        sender="someone@unknown-sender.example", reply_to="", body=body, raw_headers="", eml_attachment_data=[],
    )


class ThreatFeedTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        with patch.object(threat_feeds, "_download", return_value=OPENPHISH.encode()), \
             patch.object(threat_feeds, "_env", return_value=""):
            self.results = threat_feeds.refresh_feeds()

    def test_refresh_loads_links_and_reports_missing_urlhaus_key(self):
        by_source = {item["source"]: item for item in self.results}
        self.assertTrue(by_source["OpenPhish"]["ok"])
        self.assertEqual(by_source["OpenPhish"]["entries"], 2)
        self.assertFalse(by_source["URLhaus"]["ok"])
        self.assertIn("Auth-Key", by_source["URLhaus"]["detail"])
        self.assertEqual(threat_feeds.feed_status()[0]["entries"], 2)

    def test_refresh_replaces_old_entries_and_a_failed_feed_keeps_nothing_broken(self):
        with patch.object(threat_feeds, "_download", side_effect=ValueError("too big")), \
             patch.object(threat_feeds, "_env", return_value=""):
            results = threat_feeds.refresh_feeds()
        self.assertFalse(results[0]["ok"])
        self.assertEqual(threat_feeds.feed_status()[0]["entries"], 2)  # old list still there

    def test_exact_link_and_same_site_match_but_shared_sites_only_match_exactly(self):
        exact = threat_feeds.feed_hits(["https://LOGIN-hospita1-portal.example/verify/"])
        self.assertEqual(exact[0]["match"], "link")
        same_site = threat_feeds.feed_hits(["https://login-hospita1-portal.example/other-page"])
        self.assertEqual(same_site[0]["match"], "host")
        self.assertEqual(threat_feeds.feed_hits(["https://docs.google.com/forms/d/e/GOODFORM/viewform"]), [])
        self.assertEqual(len(threat_feeds.feed_hits(["http://docs.google.com/forms/d/e/BADFORM/viewform"])), 1)

    def test_listed_link_raises_the_score_of_a_checked_message(self):
        plain = report("Hi, see https://harmless-site.example/page for the agenda.")
        listed = report("Hi, see https://login-hospita1-portal.example/verify for the agenda.")
        self.assertIn("public_feed_url", [item["code"] for item in listed.indicators])
        self.assertGreaterEqual(listed.score, plain.score + 60)
        self.assertNotIn("public_feed_url", [item["code"] for item in plain.indicators])

    def test_urlhaus_parser_skips_offline_links_and_rejects_errors(self):
        rows = threat_feeds.parse_urlhaus({"query_status": "ok", "urls": [
            {"url": "http://bad.example/x.exe", "url_status": "online", "threat": "malware_download"},
            {"url": "http://old.example/y.exe", "url_status": "offline"},
        ]})
        self.assertEqual([row["url"] for row in rows], ["http://bad.example/x.exe"])
        with self.assertRaises(ValueError):
            threat_feeds.parse_urlhaus({"query_status": "unknown_auth_key"})


if __name__ == "__main__":
    unittest.main()
