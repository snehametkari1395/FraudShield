"""The MCP server exposes read-only FraudShield checks with the same guards as the assistant."""

import asyncio
import json
import unittest

from tests.memory_db import use_memory_database


class McpServerTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)
        from integrations.mcp_server import server

        self.server = server.server

    def call(self, name, **arguments):
        result = asyncio.run(self.server.call_tool(name, arguments))
        self.assertFalse(getattr(result, "is_error", False), result)
        return "".join(block.text for block in result.content if getattr(block, "type", "") == "text")

    def test_tools_are_listed_and_outside_actions_are_not(self):
        tools = {tool.name: tool for tool in asyncio.run(self.server.list_tools())}
        self.assertIn("check_message", tools)
        self.assertIn("search_threat_log", tools)
        self.assertNotIn("prepare_external_action", tools)  # outside actions need a person in the app
        read_only = [name for name, tool in tools.items() if tool.annotations and tool.annotations.read_only_hint]
        self.assertEqual(set(tools) - set(read_only), {"check_message"})

    def test_check_message_then_find_it_in_the_threat_log(self):
        verdict = self.call(
            "check_message",
            message="URGENT: your mailbox is locked. Log in at https://login-northstarr.example/verify now "
                    "and send the verification code.",
        )
        payload = json.loads(verdict)
        self.assertIn(payload["verdict"], {"Malicious", "Suspicious", "Needs review"})
        self.assertTrue(payload["scam_type"] and "{" not in payload["scam_type"])
        hits = json.loads(self.call("search_threat_log", query="domain:*northstarr*"))
        self.assertEqual(len(hits), 1)
        self.assertIn("[.]", hits[0]["sender_domain"] or "[.]")

    def test_overview_works_on_an_empty_workspace(self):
        self.assertIn("{", self.call("security_overview"))


if __name__ == "__main__":
    unittest.main()
