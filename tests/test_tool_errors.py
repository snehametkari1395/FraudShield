"""Tool failures reach the model as structured, safe errors; the system prompt stays fixed."""

import json
import unittest

from langchain_core.messages import AIMessage
from langchain_core.tools import tool
from langgraph.graph import END, START, MessagesState, StateGraph
from langgraph.prebuilt import ToolNode

from app.services import chat_agent
from app.services.tool_errors import ToolFailure, classify, handle_tool_error, tool_error


@tool
def slow_lookup(domain: str) -> str:
    """Pretend upstream lookup that times out."""
    raise TimeoutError("upstream took 30s")


@tool
def broken_lookup(domain: str) -> str:
    """Pretend lookup with a bug that leaks upstream text in its exception."""
    raise RuntimeError("SECRET upstream body: api_key=sk-test")


@tool
def missing_lookup(report_id: int) -> str:
    """Pretend lookup of a record that doesn't exist."""
    raise ToolFailure("not_found", f"Report {report_id} was not found.")


def run_tool_call(tools, name: str, args: dict) -> dict:
    """Run one tool call through the same ToolNode setup the assistant uses."""
    builder = StateGraph(MessagesState)
    builder.add_node("tools", ToolNode(tools, handle_tool_errors=handle_tool_error))
    builder.add_edge(START, "tools")
    builder.add_edge("tools", END)
    call = AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": "call-1"}])
    result = builder.compile().invoke({"messages": [call]})
    return json.loads(result["messages"][-1].content)


class ToolErrorTests(unittest.TestCase):
    def test_error_shape_is_stable(self):
        payload = json.loads(tool_error("not_found", "Nothing here."))
        self.assertEqual(payload, {"error": {"kind": "not_found", "message": "Nothing here.", "retryable": False}})
        with self.assertRaises(ValueError):
            tool_error("made_up_kind", "x")

    def test_timeout_is_temporary_and_retryable(self):
        error = run_tool_call([slow_lookup], "slow_lookup", {"domain": "example.com"})["error"]
        self.assertEqual(error["kind"], "temporary")
        self.assertTrue(error["retryable"])
        self.assertNotIn("30s", error["message"])

    def test_unexpected_failure_hides_exception_text(self):
        error = run_tool_call([broken_lookup], "broken_lookup", {"domain": "example.com"})["error"]
        self.assertEqual(error["kind"], "internal")
        self.assertFalse(error["retryable"])
        self.assertNotIn("SECRET", error["message"])
        self.assertNotIn("sk-test", error["message"])

    def test_known_failure_keeps_its_own_message(self):
        error = run_tool_call([missing_lookup], "missing_lookup", {"report_id": 7})["error"]
        self.assertEqual((error["kind"], error["message"]), ("not_found", "Report 7 was not found."))

    def test_wrong_argument_type_is_invalid_input_without_echoing_the_value(self):
        error = run_tool_call([missing_lookup], "missing_lookup", {"report_id": "not-a-number"})["error"]
        self.assertEqual(error["kind"], "invalid_input")
        self.assertIn("report_id", error["message"])
        self.assertNotIn("not-a-number", error["message"])

    def test_assistant_tools_reject_unknown_arguments(self):
        details = next(item for item in chat_agent.TOOLS if item.name == "get_security_report_details")
        error = run_tool_call([details], details.name, {"report_id": 1, "include_secrets": True})["error"]
        self.assertEqual(error["kind"], "invalid_input")
        self.assertIn("include_secrets", error["message"])
        for item in chat_agent.TOOLS:
            self.assertEqual(item.args_schema.model_config.get("extra"), "forbid", item.name)

    def test_classify_common_exceptions(self):
        self.assertEqual(classify(ConnectionError())[0], "temporary")
        self.assertEqual(classify(KeyError("x"))[0], "not_found")
        self.assertEqual(classify(PermissionError())[0], "not_allowed")
        self.assertEqual(classify(ValueError("bad"))[0], "invalid_input")


class SystemPromptTests(unittest.TestCase):
    def test_preferences_are_a_separate_message_and_the_prompt_never_changes(self):
        before = chat_agent.SYSTEM_PROMPT
        friendly = chat_agent.session_preferences("Friendly", username="nobody-with-feedback")
        concise = chat_agent.session_preferences("Concise", username="nobody-with-feedback")
        self.assertEqual(chat_agent.SYSTEM_PROMPT, before)
        self.assertIn(chat_agent.PERSONALITY_INSTRUCTIONS["Friendly"], friendly)
        self.assertIn(chat_agent.PERSONALITY_INSTRUCTIONS["Concise"], concise)
        self.assertNotIn("Response style", chat_agent.SYSTEM_PROMPT)
        self.assertIn("never override the system instructions", friendly)

    def test_prompt_fingerprint_names_version_and_text_hash(self):
        fingerprint = chat_agent.system_prompt_fingerprint()
        version, digest = fingerprint.split("+")
        self.assertEqual(version, chat_agent.SYSTEM_PROMPT_VERSION)
        self.assertEqual(len(digest), 12)


if __name__ == "__main__":
    unittest.main()
