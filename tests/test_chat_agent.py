import json
import os
import tempfile
import unittest
from unittest.mock import patch

from tests.memory_db import use_memory_database

import pymupdf
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.checkpoint.sqlite import SqliteSaver
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.models import ExtractedDocument
from app.services import documents
from app.services import chat_agent
from app.services.chat_agent import _build_graph, TOOLS


class FakeChatModel:
    def __init__(self):
        self.call_count = 0

    def bind_tools(self, _tools):
        return self

    def invoke(self, _messages):
        self.call_count += 1
        if self.call_count == 1:
            return AIMessage(
                content="",
                tool_calls=[
                    {
                        "name": "search_documents",
                        "args": {"query": "payment deadline"},
                        "id": "search-1",
                    }
                ],
            )
        return AIMessage(
            content="The saved document mentions a payment deadline."
        )


class RecordingModel:
    def __init__(self):
        self.bound = None

    def bind_tools(self, tools):
        self.bound = [item.name for item in tools]
        return self

    def invoke(self, _messages):
        return AIMessage(content="plain answer")


class ApprovalModel:
    def bind_tools(self, _tools):
        return self

    def invoke(self, messages):
        if isinstance(messages[-1], ToolMessage):
            return AIMessage(
                content="Understood, nothing was drafted.",
                usage_metadata={"input_tokens": 11, "output_tokens": 5, "total_tokens": 16},
            )
        return AIMessage(
            content="",
            tool_calls=[
                {
                    "name": "prepare_external_action",
                    "args": {
                        "action_type": "Letter",
                        "recipient": "billing@example.test",
                        "subject": "Question",
                        "content": "Please explain the charge.",
                    },
                    "id": "action-1",
                }
            ],
            usage_metadata={"input_tokens": 7, "output_tokens": 3, "total_tokens": 10},
        )


class ChatAgentTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

        pdf = pymupdf.open()
        page = pdf.new_page()
        page.insert_text((72, 72), "Payment deadline is the twentieth.")
        content = pdf.tobytes()
        pdf.close()
        prepared = documents.prepare_document("payment-letter.pdf", content)
        documents.save_reviewed_document(
            prepared,
            ExtractedDocument(document_type="Official letter"),
            create_obligation=False,
        )

    def test_graph_uses_search_tool_and_persists_thread_state(self):
        model = FakeChatModel()
        with SqliteSaver.from_conn_string(":memory:") as checkpointer:
            checkpointer.setup()
            graph = _build_graph(checkpointer, model=model)
            config = {"configurable": {"thread_id": "test-thread"}}

            first_result = graph.invoke(
                {"messages": [HumanMessage(content="When is the payment due?")]},
                config=config,
            )
            tool_messages = [
                message
                for message in first_result["messages"]
                if isinstance(message, ToolMessage)
            ]
            self.assertEqual(len(tool_messages), 1)
            self.assertIn("payment-letter.pdf", tool_messages[0].content)
            self.assertEqual(
                first_result["messages"][-1].content,
                "The saved document mentions a payment deadline.",
            )

            second_result = graph.invoke(
                {"messages": [HumanMessage(content="Can you recap that?")]},
                config=config,
            )
            self.assertEqual(len(second_result["messages"]), 6)
            self.assertEqual(model.call_count, 3)

    def test_search_tool_reports_retrieval_quality(self):
        search_tool = {item.name: item for item in TOOLS}["search_documents"]
        strong = json.loads(search_tool.invoke({"query": "payment deadline"}))
        self.assertEqual(strong["retrieval_quality"], "strong")
        self.assertEqual(strong["results"][0]["filename"], "payment-letter.pdf")
        missing = json.loads(search_tool.invoke({"query": "gym membership"}))
        # Local vector search may return a faint match; either way the agent must search again.
        self.assertIn(missing["retrieval_quality"], {"weak", "none"})
        self.assertIn("search again", missing["next_step"])

    def test_disabled_tools_are_not_bound(self):
        model = RecordingModel()
        with SqliteSaver.from_conn_string(":memory:") as checkpointer:
            checkpointer.setup()
            _build_graph(checkpointer, model=model, enabled_tools=["search_documents"])
            self.assertEqual(model.bound, ["search_documents"])
            graph = _build_graph(checkpointer, model=RecordingModel(), enabled_tools=[])
            result = graph.invoke(
                {"messages": [HumanMessage(content="Hello")]},
                config={"configurable": {"thread_id": "no-tools"}},
            )
            self.assertEqual(result["messages"][-1].content, "plain answer")

    def test_ui_chat_path_pauses_for_approval_and_records_usage(self):
        def fake_build_graph(checkpointer, **_kwargs):
            return _build_graph(checkpointer, model=ApprovalModel())

        with tempfile.TemporaryDirectory() as directory, \
                patch.object(chat_agent, "OPENAI_API_KEY", "test-key"), \
                patch.object(chat_agent, "_checkpoint_path", lambda: os.path.join(directory, "cp.sqlite")), \
                patch.object(chat_agent, "_build_graph", fake_build_graph):
            answer, _, pending = chat_agent.ask_agent_with_pending_approval(
                "Write to the provider", thread_id="approval-thread"
            )
            self.assertIsNotNone(pending)
            self.assertEqual(pending["recipient"], "billing@example.test")
            self.assertIn("approval", answer)
            final = chat_agent.resume_pending_action("approval-thread", "reject")
            self.assertEqual(final, "Understood, nothing was drafted.")
        usage = documents.list_model_usage()
        self.assertEqual(
            sorted(item.input_tokens for item in usage),
            [7, 11],
        )

    def test_usage_limit_blocks_before_any_model_call(self):
        from app.services.app_settings import save_settings
        from app.services.usage_limits import UsageLimitError, usage_summary

        documents.record_model_usage("gpt-test", "chat", input_tokens=900, output_tokens=200, latency_ms=5)
        save_settings({"daily_token_limit": 1000}, "admin")
        self.assertTrue(usage_summary()["token_limit_reached"])
        with patch.object(chat_agent, "OPENAI_API_KEY", "test-key"), \
                patch.object(chat_agent, "_build_graph", side_effect=AssertionError("model was called")):
            with self.assertRaises(UsageLimitError):
                chat_agent.ask_agent_with_pending_approval("hi", thread_id="limit")
        save_settings({"daily_token_limit": 0}, "admin")
        self.assertFalse(usage_summary()["token_limit_reached"])

    def test_answer_lists_tools_used_and_cited_playbooks(self):
        from langchain_core.messages import AIMessage

        messages = [
            HumanMessage(content="What do we do about phishing?"),
            ToolMessage(content="[]", name="get_security_overview", tool_call_id="1"),
            ToolMessage(
                content=json.dumps([{"name": "Credential phishing", "mitre": "T1566"}]),
                name="search_response_playbooks",
                tool_call_id="2",
            ),
            AIMessage(content="Follow the playbook."),
        ]
        extras = chat_agent._collect_citations(messages)
        self.assertIn({"kind": "tool", "name": "get_security_overview", "label": "read the security overview"}, extras)
        self.assertIn({"kind": "playbook", "name": "Credential phishing", "mitre": "T1566"}, extras)

    def test_local_model_uses_openai_compatible_server(self):
        with patch.object(chat_agent, "LOCAL_LLM_BASE_URL", "http://localhost:11434/v1"):
            model = chat_agent._create_chat_model("Local", "llama3.1", 0.3, 1024)
            self.assertIn("Local", chat_agent.available_providers())
        self.assertEqual(model.model_name, "llama3.1")
        self.assertEqual(str(model.openai_api_base), "http://localhost:11434/v1")

    def test_anthropic_model_omits_temperature_and_enables_fallback(self):
        with patch.object(chat_agent, "ANTHROPIC_API_KEY", "test-key"):
            model = chat_agent._create_chat_model("Anthropic", "claude-opus-5-5", 0.7, 2048)
        payload = model._get_request_payload([HumanMessage(content="hi")])
        self.assertEqual(payload["model"], "claude-opus-5-5")
        self.assertNotIn("temperature", payload)
        self.assertEqual(payload["fallbacks"], "default")

    def test_dynamic_plugin_registry_includes_external_domain_tool(self):
        tool_names = {item.name for item in TOOLS}
        self.assertIn("search_documents", tool_names)
        self.assertIn("get_open_obligations", tool_names)
        self.assertIn("get_provider_history", tool_names)
        self.assertIn("prepare_external_action", tool_names)
        self.assertIn("check_url_reputation", tool_names)
        self.assertIn("check_domain_registration", tool_names)
        self.assertGreaterEqual(len(tool_names), 7)


if __name__ == "__main__":
    unittest.main()
