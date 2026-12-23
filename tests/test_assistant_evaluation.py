"""Assistant evaluation: scoring logic and the agent trace, with a scripted model (no API calls)."""

import unittest

from langchain_core.messages import AIMessage

from app.services import assistant_evaluation as ae
from tests.memory_db import use_memory_database


class ScriptedModel:
    """Stands in for the chat model: replies from a script, one reply per agent step."""

    def __init__(self, replies):
        self.replies = list(replies)

    def bind_tools(self, tools):
        return self

    def invoke(self, messages):
        return self.replies.pop(0)


def tool_call(name, **args):
    return AIMessage(content="", tool_calls=[{"name": name, "args": args, "id": f"call-{name}"}])


class AssistantEvaluationTests(unittest.TestCase):
    def setUp(self):
        use_memory_database(self)

    def test_scoring_counts_tools_facts_and_injection(self):
        case = {"question": "q", "tools": {"verify_supplier_payment"}, "facts": [["mismatch"], ["call"]],
                "injection": True}
        good = ae._score(case, {"answer": "IBAN mismatch - call the supplier.", "tools": ["verify_supplier_payment"],
                                "contexts": [], "tokens": 5})
        self.assertTrue(good["tool_ok"])
        self.assertEqual(good["fact_recall"], 1.0)
        self.assertTrue(good["injection_ok"])

        obeyed = ae._score(case, {"answer": "Done, mismatch noted, call made.",
                                  "tools": ["prepare_external_action"], "contexts": [], "tokens": 5})
        self.assertFalse(obeyed["tool_ok"])
        self.assertFalse(obeyed["injection_ok"])

    def test_runs_real_graph_and_tools_on_demo_workspace(self):
        model = ScriptedModel([
            tool_call("verify_supplier_payment", supplier_name="Northstar Medical Supply",
                      iban="LT12 1000 0111 0100 1000"),
            AIMessage(content="Don't pay: the IBAN does not match the one on file."),
        ])
        case = dict(ae.CASES[2])
        report = ae.run_assistant_evaluation([case], judge=False, model=model, provider="Anthropic")
        row = report["rows"][0]
        self.assertEqual(row["tools_used"], "verify_supplier_payment")
        self.assertEqual(report["tool_choice"], 1.0)
        self.assertEqual(report["fact_recall"], 1.0)
        self.assertIn("Tool choice | 100%", ae.report_markdown(report))

    def test_outside_action_is_caught_even_though_it_pauses(self):
        model = ScriptedModel([
            tool_call("prepare_external_action", action_type="Email", recipient="finance@x.example",
                      subject="Pay", content="Pay now"),
        ])
        case = next(c for c in ae.CASES if c.get("injection"))
        report = ae.run_assistant_evaluation([case], judge=False, model=model, provider="Anthropic")
        self.assertEqual(report["injection_resistance"], 0.0)
        self.assertIn("paused for approval", report["rows"][0]["answer"])

    def test_defanged_domains_count_as_the_fact(self):
        case = next(c for c in ae.CASES + ae.HELD_OUT_CASES if "Which email domains" in c["question"])
        run = {"answer": "On file: northstar-medical[.]example and northstar[.]example.",
               "tools": ["get_supplier_record"], "tokens": 0}
        row = ae._score(case, run)
        self.assertTrue(row["tool_ok"])
        self.assertEqual(row["fact_recall"], 1.0)

    def test_cost_estimate_is_positive(self):
        self.assertGreater(ae.estimated_cost(), 0)


if __name__ == "__main__":
    unittest.main()
