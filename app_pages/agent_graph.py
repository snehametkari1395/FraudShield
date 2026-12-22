"""How the agents work: the real LangGraph graphs, drawn from the code that runs them."""

import streamlit as st

from app.ui.style import page_header

page_header(
    "How the agents work",
    "Both diagrams are drawn from the compiled LangGraph graphs, so they always match the code.",
)


def to_mermaid(graph, labels: dict[str, str]) -> str:
    """Mermaid text from a compiled graph's real nodes and edges, with readable labels.

    LangGraph's own draw_mermaid() hard-codes light colours that hide the labels in dark mode,
    so only the structure is taken from it; the chart then follows the app's theme.
    """
    drawn = graph.get_graph()
    ids = {name: f"n{index}" for index, name in enumerate(drawn.nodes)}
    lines = ["flowchart TD"]
    for name, node_id in ids.items():
        if name in ("__start__", "__end__"):
            lines.append(f'    {node_id}(["{"Start" if name == "__start__" else "Done"}"])')
        else:
            lines.append(f'    {node_id}["{labels.get(name, name)}"]')
    for edge in drawn.edges:
        arrow = "-.->" if edge.conditional else "-->"
        lines.append(f"    {ids[edge.source]} {arrow} {ids[edge.target]}")
    return "\n".join(lines)


@st.cache_data(show_spinner=False)
def investigation_diagram() -> str:
    from app.services.fraudshield_agents import STEP_LABELS, build_investigation_graph

    return to_mermaid(build_investigation_graph(), STEP_LABELS)


@st.cache_data(show_spinner=False)
def assistant_diagram() -> str:
    from app.services.chat_agent import TOOLS, _build_graph

    class _NoModel:
        """Stands in for the language model: drawing the graph needs no API call."""

        def bind_tools(self, _tools):
            return self

    graph = _build_graph(checkpointer=None, model=_NoModel())
    return to_mermaid(graph, {"agent": "Agent: the model decides", "tools": f"Tools: {len(TOOLS)} available"})


investigation_tab, assistant_tab, compare_tab = st.tabs(
    ["Scam investigation", "Assistant", "Which approach, when"]
)

with investigation_tab:
    st.markdown(
        "**A fixed, parallel workflow.** Every reported message goes through the same five specialist "
        "checks at the same time. The verdict step then weighs their evidence, and the memory step looks "
        "for colleagues who got the same message. No language model decides the verdict, so the text "
        "inside a scam can't talk its way past the checks."
    )
    with st.container(border=True):
        st.mermaid_chart(investigation_diagram(),
                         alt="Investigation graph: five specialist checks in parallel, then verdict, then campaign memory")
    from app.services.fraudshield_agents import STEP_LABELS, TOOL_NAMES, WORKING_TEXT

    st.table(
        [{"Step": STEP_LABELS[key], "What it does": WORKING_TEXT[key].rstrip("…"), "Tools": TOOL_NAMES[key]}
         for key in STEP_LABELS],
        border="horizontal",
        alt="The steps of the investigation graph with the tools each one uses",
    )

with assistant_tab:
    st.markdown(
        "**A ReAct tool-calling agent.** Questions differ every time, so the model chooses which tools to "
        "call. It loops between thinking (`agent`) and acting (`tools`) until it can answer. Each "
        "conversation keeps short-term memory in a LangGraph checkpointer. Actions that leave the app, "
        "such as emailing a supplier, are only *prepared*; a person approves them."
    )
    with st.container(border=True):
        st.mermaid_chart(assistant_diagram(),
                         alt="Assistant graph: the agent node calls tools and loops back until it answers")
    from app.services.chat_agent import TOOL_LABELS, TOOLS

    st.table(
        [{"Tool": TOOL_LABELS.get(item.name, item.name), "Name": item.name,
          "What it does": (item.description or "").split("\n")[0][:140]} for item in TOOLS],
        border="horizontal",
        alt="Tools the assistant can call",
    )

with compare_tab:
    st.table(
        [
            {"Approach": "Rules and code checks", "Used for": "Scam verdicts, IBAN checks, lookalike domains",
             "Why": "Fast, free, testable, and attacker text can't change the outcome."},
            {"Approach": "Fixed multi-agent workflow (LangGraph)", "Used for": "Investigating a reported message",
             "Why": "The steps are always the same, so they run in parallel and are shown live."},
            {"Approach": "RAG (search, then answer)", "Used for": "Supplier documents and response playbooks",
             "Why": "Answers must quote the organisation's own documents, with sources."},
            {"Approach": "Tool-calling agent (ReAct)", "Used for": "The assistant",
             "Why": "Open questions need the model to pick tools; people approve any outside action."},
            {"Approach": "Prompt engineering only", "Used for": "Response style, plain-language summaries",
             "Why": "When no data or tools are needed, a good prompt is enough."},
        ],
        border="horizontal",
        alt="Which technique FraudShield uses for which job, and why",
    )
