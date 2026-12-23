"""How the agents work: the real LangGraph graphs, drawn from the code that runs them."""

import html

import streamlit as st

from app.ui.investigation_stepper import AGENT_SYMBOLS
from app.ui.style import hero_banner, palette, pill_tabs

hero_banner(
    "graph_hero",
    "How the agents work",
    "Both diagrams are drawn from the compiled LangGraph graphs, so they always match the code.",
    icon=":material/neurology:",
)

colours = palette()
dark = st.context.theme.type != "light"
blue = colours["blue"]
# The look of the mockup (asked for explicitly): info boxes, icon tables and a framed diagram.
st.html(f"""<style>
.ag-msr {{ font-family: "Material Symbols Rounded"; font-weight: normal; line-height: 1; display: inline-block;
    -webkit-font-smoothing: antialiased; vertical-align: middle; }}
.ag-info {{ display: flex; align-items: center; gap: 1rem; padding: .8rem 1.1rem; border-radius: 14px;
    border: 1px solid {blue}55; background: {blue}{"1f" if dark else "0d"}; }}
.ag-info .ag-msr {{ font-size: 2.2rem; color: {blue}; flex: 0 0 auto; }}
.ag-table {{ width: 100%; border-collapse: separate; border-spacing: 0; border: 1px solid {blue}55;
    border-radius: 14px; overflow: hidden; font-size: .95rem; }}
.ag-table th {{ text-align: left; padding: .7rem 1rem; font-weight: 700; background: {blue}{"2e" if dark else "14"};
    border-bottom: 1px solid {blue}55; }}
.ag-table th .ag-msr {{ font-size: 1.3rem; color: {blue}; margin-right: .45rem; }}
.ag-table td {{ padding: .6rem 1rem; border-bottom: 1px solid {colours["grid"]}; vertical-align: middle; }}
.ag-table tr:last-child td {{ border-bottom: none; }}
.ag-table td + td, .ag-table th + th {{ border-left: 1px solid {colours["grid"]}; }}
.ag-table td .ag-msr {{ font-size: 1.5rem; margin-right: .65rem; }}
.ag-table code {{ font-size: .85rem; }}
[class*="st-key-ag_diagram_"] {{ border-radius: 16px !important; border-color: {blue}55 !important;
    background: radial-gradient(70% 120% at 50% 0%, {blue}{"26" if dark else "12"} 0%, transparent 70%); }}
</style>""")


def info_box(html_text: str) -> None:
    st.html(f'<div class="ag-info"><span class="ag-msr">info</span><div>{html_text}</div></div>')


def icon_table(headers: list[tuple[str, str]], rows: list[list[str]], alt: str) -> None:
    """A table with a Material Symbols icon in each header and, optionally, in the first cell.

    Cells are already-escaped HTML; the first cell may start with an icon span.
    """
    head = "".join(f'<th><span class="ag-msr">{icon}</span>{html.escape(title)}</th>' for icon, title in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    st.html(f'<table class="ag-table" aria-label="{html.escape(alt)}"><thead><tr>{head}</tr></thead>'
            f"<tbody>{body}</tbody></table>")


def icon_cell(symbol: str, colour: str, text: str) -> str:
    return (f'<div style="display:flex;align-items:center"><span class="ag-msr" style="color:{colours[colour]}">'
            f'{symbol}</span><span>{html.escape(text)}</span></div>')


# Node colours in the diagrams: (fill, border) per palette colour, readable in both themes.
NODE_COLOURS = {"sender": "blue", "links": "teal", "attachments": "violet", "language": "blue",
                "scam_type": "violet", "verdict": "green", "campaign": "violet",
                "agent": "blue", "tools": "blue", "__start__": "blue", "__end__": "green"}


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
            lines.append(f'    {node_id}(["{"▶ Start" if name == "__start__" else "✓ Done"}"])')
        else:
            lines.append(f'    {node_id}("{labels.get(name, name)}")')
    for edge in drawn.edges:
        arrow = "-.->" if edge.conditional else "-->"
        lines.append(f"    {ids[edge.source]} {arrow} {ids[edge.target]}")
    # Colour each node like its icon elsewhere in the app; text stays readable in both themes.
    text = "#ffffff" if dark else "#0f172a"
    for colour in sorted(set(NODE_COLOURS.values())):
        fill = colours[colour] + ("40" if dark else "1f")
        lines.append(f"    classDef {colour} fill:{fill},stroke:{colours[colour]},stroke-width:2px,color:{text},rx:10,ry:10")
    for name, node_id in ids.items():
        lines.append(f"    class {node_id} {NODE_COLOURS.get(name, 'blue')}")
    lines.append(f"    linkStyle default stroke:{colours['gray']},stroke-width:2px")
    return "\n".join(lines)


@st.cache_data(show_spinner=False)
def investigation_diagram(theme: str) -> str:
    from app.services.fraudshield_agents import STEP_LABELS, build_investigation_graph

    return to_mermaid(build_investigation_graph(), STEP_LABELS)


@st.cache_data(show_spinner=False)
def assistant_diagram(theme: str) -> str:
    from app.services.chat_agent import TOOLS, _build_graph

    class _NoModel:
        """Stands in for the language model: drawing the graph needs no API call."""

        def bind_tools(self, _tools):
            return self

    graph = _build_graph(checkpointer=None, model=_NoModel())
    return to_mermaid(graph, {"agent": "Agent: the model decides", "tools": f"Tools: {len(TOOLS)} available"})


TOOL_SYMBOLS = {
    "search_documents": ("search", "blue"), "get_open_obligations": ("payments", "teal"),
    "get_provider_history": ("history", "blue"), "prepare_external_action": ("draft", "violet"),
    "investigate_pasted_message": ("forum", "blue"), "check_url_reputation": ("verified_user", "teal"),
    "check_domain_registration": ("calendar_month", "blue"), "get_security_overview": ("shield", "blue"),
    "list_recent_security_reports": ("list_alt", "blue"), "get_security_report_details": ("description", "blue"),
    "list_security_incidents": ("crisis_alert", "red"), "list_active_campaigns": ("hub", "violet"),
    "search_response_playbooks": ("menu_book", "teal"), "verify_supplier_payment": ("account_balance", "green"),
    "get_supplier_record": ("store", "blue"), "get_security_priorities": ("priority_high", "amber"),
}
theme = "dark" if dark else "light"

investigation_tab, assistant_tab, compare_tab = st.tabs(
    ["Scam investigation", "Assistant", "Which approach, when"], key="ag_tabs"
)
pill_tabs("ag_tabs")

with investigation_tab:
    info_box(
        "<b>A fixed, parallel workflow.</b> Every reported message goes through the same five specialist "
        "checks at the same time. The verdict step then weighs their evidence, and the memory step looks "
        "for colleagues who got the same message. No language model decides the verdict, so the text "
        "inside a scam can't talk its way past the checks."
    )
    with st.container(border=True, key="ag_diagram_inv"):
        st.mermaid_chart(investigation_diagram(theme),
                         alt="Investigation graph: five specialist checks in parallel, then verdict, then campaign memory")
    from app.services.fraudshield_agents import STEP_LABELS, TOOL_NAMES, WORKING_TEXT

    icon_table(
        [("checklist", "Step"), ("info", "What it does"), ("build", "Tools")],
        [[icon_cell(*AGENT_SYMBOLS[key], STEP_LABELS[key]), html.escape(WORKING_TEXT[key].rstrip("…")),
          f"<code>{html.escape(TOOL_NAMES[key])}</code>"] for key in STEP_LABELS],
        alt="The steps of the investigation graph with the tools each one uses",
    )

with assistant_tab:
    info_box(
        "<b>A ReAct tool-calling agent.</b> Questions differ every time, so the model chooses which tools to "
        "call. It loops between thinking (<code>agent</code>) and acting (<code>tools</code>) until it can "
        "answer. Each conversation keeps short-term memory in a LangGraph checkpointer. Actions that leave "
        "the app, such as emailing a supplier, are only <i>prepared</i>; a person approves them."
    )
    with st.container(border=True, key="ag_diagram_chat"):
        st.mermaid_chart(assistant_diagram(theme),
                         alt="Assistant graph: the agent node calls tools and loops back until it answers")
    from app.services.chat_agent import TOOL_LABELS, TOOLS

    icon_table(
        [("handyman", "Tool"), ("label", "Name"), ("info", "What it does")],
        [[icon_cell(*TOOL_SYMBOLS.get(item.name, ("build", "blue")), TOOL_LABELS.get(item.name, item.name)),
          f"<code>{html.escape(item.name)}</code>",
          html.escape((item.description or "").split("\n")[0][:140])] for item in TOOLS],
        alt="Tools the assistant can call",
    )

with compare_tab:
    info_box(
        "<b>The simplest technique that does the job.</b> Code decides anything that must not be talked "
        "out of, a fixed LangGraph workflow runs the investigation, RAG answers from the organisation's "
        "own documents, and only the Assistant lets the model choose its tools."
    )
    approaches = [
        ("verified_user", "blue", "Rules and code checks", "Scam verdicts, IBAN checks, lookalike domains",
         "Fast, free, testable, and attacker text can't talk it out of a warning."),
        ("account_tree", "violet", "Fixed multi-agent workflow (LangGraph)", "Investigating a reported message",
         "The steps are always the same, so they run in parallel and are shown live."),
        ("search", "teal", "RAG (search, then answer)", "Supplier documents and response playbooks",
         "Answers must quote the organisation's own documents, with sources."),
        ("handyman", "green", "Tool-calling agent (ReAct)", "The assistant",
         "Open questions need the model to pick tools; people approve any outside action."),
        ("bolt", "amber", "Prompt engineering only", "Response style, plain-language summaries",
         "When no data or tools are needed, a good prompt is enough."),
    ]
    icon_table(
        [("view_list", "Approach"), ("build", "Used for"), ("lightbulb", "Why")],
        [[icon_cell(symbol, colour, name), html.escape(used), html.escape(why)]
         for symbol, colour, name, used, why in approaches],
        alt="Which technique FraudShield uses for which job, and why",
    )
