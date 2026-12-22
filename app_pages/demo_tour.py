"""Guided tour: a five-minute walk through FraudShield with sample data and copyable examples."""

import streamlit as st

from app.services.fraudshield import list_security_reports, seed_fraudshield_demo
from app.ui.style import page_header

page_header(
    "Guided tour",
    "Eight short steps through FraudShield. Each one says what to do, gives you a sample to paste, "
    "and opens the right page.",
)

links = st.session_state.get("page_links", {})
done: set[str] = st.session_state.setdefault("tour_done", set())

SCAM_EMAIL = """From: IT Service Desk <security@northstarr.example>
Subject: Urgent payroll verification

Your account will be suspended today. Confirm your login and the
verification code at https://login-northstarr.example/verify within 2 hours."""

FAKE_INVOICE = """From: billing@northstar-pay.example
Subject: Updated bank details for December invoice

Please pay invoice INV-2291 (EUR 18,400) to our new account
LT12 1000 0111 0100 1000 from today. Our old account is closed."""

QUESTIONS = [
    "What should I fix first this week?",
    "Is LT12 1000 0111 0100 1000 the right IBAN for Northstar Medical Supply?",
    "Which campaigns are active and which departments are affected?",
]

STEPS = [
    ("sample", "Load the sample workspace", None,
     "Adds a supplier, three reported scams, a campaign and an open incident, so every page has something to show."),
    ("check", "Check a suspicious message", "quick_check",
     "Open Quick check, choose Email, paste the sample and press **Check it**. You get a plain answer in seconds."),
    ("inspect", "Watch the agents investigate", "inspect",
     "Inspect runs the same check step by step: five specialist agents in parallel, then the verdict."),
    ("campaign", "Spot the campaign", "campaigns",
     "Several colleagues got the same lookalike email, so FraudShield groups it into one campaign."),
    ("invoice", "Stop a fake invoice", "fraud",
     "Paste the invoice below into a payment check. The bank details don't match the supplier's known IBAN."),
    ("approve", "Approve the response", "approvals",
     "Blocking a domain or warning staff waits for a human decision. Approve or reject it here."),
    ("assistant", "Ask the assistant", "copilot",
     "The assistant calls tools to answer. Try one of the questions below (it needs an AI key)."),
    ("graph", "See how it works", "agent_graph",
     "The real LangGraph graphs, drawn from the code, and when FraudShield uses rules, RAG or an agent."),
]

visible = [step for step in STEPS if step[2] is None or step[2] in links]
st.progress(len(done & {s[0] for s in visible}) / len(visible),
            text=f"{len(done & {s[0] for s in visible})} of {len(visible)} steps done")

for number, (key, title, page_key, text) in enumerate(visible, start=1):
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            mark = ":green[:material/check_circle:]" if key in done else f"**{number}.**"
            st.markdown(f"{mark} **{title}**", width="stretch")
            if key not in done and st.button("Mark done", key=f"tour_done_{key}", type="tertiary"):
                done.add(key)
                st.rerun()
        st.markdown(text)

        if key == "sample":
            existing = len(list_security_reports())
            if existing:
                st.caption(f"Already loaded: the workspace has {existing} report(s).")
            elif st.button("Load sample workspace", icon=":material/science:", type="primary"):
                with st.spinner("Adding sample data…"):
                    seed_fraudshield_demo()
                done.add("sample")
                st.rerun()
        elif key == "check":
            st.code(SCAM_EMAIL, language=None, wrap_lines=True)
        elif key == "invoice":
            st.code(FAKE_INVOICE, language=None, wrap_lines=True)
        elif key == "assistant":
            for question in QUESTIONS:
                st.code(question, language=None, wrap_lines=True)

        if page_key:
            st.page_link(links[page_key], label=f"Open {links[page_key].title}",
                         icon=":material/arrow_forward:")

if len(done & {s[0] for s in visible}) == len(visible):
    st.success("Tour complete. You've seen the whole workflow, from report to response.",
               icon=":material/celebration:")
