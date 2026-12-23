"""Guided tour: a five-minute walk through FraudShield with sample data and copyable examples."""

import streamlit as st

from app.services.fraudshield import list_security_reports, seed_fraudshield_demo
from app.ui.style import hero_banner

links = st.session_state.get("page_links", {})
done: set[str] = st.session_state.setdefault("tour_done", set())

SCAM_EMAIL = """From: IT Service Desk <security@northstarr.example>
Subject: Urgent payroll verification

Your account will be suspended today. Confirm your login and the verification code at https://login-northstarr.example/verify within 2 hours."""

FAKE_INVOICE = """From: billing@northstar-pay.example
Subject: Updated bank details for December invoice

Please pay invoice INV-2291 (EUR 18,400) to our new account LT12 1000 0111 0100 1000 from today. Our old account is closed."""

QUESTIONS = [
    "What should I fix first this week?",
    "Is LT12 1000 0111 0100 1000 the right IBAN for Northstar Medical Supply?",
    "Which campaigns are active and which departments are affected?",
]

# key, title, page to open, what to do, icon on the card's tile
STEPS = [
    ("sample", "Load the sample workspace", None,
     "Adds a supplier, three reported scams, a campaign and an open incident, so every page has something to show.",
     ":material/dvr:"),
    ("invoice", "Stop a fake invoice before it is paid", "fraud",
     "This is what FraudShield is for. Enter the details below under **Check an invoice**. The bank details don't match the supplier's known IBAN.",
     ":material/receipt_long:"),
    ("check", "Check a suspicious message", "quick_check",
     "Open Quick check, choose Email, paste the sample and press **Check it**. You get a plain answer in seconds.",
     ":material/mail:"),
    ("inspect", "Watch the agents investigate", "inspect",
     "Inspect runs the same check step by step: five specialist agents in parallel, then the verdict.",
     ":material/troubleshoot:"),
    ("campaign", "Spot the campaign", "campaigns",
     "Several colleagues got the same lookalike email, so FraudShield groups it into one campaign.",
     ":material/hub:"),
    ("approve", "Approve the response", "approvals",
     "Blocking a domain or warning staff waits for a human decision. Approve or reject it here.",
     ":material/approval:"),
    ("assistant", "Ask the assistant", "copilot",
     "The assistant calls tools to answer. Try one of the questions below (it needs an AI key).",
     ":material/forum:"),
    ("graph", "See how it works", "agent_graph",
     "The real LangGraph graphs, drawn from the code, and when FraudShield uses rules, RAG or an agent.",
     ":material/account_tree:"),
]

dark = st.context.theme.type != "light"
# Blue like the other Check pages (asked for explicitly).
ACCENT = "#3b82f6" if dark else "#2563eb"
TILE_BG = ("linear-gradient(145deg, #1e3a5f 0%, #172554 100%)" if dark
           else "linear-gradient(145deg, #dbeafe 0%, #e0f2fe 100%)")
TILE_FG = "#7dd3fc" if dark else "#1d4ed8"
CARD_BG = "rgba(22, 30, 44, .55)" if dark else "#ffffff"

# Styling targets only this page's own keyed containers (st-key-tour_*).
st.html(f"""<style>
[class*="st-key-tour_tile_"] {{
    background: {TILE_BG}; border-radius: 16px; flex: 0 0 auto;
    align-items: center; justify-content: center;
    box-shadow: inset 0 1px 0 #ffffff14, 0 6px 18px #0000002e;
}}
[class*="st-key-tour_tile_"] > * {{ width: auto !important; }}
[class*="st-key-tour_tile_"] p {{ line-height: 1; margin: 0; color: {TILE_FG}; text-align: center; }}
[class*="st-key-tour_tile_step_"] {{ width: 6.5rem; height: 6.5rem !important; min-width: 6.5rem; }}
[class*="st-key-tour_tile_step_"] p {{ font-size: 3rem; }}
.st-key-tour_progress {{ padding: 0 .25rem; }}
.st-key-tour_progress .tour-dot {{
    width: 1.1rem; height: 1.1rem; border-radius: 50%; border: 3px solid {ACCENT}66;
    background: {ACCENT}; box-shadow: 0 0 0 4px {ACCENT}1f;
}}
.st-key-tour_progress [data-testid="stProgress"] > div > div {{ height: .5rem; border-radius: 999px; }}
[class*="st-key-tour_step_"][data-testid="stVerticalBlock"] {{
    background: {CARD_BG}; border-radius: 16px !important; padding: 1.4rem 1.5rem; position: relative;
}}
/* The line joining the numbered circles runs down each card, below its circle. */
[class*="st-key-tour_step_"][data-testid="stVerticalBlock"]:not(.st-key-tour_step_last)::before {{
    content: ""; position: absolute; left: calc(1.5rem + 1.3rem - 1px); top: 4.2rem; bottom: 0;
    width: 2px; background: linear-gradient({ACCENT}66, {ACCENT}1a);
}}
[class*="st-key-tour_row_"] {{ flex-wrap: nowrap !important; align-items: flex-start; }}
[class*="st-key-tour_rail_"] {{ align-self: stretch; position: relative; width: 2.6rem !important;
    flex: 0 0 2.6rem; }}
[class*="st-key-tour_rail_"] .tour-num {{
    width: 2.6rem; height: 2.6rem; border-radius: 50%; display: flex; align-items: center;
    justify-content: center; font-weight: 700; font-size: 1.05rem; color: {ACCENT};
    border: 2px solid {ACCENT}; background: {ACCENT}14; box-shadow: 0 0 14px {ACCENT}33;
}}
[class*="st-key-tour_rail_"] .tour-num.done {{ background: {ACCENT}; color: #ffffff; }}
[class*="st-key-tour_body_"] h3 {{ font-size: 1.2rem; padding: .1rem 0 .15rem; }}
[class*="st-key-tour_done_"] button, [class*="st-key-tour_link_"] a {{
    border: 1px solid {ACCENT} !important; border-radius: 999px !important; color: {ACCENT} !important;
    background: {ACCENT}0d !important;
}}
[class*="st-key-tour_done_"] button {{ padding: .35rem 1rem; font-weight: 600; white-space: nowrap; }}
[class*="st-key-tour_done_"] button:hover, [class*="st-key-tour_link_"] a:hover {{ background: {ACCENT}26 !important; }}
[class*="st-key-tour_link_"] {{ width: fit-content !important; }}
[class*="st-key-tour_link_"] a {{ padding: .2rem .9rem .2rem .6rem; }}
[class*="st-key-tour_link_"] a span, [class*="st-key-tour_link_"] a p {{ color: {ACCENT} !important; font-weight: 600; }}
</style>""")


def tile(key: str, icon: str) -> None:
    with st.container(key=f"tour_tile_{key}", width="content", gap=None):
        st.markdown(icon)


hero_banner("tour_banner", "Guided tour",
            "FraudShield spots fake invoices and changed bank details before they are paid. Eight short steps; each one says what to do, gives you a sample to "
            "paste, and opens the right page.", icon=":material/menu_book:")

visible = [step for step in STEPS if step[2] is None or step[2] in links]
finished = len(done & {step[0] for step in visible})
with st.container(horizontal=True, vertical_alignment="center", gap="medium", key="tour_progress"):
    st.html('<div class="tour-dot"></div>', width="content")
    st.markdown(f"**{finished} of {len(visible)} steps done**", width="content")
    st.progress(finished / len(visible), width="stretch")

for number, (key, title, page_key, text, icon) in enumerate(visible, start=1):
    is_done = key in done
    last = number == len(visible)
    with st.container(border=True, key="tour_step_last" if last else f"tour_step_{key}"):
        with st.container(horizontal=True, gap="medium", key=f"tour_row_{key}"):
            with st.container(width="content", key=f"tour_rail_{key}"):
                st.html(f'<div class="tour-num{" done" if is_done else ""}">{"✓" if is_done else number}</div>')
            tile(f"step_{key}", icon)
            with st.container(gap="small", key=f"tour_body_{key}"):
                st.markdown(f"### {title}")
                st.markdown(text)
                if key == "sample":
                    existing = len(list_security_reports())
                    if existing:
                        st.badge(f"Already loaded: the workspace has {existing} report(s).",
                                 icon=":material/database:", color="blue")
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
                    with st.container(key=f"tour_link_{key}"):
                        st.page_link(links[page_key], label=f"Open {links[page_key].title}",
                                     icon=":material/arrow_forward:")
            if is_done:
                st.badge("Done", icon=":material/check:", color="green", width="content")
            elif st.button("Mark done", key=f"tour_done_{key}", icon=":material/check:"):
                done.add(key)
                st.rerun()

if finished == len(visible):
    st.success("Tour complete. You've seen the whole workflow, from report to response.",
               icon=":material/celebration:")
