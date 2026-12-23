"""Personal mode: check your recent Gmail inbox for scams (read-only)."""

import streamlit as st

from app.services import gmail_scan
from app.ui.style import page_header

user = st.session_state.authenticated_user
VERDICTS = {
    "Malicious": ("red", "Scam"),
    "Suspicious": ("orange", "Probably a scam"),
    "Needs review": ("gray", "Not sure"),
    "No threats found": ("gray", "No warning signs"),
}

page_header("Scan my Gmail", "Check your latest emails for scams. FraudShield can read your inbox, never change it.")

if not gmail_scan.is_configured():
    st.info(
        "Gmail scanning isn't set up on this computer yet. An admin needs to add a Google "
        "\"Desktop app\" sign-in file called `gmail-client.json` (see docs/INTEGRATIONS.md).",
        icon=":material/settings:",
    )
    st.stop()

if not gmail_scan.is_connected(user.username):
    with st.container(border=True):
        st.markdown("**Connect your Gmail**")
        st.markdown(
            "- FraudShield only asks to **read** mail. It can't send, delete or move anything.\n"
            "- Your emails are checked by FraudShield's own rules. No email text goes to an AI.\n"
            "- Results stay in your personal space; your employer's statistics never include them."
        )
        if st.button("Connect Gmail", type="primary", icon=":material/link:"):
            with st.spinner("Waiting for you to allow access in the browser tab that just opened..."):
                try:
                    gmail_scan.connect(user.username)
                    st.rerun()
                except Exception as error:  # the browser flow can fail in many ways
                    st.error(f"Couldn't connect to Gmail ({error.__class__.__name__}). Please try again.")
    st.stop()

with st.container(border=True):
    with st.container(horizontal=True, vertical_alignment="bottom"):
        days = st.segmented_control("Emails from the last", [1, 3, 7, 14], default=7, required=True,
                                    format_func=lambda d: f"{d} day{'s' if d > 1 else ''}")
        limit = st.number_input("At most", min_value=5, max_value=gmail_scan.MAX_SCAN, value=20, step=5)
        scan = st.button("Scan now", type="primary", icon=":material/mark_email_read:")
    st.caption("Emails checked before are skipped.")

if scan:
    with st.spinner("Checking your emails..."):
        try:
            st.session_state.gmail_results = gmail_scan.scan_inbox(user.username, user.display_name, days, int(limit))
        except Exception as error:  # expired token, network, Google errors
            st.error(f"The scan didn't finish ({error.__class__.__name__}). Try again, or reconnect Gmail below.")

results = st.session_state.get("gmail_results")
if results is not None:
    risky = [item for item in results if item["verdict"] in {"Malicious", "Suspicious"}]
    if not results:
        st.success("No new emails to check.", icon=":material/done_all:")
    elif risky:
        st.error(f"{len(risky)} of {len(results)} new email(s) look like scams. Don't click their links.",
                 icon=":material/dangerous:")
    else:
        st.success(f"Checked {len(results)} new email(s). Nothing looked like a scam.", icon=":material/verified_user:")
    for item in sorted(results, key=lambda r: r["score"], reverse=True):
        colour, label = VERDICTS.get(item["verdict"], ("gray", item["verdict"]))
        with st.container(border=True, horizontal=True, vertical_alignment="center"):
            st.badge(label, color=colour, width=150)
            st.markdown(f"**{item['subject'][:120]}**  \n:gray[{item['sender'][:120]}]", width="stretch")
            st.link_button("Open in Gmail", item["gmail_link"], icon=":material/open_in_new:")

with st.expander("Gmail connection", icon=":material/settings:"):
    st.caption("Disconnecting forgets access on this computer. To remove it fully, also remove FraudShield "
               "under Security → Third-party access in your Google account.")
    if st.button("Disconnect Gmail", icon=":material/link_off:"):
        gmail_scan.disconnect(user.username)
        st.session_state.pop("gmail_results", None)
        st.rerun()
