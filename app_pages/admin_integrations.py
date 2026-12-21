"""Planned connections. The adapters below show what is configured today."""

import streamlit as st

from app.services.production_adapters import adapter_statuses
from app.ui.style import page_header

page_header(
    "Integrations",
    "Connect mailboxes and chat so staff can report from where they already work.",
    badge="Coming soon",
)

PLANNED = [
    (":material/mail:", "Gmail add-on", "Report a message with one click from Gmail."),
    (":material/outgoing_mail:", "Outlook add-in", "A 'Report to FraudShield' button in Outlook."),
    (":material/send:", "Telegram bot", "Forward a suspicious message to the bot and get a verdict back."),
    (":material/webhook:", "Webhook", "Send new verdicts and incidents to your own systems as they happen."),
]
with st.container(horizontal=True):
    for icon, name, detail in PLANNED:
        with st.container(border=True, width="stretch"):
            st.markdown(f"{icon} **{name}**")
            st.caption(detail)
            st.badge("Coming soon", color="violet")

st.subheader("Configured adapters", anchor=False)
st.dataframe(
    [{"Adapter": item.name, "Mode": item.mode, "Needs": item.detail} for item in adapter_statuses()],
    hide_index=True,
)
