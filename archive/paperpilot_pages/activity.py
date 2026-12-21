import streamlit as st

from app.ui.style import page_header
from app.services.documents import list_audit_entries


page_header(
    "Activity",
    "A chronological audit trail of document, obligation, risk, draft, reminder, and integration actions.",
    ":material/timeline:",
)

entries = list_audit_entries(limit=250)
if not entries:
    st.info("No workspace activity has been recorded yet.")
    st.stop()

filters = st.segmented_control(
    "Filter",
    ["All", "Documents", "Obligations", "Risks", "Drafts", "Reminders", "Integrations"],
    default="All",
)

action_groups = {
    "Documents": ("document_",),
    "Obligations": ("obligation_", "overdue_"),
    "Risks": ("risk_",),
    "Drafts": ("action_draft_",),
    "Reminders": ("reminder_", "notifications_"),
    "Integrations": ("integration_", "bank_", "subscription_", "demo_"),
}

visible = entries
if filters != "All":
    prefixes = action_groups[filters]
    visible = [
        entry for entry in entries
        if entry.action.startswith(prefixes)
    ]

for entry in visible:
    with st.container(border=True):
        left, right = st.columns([3, 1])
        with left:
            st.markdown(f"**{entry.action.replace('_', ' ').title()}**")
            st.caption(entry.detail or "No additional detail")
        with right:
            st.caption(f"{entry.created_at:%Y-%m-%d %H:%M}")
            st.caption(f"{entry.entity_type} #{entry.entity_id}" if entry.entity_id else entry.entity_type)
