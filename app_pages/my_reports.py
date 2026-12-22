"""Everything the signed-in person has reported, with what happened to it."""

import streamlit as st

from app.services.fraudshield import list_security_reports
from app.services.fraudshield_workflows import filter_security_reports, report_status_message
from app.services.threat_classifier import label_for
from app.ui.style import page_header

user = st.session_state.authenticated_user
RISK_COLORS = {"high": "red", "medium": "orange", "low": "green"}

page_header("My reports", "What you checked or reported, and what the security team did with it.")

mine = filter_security_reports(list_security_reports(), reporter=user.display_name)
if not mine:
    st.info("You haven't reported anything yet. Thank you for staying alert.", icon=":material/inbox:")
    if st.button("Check a message", type="primary", icon=":material/search_check:"):
        st.switch_page(st.session_state.page_links["quick_check"])
    st.stop()

st.caption(f"{len(mine)} report(s)")
for report in mine:
    with st.container(border=True):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.markdown(f"**#{report.id} · {report.subject or report.report_type}**", width="stretch")
            st.badge(f"{report.risk_level.title()} risk", color=RISK_COLORS.get(report.risk_level, "gray"))
            st.badge(report.status, color="gray")
        details = [report.created_at.strftime("%d %b %Y, %H:%M")]
        if report.threat_category and report.threat_category != "unclassified":
            details.append(label_for(report.threat_category))
        st.caption(" · ".join(details))
        st.markdown(report_status_message(report))
