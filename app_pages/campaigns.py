import streamlit as st

from app.ui.style import page_header
from app.services.fraudshield import (
    list_security_campaigns,
    list_security_reports,
)
from app.services.fraudshield_workflows import (
    CAMPAIGN_STATUSES,
    create_incident_from_campaign,
    update_campaign_status,
)


page_header(
    "Campaign detection",
    "Correlate similar staff reports into a targeted campaign view.",
    ":material/hub:",
)

campaigns = list_security_campaigns()
reports = list_security_reports()
if not campaigns:
    st.info("No campaigns have been correlated. Seed the demo or create matching reports.")
    st.stop()

labels = {
    campaign.id: f"{campaign.title} · {campaign.report_count} reports · {campaign.status}"
    for campaign in campaigns
}
selected_id = st.selectbox(
    "Campaign",
    list(labels),
    format_func=labels.get,
)
campaign = next(item for item in campaigns if item.id == selected_id)
left, middle, right = st.columns(3)
left.metric("Reports", campaign.report_count)
middle.metric("Departments", campaign.department_count)
right.metric("Severity", campaign.severity.title())

st.markdown(campaign.summary)

with st.container(horizontal=True, vertical_alignment="bottom"):
    new_status = st.segmented_control(
        "Campaign status",
        CAMPAIGN_STATUSES,
        default=campaign.status if campaign.status in CAMPAIGN_STATUSES else None,
        key=f"campaign_status_{campaign.id}",
    )
    if new_status and new_status != campaign.status:
        update_campaign_status(campaign.id, new_status)
        st.rerun()
    if campaign.status != "Escalated" and st.button(
        "Create incident from campaign",
        icon=":material/emergency:",
        type="primary",
        key=f"campaign_incident_{campaign.id}",
    ):
        incident = create_incident_from_campaign(
            campaign.id, st.session_state.authenticated_user.display_name
        )
        st.success(
            f"Incident #{incident.id} created with {len(incident.report_ids)} linked report(s)."
        )
if campaign.mitre_techniques:
    st.subheader("MITRE techniques")
    for technique in campaign.mitre_techniques:
        st.markdown(f"- {technique}")

campaign_reports = [
    report for report in reports
    if report.campaign_id == campaign.id
]
st.subheader("Targeted reports")
if campaign_reports:
    st.dataframe(
        [
            {
                "Report": report.id,
                "Department": report.department,
                "Reporter": report.reporter_name or "Unknown",
                "Sender": report.sender,
                "Risk": report.risk_level,
                "Score": report.score,
                "Status": report.status,
                "Time": report.created_at,
            }
            for report in campaign_reports
        ],
        hide_index=True,
        width="stretch",
    )
else:
    st.caption("No direct report rows are linked to this campaign.")
