import streamlit as st

from app.ui.style import page_header
from sqlalchemy.exc import SQLAlchemyError

from app.services.documents import (
    create_action_draft,
    list_risk_assessments,
    update_risk_assessment_status,
)

page_header(
    "Invoice risk cases",
    "Local checks compare reviewed provider history, IBAN checksums, and invoice details. "
    "They are indicators, not proof of fraud.",
    ":material/verified_user:",
)

all_assessments = list_risk_assessments()
cases = [
    row
    for row in all_assessments
    if row[0].indicators or row[0].status == "Needs review"
]

if not cases:
    st.info("No risk indicators have been recorded. Upload and review documents to build provider history.")
    st.caption("External URL reputation, domain-age, and email authentication checks are not configured yet.")
    st.stop()

case_labels = {
    assessment.id: (
        f"{provider or 'Unknown provider'} · {filename} · "
        f"{assessment.score}/100 · {assessment.status}"
    )
    for assessment, filename, provider in cases
}
selected_id = st.selectbox(
    "Select a case",
    options=list(case_labels),
    format_func=case_labels.get,
)
assessment, filename, provider = next(row for row in cases if row[0].id == selected_id)

left, right = st.columns([1, 2])
with left:
    with st.container(border=True):
        st.subheader(filename)
        st.caption(provider or "Provider not identified")
        level_colors = {"high": "red", "medium": "orange", "low": "green"}
        st.badge(
            f"{assessment.level.title()} risk",
            color=level_colors.get(assessment.level, "gray"),
        )
        st.metric("Local risk score", f"{assessment.score}/100", border=True)
        st.caption(
            f"Recorded {assessment.created_at:%Y-%m-%d %H:%M} · "
            f"Case #{assessment.id}"
        )

    status = st.selectbox(
        "Case status",
        ["Needs review", "Reviewed", "Dismissed"],
        index=["Needs review", "Reviewed", "Dismissed"].index(assessment.status)
        if assessment.status in {"Needs review", "Reviewed", "Dismissed"}
        else 0,
    )
    if st.button("Save case status", icon=":material/save:", type="primary"):
        try:
            if update_risk_assessment_status(assessment.id, status):
                st.success("Case status saved.")
                st.rerun()
            st.error("This case no longer exists.")
        except (ValueError, SQLAlchemyError) as error:
            st.error(f"Could not update case status: {error}")

with right:
    with st.container(border=True):
        st.subheader("Indicators")
        if assessment.indicators:
            for indicator in assessment.indicators:
                icon = (
                    ":material/error:"
                    if indicator["severity"] == "high"
                    else ":material/warning:"
                )
                st.markdown(
                    f"{icon} **{indicator['title']}**  \n{indicator['detail']}"
                )
        else:
            st.success("No local risk indicators were found.")

        st.caption(
            "The score is a rule-based triage aid, not a probability of fraud or a verdict."
        )

with st.container(border=True):
    st.subheader("Checks not completed")
    for check in assessment.missing_checks:
        st.markdown(f"- {check}")

st.subheader("Safe response")
if any(item["code"] in {"changed_iban", "invalid_iban"} for item in assessment.indicators):
    st.warning(
        "Do not rely on the payment details in this document until you verify them "
        "using contact information obtained independently.",
        icon=":material/phone_in_talk:",
    )
elif assessment.indicators:
    st.info(
        "Compare the document with the original provider records and resolve each "
        "indicator before acting.",
        icon=":material/fact_check:",
    )
else:
    st.info("No additional action is suggested by the current local checks.")

with st.container(border=True):
    st.subheader("Prepare a reviewed response", icon=":material/edit_document:")
    st.caption("Creates a local draft only. No message is sent automatically.")
    draft_type = st.selectbox(
        "Response type",
        ["Question", "Dispute", "Review"],
        key=f"draft_type_{assessment.id}",
    )
    if st.button("Create action draft", type="primary", icon=":material/add_task:"):
        indicator_summary = "\n".join(
            f"- {indicator['title']}: {indicator['detail']}"
            for indicator in assessment.indicators
        )
        draft = create_action_draft(
            title=f"{draft_type}: {provider or filename}",
            action_type=draft_type,
            recipient=provider or "",
            subject=f"Question regarding {filename}",
            content=(
                f"Please clarify the details below regarding {filename}:\n\n"
                f"{indicator_summary}\n\n"
                "Please verify the sender, payment details, and current terms "
                "through an independently confirmed contact channel."
            ),
            document_id=assessment.document_id,
        )
        st.success(f"Created draft #{draft.id}. Review it in the Approval queue.")
