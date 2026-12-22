import pandas as pd
import streamlit as st

from app.ui.style import page_header
from app.services.documents import (
    list_action_drafts,
    list_documents,
    list_obligations,
    list_risk_assessments,
    update_action_draft_status,
    update_obligation_statuses,
    update_risk_assessment_status,
)


page_header(
    "Review center",
    "Process pending documents, obligations, risks, and drafts in one inbox.",
    ":material/inbox:",
)

documents = [
    document for document in list_documents()
    if document.needs_review
]
obligations = [
    obligation for obligation in list_obligations()
    if obligation.status in {"Needs review", "Open"}
]
risks = [
    row for row in list_risk_assessments()
    if row[0].status == "Needs review"
]
drafts = [
    draft for draft in list_action_drafts()
    if draft.status == "Draft"
]

left, middle, right = st.columns(3)
left.metric("Document reviews", len(documents))
middle.metric("Obligation reviews", len(obligations))
right.metric("Risk / draft reviews", len(risks) + len(drafts))

tabs = st.tabs(["Documents", "Obligations", "Risks", "Drafts"])

with tabs[0]:
    if documents:
        for document in documents:
            with st.container(border=True):
                c1, c2 = st.columns([3, 1])
                with c1:
                    st.markdown(
                        f"**{document.filename}**  "
                        f"{document.provider or 'Unknown provider'}"
                    )
                    st.caption(
                        f"{document.document_type} · "
                        f"confidence {document.confidence:.0%}"
                    )
                with c2:
                    st.page_link(
                        "../../app_pages/documents.py",
                        label="Open document",
                        icon=":material/open_in_new:",
                        width="stretch",
                    )
    else:
        st.success("No documents need field review.")

with tabs[1]:
    if obligations:
        rows = pd.DataFrame([
            {
                "id": item.id,
                "Provider": item.provider or "Unknown",
                "Type": item.obligation_type,
                "Due": item.due_date,
                "Status": item.status,
            }
            for item in obligations
        ])
        edited = st.data_editor(
            rows,
            column_config={
                "id": None,
                "Due": st.column_config.DateColumn("Due", format="MMM D, YYYY"),
                "Status": st.column_config.SelectboxColumn(
                    "Status",
                    options=["Open", "Needs review", "Paid", "Cancelled", "Disputed", "Completed"],
                    required=True,
                ),
            },
            hide_index=True,
            width="stretch",
            key="review_obligation_editor",
        )
        if st.button("Save obligation decisions", type="primary"):
            update_obligation_statuses([
                (int(row["id"]), str(row["Status"]))
                for _, row in edited.iterrows()
            ])
            st.success("Obligation decisions saved.")
            st.rerun()
    else:
        st.success("No obligations need review.")

with tabs[2]:
    if risks:
        for assessment, filename, provider in risks:
            with st.container(border=True):
                c1, c2 = st.columns([3, 1])
                with c1:
                    st.markdown(f"**{provider or 'Unknown provider'}** · {filename}")
                    st.caption(f"Local score {assessment.score}/100 · {assessment.level}")
                with c2:
                    if st.button(
                        "Mark reviewed",
                        key=f"review_risk_{assessment.id}",
                        width="stretch",
                    ):
                        update_risk_assessment_status(assessment.id, "Reviewed")
                        st.rerun()
    else:
        st.success("No risk cases need review.")

with tabs[3]:
    if drafts:
        for draft in drafts:
            with st.container(border=True):
                c1, c2, c3 = st.columns([3, 1, 1])
                with c1:
                    st.markdown(f"**{draft.title}**")
                    st.caption(f"{draft.action_type} · {draft.recipient or 'No recipient'}")
                with c2:
                    if st.button(
                        "Approve",
                        key=f"approve_draft_{draft.id}",
                        width="stretch",
                    ):
                        update_action_draft_status(draft.id, "Approved")
                        st.rerun()
                with c3:
                    if st.button(
                        "Reject",
                        key=f"reject_draft_{draft.id}",
                        width="stretch",
                    ):
                        update_action_draft_status(draft.id, "Rejected")
                        st.rerun()
    else:
        st.success("No action drafts need review.")
