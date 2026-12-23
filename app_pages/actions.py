import json

import streamlit as st

from app.ui.chat_settings import current_owner

from app.ui.style import page_header, pill_tabs
from app.services.documents import (
    create_action_draft,
    list_action_drafts,
    list_documents,
    update_action_draft_status,
)


page_header(
    "Document approvals",
    "Prepare consequential letters and review decisions before anything leaves this workspace.",
    ":material/approval:",
)

st.info(
    "FraudShield drafts only. No email is sent, payment is made, or provider account is changed.",
    icon=":material/shield:",
)

tabs = st.tabs(["Create draft", "Draft queue"], key="act_tabs")
pill_tabs("act_tabs")

with tabs[0]:
    documents = list_documents(owner=current_owner())
    document_labels = {
        document.id: f"{document.filename} · {document.provider or 'Unknown provider'}"
        for document in documents
    }
    with st.container(border=True):
        with st.form("create_action_draft"):
            action_type = st.selectbox(
                "Draft type",
                ["Letter", "Question", "Dispute", "Cancellation", "Review"],
            )
            document_id = st.selectbox(
                "Related document",
                options=[None, *document_labels.keys()],
                format_func=lambda value: "No related document"
                if value is None
                else document_labels[value],
            )
            recipient = st.text_input("Recipient")
            subject = st.text_input("Subject")
            title = st.text_input("Internal title")
            content = st.text_area(
                "Draft",
                height=260,
                placeholder="Write or paste the message that should be reviewed...",
            )
            submitted = st.form_submit_button(
                "Add to approval queue",
                type="primary",
                width="stretch",
            )
        if submitted:
            try:
                draft = create_action_draft(
                    title=title,
                    action_type=action_type,
                    recipient=recipient,
                    subject=subject,
                    content=content,
                    document_id=document_id,
                )
                st.success(f"Draft #{draft.id} created.")
                st.rerun()
            except ValueError as error:
                st.error(str(error))

with tabs[1]:
    drafts = list_action_drafts()
    if not drafts:
        st.info("No drafts awaiting review.")
        st.stop()

    draft_labels = {
        draft.id: f"{draft.title} · {draft.action_type} · {draft.status}"
        for draft in drafts
    }
    selected_id = st.selectbox(
        "Select draft",
        options=list(draft_labels),
        format_func=draft_labels.get,
    )
    selected = next(draft for draft in drafts if draft.id == selected_id)
    left, right = st.columns([2, 1])
    with left:
        with st.container(border=True):
            st.subheader(selected.title)
            st.caption(
                f"{selected.action_type} · "
                f"Created {selected.created_at:%Y-%m-%d %H:%M}"
            )
            if selected.subject:
                st.write(f"**Subject:** {selected.subject}")
            if selected.recipient:
                st.write(f"**Recipient:** {selected.recipient}")
            st.text(selected.content)
    with right:
        with st.container(border=True):
            st.metric("Draft status", selected.status)
            new_status = st.selectbox(
                "Decision",
                ["Draft", "Approved", "Rejected", "Archived"],
                index=["Draft", "Approved", "Rejected", "Archived"].index(selected.status),
            )
            if st.button("Save decision", type="primary", width="stretch"):
                if update_action_draft_status(selected.id, new_status):
                    st.success("Decision saved.")
                    st.rerun()

            evidence = json.dumps(
                {
                    "draft_id": selected.id,
                    "title": selected.title,
                    "action_type": selected.action_type,
                    "recipient": selected.recipient,
                    "subject": selected.subject,
                    "status": selected.status,
                    "content": selected.content,
                    "created_at": selected.created_at.isoformat(),
                },
                indent=2,
                ensure_ascii=True,
            )
            st.download_button(
                "Download draft evidence",
                evidence,
                file_name=f"fraudshield-draft-{selected.id}.json",
                mime="application/json",
                icon=":material/download:",
                width="stretch",
            )
