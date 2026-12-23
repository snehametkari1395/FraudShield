import pandas as pd
import streamlit as st

from app.ui.chat_settings import current_owner

from app.ui.style import page_header

from app.services.documents import (
    delete_document,
    get_document,
    get_document_note,
    list_documents,
    save_document_note,
)

page_header(
    "Supplier documents",
    "Search, preview, and download everything you have saved.",
    ":material/folder:",
)

toolbar = st.container(horizontal=True, vertical_alignment="bottom")
with toolbar:
    search = st.text_input("Search", placeholder="Provider, document, or text")
    document_type = st.selectbox(
        "Document type",
        ["All types", "Bill", "Invoice", "Contract", "Insurance", "Official letter", "Other"],
    )

documents = list_documents(
    query=search,
    document_type="" if document_type == "All types" else document_type,
    owner=current_owner(),
)

if not documents:
    st.info("No matching documents. Upload a PDF or image to get started.")
    st.stop()

table = pd.DataFrame(
    [
        {
            "id": item.id,
            "Document": item.filename,
            "Type": item.document_type,
            "Provider": item.provider or "Unknown",
            "Amount": (
                f"{item.currency} {item.amount:.2f}"
                if item.amount is not None
                else "—"
            ),
            "Due": item.due_date,
            "Review": "Needs review" if item.needs_review else "Reviewed",
        }
        for item in documents
    ]
)
st.dataframe(
    table,
    column_config={
        "id": None,
        "Document": st.column_config.TextColumn("Document", pinned=True),
        "Amount": st.column_config.TextColumn("Amount"),
        "Due": st.column_config.DateColumn("Due", format="MMM D, YYYY"),
    },
    hide_index=True,
    alt="Saved personal documents and extracted key fields",
)

labels = {
    item.id: f"{item.filename} — {item.provider or 'Unknown provider'}"
    for item in documents
}
selected_id = st.selectbox("Open document detail", options=list(labels), format_func=labels.get)
selected = get_document(selected_id)
if selected is None:
    st.error("This document is no longer available. Refresh the library.")
    st.stop()
left, right = st.columns([1.2, 1])
with left:
    with st.container(border=True):
        st.subheader("Original document")
        st.download_button(
            "Download original",
            data=selected.content,
            file_name=selected.filename,
            mime=selected.mime_type,
            icon=":material/download:",
        )
        if selected.mime_type.startswith("image/"):
            st.image(selected.content, caption=selected.filename, alt="Uploaded original document")
        else:
            st.caption("PDF preview is not displayed here. Download the original to view all pages.")
        if selected.raw_text:
            with st.expander("Extracted text"):
                st.text(selected.raw_text[:12000])
with right:
    with st.container(border=True):
        st.subheader("Extracted details")
        st.table(
            {
                "Document type": selected.document_type,
                "Provider": selected.provider or "Not identified",
                "Amount": f"{selected.currency} {selected.amount:.2f}" if selected.amount is not None else "Not found",
                "Due date": str(selected.due_date or "Not found"),
                "Invoice number": selected.invoice_number or "Not found",
                "IBAN": (
                    f"**** {selected.iban.replace(' ', '')[-4:]}"
                    if selected.iban
                    else "Not found"
                ),
                "Confidence": f"{selected.confidence:.0%}",
                "Review state": "Needs review" if selected.needs_review else "Reviewed",
            },
            border="horizontal",
            width="stretch",
        )

        st.subheader("Tags and notes")
        note_record = get_document_note(selected.id)
        existing_tags = note_record.tags if note_record else []
        existing_note = note_record.note if note_record else ""
        tag_text = st.text_input(
            "Tags",
            value=", ".join(existing_tags),
            placeholder="tax, urgent, 2026",
            key=f"document_tags_{selected.id}",
        )
        personal_note = st.text_area(
            "Personal note",
            value=existing_note,
            height=120,
            key=f"document_note_{selected.id}",
        )
        if st.button(
            "Save tags and note",
            icon=":material/save:",
            width="stretch",
            key=f"save_document_note_{selected.id}",
        ):
            tags = [tag.strip() for tag in tag_text.split(",")]
            save_document_note(selected.id, tags, personal_note)
            st.success("Document tags and note saved.")

    confirm_delete = st.checkbox("I understand this permanently deletes the document and its linked obligations.")
    if st.button(
        "Delete document",
        icon=":material/delete:",
        type="secondary",
        disabled=not confirm_delete,
    ):
        if delete_document(selected.id):
            st.success("Document and linked obligations deleted.")
            st.rerun()
