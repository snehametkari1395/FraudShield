from datetime import date

import streamlit as st

from app.ui.chat_settings import current_owner

from app.ui.style import page_header
from openai import APIError
from sqlalchemy.exc import SQLAlchemyError

from app.config import OPENAI_API_KEY, OPENAI_PROVIDER_LABEL
from app.models import ExtractedDocument
from app.services.documents import (
    PreparedDocument,
    extract_fields,
    find_duplicate,
    prepare_document,
    save_reviewed_document,
)
from app.services.security import validate_upload_signature

page_header(
    "Upload document",
    "Add an invoice, contract or letter. Reviewed supplier details become evidence for future payment checks.",
    ":material/upload_file:",
)

uploaded = st.file_uploader(
    "Document",
    type=["pdf", "png", "jpg", "jpeg", "webp"],
    max_upload_size=20,
    help="Maximum file size is 20 MB. Supported formats: PDF, PNG, JPG, and WEBP.",
)

if "pending_upload" not in st.session_state:
    st.session_state.pending_upload = None
if "duplicate_upload" not in st.session_state:
    st.session_state.duplicate_upload = None

if uploaded:
    remote_consent = False
    if OPENAI_API_KEY:
        remote_consent = st.checkbox(
            f"I agree to send this document to {OPENAI_PROVIDER_LABEL} for extraction",
            help="The document may contain personal data. It is not sent unless you check this box and choose Analyze.",
        )
    else:
        st.info("No OpenAI API key is configured. You can still save the file and enter its details manually.")

    if st.button(
        "Analyze document",
        icon=":material/search:",
        type="primary",
        disabled=bool(OPENAI_API_KEY and not remote_consent),
    ):
        try:
            prepared = prepare_document(uploaded.name, uploaded.getvalue())
            upload_security = validate_upload_signature(
                uploaded.name,
                uploaded.getvalue(),
            )
            if not upload_security.safe:
                raise ValueError(
                    "Upload security check failed: "
                    + ", ".join(upload_security.findings)
                )
            duplicate = find_duplicate(prepared.file_hash)
            if duplicate:
                st.session_state.duplicate_upload = duplicate.id
                st.session_state.pending_upload = None
            else:
                with st.status("Analyzing document", expanded=True) as process:
                    st.write("Validating file type, size, and content")
                    st.write("Extracting available PDF text and preparing page images")
                    fields = extract_fields(prepared, allow_remote_processing=remote_consent)
                    st.write("Structured extraction ready for your review")
                    process.update(label="Analysis complete", state="complete")
                st.session_state.pending_upload = {
                    "document": prepared,
                    "fields": fields.model_dump(mode="json"),
                }
                st.session_state.duplicate_upload = None
        except ValueError as error:
            st.error(str(error), icon=":material/error:")
        except APIError as error:
            st.error(
                f"OpenAI extraction failed ({error.__class__.__name__}). "
                "Your document was not saved; try again or enter the fields manually.",
                icon=":material/error:",
            )
        except SQLAlchemyError:
            st.error("Could not check the local document database. Try again.", icon=":material/error:")

if st.session_state.duplicate_upload:
    st.warning(
        f"This exact file is already saved as document #{st.session_state.duplicate_upload}.",
        icon=":material/content_copy:",
    )

pending = st.session_state.pending_upload
if pending:
    prepared: PreparedDocument = pending["document"]
    values = pending["fields"]
    st.subheader("Review extracted details", icon=":material/fact_check:")
    if values["confidence"] == 0:
        st.warning("No AI extraction was run. Complete the fields manually before saving.")
    elif values["needs_review"]:
        st.warning("Extraction needs review. Verify every field against the original document.")

    left, right = st.columns([1.2, 1])
    with left:
        with st.container(border=True):
            st.markdown("#### Document details")
            with st.form("review_document"):
                types = ["Bill", "Invoice", "Contract", "Insurance", "Official letter", "Other"]
                suggested_type = values["document_type"].title()
                type_index = types.index(suggested_type) if suggested_type in types else len(types) - 1
                document_type = st.selectbox("Document type", types, index=type_index)
                provider = st.text_input("Provider or sender", value=values["provider"])
                has_amount = st.checkbox("Document includes an amount", value=values["amount"] is not None)
                amount = st.number_input(
                    "Amount",
                    min_value=0.0,
                    value=float(values["amount"] or 0.0),
                    step=1.0,
                    disabled=not has_amount,
                )
                currency = st.text_input("Currency", value=values["currency"], max_chars=8)
                has_due_date = st.checkbox("Document includes a due date", value=values["due_date"] is not None)
                parsed_due_date = date.fromisoformat(values["due_date"]) if values["due_date"] else date.today()
                due_date = st.date_input("Due date", value=parsed_due_date, disabled=not has_due_date)
                invoice_number = st.text_input("Invoice or account number", value=values["invoice_number"])
                iban = st.text_input("IBAN", value=values["iban"], type="password")
                domain = st.text_input("Payment or sender domain", value=values["domain"])
                has_renewal_date = st.checkbox(
                    "Document includes a renewal date",
                    value=values["renewal_date"] is not None,
                )
                renewal_date = (
                    st.date_input(
                        "Contract renewal date",
                        value=date.fromisoformat(values["renewal_date"])
                        if values["renewal_date"]
                        else date.today(),
                    )
                    if has_renewal_date
                    else None
                )
                notice_period = st.text_input("Notice period", value=values["notice_period"])
                create_obligation = st.checkbox(
                    "Create an obligation from the due date",
                    value=has_due_date,
                    disabled=not has_due_date,
                )
                verified = st.checkbox("I reviewed these fields against the document")
                save = st.form_submit_button("Save document", type="primary", width="stretch")

    with right:
        with st.container(border=True):
            st.markdown("#### Review and privacy")
            st.metric("Extraction confidence", f"{values['confidence']:.0%}", border=True)
            st.write(f"**File:** {prepared.filename}")
            st.write(f"**Size:** {len(prepared.content) / 1024:.1f} KB")
            st.write(f"**Pages/images prepared:** {len(prepared.images)}")
            st.caption("The original file is stored in the local database.")
            if prepared.raw_text:
                with st.expander("Extracted PDF text"):
                    st.text(prepared.raw_text[:8000])

    if save:
        try:
            fields = ExtractedDocument(
                document_type=document_type,
                provider=provider.strip(),
                amount=amount if has_amount else None,
                currency=currency.strip().upper() or "EUR",
                due_date=due_date if has_due_date else None,
                invoice_number=invoice_number.strip(),
                iban=iban.strip().upper(),
                domain=domain.strip().lower(),
                renewal_date=renewal_date,
                notice_period=notice_period.strip(),
                confidence=values["confidence"],
                needs_review=not verified,
            )
            record, duplicate = save_reviewed_document(
                prepared,
                fields,
                create_obligation=create_obligation,
                owner=current_owner(),
            )
            if duplicate:
                st.warning(f"That document is already saved as {record.filename}.")
            else:
                st.success(f"Saved {record.filename} to your document library.")
            st.session_state.pending_upload = None
            st.rerun()
        except SQLAlchemyError:
            st.error("Could not save this document to the local database. Your review is still available.")
else:
    with st.container(border=True, height=220):
        st.markdown("### Your private document inbox")
        st.write("Upload bills, invoices, contracts, insurance documents, or official letters.")
        st.caption("Files are stored locally. AI processing is optional and requires explicit consent.")
