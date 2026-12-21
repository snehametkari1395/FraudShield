import streamlit as st

from app.ui.style import page_header
from app.services.documents import (
    list_documents,
    list_obligations,
    list_risk_assessments,
    seed_demo_workspace,
)


page_header(
    "Getting started",
    "Understand the complete document-to-action workflow in a few minutes.",
    ":material/route:",
)

documents = list_documents()
obligations = list_obligations()
risk_rows = list_risk_assessments()

steps = st.columns(4)
step_data = [
    ("1", "Upload", "Add a PDF or image.", len(documents) > 0),
    ("2", "Review", "Verify extracted fields.", len(documents) > 0),
    ("3", "Monitor", "Track obligations and risks.", len(obligations) > 0 or len(risk_rows) > 0),
    ("4", "Act", "Approve a safe draft.", False),
]
for column, (number, title, detail, done) in zip(steps, step_data):
    with column:
        with st.container(border=True):
            st.markdown(
                f"**{number} · {title}**",
            )
            st.caption(detail)
            st.badge(
                "Complete" if done else "Next",
                color="green" if done else "violet",
            )

st.subheader("Recommended first run")
left, right = st.columns([2, 1])
with left:
    st.markdown(
        """
1. Use **Upload** to add a document and review extracted fields.
2. Confirm provider details and create an obligation if the document has a deadline.
3. Open **Documents** to inspect tags, notes, source text, and original files.
4. Use **Review center** to process pending documents, obligations, risks, and drafts.
5. Ask the **Security copilot** questions and verify every source citation.
6. Draft an external response in **Approval queue**; it is never sent automatically.
"""
    )
with right:
    with st.container(border=True):
        st.markdown("**Demo workspace**")
        st.caption(
            "Creates clearly labeled synthetic documents, obligations, and provider history."
        )
        if st.button(
            "Create demo workspace",
            type="primary",
            width="stretch",
        ):
            result = seed_demo_workspace()
            st.success(
                f"Created {result['documents']} demo documents "
                f"and {result['obligations']} obligations."
            )
            st.rerun()

st.subheader("What happens to your data")
data_columns = st.columns(3)
with data_columns[0]:
    with st.container(border=True):
        st.markdown("**1 · Stored locally**")
        st.caption("Files and fields are stored in SQLite in this workspace.")
with data_columns[1]:
    with st.container(border=True):
        st.markdown("**2 · Reviewed by you**")
        st.caption("Provider history is built only after field review.")
with data_columns[2]:
    with st.container(border=True):
        st.markdown("**3 · Never sent automatically**")
        st.caption("AI and external actions require explicit consent.")
