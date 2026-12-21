from datetime import datetime, timedelta

import pandas as pd
import streamlit as st

from app.ui.style import page_header
from app.services.documents import (
    create_reminder,
    list_documents,
    list_obligations,
    list_reminders,
    update_reminder_status,
)


page_header(
    "Reminders",
    "Schedule document reviews and personal follow-up reminders.",
    ":material/notifications:",
)

with st.expander("Add reminder", icon=":material/add_alarm:", expanded=False):
    documents = list_documents()
    obligations = list_obligations()
    document_options = {
        item.id: f"{item.filename} · {item.provider or 'Unknown provider'}"
        for item in documents
    }
    obligation_options = {
        item.id: f"{item.provider or 'Unknown provider'} · due {item.due_date}"
        for item in obligations
    }
    with st.form("create_reminder"):
        title = st.text_input("Reminder")
        reminder_date = st.date_input("Date", datetime.now() + timedelta(days=1))
        reminder_time = st.time_input("Time", datetime.now().time().replace(second=0, microsecond=0))
        link = st.segmented_control(
            "Link to",
            ["None", "Document", "Obligation"],
            default="None",
        )
        document_id = None
        obligation_id = None
        if link == "Document" and document_options:
            document_id = st.selectbox(
                "Document",
                options=list(document_options),
                format_func=document_options.get,
            )
        if link == "Obligation" and obligation_options:
            obligation_id = st.selectbox(
                "Obligation",
                options=list(obligation_options),
                format_func=obligation_options.get,
            )
        submit = st.form_submit_button("Schedule reminder", type="primary")
    if submit:
        try:
            reminder_at = datetime.combine(reminder_date, reminder_time)
            create_reminder(
                title,
                reminder_at,
                document_id=document_id,
                obligation_id=obligation_id,
            )
            st.success("Reminder scheduled locally.")
            st.rerun()
        except ValueError as error:
            st.error(str(error))

reminders = list_reminders()
active = [item for item in reminders if item.status == "Scheduled"]
overdue = [
    item for item in active
    if item.reminder_date.replace(tzinfo=None) < datetime.now()
]
due_today = [
    item for item in active
    if item.reminder_date.date() == datetime.now().date()
]

left, middle, right = st.columns(3)
left.metric("Scheduled", len(active))
middle.metric("Due today", len(due_today))
right.metric("Overdue", len(overdue))

if reminders:
    rows = pd.DataFrame([
        {
            "id": item.id,
            "Reminder": item.title,
            "Date": item.reminder_date,
            "Status": item.status,
        }
        for item in reminders
    ])
    edited = st.data_editor(
        rows,
        column_config={
            "id": None,
            "Date": st.column_config.DatetimeColumn("Date", format="MMM D, YYYY, h:mm a"),
            "Status": st.column_config.SelectboxColumn(
                "Status",
                options=["Scheduled", "Done", "Dismissed"],
                required=True,
            ),
        },
        disabled=["Reminder", "Date"],
        hide_index=True,
        width="stretch",
        key="reminder_editor",
    )
    if st.button("Save reminder changes", type="primary"):
        for _, row in edited.iterrows():
            update_reminder_status(int(row["id"]), str(row["Status"]))
        st.success("Reminder status updated.")
        st.rerun()
else:
    st.info("No reminders have been scheduled.")
