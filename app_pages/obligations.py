from datetime import date

import pandas as pd
import streamlit as st

from app.ui.chat_settings import current_owner

from app.ui.style import page_header
from sqlalchemy.exc import SQLAlchemyError

from app.services.documents import (
    create_obligation,
    get_overdue_obligations,
    list_obligations,
    update_obligation_statuses,
)

page_header(
    "Payment deadlines",
    "Track invoice due dates, contract actions, and notice periods.",
    ":material/event_upcoming:",
)

records = list_obligations(owner=current_owner())
overdue = get_overdue_obligations(owner=current_owner())
if overdue:
    st.warning(
        f"{len(overdue)} obligations are overdue.",
        icon=":material/event_busy:",
    )
with st.expander("Add an obligation", icon=":material/add:"):
    with st.form("create_obligation"):
        provider = st.text_input("Provider or task")
        obligation_type = st.selectbox("Type", ["Payment", "Cancellation", "Deadline"])
        has_amount = st.checkbox("Includes an amount")
        amount = st.number_input("Amount", min_value=0.0, value=0.0, disabled=not has_amount)
        currency = st.text_input("Currency", value="EUR", max_chars=8)
        due_date = st.date_input("Due date", value=date.today())
        submitted = st.form_submit_button("Add obligation", type="primary")
    if submitted:
        if not provider.strip():
            st.error("Enter a provider or task name.")
        else:
            try:
                create_obligation(
                    provider.strip(),
                    obligation_type,
                    amount if has_amount else None,
                    currency.strip().upper() or "EUR",
                    due_date,
                    owner=current_owner(),
                )
                st.success("Obligation added.")
                st.rerun()
            except SQLAlchemyError:
                st.error("Could not save the obligation to the local database.")

view = st.segmented_control("Show", ["All", "Payments", "Cancellations", "Needs review"], default="All")
if view == "Payments":
    records = [item for item in records if item.obligation_type == "Payment"]
elif view == "Cancellations":
    records = [item for item in records if item.obligation_type == "Cancellation"]
elif view == "Needs review":
    records = [item for item in records if item.status == "Needs review"]

if records:
    rows = pd.DataFrame(
        [
            {
                "id": item.id,
                "Provider": item.provider,
                "Type": item.obligation_type,
                "Amount": (
                    f"{item.currency} {item.amount:.2f}"
                    if item.amount is not None
                    else "—"
                ),
                "Currency": item.currency,
                "Due date": item.due_date,
                "Status": item.status,
            }
            for item in records
        ]
    )
    with st.form("update_obligations"):
        edited = st.data_editor(
            rows,
            column_config={
                "id": None,
                "Amount": st.column_config.TextColumn("Amount"),
                "Due date": st.column_config.DateColumn("Due date", format="MMM D, YYYY"),
                "Status": st.column_config.SelectboxColumn(
                    "Status",
                    options=["Open", "Needs review", "Paid", "Cancelled", "Disputed", "Completed"],
                    required=True,
                ),
            },
            disabled=["Provider", "Type", "Amount", "Currency", "Due date"],
            hide_index=True,
            key="obligation_editor",
        )
        save_statuses = st.form_submit_button("Save status changes", type="primary")
        bulk_status = st.selectbox(
            "Bulk status",
            ["Open", "Needs review", "Paid", "Cancelled", "Disputed", "Completed"],
            key="bulk_obligation_status",
        )
        bulk_save = st.form_submit_button(
            f"Apply {bulk_status} to all displayed rows",
            width="stretch",
        )
    if save_statuses:
        try:
            update_obligation_statuses(
                [(int(row["id"]), str(row["Status"])) for _, row in edited.iterrows()]
            )
            st.success("Obligation statuses saved.")
            st.rerun()
        except (ValueError, SQLAlchemyError) as error:
            st.error(f"Could not update obligations: {error}")
    if bulk_save:
        try:
            update_obligation_statuses(
                [(int(row["id"]), bulk_status) for _, row in edited.iterrows()]
            )
            st.success(f"Applied {bulk_status} to all displayed obligations.")
            st.rerun()
        except (ValueError, SQLAlchemyError) as error:
            st.error(f"Could not update obligations: {error}")
else:
    st.info("No obligations in this view. Add one or save a document with a due date.")
