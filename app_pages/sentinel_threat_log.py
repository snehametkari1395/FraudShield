"""Threat Log: every checked message in one table, with filters, search and CSV export."""

from datetime import date, timedelta

import streamlit as st

from app.services.threat_log import COLUMNS, filter_threat_log, threat_log_csv, threat_log_rows
from app.ui.style import page_header

page_header(
    "Threat log",
    "Every message FraudShield has checked. Filter, search by sender, domain or IBAN, and export.",
    ":material/table_view:",
)

rows = threat_log_rows()
if not rows:
    st.info("Nothing has been checked yet.")
    st.stop()


def options(column: str) -> list[str]:
    return sorted({row[column] for row in rows if row[column]})


with st.container(border=True):
    keyword = st.text_input(
        "Search",
        placeholder="Sender, domain, IBAN or words in the message, e.g. medsupply-gmbh or LT12 1000 0111 0100 1000",
        icon=":material/search:",
    )
    with st.container(horizontal=True):
        verdicts = st.multiselect("Verdict", options("Verdict"), placeholder="All")
        types = st.multiselect("Threat type", options("Type"), placeholder="All")
        departments = st.multiselect("Department", options("Department"), placeholder="All")
        campaigns = st.multiselect("Campaign", ["No campaign", *options("Campaign")], placeholder="All")
        oldest = min(row["Date"].date() for row in rows)
        period = st.date_input("Dates", value=(max(oldest, date.today() - timedelta(days=90)), date.today()), width=230)

start, end = (period if isinstance(period, tuple) and len(period) == 2 else (None, None))
shown = filter_threat_log(rows, verdicts, types, departments, campaigns, start, end, keyword)

with st.container(horizontal=True):
    st.metric("Messages", len(shown), border=True)
    st.metric("Scams", sum(1 for row in shown if row["Verdict"] in {"Malicious", "Suspicious"}), border=True)
    st.metric("In a campaign", sum(1 for row in shown if row["Campaign"]), border=True)
    st.metric("Departments", len({row["Department"] for row in shown}), border=True)

colours = {"Malicious": "🔴", "Suspicious": "🟠", "Needs review": "🟡", "No threats found": "🟢", "Phishing test": "🔵"}
table = [{**{key: row[key] for key in COLUMNS}, "Verdict": f"{colours.get(row['Verdict'], '⚪')} {row['Verdict']}"}
         for row in shown]
event = st.dataframe(
    table,
    hide_index=True,
    on_select="rerun",
    selection_mode="single-row",
    key="threat_log_table",
    column_config={
        "Date": st.column_config.DatetimeColumn("Date", format="D MMM YYYY, HH:mm"),
        "Score": st.column_config.ProgressColumn("Score", min_value=0, max_value=100, format="%d"),
        "ID": st.column_config.NumberColumn("ID", format="#%d", width="small"),
    },
)
with st.container(horizontal=True, vertical_alignment="center"):
    st.download_button(
        f"Download {len(shown)} rows as CSV", threat_log_csv(shown), file_name=f"threat-log-{date.today()}.csv",
        mime="text/csv", icon=":material/download:",
    )
    selected = event.selection.rows if event and event.selection else []
    links = st.session_state.get("page_links", {})
    if selected and "investigation" in links:
        report_id = shown[selected[0]]["ID"]
        if st.button(f"Open investigation #{report_id}", icon=":material/troubleshoot:", type="primary"):
            st.session_state.investigate_report_id = report_id
            st.switch_page(links["investigation"])
    elif not selected:
        st.caption("Select a row to open its investigation.")
