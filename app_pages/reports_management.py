import json
from datetime import date

import streamlit as st

from app.ui.style import page_header
from app.services.fraudshield_reporting import (
    build_fraudshield_json_report,
    build_fraudshield_pdf_report,
)
from app.services.fraudshield import (
    list_analyst_feedback,
    list_security_reports,
)
from app.services.fraudshield import (
    build_siem_events,
    get_observability_summary,
    get_security_evaluation,
)
from app.services.fraudshield_evaluation import run_fraudshield_evaluation
from app.services.retention import apply_retention_policy
from app.services.executive_report import build_executive_pdf, kpis, monthly_summary


page_header(
    "Management reports",
    "Export executive summaries, investigation evidence and analyst feedback.",
    ":material/summarize:",
)

st.subheader("Monthly report for the director")
today = date.today().replace(day=1)
months = [date(today.year - (today.month - i <= 0), (today.month - i - 1) % 12 + 1, 1) for i in range(6)]
with st.container(horizontal=True, vertical_alignment="bottom"):
    month = st.selectbox("Month", months, format_func=lambda value: f"{value:%B %Y}", width=220)
    summary = monthly_summary(month)
    st.download_button(
        "Download one-page PDF",
        data=build_executive_pdf(summary),
        file_name=f"security-summary-{month:%Y-%m}.pdf",
        mime="application/pdf",
        icon=":material/picture_as_pdf:",
        type="primary",
    )
with st.container(border=True):
    st.caption(f"PREVIEW · {summary['organisation']} · {month:%B %Y}")
    st.markdown(f"**{summary['headline']}**")
    with st.container(horizontal=True):
        for item in kpis(summary):
            with st.container(border=True):
                st.metric(item["label"], item["value"])
                st.caption(item["note"])
    left, right = st.columns(2)
    with left:
        st.markdown("**What kind of scams**")
        if summary["now"]["types"]:
            types = summary["now"]["types"]
            st.dataframe(
                {"Type": [name for name, _ in types], "Reports": [count for _, count in types]},
                hide_index=True,
                width="stretch",
                column_config={"Reports": st.column_config.ProgressColumn(
                    "Reports", format="%d", min_value=0, max_value=max(count for _, count in types))},
            )
        else:
            st.caption("None reported.")
        departments = summary["now"]["departments"]
        st.markdown("**Most targeted departments:** " + (
            ", ".join(f"{name} ({count})" for name, count in departments) or "none this month"))
        if summary["click_rate"] is not None:
            st.caption(f"Phishing tests: {summary['click_rate']:.0%} of {summary['tested_people']} tested staff clicked.")
    with right:
        st.markdown("**What we need from you**")
        for number, ask in enumerate(summary["asks"], start=1):
            st.markdown(f"{number}. {ask}")
    st.caption("Counts are reports staff sent in; scams nobody reported are not included.")

st.divider()
st.subheader("Exports")
reports = list_security_reports()
feedback = list_analyst_feedback()
left, right = st.columns(2)
left.metric("Reports", len(reports))
right.metric("Analyst decisions", len(feedback))

correct = sum(
    item.predicted_verdict == item.analyst_verdict
    for item in feedback
)
evaluation = (
    round(correct / len(feedback), 3)
    if feedback
    else 0.0
)
st.metric("Verdict agreement", evaluation)

json_left, pdf_right = st.columns(2)
with json_left:
    st.download_button(
        "Download management JSON",
        data=build_fraudshield_json_report(),
        file_name="fraudshield-management.json",
        mime="application/json",
        width="stretch",
    )
with pdf_right:
    try:
        pdf = build_fraudshield_pdf_report()
        st.download_button(
            "Download management PDF",
            data=pdf,
            file_name="fraudshield-management.pdf",
            mime="application/pdf",
            width="stretch",
        )
    except Exception as error:
        st.error(f"PDF report generation unavailable: {error}")

st.subheader("Evaluation")
evaluation_metrics = get_security_evaluation()
evaluation_columns = st.columns(len(evaluation_metrics))
for column, (label, value) in zip(
    evaluation_columns,
    evaluation_metrics.items(),
):
    column.metric(label.replace("_", " ").title(), value)

st.subheader("Platform observability")
observability = get_observability_summary()
observability_columns = st.columns(len(observability))
for column, (label, value) in zip(
    observability_columns,
    observability.items(),
):
    column.metric(label.replace("_", " ").title(), value)

st.subheader("Compliance exports")
siem_events = build_siem_events()
st.download_button(
    "Download SIEM JSON Lines",
    data="\n".join(json.dumps(item) for item in siem_events),
    file_name="fraudshield-siem.jsonl",
    mime="application/x-ndjson",
    width="stretch",
)

retention_days = st.number_input(
    "Evidence retention period (days)",
    min_value=30,
    max_value=3650,
    value=365,
)
st.caption(
    f"Retention policy is {retention_days} days. "
    "This applies only to report and event rows; campaigns/incidents remain "
    "for regulatory review."
)
threshold = st.slider("Evaluation threshold", 0, 100, 30)
labelled = run_fraudshield_evaluation(threshold)
st.subheader("Labelled synthetic evaluation")
st.dataframe(
    labelled["case_results"],
    hide_index=True,
    width="stretch",
)
st.caption(
    f"Precision {labelled['precision']} · Recall {labelled['recall']} · "
    f"False-positive rate {labelled['false_positive_rate']}"
)
if st.button("Apply retention policy", type="secondary"):
    try:
        result = apply_retention_policy(retention_days)
        st.success(
            f"Deleted {result['deleted_reports']} reports "
            f"and {result['deleted_events']} events."
        )
    except ValueError as error:
        st.error(str(error))
