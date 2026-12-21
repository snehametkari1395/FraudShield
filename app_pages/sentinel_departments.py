"""Department risk: where scams land and how teams respond. Departments only, never names."""

import streamlit as st

from app.services.department_risk import MIN_GROUP, department_risk, weekly_scams
from app.ui.style import page_header, palette

page_header(
    "Departments",
    "Where scams land and how each team responds. Shown per department, never per person.",
    ":material/domain:",
)

days = st.segmented_control("Period", [30, 90, 365], default=90, required=True,
                            format_func=lambda d: f"Last {d} days")
rows = department_risk(days=days)
if not rows:
    st.info("No reports or phishing tests yet.")
    st.stop()

colours = palette()
heat = weekly_scams(weeks=8)
st.subheader("Scams received per week", anchor=False)
if heat["departments"]:
    names = list(heat["departments"])
    data = [[week, row, count] for row, name in enumerate(names)
            for week, count in enumerate(heat["departments"][name])]
    peak = max((count for _, _, count in data), default=1) or 1
    st.echarts_chart(
        {
            "tooltip": {"position": "top"},
            "grid": {"left": 120, "right": 20, "top": 10, "bottom": 60},
            "xAxis": {"type": "category", "data": heat["weeks"], "splitArea": {"show": True}},
            "yAxis": {"type": "category", "data": names, "splitArea": {"show": True}},
            "visualMap": {"min": 0, "max": peak, "calculable": False, "orient": "horizontal",
                          "left": "center", "bottom": 0, "itemHeight": 120,
                          "inRange": {"color": [colours["grid"], colours["orange"], colours["red"]]}},
            "series": [{"type": "heatmap", "data": data, "label": {"show": True},
                        "emphasis": {"itemStyle": {"borderColor": colours["teal"], "borderWidth": 1}}}],
        },
        height=max(220, 44 * len(names) + 90),
        alt="Heatmap of scam messages received per department per week.",
    )
else:
    st.caption("No scams received in the last 8 weeks.")

st.subheader("By department", anchor=False)
st.dataframe(
    [
        {
            "Department": row["department"],
            "Reported": row["reports"],
            "Scams received": row["scams"],
            "Malicious": row["malicious"],
            "Said they clicked": row["clicked"],
            "Clicked in tests": row["test_click_rate"],
            "Reported in tests": row["test_report_rate"],
            "People tested": row["tested"],
        }
        for row in rows
    ],
    hide_index=True,
    column_config={
        "Clicked in tests": st.column_config.ProgressColumn("Clicked in tests", min_value=0, max_value=1, format="percent"),
        "Reported in tests": st.column_config.ProgressColumn("Reported in tests", min_value=0, max_value=1, format="percent"),
    },
)
st.caption(
    f"Test rates are hidden for departments with fewer than {MIN_GROUP} people tested, so no one can be "
    "identified. Scams counted only when someone reported them. Personal-mode checks are not included."
)
