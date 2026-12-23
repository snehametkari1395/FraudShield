"""Department risk: where scams land and how teams respond. Departments only, never names."""

import streamlit as st

from app.services.department_risk import MIN_GROUP, department_risk, weekly_scams
from app.ui.style import card_style, hero_banner, icon_tile, no_wrap_row, palette

colours = palette()
dark = st.context.theme.type != "light"
hero_banner(
    "dep_banner",
    "Departments",
    "Where scams land and how each team responds. Shown per department, never per person.",
    icon=":material/account_balance:",
)

days = st.segmented_control("Period", [30, 90, 365], default=90, required=True,
                            format_func=lambda d: f"Last {d} days", key="dep_period")
st.html(f"""<style>
.st-key-dep_period button {{ border-radius: 999px !important; padding: 0.4rem 1.2rem; }}
.st-key-dep_period button[aria-checked="true"] {{ background: {colours['accent']} !important; border-color: {colours['accent']} !important; }}
.st-key-dep_period button[aria-checked="true"] p {{ color: #ffffff !important; }}
</style>""")
rows = department_risk(days=days)
if not rows:
    st.info("No reports or phishing tests yet.")
    st.stop()

heat = weekly_scams(weeks=8)
with st.container(border=True, key="dep_heat"):
    card_style("dep_heat", colours["blue"])
    with no_wrap_row("dep_heat_head"):
        icon_tile("dep_heat_icon", ":material/calendar_view_week:", colours["blue"], size="1.2rem")
        st.markdown("**Scams received per week**")
    if heat["departments"]:
        names = list(heat["departments"])
        peak = max((count for counts in heat["departments"].values() for count in counts), default=1) or 1
        zero = "#13224a" if dark else "#eef2fb"
        ink = "#e7ecf5" if dark else "#1f2a44"
        data = [
            {"value": [week, row, count],
             # dark numbers on the bright cells, light ones on the dark cells
             "label": {"color": "#111827" if count > peak * 0.2 else ink}}
            for row, name in enumerate(names)
            for week, count in enumerate(heat["departments"][name])
        ]
        st.echarts_chart(
            {
                "tooltip": {"position": "top"},
                "grid": {"left": 150, "right": 16, "top": 24, "bottom": 56},
                "xAxis": {"type": "category", "data": heat["weeks"], "position": "top",
                          "axisLine": {"show": False}, "axisTick": {"show": False},
                          "axisLabel": {"color": colours["gray"], "fontSize": 12}},
                "yAxis": {"type": "category", "data": names, "inverse": True,
                          "axisLine": {"show": False}, "axisTick": {"show": False},
                          "axisLabel": {"color": ink, "fontSize": 13, "fontWeight": 500, "margin": 16}},
                "visualMap": {"min": 0, "max": peak, "calculable": False, "orient": "horizontal",
                              "left": "center", "bottom": 0, "itemHeight": 170, "itemWidth": 12,
                              "text": ["Higher risk", "Lower risk"], "textGap": 12,
                              "textStyle": {"color": ink},
                              "inRange": {"color": [zero, "#ca8a04", "#eab308", "#f97316", "#f43f5e"]}},
                "series": [{
                    "type": "heatmap", "data": data,
                    "label": {"show": True, "fontWeight": 600, "fontSize": 13},
                    "itemStyle": {"borderColor": "#0f1a33" if dark else "#ffffff", "borderWidth": 3, "borderRadius": 4},
                    "emphasis": {"itemStyle": {"borderColor": colours["blue"], "borderWidth": 2}},
                }],
            },
            height=max(240, 40 * len(names) + 100),
            alt="Heatmap of scam messages received per department per week.",
        )
    else:
        st.caption("No scams received in the last 8 weeks.")

with st.container(border=True, key="dep_table"):
    card_style("dep_table", colours["blue"])
    with no_wrap_row("dep_table_head"):
        icon_tile("dep_table_icon", ":material/bar_chart:", colours["blue"], size="1.2rem")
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
