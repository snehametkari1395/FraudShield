"""Threat intel: campaign timeline, entity graph, and the local indicator list."""

import os
from datetime import timezone

import pandas as pd
import streamlit as st

from app.services.production_adapters import adapter_statuses
from app.services.fraudshield import add_threat_indicator, list_threat_indicators
from app.services.threat_graph import KIND_LABEL, build_threat_graph, campaign_timeline
from app.ui.style import page_header, palette, pill_tabs

COLOURS = palette()
KIND_COLOUR = {
    "campaign": COLOURS["orange"], "domain": COLOURS["red"], "iban": COLOURS["violet"],
    "sender": COLOURS["blue"], "report": COLOURS["gray"], "payment": COLOURS["teal"],
}
is_analyst = st.session_state.authenticated_user.role in {"Admin", "Security analyst"}

page_header(
    "Threat intel",
    "How attacks connect: shared domains, bank accounts and senders across reports and invoices.",
)

graph = build_threat_graph()
timeline = campaign_timeline()
nodes = graph["nodes"]
count = lambda kind: sum(node["kind"] == kind for node in nodes)
for column, (label, value, note) in zip(st.columns(4), [
    ("Flagged messages · 30 days", len(timeline), "score 30 or more"),
    ("Campaigns", count("campaign"), "2+ similar reports"),
    ("Attacker domains", count("domain"), "not brands, suppliers or ours"),
    ("Bank accounts", count("iban"), "seen in scams or blocked invoices"),
]):
    with column, st.container(border=True, height="stretch"):
        st.metric(label, value)
        st.caption(note)

# --- Campaign timeline --------------------------------------------------------------------
with st.container(border=True):
    st.subheader("Campaign timeline · last 30 days", anchor=False)
    if not timeline:
        st.caption("No flagged messages in the last 30 days.")
    else:
        frame = pd.DataFrame(timeline)
        frame["when"] = frame["when"].dt.tz_convert(None)
        lanes = list(dict.fromkeys(frame.sort_values("when")["campaign"]))
        series = [
            {
                "type": "scatter",
                "name": lane,
                "symbolSize": 14,
                "data": [
                    [row.when.strftime("%Y-%m-%d %H:%M"), lane, int(row.score), f"#{row.report} {row.subject[:50]}"]
                    for row in frame[frame["campaign"] == lane].itertuples()
                ],
                "itemStyle": {"color": COLOURS["gray"] if lane == "Not in a campaign" else None},
            }
            for lane in lanes
        ]
        st.echarts_chart(
            {
                "tooltip": {"trigger": "item", "formatter": "{c}"},
                "grid": {"left": 10, "right": 20, "top": 10, "bottom": 30, "containLabel": True},
                "xAxis": {"type": "time", "axisLabel": {"color": COLOURS["gray"]},
                          "splitLine": {"lineStyle": {"color": COLOURS["grid"]}}},
                "yAxis": {"type": "category", "data": lanes, "axisLabel": {"color": COLOURS["gray"], "width": 220, "overflow": "truncate"}},
                "series": series,
            },
            height=max(160, 46 * len(lanes) + 50),
            alt=f"Timeline of {len(frame)} flagged messages in {len(lanes)} group(s) over the last 30 days.",
        )
        st.caption("Each dot is one reported message. Several dots in one row within hours means a campaign is running.")

# --- Entity graph ---------------------------------------------------------------------------
graph_column, detail_column = st.columns([3, 2])
with graph_column, st.container(border=True, height="stretch"):
    st.subheader("Who is connected", anchor=False)
    if not nodes:
        st.caption("Nothing to connect yet. Flagged reports and blocked invoices appear here.")
        event = None
    else:
        kinds = list(dict.fromkeys(node["kind"] for node in nodes))
        index = {node["id"]: position for position, node in enumerate(nodes)}
        event = st.echarts_chart(
            {
                "tooltip": {},
                "legend": {"data": [KIND_LABEL[k] for k in kinds], "textStyle": {"color": COLOURS["gray"]}, "top": 0},
                "series": [{
                    "type": "graph",
                    "layout": "force",
                    "roam": True,
                    "draggable": True,
                    "selectedMode": "single",
                    "force": {"repulsion": 160, "edgeLength": [40, 110]},
                    "categories": [{"name": KIND_LABEL[k], "itemStyle": {"color": KIND_COLOUR[k]}} for k in kinds],
                    "label": {"show": True, "position": "right", "color": COLOURS["gray"], "fontSize": 10},
                    "lineStyle": {"color": COLOURS["gray"], "opacity": 0.5},
                    "emphasis": {"focus": "adjacency"},
                    "data": [
                        {
                            "name": node["name"],
                            "category": kinds.index(node["kind"]),
                            "symbolSize": 8 if node["kind"] in {"report", "payment"} else 12 + 5 * node["degree"],
                            "label": {"show": node["kind"] not in {"report", "payment"}},
                            "value": KIND_LABEL[node["kind"]],
                        }
                        for node in nodes
                    ],
                    "links": [{"source": index[a], "target": index[b]} for a, b in graph["links"]],
                }],
            },
            height=460,
            on_select="rerun",
            key="threat_graph",
            alt=f"Network of {len(nodes)} items: reports and invoices linked to the domains, bank accounts, senders and campaigns they share.",
        )
        st.caption("Click a domain, bank account, sender or campaign to see everything it appeared in. Drag to rearrange, scroll to zoom.")

with detail_column, st.container(border=True, height="stretch"):
    selected = None
    if event is not None:
        picked = [i for group in event.selection.selected if group.get("data_type", "node") == "node" for i in group["data_indices"]]
        if picked:
            selected = nodes[picked[0]]
    entities = [node for node in nodes if node["kind"] not in {"report", "payment"}]
    entities.sort(key=lambda node: -node["degree"])
    if selected is None or selected["kind"] in {"report", "payment"}:
        if selected is not None:
            item = selected["item"]
            st.subheader(f"{item['type']} #{item['id']}", anchor=False)
            st.markdown(f"**{item['title']}**  \n{item['verdict']} · {item['scam']} · {item['department']}")
            if item["type"] == "Report" and "investigation" in st.session_state.get("page_links", {}):
                if st.button("Open investigation", icon=":material/troubleshoot:"):
                    st.session_state.investigate_report_id = item["id"]
                    st.switch_page(st.session_state.page_links["investigation"])
            st.divider()
        choice = st.selectbox(
            "Or pick one",
            [node["id"] for node in entities],
            format_func=lambda key: next(f"{KIND_LABEL[n['kind']]}: {n['name']}" for n in entities if n["id"] == key),
            index=None,
            placeholder="Domain, bank account, sender or campaign",
        )
        selected = next((node for node in entities if node["id"] == choice), None)
    if selected is None:
        st.caption("Select something in the graph to see every scam it was part of.")
    else:
        items = graph["appearances"].get(selected["id"], [])
        st.subheader(selected["name"], anchor=False)
        st.badge(KIND_LABEL[selected["kind"]], color="gray")
        st.markdown(f"Appeared in **{len(items)}** flagged item(s)" + (
            f", first {min(i['when'] for i in items):%d %b}, last {max(i['when'] for i in items):%d %b}." if items else "."
        ))
        st.dataframe(
            pd.DataFrame([
                {"When": i["when"].astimezone(timezone.utc).strftime("%d %b %H:%M"), "What": f"{i['type']} #{i['id']}",
                 "Title": i["title"], "Verdict": i["verdict"], "Scam": i["scam"]}
                for i in items
            ]),
            hide_index=True,
            width="stretch",
        )
        if selected["kind"] == "domain" and is_analyst:
            known = {item.value for item in list_threat_indicators()}
            if selected["name"] in known:
                st.caption(":material/block: Already on the block list: future messages linking here score +60.")
            elif st.button("Add to block list", icon=":material/block:", type="primary"):
                add_threat_indicator("domain", selected["name"], "Threat intel graph", 90)
                st.toast(f"{selected['name']} added to the block list.", icon=":material/block:")
                st.rerun()

# --- Indicators and feeds -------------------------------------------------------------------
indicator_tab, feed_tab = st.tabs(["Block list", "Threat feeds"], key="ti_tabs")
pill_tabs("ti_tabs")
with indicator_tab:
    indicators = list_threat_indicators()
    if indicators:
        st.dataframe(
            [
                {"Type": item.indicator_type, "Value": item.value, "Source": item.source,
                 "Confidence": item.confidence, "Status": item.status, "Added": item.created_at}
                for item in indicators
            ],
            hide_index=True,
            width="stretch",
            column_config={"Confidence": st.column_config.ProgressColumn(min_value=0, max_value=100, format="%d")},
        )
    else:
        st.caption("No indicators yet.")
    if is_analyst:
        with st.expander("Add an indicator by hand", icon=":material/add:"):
            with st.form("threat_indicator"):
                indicator_type = st.selectbox("Type", ["domain", "url", "ip", "hash"])
                value = st.text_input("Value")
                source = st.text_input("Source", value="Analyst")
                confidence = st.slider("Confidence", 0, 100, 80)
                submitted = st.form_submit_button("Add", type="primary")
            if submitted:
                try:
                    indicator = add_threat_indicator(indicator_type, value, source, confidence)
                    st.success(f"Indicator #{indicator.id} added.")
                    st.rerun()
                except ValueError as error:
                    st.error(str(error))
with feed_tab:
    from app.services.threat_feeds import feed_status, refresh_feeds

    st.caption(
        "Public lists of known scam and malware links. Every checked message is compared with them: "
        "an exact link match, or the same website unless it's a shared site like Google Docs or GitHub."
    )
    status = {item["source"]: item for item in feed_status()}

    def local_time(moment):
        # Stored in UTC (SQLite drops the time zone); show the viewer's local time.
        if moment is None:
            return None
        from datetime import timezone

        return (moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)).astimezone().replace(tzinfo=None)

    public = [
        ("OpenPhish", "Phishing links, free, no account", True),
        ("URLhaus", "Malware links, needs a free key in URLHAUS_API_KEY", bool(os.getenv("URLHAUS_API_KEY"))),
    ]
    st.dataframe(
        [
            {
                "Feed": name, "What": what,
                "Links loaded": status.get(name, {}).get("entries", 0),
                "Last update": local_time(status.get(name, {}).get("updated")),
                "Status": "Loaded" if name in status else ("Ready" if ready else "No key"),
            }
            for name, what, ready in public
        ],
        hide_index=True, width="stretch",
        column_config={"Last update": st.column_config.DatetimeColumn(format="D MMM, HH:mm")},
    )
    if is_analyst and st.button("Update feeds now", icon=":material/sync:"):
        with st.spinner("Downloading feeds..."):
            st.session_state.feed_results = refresh_feeds()
        st.rerun()
    for item in st.session_state.pop("feed_results", []):
        if item["ok"]:
            st.success(f"{item['source']}: {item['entries']} links loaded.", icon=":material/check:")
        else:
            st.warning(f"{item['source']}: not updated ({item['detail']}).", icon=":material/warning:")
    st.caption("With the background worker running, feeds also update every 6 hours.")
    with st.expander("Other connections (need keys)", icon=":material/key:"):
        feeds = [
            ("AlienVault OTX", "OTX_API_KEY"), ("AbuseIPDB", "ABUSEIPDB_API_KEY"),
            ("VirusTotal", "VIRUSTOTAL_API_KEY"), ("Google Safe Browsing", "GOOGLE_SAFE_BROWSING_API_KEY"),
        ]
        st.dataframe(
            [{"Feed": name, "Status": "Connected" if os.getenv(env) else "No key", "Setting": env} for name, env in feeds]
            + [{"Feed": a.name, "Status": "Connected" if a.enabled else "No key", "Setting": a.detail} for a in adapter_statuses()],
            hide_index=True,
            width="stretch",
        )
