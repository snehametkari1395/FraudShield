from collections import Counter
from datetime import datetime, timedelta, timezone

import pandas as pd
import streamlit as st

from app.ui.style import card_style, icon_tile, no_wrap_row, page_header, palette
from app.services.demo_scenario import demo_loaded, seed_hospital_demo
from app.services.exposure_monitor import latest_scans
from app.services.security_score import compute_security_score
from app.services.fraudshield import (
    defang_url,
    list_incidents,
    list_security_campaigns,
    list_security_reports,
    update_incident_action,
)
from app.services.fraudshield_workflows import list_payment_checks, money_protected
from app.services.plain_answer import shown_verdict
from app.services.threat_classifier import THREAT_TYPES, label_for

user = st.session_state.authenticated_user
is_analyst = user.role in {"Admin", "Security analyst"}
links = st.session_state.get("page_links", {})
VERDICT_COLORS = {"Malicious": "red", "Suspicious": "orange", "Phishing test": "violet"}
HEX = palette()


def utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def verdict_color(verdict: str) -> str:
    return VERDICT_COLORS.get(verdict, "green" if verdict == "Benign" else "gray")


now = datetime.now(timezone.utc)
reports = [r for r in list_security_reports() if r.verdict != "Phishing test"]
campaigns = [c for c in list_security_campaigns() if c.status != "Closed" and c.report_count >= 2]

# --- Header ----------------------------------------------------------------------
header_actions = page_header(
    "Overview",
    f":material/calendar_today: {now:%A, %d %b} · Updated {datetime.now():%H:%M}"
    + (f" · {len(campaigns)} active campaign(s) need attention" if campaigns else ""),
    badge="Demo data" if demo_loaded() else None, actions=True,
)
with header_actions:
    if "inspect" in links and st.button("Inspect a message", type="primary", icon=":material/bolt:"):
        st.switch_page(links["inspect"])

if not reports:
    with st.container(border=True):
        st.subheader("Nothing reported yet", anchor=False)
        st.markdown(
            "Inspect a suspicious message to get started, or load a demo hospital: a password-phishing "
            "campaign, parcel and CEO scams, a fake invoice, suppliers and an open incident. "
            "Demo data uses `.example` domains and is labelled as demo."
        )
        if is_analyst and st.button("Load demo scenario", type="primary", icon=":material/science:"):
            seed_hospital_demo()
            st.rerun()
    st.stop()

# --- KPI row -----------------------------------------------------------------------
today = [r for r in reports if utc(r.created_at).date() == now.date()]
malicious_today = sum(r.verdict == "Malicious" for r in today)
suspicious_today = sum(r.verdict == "Suspicious" for r in today)
security = compute_security_score()
protected = money_protected()
incidents = list_incidents()
pending_actions = [
    (incident, index, action)
    for incident in incidents
    if incident.status not in {"Resolved", "Closed"}
    for index, action in enumerate(incident.proposed_actions or [])
    if action.get("status") == "Pending"
]
pending_payments = [c for c in list_payment_checks() if c.decision == "Pending"]

yesterday = [r for r in reports if utc(r.created_at).date() == (now - timedelta(days=1)).date()]
malicious_yesterday = sum(r.verdict == "Malicious" for r in yesterday)
protected_before = money_protected(days=60)["amount"] - protected["amount"]


def change(current: float, previous: float, prefix: str = "") -> str | None:
    """Real change against the previous period: a percentage, or the amount when there was nothing before."""
    if previous:
        return f"{(current - previous) / previous:+.0%}"
    return f"+{prefix}{current - previous:,.0f}" if current else None


def kpi_card(key: str, icon: str, color: str, label: str, help_text: str):
    """A bordered card with a soft glow; an icon tile beside the label. Returns the card body."""
    card = st.container(border=True, height="stretch", key=f"kpi_{key}")
    card_style(f"kpi_{key}", HEX[color])
    with card:
        with no_wrap_row(f"kpi_head_{key}"):
            icon_tile(f"kpi_icon_{key}", icon, HEX[color])
            st.markdown(label, help=help_text, width="stretch")
    return card


score_card, checked_card, malicious_card, money_card, waiting_card = st.columns(5)
with score_card:
    with kpi_card("score", ":material/shield:", "blue", "Security score", "Open the breakdown below the charts."):
        st.metric("Security score", f"{security['score']} / 100", label_visibility="collapsed")
        st.progress(security["score"] / 100)
        st.badge(security["grade"], icon=":material/warning:" if security["score"] < 70 else None,
                 color=security["color"])
with checked_card:
    with kpi_card("checked", ":material/fact_check:", "violet", "Checked today",
                  "Messages checked today; the arrow compares with yesterday."):
        st.metric("Checked today", len(today), delta=change(len(today), len(yesterday)),
                  label_visibility="collapsed")
        kinds = Counter(r.report_type for r in today)
        st.caption(" · ".join(f"{kind} {count}" for kind, count in kinds.most_common()) or "None yet today")
with malicious_card:
    with kpi_card("malicious", ":material/gpp_bad:", "red", "Malicious today",
                  "Scams found today; the arrow compares with yesterday (red means more)."):
        st.metric("Malicious today", malicious_today, delta=change(malicious_today, malicious_yesterday),
                  delta_color="inverse", label_visibility="collapsed")
        share = f"{malicious_today / len(today):.0%} of today" if today else "—"
        st.caption(f"{share} · {suspicious_today} suspicious")
with money_card:
    with kpi_card("money", ":material/savings:", "green", "Money protected · 30d",
                  "Risky payments stopped in the last 30 days; the arrow compares with the 30 days before."):
        st.metric("Money protected · 30d", f"€{protected['amount']:,.0f}",
                  delta=change(protected["amount"], protected_before, "€"), label_visibility="collapsed")
        st.caption(f"{protected['count']} risky payment(s) stopped · {protected['confirmed']} confirmed fraud")
with waiting_card:
    with kpi_card("waiting", ":material/pending_actions:", "orange", "Waiting for approval",
                  "Response actions and payments waiting for a person to decide."):
        st.metric("Waiting for approval", len(pending_actions) + len(pending_payments),
                  label_visibility="collapsed")
        st.caption(f"{len(pending_actions)} response action(s) · {len(pending_payments)} payment(s)")

# --- Trend + threat types ----------------------------------------------------------------
trend_column, types_column = st.columns([5, 4])
with trend_column, st.container(border=True, height="stretch"):
    st.subheader(":blue[:material/show_chart:] Threats over the last 14 days", anchor=False)
    days = [(now - timedelta(days=offset)).date() for offset in range(13, -1, -1)]
    daily = pd.DataFrame({
        "day": [day.strftime("%d %b") for day in days],
        "Malicious": [sum(r.verdict == "Malicious" and utc(r.created_at).date() == day for r in reports) for day in days],
        "Suspicious": [sum(r.verdict == "Suspicious" and utc(r.created_at).date() == day for r in reports) for day in days],
    })
    st.echarts_chart(
        {
            "color": [HEX["red"], HEX["orange"]],
            "tooltip": {"trigger": "axis"},
            "legend": {"top": 0, "right": 0, "icon": "circle", "textStyle": {"color": HEX["gray"]}},
            "grid": {"left": 30, "right": 10, "top": 30, "bottom": 25},
            "dataset": {"source": daily},
            "xAxis": {"type": "category", "axisLabel": {"color": HEX["gray"]}},
            "yAxis": {"type": "value", "minInterval": 1, "splitLine": {"lineStyle": {"color": HEX["grid"]}}, "axisLabel": {"color": HEX["gray"]}},
            "series": [
                {"type": "line", "name": "Malicious", "encode": {"x": "day", "y": "Malicious"}, "symbol": "circle",
                 "symbolSize": 6, "lineStyle": {"width": 2},
                 "areaStyle": {"color": {"type": "linear", "x": 0, "y": 0, "x2": 0, "y2": 1, "colorStops": [
                     {"offset": 0, "color": HEX["red"] + "66"}, {"offset": 1, "color": HEX["red"] + "00"}]}}},
                {"type": "line", "name": "Suspicious", "encode": {"x": "day", "y": "Suspicious"}, "symbol": "circle",
                 "symbolSize": 6, "lineStyle": {"width": 2}},
            ],
        },
        height=240,
        alt=(
            f"Malicious and suspicious reports per day for 14 days: {int(daily['Malicious'].sum())} malicious "
            f"and {int(daily['Suspicious'].sum())} suspicious in total."
        ),
    )
with types_column, st.container(border=True, height="stretch"):
    st.subheader(":blue[:material/donut_large:] Threat types · last 7 days", anchor=False)
    week = [r for r in reports if utc(r.created_at) >= now - timedelta(days=7) and r.threat_category in THREAT_TYPES]
    counts = Counter(r.threat_category for r in week)
    if not counts:
        st.caption("No classified threats this week.")
    else:
        total = sum(counts.values())
        top = counts.most_common(4)
        other = total - sum(count for _, count in top)
        rows = [(label_for(key), count) for key, count in top] + ([("Others", other)] if other else [])
        shares = pd.DataFrame({
            "type": [f"{count / total:.0%}   {label}" for label, count in rows],
            "reports": [count for _, count in rows],
        })
        st.echarts_chart(
            {
                "color": [HEX["teal"], HEX["blue"], HEX["violet"], HEX["amber"], HEX["gray"]],
                "tooltip": {"trigger": "item"},
                "title": {"text": str(total), "subtext": "threats", "left": "27%", "top": "37%",
                          "textAlign": "center", "textStyle": {"fontSize": 26, "fontWeight": 700},
                          "subtextStyle": {"color": HEX["gray"]}},
                "legend": {"orient": "vertical", "left": "54%", "top": "middle", "icon": "circle",
                           "itemGap": 16, "textStyle": {"fontSize": 13, "width": 150, "overflow": "truncate"}},
                "dataset": {"source": shares},
                "series": [{
                    "type": "pie", "radius": ["52%", "74%"], "center": ["27%", "50%"],
                    "encode": {"itemName": "type", "value": "reports"},
                    "label": {"show": False}, "padAngle": 2,
                    "itemStyle": {"borderRadius": 4},
                }],
            },
            height=240,
            alt=f"{total} classified threats this week; most common: {rows[0][0]} ({rows[0][1] / total:.0%}).",
        )

# --- Recent activity ---------------------------------------------------------------------


def ago(moment: datetime) -> str:
    minutes = int((now - utc(moment)).total_seconds() // 60)
    if minutes < 1:
        return "just now"
    if minutes < 60:
        return f"{minutes} min ago"
    if minutes < 60 * 24:
        return f"{minutes // 60} h ago"
    return f"{minutes // (60 * 24)} d ago"


events = []
flagged = next((r for r in reports if r.verdict in {"Malicious", "Suspicious"}), None)
if flagged:
    sender_domain = (flagged.sender or "").rsplit("@", 1)[-1].strip(" <>")
    events.append((flagged.created_at, ":material/warning:", "red", f"{flagged.verdict} {flagged.report_type.lower()} detected",
                   f"from {defang_url(sender_domain)}" if sender_domain else "unknown sender"))
decided = sorted((c for c in list_payment_checks() if c.decided_at), key=lambda c: utc(c.decided_at), reverse=True)
if decided:
    check = decided[0]
    good = check.decision == "Genuine change"
    events.append((check.decided_at, ":material/check_circle:" if good else ":material/block:", "green" if good else "red",
                   "Payment approved" if good else f"Payment {check.decision.lower()}",
                   f"€{check.amount:,.0f}" if check.amount else check.supplier_name))
if campaigns:
    newest = max(campaigns, key=lambda c: utc(c.created_at))
    events.append((newest.created_at, ":material/hub:", "blue", "New campaign detected",
                   f"{newest.report_count} reports"))
if incidents:
    latest_incident = max(incidents, key=lambda i: utc(i.created_at))
    events.append((latest_incident.created_at, ":material/troubleshoot:", "violet", "Investigation opened",
                   f"Incident #{latest_incident.id}"))

if events:
    with st.container(border=True, key="recent_activity"):
        with st.container(horizontal=True, vertical_alignment="center"):
            st.subheader(":gray[:material/schedule:] Recent activity", anchor=False, width="stretch")
            if "threat_log" in links:
                st.page_link(links["threat_log"], label="View all", icon=":material/arrow_forward:")
        with st.container(horizontal=True, gap="large"):
            for number, (moment, icon, color, title, detail) in enumerate(sorted(events, key=lambda e: utc(e[0]), reverse=True)):
                with st.container(width="stretch"), no_wrap_row(f"activity_row_{number}"):
                    icon_tile(f"activity_{number}", icon, HEX[color], size="1.2rem")
                    with st.container(gap=None, width="stretch"):
                        st.markdown(f"**{title}**")
                        st.caption(f"{detail} · {ago(moment)}")

# --- Live feed + campaigns ---------------------------------------------------------------
feed_column, campaign_column = st.columns([3, 2])


@st.fragment(run_every="30s")
def live_feed():
    latest = [r for r in list_security_reports() if r.verdict != "Phishing test"][:6]
    with st.container(horizontal=True, vertical_alignment="center"):
        st.subheader("Live threat feed", anchor=False, width="stretch")
        st.badge("Live", icon=":material/radio_button_checked:", color="green")
    for report in latest:
        with st.container(horizontal=True, vertical_alignment="top"):
            st.badge(shown_verdict(report.verdict), color=verdict_color(report.verdict), width="content")
            with st.container(gap=None, width="stretch"):
                st.text(report.subject or "(no subject)")
                parts = [defang_url(report.sender) if report.sender else "unknown sender"]
                if report.threat_category in THREAT_TYPES:
                    parts.append(label_for(report.threat_category))
                parts.append(report.department)
                st.caption(" · ".join(parts))
            st.caption(f"{utc(report.created_at):%d %b %H:%M}", width="content")
            if "investigation" in st.session_state.get("page_links", {}):
                if st.button("", icon=":material/open_in_new:", key=f"open_{report.id}",
                             type="tertiary", help="Open the investigation"):
                    st.session_state.investigate_report_id = report.id
                    st.switch_page(st.session_state.page_links["investigation"])


with feed_column, st.container(border=True, height="stretch"):
    live_feed()

with campaign_column, st.container(border=True, height="stretch"):
    st.subheader("Active campaigns", anchor=False)
    if not campaigns:
        st.caption("No campaigns: similar reports from several people are grouped here.")
    for campaign in campaigns[:4]:
        with st.container(border=True):
            st.markdown(f"**{campaign.title}**")
            mitre = f" · {campaign.mitre_techniques[0].split(' ')[0]}" if campaign.mitre_techniques else ""
            st.caption(f"{campaign.report_count} reports · {campaign.department_count} department(s){mitre}")
            if campaign.severity == "high":
                st.markdown(":red[High severity]")

# --- Recent checks + exposure + approvals --------------------------------------------------
table_column, side_column = st.columns([2, 1])
with table_column, st.container(border=True, height="stretch"):
    st.subheader("Recent checks", anchor=False)
    frame = pd.DataFrame([
        {
            "Time": utc(r.created_at).strftime("%d %b %H:%M"),
            "Message": r.subject or "(no subject)",
            "Verdict": f"● {shown_verdict(r.verdict)}",
            "Risk": r.score,
            "Type": label_for(r.threat_category) if r.threat_category in THREAT_TYPES else r.report_type,
        }
        for r in reports[:25]
    ])
    verdict_styles = [f"color: {HEX[verdict_color(v.removeprefix('● '))]}" for v in frame["Verdict"]]
    st.dataframe(
        frame.style.apply(lambda col: verdict_styles if col.name == "Verdict" else [""] * len(col), axis=0),
        hide_index=True,
        width="stretch",
        height="stretch",  # as tall as the cards beside it, so no empty space is left below
        column_config={
            # Widths that keep the verdict and risk in view; a long message is cut instead.
            "Time": st.column_config.TextColumn(width=101),
            "Message": st.column_config.TextColumn(width=138),
            "Verdict": st.column_config.TextColumn(width=140),
            "Risk": st.column_config.NumberColumn(width=48, help="0 (no signs) to 100"),
            "Type": st.column_config.TextColumn(width=136),
        },
    )

with side_column:
    with st.container(border=True):
        st.subheader("Exposure · top findings", anchor=False)
        findings = [
            (scan.domain, item)
            for scan in latest_scans()
            for item in scan.findings
            if item["severity"] in {"high", "medium"}
        ]
        if not findings:
            st.caption("No exposure scan yet, or no problems found. Run one from **Exposure monitor**.")
        for domain, finding in findings[:3]:
            color = "red" if finding["severity"] == "high" else "orange"
            st.markdown(f":{color}[**!**] **{finding['title']}**  \n:gray[{domain} · {finding['fix'][:80]}]")
    with st.container(border=True):
        st.subheader("Waiting for your approval", anchor=False)
        if not pending_actions and not pending_payments:
            st.caption("Nothing is waiting.")
        for incident, index, action in pending_actions[:3]:
            with st.container(horizontal=True, vertical_alignment="center"):
                st.markdown(f"**{action['action']}**  \n:gray[Incident #{incident.id} · {incident.title[:40]}]", width="stretch")
                if is_analyst:
                    if st.button("Approve", key=f"approve_{incident.id}_{index}", type="primary"):
                        update_incident_action(incident.id, index, "Approved")
                        st.rerun()
                    if st.button("Reject", key=f"reject_{incident.id}_{index}"):
                        update_incident_action(incident.id, index, "Rejected")
                        st.rerun()
        for check in pending_payments[:2]:
            with st.container(horizontal=True, vertical_alignment="center"):
                amount = f"€{check.amount:,.0f}" if check.amount else "payment"
                st.markdown(f"**Payment to {check.supplier_name}**  \n:gray[{amount} · needs a phone check]", width="stretch")
                if "fraud" in links and st.button("Review", key=f"review_payment_{check.id}"):
                    st.session_state.selected_payment_check = check.id
                    st.switch_page(links["fraud"])

# --- Score breakdown ------------------------------------------------------------------------
with st.expander(f"Why the security score is {security['score']}", icon=":material/info:"):
    for part in security["parts"]:
        marker = f":red[−{part['lost']}]" if part["lost"] else ":green[✓]"
        st.markdown(f"{marker} **{part['area']}:** {part['reason']} :gray[({part['page']})]")

# --- Assistant shortcuts ------------------------------------------------------------------------
with st.container(border=True, horizontal=True, vertical_alignment="center"):
    with st.container(gap=None, width="stretch"):
        st.markdown("**Ask the assistant**")
        st.caption("Answers from your threat data, playbooks and policies.")
    for question in ("What should I fix first this week?", "Summarise today's attacks", "Which departments were targeted most?"):
        if st.button(question, key=f"ask_{question}") and "copilot" in links:
            st.session_state.pending_question = question
            st.switch_page(links["copilot"])
