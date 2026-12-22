from collections import Counter
from datetime import datetime, timedelta, timezone

import pandas as pd
import streamlit as st

from app.ui.style import page_header, palette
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
from app.services.threat_classifier import THREAT_TYPES, label_for

user = st.session_state.authenticated_user
is_analyst = user.role in {"Admin", "Security analyst"}
links = st.session_state.get("page_links", {})
VERDICT_COLORS = {"Malicious": "red", "Suspicious": "orange", "Phishing test": "violet"}
HEX = palette()


def utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def verdict_color(verdict: str) -> str:
    return VERDICT_COLORS.get(verdict, "green" if verdict in {"No threats found", "Benign"} else "gray")


now = datetime.now(timezone.utc)
reports = [r for r in list_security_reports() if r.verdict != "Phishing test"]
campaigns = [c for c in list_security_campaigns() if c.status != "Closed" and c.report_count >= 2]

# --- Header ----------------------------------------------------------------------
with st.container(horizontal=True, vertical_alignment="center"):
    with st.container(width="stretch", gap=None):
        page_header(
            "Overview",
            f"{now:%A %d %b} · updated {datetime.now():%H:%M}"
            + (f" · {len(campaigns)} active campaign(s) need attention" if campaigns else ""),
            badge="Demo data" if demo_loaded() else None,
        )
    if "inspect" in links and st.button("Inspect a message", type="primary", icon=":material/add:"):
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

score_card, checked_card, malicious_card, money_card, waiting_card = st.columns(5)
with score_card, st.container(border=True, height="stretch"):
    st.metric("Security score", f"{security['score']} / 100", help="Open the breakdown below the charts.")
    st.progress(security["score"] / 100)
    st.badge(security["grade"], color=security["color"])
with checked_card, st.container(border=True, height="stretch"):
    st.metric("Checked today", len(today))
    kinds = Counter(r.report_type for r in today)
    st.caption(" · ".join(f"{kind} {count}" for kind, count in kinds.most_common()) or "None yet today")
with malicious_card, st.container(border=True, height="stretch"):
    st.metric("Malicious today", malicious_today)
    share = f"{malicious_today / len(today):.0%} of today" if today else "—"
    st.caption(f"{share} · {suspicious_today} suspicious")
with money_card, st.container(border=True, height="stretch"):
    st.metric("Money protected · 30d", f"€{protected['amount']:,.0f}")
    st.caption(f"{protected['count']} risky payment(s) stopped · {protected['confirmed']} confirmed fraud")
with waiting_card, st.container(border=True, height="stretch"):
    st.metric("Waiting for approval", len(pending_actions) + len(pending_payments))
    st.caption(f"{len(pending_actions)} response action(s) · {len(pending_payments)} payment(s)")

# --- Trend + threat types ----------------------------------------------------------------
trend_column, types_column = st.columns([3, 2])
with trend_column, st.container(border=True, height="stretch"):
    st.subheader("Threats over the last 14 days", anchor=False)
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
            "legend": {"top": 0, "right": 0, "textStyle": {"color": HEX["gray"]}},
            "grid": {"left": 30, "right": 10, "top": 30, "bottom": 25},
            "dataset": {"source": daily},
            "xAxis": {"type": "category", "axisLabel": {"color": HEX["gray"]}},
            "yAxis": {"type": "value", "minInterval": 1, "splitLine": {"lineStyle": {"color": HEX["grid"]}}, "axisLabel": {"color": HEX["gray"]}},
            "series": [
                {"type": "line", "name": "Malicious", "encode": {"x": "day", "y": "Malicious"}, "smooth": False, "symbol": "none"},
                {"type": "line", "name": "Suspicious", "encode": {"x": "day", "y": "Suspicious"}, "smooth": False, "symbol": "none"},
            ],
        },
        height=240,
        alt=(
            f"Malicious and suspicious reports per day for 14 days: {int(daily['Malicious'].sum())} malicious "
            f"and {int(daily['Suspicious'].sum())} suspicious in total."
        ),
    )
with types_column, st.container(border=True, height="stretch"):
    st.subheader("Threat types · last 7 days", anchor=False)
    week = [r for r in reports if utc(r.created_at) >= now - timedelta(days=7) and r.threat_category in THREAT_TYPES]
    counts = Counter(r.threat_category for r in week)
    if not counts:
        st.caption("No classified threats this week.")
    total = sum(counts.values())
    top = counts.most_common(5)
    other = total - sum(count for _, count in top)
    for key, count in top + ([("other", other)] if other else []):
        label = label_for(key) if key != "other" else "Other"
        with st.container(horizontal=True):
            st.markdown(label, width="stretch")
            st.markdown(f":gray[{count / total:.0%}]", width="content")
        st.progress(count / total)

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
            st.badge(report.verdict, color=verdict_color(report.verdict), width="content")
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
table_column, side_column = st.columns([3, 2])
with table_column, st.container(border=True, height="stretch"):
    st.subheader("Recent checks", anchor=False)
    frame = pd.DataFrame([
        {
            "Time": utc(r.created_at).strftime("%d %b %H:%M"),
            "Message": r.subject or "(no subject)",
            "Type": label_for(r.threat_category) if r.threat_category in THREAT_TYPES else r.report_type,
            "Verdict": f"● {r.verdict}",
            "Risk": r.score,
        }
        for r in reports[:12]
    ])
    verdict_styles = [f"color: {HEX[verdict_color(v.removeprefix('● '))]}" for v in frame["Verdict"]]
    st.dataframe(
        frame.style.apply(lambda col: verdict_styles if col.name == "Verdict" else [""] * len(col), axis=0),
        hide_index=True,
        width="stretch",
        height=330,
        column_config={"Risk": st.column_config.ProgressColumn("Risk", min_value=0, max_value=100, format="%d")},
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
