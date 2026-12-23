"""Investigation detail: everything an analyst needs about one reported message."""

import html
import re
from datetime import timezone

import streamlit as st
from sqlalchemy import select

from app.models import AnalystFeedbackRecord, AuditEntryRecord
from app.services import sender_signals
from app.services.fraudshield import (
    SecurityCampaignRecord,
    SecurityReportRecord,
    SessionLocal,
    defang_url,
    extract_domain,
    extract_sender_address,
    list_security_reports,
    mark_report_investigated,
    record_analyst_feedback,
)
from app.services.fraudshield_agents import LANGUAGE_SIGNALS, STEP_LABELS
from app.services.fraudshield_workflows import create_incident_from_report, get_security_report
from app.services.plain_answer import shown_verdict
from app.services.threat_classifier import THREAT_TYPES, classify_threat, label_for
from app.ui.style import card_style, page_header, palette

COLOURS = palette()
user = st.session_state.authenticated_user
links = st.session_state.get("page_links", {})
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b")
VERDICT_COLOUR = {"Malicious": "red", "Suspicious": "orange", "Needs review": "yellow",
                  "No threats found": "gray", "Benign": "green", "Phishing test": "blue"}
VERDICT_ICON = {"Malicious": ":material/coronavirus:", "Suspicious": ":material/report:",
                "Needs review": ":material/help:", "No threats found": ":material/search_check:",
                "Benign": ":material/verified_user:", "Phishing test": ":material/school:"}
HEX = {"red": COLOURS["red"], "orange": COLOURS["amber"], "yellow": COLOURS["orange"],
       "green": COLOURS["green"], "blue": COLOURS["blue"], "violet": COLOURS["violet"], "gray": COLOURS["gray"]}

# Which agent found which kind of warning sign.
AGENT_OF = {
    "spf_failed": "sender", "dkim_failed": "sender", "dmarc_failed": "sender",
    "reply_to_mismatch": "sender", "brand_impersonation": "sender",
    "internal_role_spoof": "sender", "freemail_executive": "sender",
    "known_malicious_url": "links", "link_action": "links", "sms_link": "links", "qr_request": "links",
    "dangerous_attachment": "attachments", "archive_attachment": "attachments",
    "urgency": "language", "credential_request": "language", "payment_request": "language",
    "threat": "language", "remote_access_request": "language",
    "scam_pattern": "scam_type", "lookalike_with_request": "verdict",
    "name_domain_mismatch": "sender", "document_lure": "links", "email_in_link": "links", "risky_link_host": "links",
    "payroll_change": "scam_type", "bank_change_request": "scam_type", "relative_new_number": "scam_type",
    "callback_scam": "scam_type", "easy_money_job": "scam_type", "ai_concern": "verdict",
}
AGENT_TEXT = {
    "sender": "Who sent it, and can we trust that?",
    "links": "Where do the links really go?",
    "attachments": "Are the files safe? Hashed, never opened.",
    "language": "Pressure, threats, requests for passwords or money.",
    "scam_type": "Which known scam does it look like?",
    "verdict": "Combines everything into one score.",
    "campaign": "Have we seen this before?",
}
AGENT_ICON = {
    "sender": ("check_circle", "green"), "links": ("link", "blue"), "attachments": ("attach_file", "violet"),
    "language": ("language", "orange"), "scam_type": ("category", "red"), "verdict": ("gavel", "blue"),
    "campaign": ("hub", "violet"),
}

# --- Which report -------------------------------------------------------------------------
reports = list_security_reports()
if not reports:
    page_header("Investigation", "Open a reported message to see the full evidence.")
    st.info("No reports yet. Check a message on **Inspect a message** first.", icon=":material/inbox:")
    st.stop()

requested = st.query_params.get("report") or st.session_state.get("investigate_report_id")
ids = [report.id for report in reports]
try:
    report_id = int(requested) if requested and int(requested) in ids else ids[0]
except ValueError:
    report_id = ids[0]
st.query_params["report"] = str(report_id)
report: SecurityReportRecord = get_security_report(report_id)
indicators = report.indicators or []
sender_domain = extract_domain(extract_sender_address(report.sender or ""))
colour = VERDICT_COLOUR.get(report.verdict, "gray")
accent = COLOURS["accent"]

# --- Styling (only this page's own keyed containers) ---------------------------------------
st.html(f"""<style>
.st-key-inv_crumbs p {{ font-size: .85rem; opacity: .75; margin: 0; }}
.st-key-inv_crumbs a {{ padding: 0 !important; min-height: 0; }}
.st-key-inv_crumbs a p {{ opacity: .75; }}
.st-key-inv_back a {{ border: 1px solid {COLOURS['grid']}; border-radius: 10px; padding: .35rem .9rem;
    background: #ffffff08; }}
.st-key-inv_head h1 {{ font-size: 2rem; padding: 0 0 .3rem 0; line-height: 1.25; margin: 0; }}
.st-key-inv_head p {{ margin: 0; }}
.st-key-inv_head_icon {{ width: 4.2rem; height: 4.2rem !important; min-width: 4.2rem; border-radius: 16px;
    align-items: center; justify-content: center; background: {HEX[colour]}26; flex: 0 0 auto; }}
.st-key-inv_head_icon > * {{ width: auto !important; }}
.st-key-inv_head_icon p {{ font-size: 2.6rem; line-height: 1; margin: 0; }}
[class*="st-key-inv_kpi_"] {{ border-radius: 14px !important; padding: 1rem 1.25rem; justify-content: center; }}
.st-key-inv_crumbs, .st-key-inv_campaign_row {{ flex-wrap: nowrap !important; }}
.msr {{ font-family: "Material Symbols Rounded"; font-weight: normal; line-height: 1; display: inline-block;
    -webkit-font-smoothing: antialiased; }}
.inv-kpi {{ display: flex; align-items: center; gap: .9rem; }}
.inv-kpi > .msr {{ flex: 0 0 auto; }}
.inv-pill {{ font-size: .78rem; font-weight: 600; padding: .15rem .55rem; border-radius: 6px; white-space: nowrap; }}
.inv-agent-head {{ display: flex; align-items: center; gap: .45rem; }}
.inv-agent-title {{ font-weight: 700; font-size: .98rem; flex: 0 0 auto; line-height: 1.25; white-space: nowrap; }}
.inv-agent-head {{ gap: .35rem !important; }}
.inv-agent-head .inv-pill {{ font-size: .72rem; padding: .1rem .45rem; }}
.inv-agent-head .msr, .inv-agent-head .inv-pill {{ flex: 0 0 auto; }}
.st-key-inv_campaign_link a {{ padding: 0 !important; }}
.st-key-inv_campaign_link p {{ font-size: 1.15rem; font-weight: 700; white-space: nowrap; color: {COLOURS['blue']} !important; }}
[class*="st-key-inv_kpi_"] .kpi-label {{ font-size: .85rem; opacity: .7; white-space: nowrap; }}
[class*="st-key-inv_kpi_"] [data-testid="stPopover"] button {{ padding-left: 0; min-height: 0; }}
[class*="st-key-inv_kpi_"] .kpi-value {{ font-size: 1.45rem; font-weight: 700; line-height: 1.3; white-space: nowrap; }}
.st-key-inv_message, .st-key-inv_score {{ border-radius: 14px !important; }}
.st-key-inv_message [role="tablist"] {{ gap: .4rem; }}
.st-key-inv_message [data-testid="stTab"] {{ padding: .5rem 1rem; border-radius: 10px; }}
.st-key-inv_message [data-testid="stTab"][aria-selected="true"] {{
    background: linear-gradient(90deg, {accent}, {accent}cc); box-shadow: 0 4px 14px {accent}55; }}
.st-key-inv_message [data-testid="stTab"][aria-selected="true"] p,
.st-key-inv_message [data-testid="stTab"][aria-selected="true"] span {{ color: #fff !important; font-weight: 600; }}
.st-key-inv_note, .st-key-inv_total {{ background: {accent}14; border: 1px solid {accent}33; border-radius: 10px;
    padding: .55rem .8rem; }}
.st-key-inv_note p, .st-key-inv_total p {{ font-size: .82rem; margin: 0; opacity: .9; }}
[class*="st-key-inv_agent_"] {{ border-radius: 14px !important; }}
[class*="st-key-inv_agent_"] h4 {{ font-size: 1rem; padding: 0; white-space: nowrap; }}
[class*="st-key-inv_agent_"] p {{ font-size: .87rem; line-height: 1.45; }}
.inv-table {{ width: 100%; border-collapse: collapse; font-size: .9rem; }}
.inv-table th {{ text-align: left; font-weight: 500; opacity: .7; padding: .45rem .6rem;
    background: #ffffff08; border-bottom: 1px solid {COLOURS['grid']}; }}
.inv-table td {{ padding: .5rem .6rem; border-bottom: 1px solid {COLOURS['grid']}; }}
.inv-bar {{ height: .45rem; border-radius: 999px; background: #ffffff10; width: 100%; }}
.inv-bar > div {{ height: 100%; border-radius: 999px; background: linear-gradient(90deg, {COLOURS['violet']}, #a78bfa); }}
</style>""")

# --- Breadcrumb and actions ----------------------------------------------------------------
with st.container(horizontal=True, vertical_alignment="center"):
    with st.container(horizontal=True, vertical_alignment="center", gap="small", key="inv_crumbs"):
        if "threat_log" in links:
            st.page_link(links["threat_log"], label="Threat Log", icon=":material/table_view:")
            st.markdown(":material/chevron_right:", width="content")
        st.markdown(f"**Investigation #{report.id}**", width="content")
    st.space("stretch")
    with st.popover("Other report", icon=":material/swap_horiz:"):
        chosen = st.selectbox(
            "Open another report", ids, index=ids.index(report_id),
            format_func=lambda rid: next(f"#{r.id} · {r.verdict} · {(r.subject or r.raw_content or '')[:60]}"
                                         for r in reports if r.id == rid),
        )
        if chosen != report_id:
            st.query_params["report"] = str(chosen)
            st.rerun()
    if "threat_log" in links:
        with st.container(key="inv_back", width="content"):
            st.page_link(links["threat_log"], label="Back to Logs", icon=":material/arrow_back:")
    if user.role in {"Admin", "Security analyst"}:
        with st.popover("Decide", icon=":material/gavel:"):
            decision = st.segmented_control("Your verdict", ["Malicious", "Suspicious", "Benign"], default=None)
            notes_text = st.text_input("Note (optional)", placeholder="Why, for the audit log")
            if st.button("Save verdict", type="primary", disabled=decision is None, icon=":material/gavel:"):
                record_analyst_feedback(report.id, decision, notes_text)
                st.toast(f"Saved: {decision}.", icon=":material/check:")
                st.rerun()
            st.divider()
            if st.button("Open an incident", icon=":material/emergency:"):
                incident = create_incident_from_report(report.id, author=user.username)
                st.toast(f"Incident #{incident.id} opened.", icon=":material/emergency:")
        investigated = report.status == "Investigated"
        if st.button("Investigated" if investigated else "Mark as Investigated", type="primary",
                     icon=":material/check:", disabled=investigated):
            mark_report_investigated(report.id, actor=user.username)
            st.toast("Marked as investigated.", icon=":material/check:")
            st.rerun()

# --- Title ----------------------------------------------------------------------------------
reported_at = report.created_at.replace(tzinfo=report.created_at.tzinfo or timezone.utc).astimezone()
with st.container(horizontal=True, vertical_alignment="center", gap="medium", key="inv_head"):
    with st.container(key="inv_head_icon", width="content", gap=None):
        symbol = VERDICT_ICON.get(report.verdict, ":material/mail:").split("/")[1].rstrip(":")
        st.html(f'<span class="msr" style="font-size:2.6rem;color:{HEX[colour]}">{symbol}</span>')
    with st.container(gap="xsmall"):
        st.title(f"Investigation #{report.id}", anchor=False)
        with st.container(horizontal=True, vertical_alignment="center", gap="small"):
            st.caption(f"{report.report_type} reported by {report.reporter_name or 'unknown'} ({report.department})"
                       f" · {reported_at:%d %b %Y, %H:%M} · Status: {report.status}", width="content")
            st.badge(shown_verdict(report.verdict), color=colour, icon=":material/coronavirus:" if colour == "red" else None)

# --- Summary cards --------------------------------------------------------------------------
with SessionLocal() as session:
    campaign = session.get(SecurityCampaignRecord, report.campaign_id) if report.campaign_id else None


def risk_label(score: int) -> tuple[str, str]:
    if score >= 90:
        return "Critical", "red"
    if score >= 70:
        return "High", "red"
    if score >= 30:
        return "Medium", "orange"
    return "Low", "green"


def gauge(score: int) -> str:
    """A small half-circle gauge, filled to the score (CSS only: st.html removes SVG)."""
    angle = 180 * max(0, min(score, 100)) / 100
    ring = ("-webkit-mask:radial-gradient(circle at 50% 50%,transparent 22px,#000 23px);"
            "mask:radial-gradient(circle at 50% 50%,transparent 22px,#000 23px);")
    return (
        '<div style="flex:0 0 64px;width:64px;height:32px;overflow:hidden;margin-top:6px">'
        f'<div style="width:64px;height:64px;border-radius:50%;{ring}'
        f'background:conic-gradient(from -90deg,#2dd4bf 0deg,{COLOURS["violet"]} {angle:.0f}deg,'
        f'#ffffff1f {angle:.0f}deg 180deg,transparent 180deg)"></div></div>'
    )


label, label_colour = risk_label(report.score)


def symbol_html(name: str, color: str, size: str = "2.6rem") -> str:
    return f'<span class="msr" style="font-size:{size};color:{color}">{name}</span>'


def pill(text: str, color: str) -> str:
    return (f'<span class="inv-pill" style="color:{HEX[color]};background:{HEX[color]}1f;'
            f'border:1px solid {HEX[color]}55">{html.escape(text)}</span>')


VERDICT_SYMBOL = {"Malicious": "coronavirus", "Suspicious": "report", "Needs review": "help",
                  "No threats found": "search_check", "Phishing test": "school"}
cards = st.columns(4)
with cards[0], st.container(border=True, key="inv_kpi_verdict", height="stretch"):
    card_style("inv_kpi_verdict", HEX[colour])
    st.html(f'<div class="inv-kpi">{symbol_html(VERDICT_SYMBOL.get(report.verdict, "verified_user"), HEX[colour])}'
            f'<div><div class="kpi-value" style="color:{HEX[colour]}">{html.escape(shown_verdict(report.verdict))}</div>'
            '<div class="kpi-label">Threat verdict</div></div></div>')
with cards[1], st.container(border=True, key="inv_kpi_score", height="stretch"):
    card_style("inv_kpi_score", HEX["blue"])
    st.html(f'<div class="inv-kpi">{gauge(report.score)}'
            f'<div><div class="kpi-label">Risk score</div><div class="kpi-value">{report.score} / 100</div>'
            f'<div style="margin-top:.2rem">{pill(label, label_colour)}</div></div></div>')
with cards[2], st.container(border=True, key="inv_kpi_signs", height="stretch"):
    card_style("inv_kpi_signs", HEX["orange"])
    with st.container(gap="small", key="inv_signs_row"):
        st.html(f'<div class="inv-kpi">{symbol_html("warning", HEX["orange"])}'
                f'<div><div class="kpi-label">Warning signs</div><div class="kpi-value">{len(indicators)}</div></div></div>',
                width="content")
        if indicators:
            with st.popover("View details", icon=":material/arrow_forward:", type="tertiary"):
                for item in indicators:
                    st.markdown(f"- **{item['title']}**: {item.get('detail', '')}")
with cards[3], st.container(border=True, key="inv_kpi_campaign", height="stretch"):
    card_style("inv_kpi_campaign", HEX["blue"])
    with st.container(horizontal=True, vertical_alignment="center", gap="medium", key="inv_campaign_row"):
        st.html(f'<div class="inv-kpi">{symbol_html("mail", HEX["blue"])}</div>', width="content")
        with st.container(gap=None):
            st.html('<div class="kpi-label">Campaign</div>')
            if campaign and "campaigns" in links:
                with st.container(key="inv_campaign_link"):
                    st.page_link(links["campaigns"], label=f"Campaign #{campaign.id}")
            else:
                st.html('<div class="kpi-value" style="font-size:1rem;opacity:.7">Not part of a campaign</div>')

# --- Safe copy with highlights --------------------------------------------------------------
body = report.raw_content or ""
spans: list[tuple[int, int, str]] = []


def mark(pattern: str, kind: str, flags=re.I) -> None:
    for match in re.finditer(pattern, body, flags):
        spans.append((match.start(), match.end(), kind))


for match in sender_signals.URL_PATTERN.finditer(body):
    spans.append((match.start(), match.end(), "link"))
for host in sender_signals.link_hosts(body):
    mark(rf"(?<![\w.-]){re.escape(host)}(?:/[^\s<>\"]*)?", "link")
mark(IBAN.pattern, "money", 0)
for phrases in LANGUAGE_SIGNALS.values():
    for phrase in phrases:
        mark(rf"(?<![a-z]){re.escape(phrase)}(?![a-z])", "pressure")
for clue in classify_threat(report.subject or "", body, report.sender or "")["clues"]:
    mark(rf"(?<![a-z]){re.escape(clue)}(?![a-z])", "scam")

STYLE = {
    "link": f"color:{COLOURS['red']};background:{COLOURS['red']}1f;border:1px solid {COLOURS['red']}66;font-weight:600",
    "money": f"background:{COLOURS['amber']}33;border-bottom:2px solid {COLOURS['amber']}",
    "pressure": f"background:{COLOURS['orange']}40;color:{COLOURS['orange']};font-weight:600",
    "scam": f"background:{COLOURS['violet']}2e",
}
PRIORITY = {"link": 0, "money": 1, "scam": 2, "pressure": 3}


def highlighted(text: str) -> str:
    """HTML-escaped text with suspicious parts marked; links shown defanged."""
    chosen: list[tuple[int, int, str]] = []
    for start, end, kind in sorted(spans, key=lambda s: (PRIORITY[s[2]], s[0])):
        if all(end <= s or start >= e for s, e, _ in chosen):
            chosen.append((start, end, kind))
    out, position = [], 0
    for start, end, kind in sorted(chosen):
        out.append(html.escape(text[position:start]))
        piece = text[start:end]
        shown = defang_url(piece) if kind == "link" else piece
        out.append(f'<span style="{STYLE[kind]};border-radius:4px;padding:1px 4px">{html.escape(shown)}</span>')
        position = end
    out.append(html.escape(text[position:]))
    return "".join(out)


# --- Evidence per agent (used by the cards and the Analysis tab) ----------------------------
by_agent: dict[str, list[dict]] = {agent: [] for agent in STEP_LABELS}
for item in indicators:
    agent = AGENT_OF.get(item["code"])
    if item["code"] == "lookalike_domain":
        agent = "sender" if sender_domain and defang_url(sender_domain) in item["detail"] else "links"
    by_agent[agent or "verdict"].append(item)

with SessionLocal() as session:
    earlier = [
        other for other in session.scalars(select(SecurityReportRecord))
        if other.id != report.id and sender_domain
        and extract_domain(extract_sender_address(other.sender or "")) == sender_domain
    ]
    history = list(session.scalars(
        select(AuditEntryRecord).where(AuditEntryRecord.entity_type == "security_report",
                                       AuditEntryRecord.entity_id == report.id)))
    feedback = list(session.scalars(select(AnalystFeedbackRecord).where(AnalystFeedbackRecord.report_id == report.id)))
memory_lines = []
if earlier:
    memory_lines.append(f"Sender seen {len(earlier)} time(s) before")
if campaign and campaign.report_count >= 2:
    memory_lines.append(f'Part of "{campaign.title}": {campaign.report_count} reports, {campaign.department_count} department(s)')

message_column, score_column = st.columns([3, 2])
with message_column, st.container(border=True, height="stretch", key="inv_message"):
    message_tab, analysis_tab, ioc_tab, timeline_tab = st.tabs([
        ":material/mail: Message Details", ":material/policy: Analysis",
        ":material/fingerprint: IOC", ":material/schedule: Timeline",
    ])
    with message_tab:
        st.subheader("The message · safe copy", anchor=False)
        rows = [("From", report.sender), ("Reply-To", report.reply_to), ("Subject", report.subject)]
        header_html = "".join(
            f'<tr><td style="opacity:.65;padding:.15rem 1.5rem .15rem 0;vertical-align:top">{name}:</td>'
            f'<td style="padding:.15rem 0">{html.escape(value if "@" in value else defang_url(value))}</td></tr>'
            for name, value in rows if value
        )
        st.html(
            f'<table style="border-collapse:collapse;font-size:.92rem">{header_html}</table>'
            f'<hr style="opacity:.15;margin:.75rem 0">'
            f'<div style="white-space:pre-wrap;line-height:1.75;font-size:.95rem">{highlighted(body)}</div>'
        )
        with st.container(horizontal=True, gap="small"):
            st.badge("Link", color="red", icon=":material/link:")
            st.badge("Bank account", color="orange", icon=":material/account_balance:")
            st.badge("Pressure words", color="yellow", icon=":material/error:")
            st.badge("Scam wording", color="violet", icon=":material/theater_comedy:")
        with st.container(key="inv_note"):
            st.markdown(":blue[:material/info:] Links are defanged and nothing here can be clicked. "
                        "Attachments were never opened.")
        for attachment in report.attachment_hashes or []:
            st.caption(f":material/attach_file: {attachment.get('filename', '')} · {attachment.get('sha256', '')[:16]}")

    with analysis_tab:
        with st.container(horizontal=True, gap="small"):
            if report.threat_category in THREAT_TYPES:
                st.badge(label_for(report.threat_category), color=colour, icon=":material/category:")
            for technique in report.mitre_techniques or []:
                st.badge(technique, color="violet")
        if report.reporter_feedback:
            st.caption(f":material/feedback: Reporter disagrees: {report.reporter_feedback}")
        st.caption("Five checks run at the same time; the verdict combines them; memory compares with earlier reports.")

        def node(agent: str, flagged: bool, note: str) -> str:
            fill = COLOURS["red"] if flagged else COLOURS["green"]
            note = note.replace('"', "'")[:38]
            return (f'{agent} [label="{STEP_LABELS[agent]}\\n{note}", color="{fill}", fontcolor="{fill}", '
                    f'penwidth=2, shape=box, style=rounded]')

        dot_lines = [
            "digraph trace {", 'rankdir=LR; bgcolor="transparent";',
            f'node [fontname="Inter", fontsize=11, color="{COLOURS["gray"]}", fontcolor="{COLOURS["gray"]}"];',
            f'edge [color="{COLOURS["gray"]}"];', f'report [label="Reported\\n{report.report_type}", shape=ellipse];',
        ]
        for agent in ("sender", "links", "attachments", "language", "scam_type"):
            found = by_agent.get(agent, [])
            dot_lines.append(node(agent, bool(found), found[0]["title"] if found else "nothing found"))
            dot_lines.append(f"report -> {agent}; {agent} -> verdict;")
        dot_lines.append(node("verdict", report.score >= 30, f"{report.verdict} {report.score}"))
        dot_lines.append(node("campaign", bool(memory_lines), memory_lines[0] if memory_lines else "new sender"))
        dot_lines += ["verdict -> campaign;", "}"]
        st.graphviz_chart("\n".join(dot_lines), width="stretch")

    with ioc_tab:
        iocs = []
        for name, value in (("Sender", extract_sender_address(report.sender or "")),
                            ("Reply-To", extract_sender_address(report.reply_to or ""))):
            if value:
                iocs.append({"Type": name, "Value": value})
        if sender_domain:
            iocs.append({"Type": "Sender domain", "Value": defang_url(sender_domain)})
        for url in report.extracted_urls or []:
            iocs.append({"Type": "URL", "Value": defang_url(url)})
        for ip in report.extracted_ips or []:
            iocs.append({"Type": "IP address", "Value": defang_url(ip)})
        for iban in dict.fromkeys(match.group(0) for match in IBAN.finditer(body)):
            iocs.append({"Type": "Bank account (IBAN)", "Value": iban})
        for attachment in report.attachment_hashes or []:
            iocs.append({"Type": "Attachment SHA-256", "Value": f"{attachment.get('filename', '')} · {attachment.get('sha256', '')}"})
        if iocs:
            st.table(iocs, border="horizontal")
            st.caption("Indicators of compromise, defanged. Copy them into a blocklist or your SIEM.")
        else:
            st.info("No indicators of compromise in this message.", icon=":material/fingerprint:")

    with timeline_tab:
        events = [(report.created_at, ":material/flag:", f"Reported by {report.reporter_name or 'unknown'}"),
                  (report.created_at, ":material/smart_toy:", f"Checked by FraudShield: {report.verdict}, {report.score}/100")]
        if campaign:
            events.append((report.created_at, ":material/hub:", f"Grouped into campaign #{campaign.id}"))
        for entry in history:
            events.append((entry.created_at, ":material/history:",
                           f"{entry.action.replace('_', ' ').capitalize()}"
                           + (f": {entry.detail}" if entry.detail else "") + (f" ({entry.actor})" if entry.actor else "")))
        for item in feedback:
            if not any("Analyst verdict" in text for _, _, text in events):
                events.append((item.created_at, ":material/gavel:", f"Analyst verdict: {item.analyst_verdict}"))
        for moment, icon, text in sorted(events, key=lambda event: event[0].replace(tzinfo=event[0].tzinfo or timezone.utc)):
            when = moment.replace(tzinfo=moment.tzinfo or timezone.utc).astimezone()
            with st.container(horizontal=True, gap="small", vertical_alignment="top"):
                st.markdown(f":blue[{icon}]", width="content")
                with st.container(gap=None):
                    st.markdown(text)
                    st.caption(f"{when:%d %b %Y, %H:%M}")

with score_column, st.container(border=True, height="stretch", key="inv_score"):
    st.subheader(":violet[:material/bar_chart:] How the score was built", anchor=False)
    scored = sorted((item for item in indicators if item.get("points")), key=lambda item: -item["points"])
    if scored:
        top = max(int(item["points"]) for item in scored)
        rows_html = "".join(
            f'<tr><td>{html.escape(item["title"])}</td>'
            f'<td style="width:34%"><div class="inv-bar"><div style="width:{100 * int(item["points"]) / max(top, 30):.0f}%">'
            f'</div></div></td><td style="width:3.2rem;text-align:right">+{int(item["points"])}</td></tr>'
            for item in scored
        )
        st.html(f'<table class="inv-table"><tr><th>Warning sign</th><th colspan="2" style="text-align:right">Points</th></tr>'
                f'{rows_html}</table>')
        total = sum(int(item["points"]) for item in scored)
        with st.container(key="inv_total"):
            st.markdown(
                f":violet[:material/info:] Total {total} points" + (", capped at 100" if total > 100 else "")
                + ". 30+ is Suspicious; 70+ is Malicious."
                + (" Verified senders count wording at half weight." if any(i["code"] == "scam_pattern" for i in scored) else "")
            )
    elif indicators:
        st.caption("This report was checked before points were recorded per warning sign.")
        for item in indicators:
            st.markdown(f"- {item['title']}")
    else:
        st.success("No warning signs found.")

# --- Evidence by agent --------------------------------------------------------------------
st.subheader(":blue[:material/shield:] Evidence by Agent", anchor=False)
agents = list(STEP_LABELS)
for row in (agents[:4], agents[4:]):
    for column, agent in zip(st.columns(4), row):
        with column, st.container(border=True, height="stretch", key=f"inv_agent_{agent}"):
            found = by_agent.get(agent, [])
            if agent == "verdict":
                flagged = report.score >= 30
                lines = [f"{report.verdict} · {report.score}/100"] + [item["title"] for item in found]
            elif agent == "campaign":
                flagged = bool(memory_lines)
                lines = memory_lines or ["New sender, not part of a campaign"]
            else:
                flagged = bool(found)
                lines = [item["detail"] for item in found] or ["Nothing found"]
                if agent == "scam_type" and report.threat_category in THREAT_TYPES and not found:
                    lines = [f"Closest match: {label_for(report.threat_category)}"]
            points = sum(int(item.get("points") or 0) for item in found)
            status, status_colour = (("Flagged", "red") if flagged and points >= 25
                                     else ("Review", "orange") if flagged else ("Passed", "green"))
            symbol, symbol_colour = AGENT_ICON[agent]
            st.html(
                f'<div class="inv-agent-head">{symbol_html(symbol, HEX[symbol_colour], "1.6rem")}'
                f'<span class="inv-agent-title">{html.escape(STEP_LABELS[agent].removesuffix(" check"))}</span>'
                f'<span class="msr" title="{html.escape(AGENT_TEXT[agent])}" style="font-size:1rem;opacity:.55">info</span>'
                f'<span style="margin-left:auto">{pill(status, status_colour)}</span></div>'
            )
            st.caption(AGENT_TEXT[agent])
            for line in lines[:4]:
                st.markdown(f":{'orange' if flagged else 'blue'}[•] {line}")
