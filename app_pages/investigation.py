"""Investigation detail: everything an analyst needs about one reported message."""

import html
import re
from datetime import timezone

import pandas as pd
import streamlit as st
from sqlalchemy import select

from app.services import sender_signals
from app.services.fraudshield import (
    SecurityCampaignRecord,
    SecurityReportRecord,
    SessionLocal,
    defang_url,
    extract_domain,
    extract_sender_address,
    list_security_reports,
    record_analyst_feedback,
)
from app.services.fraudshield_agents import LANGUAGE_SIGNALS, STEP_LABELS
from app.services.fraudshield_workflows import create_incident_from_report, get_security_report
from app.services.threat_classifier import THREAT_TYPES, classify_threat, label_for
from app.ui.style import page_header, palette

COLOURS = palette()
user = st.session_state.authenticated_user
IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b")
VERDICT_COLOUR = {"Malicious": "red", "Suspicious": "orange", "Needs review": "yellow",
                  "No threats found": "green", "Benign": "green", "Phishing test": "blue"}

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
    default_id = int(requested) if requested and int(requested) in ids else ids[0]
except ValueError:
    default_id = ids[0]
report_id = st.selectbox(
    "Report",
    ids,
    index=ids.index(default_id),
    format_func=lambda rid: next(
        f"#{r.id} · {r.verdict} · {(r.subject or r.raw_content or '')[:70]}" for r in reports if r.id == rid
    ),
    label_visibility="collapsed",
)
st.query_params["report"] = str(report_id)
report: SecurityReportRecord = get_security_report(report_id)
indicators = report.indicators or []
sender_domain = extract_domain(extract_sender_address(report.sender or ""))

page_header(
    f"Investigation #{report.id}",
    f"{report.report_type} reported by {report.reporter_name or 'unknown'} ({report.department}) · "
    f"{report.created_at.replace(tzinfo=report.created_at.tzinfo or timezone.utc).strftime('%d %b %Y, %H:%M')} · "
    f"status {report.status}",
)

# --- Verdict banner -----------------------------------------------------------------------
colour = VERDICT_COLOUR.get(report.verdict, "gray")
with st.container(border=True):
    left, middle, right = st.columns([2, 1, 1], vertical_alignment="center")
    with left:
        st.markdown(f"### :{colour}[{report.verdict}]")
        st.markdown(f"**{report.subject or '(no subject)'}**")
        with st.container(horizontal=True, gap="small"):
            if report.threat_category in THREAT_TYPES:
                st.badge(label_for(report.threat_category), color=colour, icon=":material/category:")
            for technique in report.mitre_techniques or []:
                st.badge(technique, color="violet")
            if report.campaign_id:
                st.badge(f"Campaign #{report.campaign_id}", color="orange", icon=":material/hub:")
    with middle:
        st.metric("Risk score", f"{report.score} / 100")
        st.progress(report.score / 100)
    with right:
        st.metric("Warning signs", len(indicators))
        if report.reporter_feedback:
            st.caption(f":material/feedback: Reporter disagrees: {report.reporter_feedback}")

# --- Safe copy with highlights + score breakdown -------------------------------------------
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
    "link": f"background:{COLOURS['red']}33;border-bottom:2px solid {COLOURS['red']}",
    "money": f"background:{COLOURS['orange']}33;border-bottom:2px solid {COLOURS['orange']}",
    "pressure": f"background:{COLOURS['orange']}26",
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
        out.append(f'<span style="{STYLE[kind]};border-radius:3px;padding:0 2px">{html.escape(shown)}</span>')
        position = end
    out.append(html.escape(text[position:]))
    return "".join(out)


message_column, score_column = st.columns([3, 2])
with message_column, st.container(border=True, height="stretch"):
    st.subheader("The message · safe copy", anchor=False)
    headers = [
        ("From", report.sender), ("Reply-To", report.reply_to), ("Subject", report.subject),
    ]
    header_html = "".join(
        f'<div><span style="opacity:.6">{name}:</span> {html.escape(defang_url(value) if "@" not in value else value)}</div>'
        for name, value in headers if value
    )
    st.html(
        f'<div style="font-family:\'JetBrains Mono\',monospace;font-size:.85rem;line-height:1.55">'
        f'{header_html}<hr style="opacity:.2">'
        f'<div style="white-space:pre-wrap">{highlighted(body)}</div></div>'
    )
    with st.container(horizontal=True, gap="small"):
        st.badge("Link", color="red")
        st.badge("Bank account", color="orange")
        st.badge("Pressure words", color="yellow")
        st.badge("Scam wording", color="violet")
    st.caption("Links are defanged and nothing here can be clicked. Attachments were never opened.")
    for attachment in report.attachment_hashes or []:
        st.caption(f":material/attach_file: {attachment.get('filename', '')} · {attachment.get('sha256', '')[:16]}")

with score_column, st.container(border=True, height="stretch"):
    st.subheader("How the score was built", anchor=False)
    scored = [item for item in indicators if item.get("points")]
    if scored:
        table = pd.DataFrame([
            {"Warning sign": item["title"], "Points": int(item["points"])}
            for item in sorted(scored, key=lambda item: -item["points"])
        ])
        st.dataframe(
            table,
            hide_index=True,
            width="stretch",
            height=35 * (len(table) + 1) + 3,
            column_config={"Points": st.column_config.ProgressColumn(format="+%d", min_value=0, max_value=60)},
        )
        total = int(table["Points"].sum())
        st.caption(
            f"Total {total} points" + (f", capped at 100" if total > 100 else "")
            + ". 30+ is Suspicious, 70+ is Malicious."
            + (" Verified senders count wording at half weight." if any(i["code"] == "scam_pattern" for i in scored) else "")
        )
    elif indicators:
        st.caption("This report was checked before points were recorded per warning sign.")
        for item in indicators:
            st.markdown(f"- {item['title']}")
    else:
        st.success("No warning signs found.")

# --- Evidence by agent --------------------------------------------------------------------
st.subheader("Evidence by agent", anchor=False)
by_agent: dict[str, list[dict]] = {agent: [] for agent in STEP_LABELS}
for item in indicators:
    agent = AGENT_OF.get(item["code"])
    if item["code"] == "lookalike_domain":
        agent = "sender" if sender_domain and defang_url(sender_domain) in item["detail"] else "links"
    by_agent[agent or "verdict"].append(item)

with SessionLocal() as session:
    campaign = session.get(SecurityCampaignRecord, report.campaign_id) if report.campaign_id else None
    earlier = [
        other for other in session.scalars(select(SecurityReportRecord))
        if other.id != report.id and sender_domain
        and extract_domain(extract_sender_address(other.sender or "")) == sender_domain
    ]
memory_lines = []
if earlier:
    memory_lines.append(f"Sender seen {len(earlier)} time(s) before")
if campaign and campaign.report_count >= 2:
    memory_lines.append(f'Part of "{campaign.title}": {campaign.report_count} reports, {campaign.department_count} department(s)')

AGENT_TEXT = {
    "sender": "Who sent it, and can we trust that?",
    "links": "Where do the links really go?",
    "attachments": "Are the files safe? Hashed, never opened.",
    "language": "Pressure, threats, requests for passwords or money.",
    "scam_type": "Which known scam does it look like?",
    "verdict": "Combines everything into one score.",
    "campaign": "Have we seen this before?",
}
agents = list(STEP_LABELS)
for row in (agents[:4], agents[4:]):
    for column, agent in zip(st.columns(4), row):
        with column, st.container(border=True, height="stretch"):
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
            icon = ":material/warning:" if flagged else ":material/check_circle:"
            st.markdown(f"**{STEP_LABELS[agent]}** {icon}")
            st.caption(AGENT_TEXT[agent])
            for line in lines[:4]:
                st.markdown(f":{'orange' if flagged else 'green'}[•] {line}")

# --- Agent trace ---------------------------------------------------------------------------
st.subheader("Agent trace", anchor=False)
st.caption("Five checks run at the same time; the verdict combines them; memory compares with earlier reports.")


def node(agent: str, flagged: bool, note: str) -> str:
    fill = COLOURS["red"] if flagged else COLOURS["green"]
    note = note.replace('"', "'")[:38]
    return (f'{agent} [label="{STEP_LABELS[agent]}\\n{note}", color="{fill}", fontcolor="{fill}", '
            f'penwidth=2, shape=box, style=rounded]')


notes = {}
for agent in ("sender", "links", "attachments", "language", "scam_type"):
    found = by_agent.get(agent, [])
    notes[agent] = (bool(found), found[0]["title"] if found else "nothing found")
dot_lines = [
    "digraph trace {",
    'rankdir=LR; bgcolor="transparent";',
    f'node [fontname="Inter", fontsize=11, color="{COLOURS["gray"]}", fontcolor="{COLOURS["gray"]}"];',
    f'edge [color="{COLOURS["gray"]}"];',
    f'report [label="Reported\\n{report.report_type}", shape=ellipse];',
]
for agent, (flagged, note) in notes.items():
    dot_lines.append(node(agent, flagged, note))
    dot_lines.append(f"report -> {agent}; {agent} -> verdict;")
dot_lines.append(node("verdict", report.score >= 30, f"{report.verdict} {report.score}"))
dot_lines.append(node("campaign", bool(memory_lines), memory_lines[0] if memory_lines else "new sender"))
dot_lines.append("verdict -> campaign;")
dot_lines.append("}")
st.graphviz_chart("\n".join(dot_lines), width="stretch")

# --- Analyst decision ---------------------------------------------------------------------
if user.role in {"Admin", "Security analyst"}:
    with st.container(border=True):
        st.subheader("Analyst decision", anchor=False)
        decision_column, note_column = st.columns([1, 2])
        decision = decision_column.segmented_control(
            "Your verdict", ["Malicious", "Suspicious", "Benign"], default=None,
        )
        notes_text = note_column.text_input("Note (optional)", placeholder="Why, for the audit log")
        with st.container(horizontal=True):
            if st.button("Save verdict", type="primary", disabled=decision is None, icon=":material/gavel:"):
                record_analyst_feedback(report.id, decision, notes_text)
                st.toast(f"Saved: {decision}.", icon=":material/check:")
                st.rerun()
            if st.button("Open an incident", icon=":material/emergency:"):
                incident = create_incident_from_report(report.id, author=user.username)
                st.toast(f"Incident #{incident.id} opened.", icon=":material/emergency:")
