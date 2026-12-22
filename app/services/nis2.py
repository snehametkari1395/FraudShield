"""Draft NIS2 incident reports (Article 23) from what FraudShield already knows.

A draft only: whether an incident is "significant", and what must be sent to
the national CSIRT or authority (in Germany the BSI), needs legal and
compliance review. Fields FraudShield cannot know are left to fill in.
"""

import re
from datetime import datetime, timedelta, timezone

from app.config import ORGANISATION_NAME
from app.models import IncidentRecord
from app.services import sender_signals
from app.services.fraudshield import defang_url, extract_domain, extract_sender_address
from app.services.fraudshield_workflows import get_security_report, task_progress
from app.services.threat_classifier import label_for

TO_FILL = "_[to fill in]_"


def _when(value: str) -> str:
    try:
        return f"{datetime.fromisoformat(value):%d %b %Y %H:%M} UTC"
    except (TypeError, ValueError):
        return str(value)


def nis2_deadlines(incident: IncidentRecord) -> list[dict]:
    """Article 23 stages, counted from when the incident was detected."""
    aware = incident.created_at if incident.created_at.tzinfo else incident.created_at.replace(tzinfo=timezone.utc)
    notification = aware + timedelta(hours=72)
    return [
        {"stage": "Early warning", "due": aware + timedelta(hours=24),
         "what": "Is it suspected to be malicious? Could it affect other countries?"},
        {"stage": "Incident notification", "due": notification,
         "what": "First assessment: severity, impact, indicators of compromise."},
        {"stage": "Final report", "due": notification + timedelta(days=30),
         "what": "Root cause, mitigation applied, cross-border impact."},
    ]


def _indicators(incident: IncidentRecord) -> tuple[list[str], list[str], list[str], list[str]]:
    domains, hashes, mitre, departments = set(), set(), set(), set()
    for report_id in incident.report_ids or []:
        report = get_security_report(report_id)
        if report is None:
            continue
        departments.add(report.department)
        mitre.update(report.mitre_techniques or [])
        sender_domain = extract_domain(extract_sender_address(report.sender or ""))
        if sender_domain:
            domains.add(sender_domain)
        domains.update(sender_signals.link_hosts(report.raw_content or ""))
        for attachment in report.attachment_hashes or []:
            if attachment.get("sha256"):
                hashes.add(f"{attachment.get('filename', '')} sha256:{attachment['sha256']}")
    return sorted(domains), sorted(hashes), sorted(mitre), sorted(departments)


def draft_nis2_report(incident: IncidentRecord, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    deadlines = nis2_deadlines(incident)
    domains, hashes, mitre, departments = _indicators(incident)
    reports = [get_security_report(rid) for rid in incident.report_ids or []]
    reports = [r for r in reports if r is not None]
    scam_types = sorted({label_for(r.threat_category or "unclassified") for r in reports})
    malicious = any(r.verdict == "Malicious" for r in reports) or incident.severity == "high"
    done, total = task_progress(incident)
    finished = [task["text"] for task in incident.tasks or [] if task.get("done")]
    approved = [a["action"] for a in incident.proposed_actions or [] if a.get("status") == "Approved"]
    detected = deadlines[0]["due"] - timedelta(hours=24)

    def due(stage: dict) -> str:
        left = stage["due"] - now
        state = "overdue" if left.total_seconds() < 0 else f"{int(left.total_seconds() // 3600)} h left"
        return f"{stage['due']:%d %b %Y %H:%M} UTC ({state})"

    lines = [
        f"# NIS2 incident report — DRAFT",
        "",
        "> Draft prepared by FraudShield. Whether this is a *significant incident* and what must be "
        "reported needs legal/compliance review before anything is sent to the CSIRT or authority (Germany: BSI).",
        "",
        "## Deadlines (Article 23)",
        *[f"- **{stage['stage']}:** {due(stage)} — {stage['what']}" for stage in deadlines],
        "",
        "## 1. Reporting entity",
        f"- Organisation: {ORGANISATION_NAME}",
        "- Sector: Health (hospital) " + TO_FILL,
        f"- Contact person: {TO_FILL}",
        "",
        "## 2. Incident",
        f"- Internal reference: Incident #{incident.id} — {incident.title}",
        f"- Detected: {detected:%d %b %Y %H:%M} UTC",
        f"- Status: {incident.status}",
        f"- Severity (internal): {incident.severity}",
        f"- Type: {', '.join(scam_types) or 'Not classified'}",
        f"- Suspected unlawful or malicious act: {'Yes' if malicious else 'Under assessment'}",
        f"- Possible cross-border impact: {TO_FILL}",
        "",
        "### Summary",
        incident.summary or TO_FILL,
        "",
        "## 3. Impact",
        f"- Reports linked: {len(reports)}",
        f"- Departments affected: {', '.join(departments) or TO_FILL}",
        f"- Services disrupted (e.g. patient records, scheduling): {TO_FILL}",
        f"- Personal or patient data affected: {TO_FILL} (if yes, a GDPR notification within 72 h may also apply)",
        "",
        "## 4. Indicators of compromise",
        *([f"- Domain: `{defang_url(domain)}`" for domain in domains] or ["- None recorded"]),
        *[f"- File: `{item}`" for item in hashes],
        *([f"- MITRE ATT&CK: {', '.join(mitre)}"] if mitre else []),
        "",
        "## 5. Measures taken",
        f"- Response checklist: {done} of {total} done",
        *[f"- Done: {text}" for text in finished],
        *[f"- Approved action: {action}" for action in approved],
        "",
        "## 6. Timeline",
        *[f"- {_when(event.get('time', ''))} — {event.get('event', '')}" for event in incident.timeline or []],
        "",
        f"_Generated {now:%d %b %Y %H:%M} UTC._",
    ]
    text = "\n".join(lines)
    # Never put bank account numbers into a document meant to leave the organisation.
    return re.sub(r"\b([A-Z]{2}\d{2})[A-Z0-9 ]{8,30}(\d{4})\b", r"\1 •••• \2", text)
