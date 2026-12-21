"""Investigation graph for a reported message.

Five specialist checks run in parallel (sender, links, attachments, language,
scam type). Each reports a short finding, so the UI can show the work as it
happens. The verdict step then runs the full deterministic analyser, which
saves the report and links it to a campaign; the campaign step reads that
result.
"""

import operator
from typing import Annotated, Iterator, TypedDict

from sqlalchemy import select

from app.models import SupplierRecord
from app.services import sentinel
from app.services.sentinel import (
    IP_PATTERN,
    URL_PATTERN,
    analyze_security_report,
    defang_url,
    extract_domain,
    extract_sender_address,
    find_lookalike_domains,
)
from app.services import sender_signals
from app.services.threat_classifier import WELL_KNOWN_DOMAINS, classify_threat

LANGUAGE_SIGNALS = {
    "urgency": ("urgent", "immediately", "act now", "within 24 hours", "today",
                "dringend", "sofort", "umgehend", "heute noch"),
    "password request": ("password", "otp", "verification code", "login", "log in", "sign in",
                         "passwort", "kennwort", "zugangsdaten", "einloggen", "anmelden"),
    "payment request": ("wire transfer", "iban", "invoice", "bank details", "gift card",
                        "überweis", "bankverbindung", "rechnung", "gutschein", "gebühr"),
    "threat or pressure": ("account suspended", "arrest", "legal action", "locked", "will be published",
                           "gesperrt", "deaktiviert", "rechtliche schritte", "veröffentlicht", "polizei"),
    "remote access request": ("teamviewer", "anydesk", "remote access", "fernwartung"),
}

STEP_LABELS = {
    "sender": "Sender check",
    "links": "Link check",
    "attachments": "Attachment check",
    "language": "Language check",
    "scam_type": "Scam-type check",
    "verdict": "Verdict",
    "campaign": "Memory check",
}


class SentinelInvestigationState(TypedDict, total=False):
    reporter_name: str
    department: str
    report_type: str
    subject: str
    sender: str
    reply_to: str
    body: str
    raw_headers: str
    eml_attachment_data: list[dict[str, str]]
    steps: Annotated[list[dict], operator.add]
    verdict: dict
    campaign_id: int | None
    report_id: int | None


def _step(agent: str, summary: str, flagged: bool, short: str = "") -> dict:
    return {"steps": [{
        "agent": agent,
        "label": STEP_LABELS[agent],
        "summary": summary,
        "flagged": flagged,
        "short": short or ("Flagged" if flagged else "OK"),
    }]}


def _trusted_domains() -> list[str]:
    with sentinel.SessionLocal() as session:
        supplier_domains = [
            domain
            for supplier in session.scalars(select(SupplierRecord))
            for domain in (supplier.known_domains or [])
        ]
    from app.services.exposure_monitor import monitored_domains

    return [*WELL_KNOWN_DOMAINS, *supplier_domains, *monitored_domains()]


def _context(state: SentinelInvestigationState) -> dict[str, dict]:
    """The sender and link context checks the verdict uses, keyed by indicator code."""
    from app.services.exposure_monitor import monitored_domains

    trusted = {sender_signals.base_domain(domain) for domain in _trusted_domains()}
    sender_domain = extract_domain(extract_sender_address(state.get("sender") or ""))
    reply_domain = extract_domain(extract_sender_address(state.get("reply_to") or ""))
    raw = (state.get("raw_headers") or "").casefold()
    verified = (
        sender_signals.is_trusted(sender_domain, trusted)
        and all(f"{check}=pass" in raw for check in ("spf", "dkim", "dmarc"))
        and not (reply_domain and reply_domain != sender_domain)
    )
    found = sender_signals.context_signals(
        channel=state.get("report_type", "Email"),
        sender=state.get("sender") or "",
        sender_domain=sender_domain,
        body=state.get("body") or "",
        subject=state.get("subject") or "",
        hosts=sender_signals.link_hosts(state.get("body") or ""),
        trusted=trusted,
        org_domains={sender_signals.base_domain(domain) for domain in monitored_domains()},
        sender_trusted=verified,
    )
    return {indicator["code"]: indicator for indicator, _ in found}


def _sender_agent(state: SentinelInvestigationState) -> dict:
    raw = (state.get("raw_headers") or "").casefold()
    findings = []
    short = []
    for check in ("spf", "dkim", "dmarc"):
        if f"{check}=pass" in raw:
            continue
        if f"{check}=" in raw:
            findings.append(f"{check.upper()} failed")
            short.append(f"{check.upper()} fail")
    sender_domain = extract_domain(extract_sender_address(state.get("sender") or ""))
    reply_domain = extract_domain(extract_sender_address(state.get("reply_to") or ""))
    if reply_domain and reply_domain != sender_domain:
        findings.append(f"replies go to a different domain ({defang_url(reply_domain)})")
        short.append("Reply-to mismatch")
    lookalikes = find_lookalike_domains([sender_domain], _trusted_domains())
    findings += [f"{defang_url(item['domain'])} imitates {item['imitates']}" for item in lookalikes]
    if lookalikes:
        short.insert(0, "Lookalike sender")
    context = _context(state)
    for code, name in (("brand_impersonation", "Fake brand"), ("internal_role_spoof", "Fake internal team"),
                       ("freemail_executive", "Boss on free-mail")):
        if code in context:
            findings.append(context[code]["detail"].rstrip("."))
            short.insert(0, name)
    if findings:
        summary = "; ".join(findings)
        return _step("sender", summary[0].upper() + summary[1:] + ".", True, " · ".join(short[:2]))
    if not raw:
        return _step("sender", "No email headers provided, so authentication couldn't be checked.", False, "No headers")
    return _step("sender", "Sender authentication looks normal.", False, "Passed")


def _links_agent(state: SentinelInvestigationState) -> dict:
    body = state.get("body") or ""
    urls = list(dict.fromkeys(URL_PATTERN.findall(body)))
    ips = list(dict.fromkeys(IP_PATTERN.findall(body)))
    hosts = sender_signals.link_hosts(body)
    context = _context(state)
    qr = context.get("qr_request")
    if not hosts and not ips:
        if qr:
            return _step("links", "No visible link, but it asks you to scan a QR code, which hides one.", True, "QR code")
        return _step("links", "No links found.", False, "No links")
    lookalikes = find_lookalike_domains(hosts, _trusted_domains())
    parts = [f"{len(hosts)} link(s)" + (f" and {len(ips)} IP address(es)" if ips else "")]
    parts += [f"{defang_url(item['domain'])} imitates {item['imitates']}" for item in lookalikes]
    if any(url.casefold().startswith("http://") for url in urls):
        parts.append("unencrypted http link")
    for code in ("sms_link", "link_action"):
        if code in context:
            parts.append(context[code]["detail"].rstrip(".").lower())
    flagged = bool(lookalikes or ips or "sms_link" in context or "link_action" in context or qr)
    short = (
        "Lookalike link" if lookalikes else "Raw IP link" if ips else "Link in SMS" if "sms_link" in context
        else "Unknown site" if "link_action" in context else f"{len(hosts)} link(s)"
    )
    return _step("links", "Found " + "; ".join(parts) + ".", flagged, short)


def _attachments_agent(state: SentinelInvestigationState) -> dict:
    attachments = state.get("eml_attachment_data") or []
    if not attachments:
        return _step("attachments", "No attachments.", False, "No attachments")
    risky = sender_signals.attachment_signals(attachments, sender_trusted=False)
    if risky:
        details = " ".join(indicator["detail"] for indicator, _ in risky)
        short = "Dangerous file" if any(i["code"] == "dangerous_attachment" for i, _ in risky) else "Packed file"
        return _step("attachments", f"{details} Not opened.", True, short)
    return _step("attachments", f"{len(attachments)} attachment(s) hashed. None opened.", False, f"{len(attachments)} hashed")


def _language_agent(state: SentinelInvestigationState) -> dict:
    text = f"{state.get('subject') or ''} {state.get('body') or ''}".casefold()
    found = [name for name, phrases in LANGUAGE_SIGNALS.items() if any(p in text for p in phrases)]
    if found:
        return _step("language", "Pressure tactics: " + ", ".join(found) + ".", True, " + ".join(found[:2]).capitalize())
    return _step("language", "No pressure or request language found.", False, "Calm")


def _scam_type_agent(state: SentinelInvestigationState) -> dict:
    threat = classify_threat(state.get("subject") or "", state.get("body") or "", state.get("sender") or "")
    if threat["key"] == "unclassified":
        return _step("scam_type", "Doesn't match a known scam pattern.", False, "No known pattern")
    clues = ", ".join(f'"{clue}"' for clue in threat["clues"][:3])
    return _step(
        "scam_type",
        f"Looks like {threat['label'].lower()} ({threat['confidence']} confidence; clues: {clues}).",
        True,
        threat["label"],
    )


def _verdict_agent(state: SentinelInvestigationState) -> dict:
    record = analyze_security_report(
        reporter_name=state.get("reporter_name", ""),
        department=state.get("department", "General"),
        report_type=state.get("report_type", "Email"),
        subject=state.get("subject", ""),
        sender=state.get("sender", ""),
        reply_to=state.get("reply_to", ""),
        body=state.get("body", ""),
        raw_headers=state.get("raw_headers", ""),
        eml_attachment_data=state.get("eml_attachment_data") or [],
    )
    verdict = {
        "report_id": record.id,
        "score": record.score,
        "risk_level": record.risk_level,
        "verdict": record.verdict,
        "threat_category": record.threat_category,
    }
    summary = f"{record.verdict}: risk {record.score}/100 with {len(record.indicators or [])} warning sign(s)."
    return {
        **_step("verdict", summary, record.risk_level != "low", f"{record.verdict} · {record.score}"),
        "verdict": verdict,
        "report_id": record.id,
        "campaign_id": record.campaign_id,
    }


def _campaign_agent(state: SentinelInvestigationState) -> dict:
    """Memory: has this sender been reported before, and is this part of a campaign?

    The analyser already linked the report to a campaign; correlating again
    would double-count it.
    """
    sender_domain = extract_domain(extract_sender_address(state.get("sender") or ""))
    earlier = 0
    if sender_domain:
        with sentinel.SessionLocal() as session:
            earlier = sum(
                1
                for report in session.scalars(select(sentinel.SecurityReportRecord))
                if report.id != state.get("report_id")
                and extract_domain(extract_sender_address(report.sender or "")) == sender_domain
            )
    memory = (
        f"This sender was reported {earlier} time(s) before." if earlier
        else "First time this sender has been reported." if sender_domain
        else "No sender to compare."
    )
    campaign_id = state.get("campaign_id")
    campaign = None
    if campaign_id is not None:
        with sentinel.SessionLocal() as session:
            campaign = session.get(sentinel.SecurityCampaignRecord, campaign_id)
    if campaign is None or campaign.report_count < 2:
        return _step("campaign", f"{memory} Not part of a campaign yet.", bool(earlier), "Seen before" if earlier else "New sender")
    return _step(
        "campaign",
        f"{memory} Matches campaign \"{campaign.title}\": {campaign.report_count} similar reports "
        f"across {campaign.department_count} department(s).",
        True,
        f"Campaign · {campaign.report_count} reports",
    )


SPECIALISTS = {
    "sender": _sender_agent,
    "links": _links_agent,
    "attachments": _attachments_agent,
    "language": _language_agent,
    "scam_type": _scam_type_agent,
}


def build_investigation_graph():
    from langgraph.graph import END, START, StateGraph

    builder = StateGraph(SentinelInvestigationState)
    for name, node in SPECIALISTS.items():
        builder.add_node(name, node)
        builder.add_edge(START, name)
    builder.add_node("verdict", _verdict_agent)
    builder.add_node("campaign", _campaign_agent)
    builder.add_edge(list(SPECIALISTS), "verdict")
    builder.add_edge("verdict", "campaign")
    builder.add_edge("campaign", END)
    return builder.compile()


def stream_investigation(state: dict) -> Iterator[dict]:
    """Yield each step's finding as it completes, then the final state."""
    final: dict = {"steps": []}
    for update in build_investigation_graph().stream(state, stream_mode="updates"):
        for node_output in update.values():
            for step in node_output.get("steps", []):
                final["steps"].append(step)
                yield {"type": "step", **step}
            for key in ("verdict", "report_id", "campaign_id"):
                if key in node_output:
                    final[key] = node_output[key]
    yield {"type": "done", **final}


def run_supervisor_investigation(state: dict) -> dict:
    result: dict = {}
    for event in stream_investigation(state):
        if event["type"] == "done":
            result = event
    return result
