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
from app.services import fraudshield
from app.services.fraudshield import (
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


class FraudShieldInvestigationState(TypedDict, total=False):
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


# What each step is doing, in everyday words, while it runs.
WORKING_TEXT = {
    "sender": "Checking who really sent it…",
    "links": "Looking at the links, without opening them…",
    "attachments": "Checking attachments, without opening them…",
    "language": "Reading the wording…",
    "scam_type": "Comparing it with known scams…",
    "verdict": "Weighing up all the evidence…",
    "campaign": "Checking whether colleagues got the same message…",
}
TOOL_NAMES = {
    "sender": "check_sender_authentication · find_lookalike_domains · context_signals",
    "links": "link_hosts · find_lookalike_domains · context_signals",
    "attachments": "attachment_signals (hash and type only)",
    "language": "language_signals",
    "scam_type": "classify_threat",
    "verdict": "analyze_security_report",
    "campaign": "sender_history · campaign_lookup",
}
STEP_ORDER = list(STEP_LABELS)


def _step(agent: str, summary: str, flagged: bool, short: str = "", *, plain: str = "",
          severe: bool = False, raw: dict | None = None, status: str = "") -> dict:
    """One finished step. status: done (nothing wrong), warning (suspicious), problem (dangerous or failed)."""
    return {"steps": [{
        "agent": agent,
        "label": STEP_LABELS[agent],
        "summary": summary,
        "plain": plain or summary,
        "flagged": flagged,
        "short": short or ("Flagged" if flagged else "OK"),
        "status": status or ("problem" if flagged and severe else "warning" if flagged else "done"),
        "tool": TOOL_NAMES[agent],
        "raw": raw or {},
    }]}


def _trusted_domains() -> list[str]:
    with fraudshield.SessionLocal() as session:
        supplier_domains = [
            domain
            for supplier in session.scalars(select(SupplierRecord))
            for domain in (supplier.known_domains or [])
        ]
    from app.services.exposure_monitor import monitored_domains

    return [*WELL_KNOWN_DOMAINS, *supplier_domains, *monitored_domains()]


def _context(state: FraudShieldInvestigationState) -> dict[str, dict]:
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


def _sender_agent(state: FraudShieldInvestigationState) -> dict:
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
                       ("name_domain_mismatch", "Name and address differ"),
                       ("freemail_executive", "Boss on free-mail")):
        if code in context:
            findings.append(context[code]["detail"].rstrip("."))
            short.insert(0, name)
    details = {"sender_domain": sender_domain, "reply_to_domain": reply_domain,
               "lookalikes": lookalikes, "signals": sorted(context), "findings": findings}
    if findings:
        summary = "; ".join(findings)
        severe = bool(lookalikes) or "brand_impersonation" in context or "internal_role_spoof" in context
        plain = ("The sender is pretending to be someone else." if severe
                 else "Something about the sender doesn't add up.")
        return _step("sender", summary[0].upper() + summary[1:] + ".", True, " · ".join(short[:2]),
                     plain=plain, severe=severe, raw=details)
    if not raw:
        return _step("sender", "No email headers provided, so authentication couldn't be checked.", False, "No headers",
                     plain="We couldn't fully check the sender, because the email headers are missing.",
                     raw=details, status="warning")
    return _step("sender", "Sender authentication looks normal.", False, "Passed",
                 plain="The sender looks genuine.", raw=details)


def _links_agent(state: FraudShieldInvestigationState) -> dict:
    body = state.get("body") or ""
    urls = list(dict.fromkeys(URL_PATTERN.findall(body)))
    ips = list(dict.fromkeys(IP_PATTERN.findall(body)))
    hosts = sender_signals.link_hosts(body)
    context = _context(state)
    qr = context.get("qr_request")
    if not hosts and not ips:
        if qr:
            return _step("links", "No visible link, but it asks you to scan a QR code, which hides one.", True, "QR code",
                         plain="It asks you to scan a QR code, which hides a link.", severe=True, raw={"qr": True})
        return _step("links", "No links found.", False, "No links", plain="There are no links in it.")
    lookalikes = find_lookalike_domains(hosts, _trusted_domains())
    from app.services.threat_feeds import feed_hits

    listed = feed_hits(urls)
    parts = [f"{len(hosts)} link(s)" + (f" and {len(ips)} IP address(es)" if ips else "")]
    parts += [f"{defang_url(item['url'])} is on the {item['source']} list" for item in listed[:3]]
    parts += [f"{defang_url(item['domain'])} imitates {item['imitates']}" for item in lookalikes]
    if any(url.casefold().startswith("http://") for url in urls):
        parts.append("unencrypted http link")
    link_codes = [code for code in ("sms_link", "link_action", "risky_link_host", "document_lure", "email_in_link")
                  if code in context]
    for code in link_codes:
        if code in context:
            parts.append(context[code]["detail"].rstrip(".").lower())
    flagged = bool(listed or lookalikes or ips or link_codes or qr)
    short = (
        "Known bad link" if listed else "Lookalike link" if lookalikes else "Raw IP link" if ips else "Link in SMS" if "sms_link" in context
        else "Unknown site" if link_codes else f"{len(hosts)} link(s)"
    )
    plain = (
        "A link is on a public list of known scam websites." if listed
        else "A link leads to a fake copy of a real website." if lookalikes
        else "A link points to a bare internet address instead of a website name." if ips
        else "A text message with a link: banks and couriers rarely do this." if "sms_link" in context
        else "A link asks you to act on a website we don't know." if link_codes
        else "The links go to websites we know."
    )
    return _step("links", "Found " + "; ".join(parts) + ".", flagged, short, plain=plain,
                 severe=bool(listed or lookalikes or ips),
                 raw={"hosts": hosts, "ip_addresses": ips, "lookalikes": lookalikes, "feed_hits": listed,
                      "signals": link_codes})


def _attachments_agent(state: FraudShieldInvestigationState) -> dict:
    attachments = state.get("eml_attachment_data") or []
    if not attachments:
        return _step("attachments", "No attachments.", False, "No attachments", plain="There are no attachments.")
    risky = sender_signals.attachment_signals(attachments, sender_trusted=False)
    files = [{"filename": item.get("filename", ""), "type": item.get("mime_type", ""),
              "sha256": item.get("sha256", "")} for item in attachments]
    inside = [finding for item in attachments for finding in (item.get("findings") or [])]
    if inside:
        worst = max(inside, key=lambda finding: finding.get("points", 0))
        severe = worst.get("points", 0) >= 40 or any(i["code"] == "dangerous_attachment" for i, _ in risky)
        details = " ".join(finding["detail"] for finding in inside[:3])
        return _step("attachments", f"{details} Checked without opening.", True, worst["title"],
                     plain=worst["detail"] + " Don't open it.", severe=severe,
                     raw={"files": files, "signals": [i["code"] for i, _ in risky] + [f["code"] for f in inside]})
    if risky:
        details = " ".join(indicator["detail"] for indicator, _ in risky)
        dangerous = any(i["code"] == "dangerous_attachment" for i, _ in risky)
        short = "Dangerous file" if dangerous else "Packed file"
        plain = ("An attachment could install harmful software. Don't open it." if dangerous
                 else "An attachment is a packed (zip) file from a stranger, which can hide harmful files.")
        return _step("attachments", f"{details} Not opened.", True, short, plain=plain, severe=dangerous,
                     raw={"files": files, "signals": [i["code"] for i, _ in risky]})
    return _step("attachments", f"{len(attachments)} attachment(s) hashed. None opened.", False,
                 f"{len(attachments)} hashed", plain="The attachments look like ordinary files.", raw={"files": files})


def _language_agent(state: FraudShieldInvestigationState) -> dict:
    text = f"{state.get('subject') or ''} {state.get('body') or ''}".casefold()
    found = [name for name, phrases in LANGUAGE_SIGNALS.items() if any(p in text for p in phrases)]
    if found:
        return _step("language", "Pressure tactics: " + ", ".join(found) + ".", True, " + ".join(found[:2]).capitalize(),
                     plain="The wording tries to rush or pressure you (" + ", ".join(found) + ").",
                     raw={"signals": found})
    return _step("language", "No pressure or request language found.", False, "Calm",
                 plain="The wording is calm and normal.")


def _scam_type_agent(state: FraudShieldInvestigationState) -> dict:
    threat = classify_threat(
        state.get("subject") or "", state.get("body") or "", state.get("sender") or "", set(_context(state)))
    if threat["key"] == "unclassified":
        return _step("scam_type", "Doesn't match a known scam pattern.", False, "No known pattern",
                     plain="It doesn't look like any scam we know.")
    clues = ", ".join(f'"{clue}"' for clue in threat["clues"][:3]) or "what it asks for"
    return _step(
        "scam_type",
        f"Looks like {threat['label'].lower()} ({threat['confidence']} confidence; clues: {clues}).",
        True,
        threat["label"],
        plain=f"It looks like a known scam: {threat['label'].lower()}.",
        raw={"type": threat["key"], "confidence": threat["confidence"], "clues": threat["clues"]},
    )


def _verdict_agent(state: FraudShieldInvestigationState) -> dict:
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
    from app.services.plain_answer import shown_verdict
    from app.services.second_opinion import ai_safety_check

    record = ai_safety_check(record, state.get("reporter_name", ""))
    verdict = {
        "report_id": record.id,
        "score": record.score,
        "risk_level": record.risk_level,
        "verdict": record.verdict,
        "threat_category": record.threat_category,
    }
    summary = f"{shown_verdict(record.verdict)}: risk {record.score}/100 with {len(record.indicators or [])} warning sign(s)."
    top = max(record.indicators or [], key=lambda item: item.get("points", 0), default=None)
    verdict["why_agent"] = agent_for_indicator(top, record.sender) if top else ""
    verdict["why"] = top["title"] if top else ""
    plain = {
        "Malicious": "Overall: this is a scam. Don't click anything.",
        "Suspicious": "Overall: be careful, this looks like a scam.",
        "Needs review": "Overall: something is unusual. A security analyst will take a look.",
    }.get(record.verdict, "Overall: we found no warning signs, but we can't be sure it's safe.")
    return {
        **_step("verdict", summary, record.risk_level != "low", f"{shown_verdict(record.verdict)} · {record.score}",
                plain=plain, severe=record.risk_level == "high",
                raw={"score": record.score, "risk_level": record.risk_level,
                     "signs": [{"code": item["code"], "points": item.get("points", 0)}
                               for item in record.indicators or []]}),
        "verdict": verdict,
        "report_id": record.id,
        "campaign_id": record.campaign_id,
    }


def _campaign_agent(state: FraudShieldInvestigationState) -> dict:
    """Memory: has this sender been reported before, and is this part of a campaign?

    The analyser already linked the report to a campaign; correlating again
    would double-count it.
    """
    sender_domain = extract_domain(extract_sender_address(state.get("sender") or ""))
    earlier = 0
    if sender_domain:
        with fraudshield.SessionLocal() as session:
            earlier = sum(
                1
                for report in session.scalars(select(fraudshield.SecurityReportRecord))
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
        with fraudshield.SessionLocal() as session:
            campaign = session.get(fraudshield.SecurityCampaignRecord, campaign_id)
    if campaign is None or campaign.report_count < 2:
        return _step("campaign", f"{memory} Not part of a campaign yet.", bool(earlier), "Seen before" if earlier else "New sender",
                     plain="This sender has been reported before." if earlier else "Nobody else has reported this yet.",
                     raw={"earlier_reports": earlier, "campaign_id": campaign_id})
    return _step(
        "campaign",
        f"{memory} Matches campaign \"{campaign.title}\": {campaign.report_count} similar reports "
        f"across {campaign.department_count} department(s).",
        True,
        f"Campaign · {campaign.report_count} reports",
        plain=f"{campaign.report_count - 1} colleague(s) got the same message. The security team can warn everyone.",
        severe=True,
        raw={"earlier_reports": earlier, "campaign_id": campaign.id, "reports": campaign.report_count,
             "departments": campaign.department_count},
    )


SPECIALISTS = {
    "sender": _sender_agent,
    "links": _links_agent,
    "attachments": _attachments_agent,
    "language": _language_agent,
    "scam_type": _scam_type_agent,
}


# Which step found each warning sign, so "Why?" can point at it.
AGENT_OF = {
    "spf_failed": "sender", "dkim_failed": "sender", "dmarc_failed": "sender",
    "reply_to_mismatch": "sender", "brand_impersonation": "sender",
    "internal_role_spoof": "sender", "freemail_executive": "sender",
    "known_malicious_url": "links", "public_feed_url": "links", "link_action": "links", "risky_link_host": "links", "sms_link": "links", "qr_request": "links",
    "dangerous_attachment": "attachments", "archive_attachment": "attachments",
    "attachment_macros": "attachments", "attachment_remote_template": "attachments",
    "attachment_encrypted_archive": "attachments", "attachment_archive_program": "attachments",
    "attachment_pdf_script": "attachments", "attachment_pdf_launch": "attachments",
    "attachment_pdf_embedded": "attachments", "attachment_pdf_autorun": "attachments",
    "attachment_html_login": "attachments", "attachment_html_redirect": "attachments",
    "attachment_disguised_program": "attachments", "attachment_broken": "attachments",
    "attachment_known_malware": "attachments", "attachment_flagged_by_some": "attachments",
    "urgency": "language", "mailbox_warning": "language", "hidden_characters": "language", "credential_request": "language", "payment_request": "language",
    "threat": "language", "remote_access_request": "language",
    "scam_pattern": "scam_type", "lookalike_with_request": "verdict",
    "name_domain_mismatch": "sender", "document_lure": "links", "email_in_link": "links",
    "payroll_change": "scam_type", "bank_change_request": "scam_type", "relative_new_number": "scam_type",
    "callback_scam": "scam_type", "easy_money_job": "scam_type", "ai_concern": "verdict",
}


def agent_for_indicator(indicator: dict, sender: str = "") -> str:
    if indicator["code"] == "lookalike_domain":
        sender_domain = extract_domain(extract_sender_address(sender or ""))
        return "sender" if sender_domain and defang_url(sender_domain) in indicator.get("detail", "") else "links"
    return AGENT_OF.get(indicator["code"], "verdict")


def _tracked(agent: str, node):
    """Announce the step, time it, and turn a crash into a visible 'problem' step instead of a failed investigation."""
    import time

    from langgraph.config import get_stream_writer

    def run(state: FraudShieldInvestigationState) -> dict:
        try:
            write = get_stream_writer()
        except RuntimeError:  # not streaming (e.g. graph.invoke)
            write = lambda _event: None  # noqa: E731
        write({"type": "start", "agent": agent, "label": STEP_LABELS[agent], "plain": WORKING_TEXT[agent]})
        started = time.perf_counter()
        try:
            output = node(state)
        except Exception as error:  # noqa: BLE001 - one broken check must not stop the others
            if agent == "verdict":
                raise
            output = _step(agent, f"This check could not run ({error.__class__.__name__}).", False, "Check failed",
                           plain="This check couldn't run. The other checks still count.", status="problem",
                           raw={"error": error.__class__.__name__})
        for step in output.get("steps", []):
            step["ms"] = round((time.perf_counter() - started) * 1000, 1)
        return output

    return run


def build_investigation_graph():
    from langgraph.graph import END, START, StateGraph

    builder = StateGraph(FraudShieldInvestigationState)
    for name, node in SPECIALISTS.items():
        builder.add_node(name, _tracked(name, node))
        builder.add_edge(START, name)
    builder.add_node("verdict", _tracked("verdict", _verdict_agent))
    builder.add_node("campaign", _tracked("campaign", _campaign_agent))
    builder.add_edge(list(SPECIALISTS), "verdict")
    builder.add_edge("verdict", "campaign")
    builder.add_edge("campaign", END)
    return builder.compile()


def stream_investigation(state: dict) -> Iterator[dict]:
    """Yield events as the graph runs: "start" when a step begins, "step" with its finding, then "done".

    Every event carries "position" and "total", so a UI can say "Step 3 of 7".
    """
    final: dict = {"steps": []}
    total = len(STEP_ORDER)
    for mode, chunk in build_investigation_graph().stream(state, stream_mode=["custom", "updates"]):
        if mode == "custom":
            yield {**chunk, "position": len(final["steps"]), "total": total}
            continue
        for node_output in chunk.values():
            for step in node_output.get("steps", []):
                final["steps"].append(step)
                yield {"type": "step", **step, "position": len(final["steps"]), "total": total}
            for key in ("verdict", "report_id", "campaign_id"):
                if key in node_output:
                    final[key] = node_output[key]
    yield {"type": "done", **final, "position": total, "total": total}


def run_supervisor_investigation(state: dict) -> dict:
    result: dict = {}
    for event in stream_investigation(state):
        if event["type"] == "done":
            result = event
    return result
