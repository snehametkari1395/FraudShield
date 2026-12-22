"""Outgoing webhook: tell your own systems (SIEM, ticketing, chat) as things happen.

Events
- report.flagged: a checked message was judged Malicious or Suspicious.
- incident.created: an incident was opened.
- test: sent from the Integrations page.

Privacy: events carry the verdict, score, scam type, department, sender domain
and a shortened subject, never the email text or links. Personal-mode checks
are never sent.

Each request is signed: X-FraudShield-Signature = "sha256=" + HMAC-SHA256 of
"<timestamp>.<body>" with FRAUDSHIELD_WEBHOOK_SECRET, and the timestamp is in
X-FraudShield-Timestamp, so the receiver can reject forged or replayed calls.
"""

import hashlib
import hmac
import json
import threading
import time
import uuid
from collections import deque
from datetime import datetime, timezone

import httpx

from app.config import _env

FLAGGED = {"Malicious", "Suspicious"}
PRIVATE_DEPARTMENTS = {"Personal"}
RECENT: deque = deque(maxlen=20)  # last deliveries, shown on the Integrations page
RETRIES = 2


def webhook_url() -> str:
    # SIEM_WEBHOOK_URL was the older name for the same thing.
    return (_env("FRAUDSHIELD_WEBHOOK_URL") or _env("SIEM_WEBHOOK_URL")).strip()


def is_configured() -> bool:
    return webhook_url().startswith(("https://", "http://"))


def sign(secret: str, timestamp: str, body: bytes) -> str:
    digest = hmac.new(secret.encode("utf-8"), timestamp.encode("ascii") + b"." + body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def _post(event: dict) -> dict:
    body = json.dumps(event, separators=(",", ":"), default=str).encode("utf-8")
    timestamp = str(int(time.time()))
    headers = {"Content-Type": "application/json", "User-Agent": "FraudShield-webhook",
               "X-FraudShield-Event": event["type"], "X-FraudShield-Timestamp": timestamp}
    secret = _env("FRAUDSHIELD_WEBHOOK_SECRET")
    if secret:
        headers["X-FraudShield-Signature"] = sign(secret, timestamp, body)
    result = {"id": event["id"], "type": event["type"], "time": datetime.now(timezone.utc), "ok": False, "detail": ""}
    for attempt in range(RETRIES + 1):
        try:
            response = httpx.post(webhook_url(), content=body, headers=headers, timeout=5)
            result.update(ok=response.is_success, detail=f"HTTP {response.status_code}")
            if response.is_success or response.status_code < 500:
                break
        except httpx.HTTPError as error:
            result["detail"] = error.__class__.__name__
        if attempt < RETRIES:
            time.sleep(0.5 * (attempt + 1))
    RECENT.appendleft(result)
    return result


def send(event_type: str, data: dict, wait: bool = False) -> dict | None:
    """Send one event. In the background by default, so checks never wait for the receiver."""
    if not is_configured():
        return None
    event = {"id": str(uuid.uuid4()), "type": event_type, "created_at": datetime.now(timezone.utc).isoformat(),
             "data": data}
    if wait:
        return _post(event)
    threading.Thread(target=_post, args=(event,), daemon=True).start()
    return {"id": event["id"], "type": event_type, "queued": True}


def report_event(report) -> dict:
    from app.services.fraudshield import extract_domain, extract_sender_address
    from app.services.threat_classifier import THREAT_TYPES

    return {
        "report_id": report.id,
        "verdict": report.verdict,
        "score": report.score,
        "scam_type": THREAT_TYPES.get(report.threat_category or "", {}).get("label", ""),
        "department": report.department,
        "channel": report.report_type,
        "sender_domain": extract_domain(extract_sender_address(report.sender or "")),
        "subject": (report.subject or "")[:120],
        "campaign_id": report.campaign_id,
    }


def notify_report(report) -> None:
    if report.verdict in FLAGGED and report.department not in PRIVATE_DEPARTMENTS:
        send("report.flagged", report_event(report))


def notify_incident(incident) -> None:
    send("incident.created", {
        "incident_id": incident.id, "title": incident.title[:200], "severity": incident.severity,
        "report_ids": list(incident.report_ids or []), "due_at": incident.due_at,
    })
