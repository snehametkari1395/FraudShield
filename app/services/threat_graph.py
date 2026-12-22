"""Link scams by what they share: sender domains, link domains, bank accounts, campaigns.

Only flagged reports (score 30+) and risky payment checks are included, and
domains we trust (well-known brands, suppliers, our own) are left out, so the
graph shows attacker infrastructure, not everyday mail.
"""

import re
from collections import defaultdict
from datetime import datetime, timezone

from app.services import sender_signals
from app.services.documents import _normalize_iban, is_valid_iban
from app.services.exposure_monitor import monitored_domains
from app.services.fraudshield import (
    extract_domain,
    extract_sender_address,
    list_security_campaigns,
    list_security_reports,
    list_suppliers,
)
from app.services.fraudshield_workflows import list_payment_checks, mask_iban
from app.services.threat_classifier import WELL_KNOWN_DOMAINS, label_for

IBAN_IN_TEXT = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b")
KIND_LABEL = {"campaign": "Campaign", "domain": "Domain", "iban": "Bank account", "sender": "Sender", "report": "Report", "payment": "Invoice check"}


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def build_threat_graph(min_score: int = 30) -> dict:
    trusted = {sender_signals.base_domain(d) for d in WELL_KNOWN_DOMAINS + monitored_domains()}
    trusted |= {sender_signals.base_domain(d) for s in list_suppliers() for d in (s.known_domains or [])}
    nodes: dict[str, dict] = {}
    links: set[tuple[str, str]] = set()
    appearances: dict[str, list[dict]] = defaultdict(list)

    def entity(key: str, kind: str, name: str) -> str:
        nodes.setdefault(key, {"id": key, "kind": kind, "name": name})
        return key

    def connect(item_key: str, entity_key: str, item: dict) -> None:
        links.add((item_key, entity_key))
        if item not in appearances[entity_key]:
            appearances[entity_key].append(item)

    campaigns = {campaign.id: campaign for campaign in list_security_campaigns()}
    for report in list_security_reports():
        if report.score < min_score or report.verdict == "Phishing test":
            continue
        key = entity(f"report:{report.id}", "report", f"#{report.id} {report.subject or report.report_type}"[:40])
        item = {
            "type": "Report", "id": report.id, "title": report.subject or report.report_type,
            "verdict": report.verdict, "scam": label_for(report.threat_category or "unclassified"),
            "when": _utc(report.created_at), "department": report.department,
        }
        nodes[key]["item"] = item
        address = extract_sender_address(report.sender or "")
        domain = extract_domain(address)
        if domain and sender_signals.base_domain(domain) not in trusted:
            if domain in sender_signals.FREEMAIL_DOMAINS:
                connect(key, entity(f"sender:{address}", "sender", address), item)
            else:
                connect(key, entity(f"domain:{sender_signals.base_domain(domain)}", "domain", sender_signals.base_domain(domain)), item)
        for host in sender_signals.link_hosts(report.raw_content or ""):
            base = sender_signals.base_domain(host)
            if base not in trusted:
                connect(key, entity(f"domain:{base}", "domain", base), item)
        for raw_iban in IBAN_IN_TEXT.findall(report.raw_content or ""):
            iban = _normalize_iban(raw_iban)
            if is_valid_iban(iban):
                connect(key, entity(f"iban:{iban}", "iban", mask_iban(iban)), item)
        campaign = campaigns.get(report.campaign_id) if report.campaign_id else None
        if campaign and campaign.report_count >= 2:
            connect(key, entity(f"campaign:{campaign.id}", "campaign", campaign.title[:40]), item)

    for check in list_payment_checks():
        if check.verdict == "verified" and check.decision != "Fraud confirmed":
            continue
        key = entity(f"payment:{check.id}", "payment", f"Invoice {check.invoice_ref or check.id}")
        item = {
            "type": "Invoice check", "id": check.id, "title": f"{check.supplier_name} {check.invoice_ref}".strip(),
            "verdict": check.decision if check.decision != "Pending" else check.verdict.replace("_", " "),
            "scam": "Invoice or bank-detail fraud", "when": _utc(check.created_at), "department": "Finance",
        }
        nodes[key]["item"] = item
        iban = _normalize_iban(check.iban or "")
        if iban:
            connect(key, entity(f"iban:{iban}", "iban", mask_iban(iban)), item)
        domain = extract_domain(extract_sender_address(check.sender or ""))
        if domain and sender_signals.base_domain(domain) not in trusted:
            connect(key, entity(f"domain:{sender_signals.base_domain(domain)}", "domain", sender_signals.base_domain(domain)), item)

    # Keep reports and checks only if they connect to something.
    linked = {a for a, _ in links} | {b for _, b in links}
    kept = [node for node in nodes.values() if node["id"] in linked]
    degree: dict[str, int] = defaultdict(int)
    for a, b in links:
        degree[a] += 1
        degree[b] += 1
    for node in kept:
        node["degree"] = degree[node["id"]]
    return {
        "nodes": kept,
        "links": sorted(links),
        "appearances": {key: sorted(items, key=lambda i: i["when"], reverse=True) for key, items in appearances.items()},
    }


def campaign_timeline(days: int = 30, now: datetime | None = None) -> list[dict]:
    """Each flagged report with the campaign it belongs to, for the timeline."""
    now = now or datetime.now(timezone.utc)
    campaigns = {c.id: c for c in list_security_campaigns() if c.report_count >= 2}
    rows = []
    for report in list_security_reports():
        when = _utc(report.created_at)
        if report.score < 30 or (now - when).days > days or report.verdict == "Phishing test":
            continue
        campaign = campaigns.get(report.campaign_id)
        rows.append({
            "when": when,
            "campaign": campaign.title[:45] if campaign else "Not in a campaign",
            "score": report.score,
            "report": report.id,
            "subject": report.subject or report.report_type,
        })
    return sorted(rows, key=lambda row: row["when"])
