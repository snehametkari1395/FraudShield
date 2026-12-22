"""Threat Log: every checked message in one filterable table, with CSV export."""

import csv
import io
import re
from datetime import date, datetime, timezone

from app.services.fraudshield import extract_domain, extract_sender_address, list_security_campaigns, list_security_reports
from app.services.sender_signals import link_hosts
from app.services.threat_classifier import label_for

IBAN_LIKE = re.compile(r"^[A-Z]{2}\d{2}[A-Z0-9]{4,30}$")
COLUMNS = ["ID", "Date", "Verdict", "Score", "Type", "Department", "Channel", "Sender", "Domains",
           "Subject", "Campaign", "Status"]


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _compact(text: str) -> str:
    return re.sub(r"\s+", "", text or "").upper()


def threat_log_rows() -> list[dict]:
    campaigns = {c.id: c for c in list_security_campaigns()}
    rows = []
    for report in list_security_reports():
        sender_domain = extract_domain(extract_sender_address(report.sender or ""))
        domains = list(dict.fromkeys([d for d in [sender_domain, *link_hosts(report.raw_content or "")] if d]))
        campaign = campaigns.get(report.campaign_id) if report.campaign_id else None
        rows.append({
            "ID": report.id,
            "Date": _aware(report.created_at),
            "Verdict": report.verdict,
            "Score": report.score,
            "Type": label_for(report.threat_category or "unclassified"),
            "Department": report.department,
            "Channel": report.report_type,
            "Sender": report.sender,
            "Domains": ", ".join(domains),
            "Subject": report.subject,
            "Campaign": campaign.title if campaign and campaign.report_count >= 2 else "",
            "Status": report.status,
            "_text": report.raw_content or "",
        })
    return rows


def filter_threat_log(
    rows: list[dict],
    verdicts: list[str] | None = None,
    types: list[str] | None = None,
    departments: list[str] | None = None,
    campaigns: list[str] | None = None,
    start: date | None = None,
    end: date | None = None,
    keyword: str = "",
) -> list[dict]:
    """Empty filters mean 'all'. The keyword matches sender, domains, subject and the message
    text; an IBAN matches with or without spaces."""
    needle = keyword.strip().casefold()
    iban = _compact(keyword) if IBAN_LIKE.match(_compact(keyword)) else ""
    result = []
    for row in rows:
        if verdicts and row["Verdict"] not in verdicts:
            continue
        if types and row["Type"] not in types:
            continue
        if departments and row["Department"] not in departments:
            continue
        if campaigns and (row["Campaign"] or "No campaign") not in campaigns:
            continue
        if start and row["Date"].date() < start:
            continue
        if end and row["Date"].date() > end:
            continue
        if iban:
            if iban not in _compact(row["_text"]):
                continue
        elif needle and needle not in " ".join(
            [row["Sender"], row["Domains"], row["Subject"], row["_text"][:5000]]
        ).casefold():
            continue
        result.append(row)
    return result


def safe_cell(value) -> str:
    """Stop spreadsheet formula injection: attacker-written text must not start with = + - @."""
    text = "" if value is None else str(value)
    return "'" + text if text[:1] in {"=", "+", "-", "@", "\t", "\r"} else text


def to_csv(rows: list[dict], columns: list[str]) -> str:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=columns, extrasaction="ignore")
    writer.writeheader()
    for row in rows:
        writer.writerow({
            key: value.isoformat() if isinstance(value, datetime) else safe_cell(value)
            for key, value in row.items() if key in columns
        })
    return buffer.getvalue()


def threat_log_csv(rows: list[dict]) -> str:
    return to_csv(rows, COLUMNS)
