"""Threat Log: every checked message in one filterable table, with CSV export."""

import csv
import io
import re
import shlex
from fnmatch import fnmatchcase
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
            "Sender domain": sender_domain or (domains[0] if domains else ""),
            "Clicked": "Reporter says they" in (report.reporter_feedback or ""),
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


# ---- Search syntax: free words plus field:value tokens -----------------------
# domain:*berlin* verdict:malicious type:"invoice fraud" dept:finance
# campaign:any|none clicked:yes status:closed iban:LT12... sender:ceo@
QUERY_FIELDS = {
    "domain": "Domains", "verdict": "Verdict", "type": "Type", "dept": "Department",
    "department": "Department", "campaign": "Campaign", "status": "Status", "sender": "Sender",
    "subject": "Subject", "channel": "Channel", "clicked": "Clicked", "iban": "_text",
}


def parse_query(text: str) -> tuple[dict[str, list[str]], str]:
    """Split a search box into field filters and the remaining free text."""
    try:
        tokens = shlex.split(text or "")
    except ValueError:  # an unclosed quote: treat everything as plain words
        tokens = (text or "").split()
    fields: dict[str, list[str]] = {}
    words = []
    for token in tokens:
        name, sep, value = token.partition(":")
        if sep and value and name.casefold() in QUERY_FIELDS:
            fields.setdefault(QUERY_FIELDS[name.casefold()], []).append(value)
        else:
            words.append(token)
    return fields, " ".join(words)


def _field_matches(row: dict, column: str, pattern: str) -> bool:
    needle = pattern.casefold()
    if column == "Clicked":
        return row["Clicked"] == (needle in {"yes", "true", "1", "y"})
    if column == "Campaign" and needle in {"any", "none"}:
        return bool(row["Campaign"]) == (needle == "any")
    if column == "_text":
        return _compact(pattern) in _compact(row["_text"])
    values = [part.strip() for part in str(row[column] or "").split(",")] if column == "Domains" else [str(row[column] or "")]
    for value in values:
        value = value.casefold()
        if any(char in needle for char in "*?["):
            if fnmatchcase(value, needle):
                return True
        elif needle in value:
            return True
    return False


def search_threat_log(rows: list[dict], query: str) -> list[dict]:
    """Rows matching every field:value token (several values for one field mean OR)
    and the free text, which works like the keyword filter."""
    fields, words = parse_query(query)
    rows = filter_threat_log(rows, keyword=words) if words else rows
    return [
        row for row in rows
        if all(any(_field_matches(row, column, value) for value in values) for column, values in fields.items())
    ]


def defang(domain: str) -> str:
    """hospital-berlin.de -> hospital-berlin[.]de, so a copied domain is never a live link."""
    return (domain or "").replace(".", "[.]")


def shown_status(row: dict) -> str:
    """Status in plain words; an open report where someone clicked says so."""
    if row["Clicked"] and row["Status"] not in {"Closed", "Resolved"}:
        return "User clicked"
    return {"Closed": "Resolved"}.get(row["Status"], row["Status"])


def when_label(moment: datetime, now: datetime | None = None) -> str:
    now = now or datetime.now(timezone.utc)
    local, today = moment.astimezone(), now.astimezone().date()
    if local.date() == today:
        return f"Today {local:%H:%M}"
    if (today - local.date()).days == 1:
        return "Yesterday"
    return f"{local.day} {local:%b}" + ("" if local.year == today.year else f" {local.year}")


# ---- Saved searches, per person ---------------------------------------------
def saved_searches(username: str) -> list[dict]:
    from app.services.app_settings import get_setting

    return list((get_setting("saved_searches") or {}).get(username, []))


def save_search(username: str, name: str, filters: dict) -> None:
    from app.services.app_settings import get_setting, save_settings

    name = name.strip()
    if not name:
        raise ValueError("Give the search a name.")
    everything = dict(get_setting("saved_searches") or {})
    mine = [item for item in everything.get(username, []) if item["name"].casefold() != name.casefold()]
    mine.append({"name": name[:80], "filters": filters, "saved": datetime.now(timezone.utc).isoformat()})
    everything[username] = mine[-12:]
    save_settings({"saved_searches": everything}, username)


def delete_saved_search(username: str, name: str) -> None:
    from app.services.app_settings import get_setting, save_settings

    everything = dict(get_setting("saved_searches") or {})
    everything[username] = [item for item in everything.get(username, []) if item["name"] != name]
    save_settings({"saved_searches": everything}, username)
