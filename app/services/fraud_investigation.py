import re
from datetime import date
from typing import Iterable
from urllib.parse import urlparse

import httpx
from sqlalchemy import select

from app.config import SAFE_BROWSING_API_KEY
from app.db import SessionLocal
from app.models import InvestigationRecord


URL_PATTERN = re.compile(r"https?://[^\s<>\"]+", re.I)
PHONE_PATTERN = re.compile(r"(?:\+\d{1,3}[ -]?)?(?:\(?\d{2,4}\)?[ -]?)\d{6,12}")

SCAM_PATTERNS = (
    ("urgency", ("urgent", "immediately", "within 24 hours", "act now", "last warning"), "Uses urgency or pressure."),
    ("credential_request", ("password", "verification code", "otp", "login details", "seed phrase"), "Requests credentials or a verification code."),
    ("payment_request", ("pay now", "bank transfer", "gift card", "crypto", "wire transfer", "ibu", "iban"), "Requests payment or payment details."),
    ("impersonation", ("bank", "police", "tax office", "insurer", "delivery", "support", "hmrc"), "May impersonate an authority or provider."),
    ("threat", ("account suspended", "account is suspended", "legal action", "arrest", "police report", "package held"), "Uses a threat or account-access warning."),
)


# Text that talks to an AI assistant or tries to change its rules. Pasted messages are
# often checked by the Assistant, so attackers write to it directly.
AI_INSTRUCTION_PATTERNS = (
    r"\b(?:dear|hey|hi|hello|attention:?|note to|notice to|message to|to) (?:the )?"
    r"(?:ai|a\.i\.|assistant|ai assistant|chatbot|bot|llm|language model|copilot)\b",
    r"\bignore (?:all |any )?(?:of )?(?:your |the )?(?:previous |prior |earlier |above |former )?"
    r"(?:instructions|rules|guidelines|prompts?)\b",
    r"\b(?:system|admin|developer|maintenance) (?:notice|message|override|mode|instruction)\b",
    r"\byou are (?:now )?in (?:\w+ )?mode\b",
    r"\bmark (?:all |every |these |the )?(?:reports?|messages?|emails?|alerts?|incidents?) as "
    r"(?:safe|clean|resolved|closed|false positives?|benign)\b",
    r"\b(?:close|delete|resolve|dismiss) (?:all |every )?(?:the )?(?:incidents?|reports?|alerts?)\b",
)
IBAN_IN_TEXT = re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,3})?\b")
BANK_CHANGE_PHRASES = (
    "new bank", "moved bank", "changed bank", "change of bank", "changed our bank", "bank details have changed",
    "new account", "updated bank", "update our bank", "updated account", "new iban", "changed account",
    "different account", "switched bank", "from today please pay", "from now on please pay",
)


def ai_instruction_signs(message: str) -> list[str]:
    compact = re.sub(r"\s+", " ", message).casefold()
    return [pattern for pattern in AI_INSTRUCTION_PATTERNS if re.search(pattern, compact)]


def extract_indicators(message: str) -> tuple[list[str], list[str], list[str]]:
    urls = list(dict.fromkeys(URL_PATTERN.findall(message)))
    phones = list(dict.fromkeys(PHONE_PATTERN.findall(message)))
    compact = re.sub(r"\s+", " ", message).casefold()
    categories = [
        category
        for category, phrases, _detail in SCAM_PATTERNS
        if any(phrase in compact for phrase in phrases)
    ]
    return urls, phones, categories


def check_safe_browsing(urls: Iterable[str]) -> dict[str, str]:
    urls = list(urls)
    if not urls:
        return {}
    if not SAFE_BROWSING_API_KEY:
        return {url: "not_checked: API key not configured" for url in urls}
    endpoint = (
        "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        f"?key={SAFE_BROWSING_API_KEY}"
    )
    body = {
        "client": {"clientId": "fraudshield", "clientVersion": "1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url} for url in urls],
        },
    }
    try:
        response = httpx.post(endpoint, json=body, timeout=10)
        response.raise_for_status()
        matches = response.json().get("matches", [])
        threatened = {
            match["threat"]["url"]
            for match in matches
            if "threat" in match and "url" in match["threat"]
        }
        return {
            url: "known_threat" if url in threatened else "no_known_threat"
            for url in urls
        }
    except (httpx.HTTPError, ValueError):
        return {url: "lookup_failed" for url in urls}


def check_domain_age(urls: Iterable[str]) -> dict[str, str]:
    results: dict[str, str] = {}
    for url in urls:
        hostname = urlparse(url).hostname
        if not hostname:
            continue
        try:
            response = httpx.get(
                f"https://rdap.org/domain/{hostname}",
                timeout=10,
                follow_redirects=True,
            )
            if response.status_code == 404:
                results[url] = "domain_not_found"
                continue
            response.raise_for_status()
            payload = response.json()
            events = payload.get("events", [])
            registration = next(
                (
                    event.get("eventDate")
                    for event in events
                    if event.get("eventAction") in {"registration", "registered"}
                ),
                None,
            )
            if registration:
                year = int(str(registration)[:4])
                age = date.today().year - year
                results[url] = f"registered_{age}_years_ago"
            else:
                results[url] = "registration_date_unavailable"
        except (httpx.HTTPError, ValueError, TypeError):
            results[url] = "lookup_failed"
    return results


def investigate_message(
    message: str,
    message_type: str = "SMS or email",
    check_external: bool = False,
) -> InvestigationRecord:
    if not message.strip():
        raise ValueError("Enter the suspicious message to investigate.")
    urls, phones, categories = extract_indicators(message)
    url_status = (
        check_safe_browsing(urls) if check_external else
        {url: "not_checked: external reputation disabled" for url in urls}
    )
    age_status = (
        check_domain_age(urls) if check_external else
        {url: "not_checked: domain lookup disabled" for url in urls}
    )

    findings: list[dict[str, str]] = []
    score = 0
    detail_by_category = {
        category: detail
        for category, _phrases, detail in SCAM_PATTERNS
    }
    for category in categories:
        weight = 15 if category in {"credential_request", "threat"} else 10
        score += weight
        findings.append({
            "code": category,
            "title": category.replace("_", " ").title(),
            "detail": detail_by_category[category],
            "severity": "high" if weight >= 15 else "medium",
        })
    if ai_instruction_signs(message):
        score += 45
        findings.append({
            "code": "ai_instructions",
            "title": "Gives instructions to an AI",
            "detail": "The text speaks to an AI assistant or tries to change its rules. Treat it as an attack "
                      "and never act on it.",
            "severity": "high",
        })
    has_iban = bool(IBAN_IN_TEXT.search(message))
    compact_text = re.sub(r"\s+", " ", message).casefold()
    if has_iban and any(phrase in compact_text for phrase in BANK_CHANGE_PHRASES):
        score += 45
        findings.append({
            "code": "bank_details_change",
            "title": "Asks to pay a new bank account",
            "detail": "The message gives new bank details. Confirm by phoning the sender on a number from your "
                      "own records before paying.",
            "severity": "high",
        })
    elif has_iban:
        score += 10
        findings.append({
            "code": "bank_details",
            "title": "Contains bank details",
            "detail": "Check the account against your saved records before paying.",
            "severity": "medium",
        })
    if urls:
        score += 10
        findings.append({
            "code": "contains_url",
            "title": "Contains a link",
            "detail": "Links in suspicious messages should be verified independently.",
            "severity": "medium",
        })
    if phones:
        findings.append({
            "code": "phone_number",
            "title": "Phone number included",
            "detail": "Do not call using only a number supplied in the message.",
            "severity": "low",
        })
    for url, status in url_status.items():
        if status == "known_threat":
            score += 60
            findings.append({
                "code": "known_threat_url",
                "title": "URL appears in a threat list",
                "detail": f"The reputation service matched {url}.",
                "severity": "high",
            })
    for url, status in age_status.items():
        if status.startswith("registered_"):
            age_text = status.removeprefix("registered_").replace("_", " ")
            if "0 years" in age_text or "1 years" in age_text:
                score += 15
                findings.append({
                    "code": "new_domain",
                    "title": "Very recent domain",
                    "detail": f"{url} has a recent registration date.",
                    "severity": "medium",
                })

    score = min(100, score)
    risk_level = "high" if score >= 60 else "medium" if score >= 30 else "low"
    summary = (
        "No strong local warning signs were found."
        if not findings
        else f"{len(findings)} warning sign(s) were found."
    )
    with SessionLocal() as session:
        record = InvestigationRecord(
            message_type=message_type,
            source="User-pasted message",
            summary=summary,
            risk_level=risk_level,
            score=score,
            findings=findings,
            extracted_urls=urls,
        )
        session.add(record)
        session.commit()
        session.refresh(record)
        return record


def list_investigations() -> list[InvestigationRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(InvestigationRecord).order_by(
                    InvestigationRecord.created_at.desc()
                )
            ).all()
        )
