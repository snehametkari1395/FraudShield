import hashlib
import math
import re
from difflib import SequenceMatcher
from email import policy
from email.parser import BytesParser
from html.parser import HTMLParser
from datetime import date, datetime, timedelta, timezone
from typing import Iterable
from urllib.parse import urlparse

from sqlalchemy import select

from app.db import SessionLocal
from app.models import (
    AuditEntryRecord,
    SecurityCampaignRecord,
    SecurityReportRecord,
    SupplierRecord,
    ThreatIndicatorRecord,
    IncidentRecord,
    SecurityPlaybookRecord,
    AnalystFeedbackRecord,
    SecurityEmailEventRecord,
)
from app.services.documents import add_audit_entry
from app.services.threat_classifier import UNCHANGED_BANK, WELL_KNOWN_DOMAINS, classify_threat


URL_PATTERN = re.compile(r"https?://[^\s<>\"]+", re.I)
IP_PATTERN = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")


def _text_from_message(raw: bytes) -> tuple[str, str, str]:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    subject = str(message.get("subject", "") or "")
    sender = str(message.get("from", "") or "")
    reply_to = str(message.get("reply-to", "") or "")
    body = ""
    if message.is_multipart():
        for part in message.walk():
            if part.get_content_type() == "text/plain":
                try:
                    body += part.get_content() + "\n"
                except Exception:
                    continue
    else:
        try:
            body = message.get_content()
        except Exception:
            body = ""
    return subject, sender, reply_to


class _HtmlText(HTMLParser):
    """Visible text and link targets of an HTML email (scripts and styles skipped)."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.links: list[str] = []
        self._skip = 0

    def handle_starttag(self, tag, attrs):
        if tag in {"script", "style", "head", "title"}:
            self._skip += 1
        elif tag in {"br", "p", "div", "tr", "li", "h1", "h2", "h3", "table"}:
            self.parts.append("\n")
        if tag == "a":
            href = dict(attrs).get("href") or ""
            if href.casefold().startswith(("http://", "https://")):
                self.links.append(href.strip())

    def handle_endtag(self, tag):
        if tag in {"script", "style", "head", "title"} and self._skip:
            self._skip -= 1

    def handle_data(self, data):
        if not self._skip:
            self.parts.append(data)


def html_to_text(html: str) -> tuple[str, list[str]]:
    reader = _HtmlText()
    try:
        reader.feed(html[:2_000_000])
        reader.close()
    except Exception:  # noqa: BLE001 - broken HTML still gives whatever was read
        pass
    text = re.sub(r"[ \t\r\f\v]+", " ", "".join(reader.parts))
    text = re.sub(r"\n\s*\n+", "\n", text).strip()
    return text, list(dict.fromkeys(reader.links))


def _decode(part, payload: bytes) -> str:
    try:
        return payload.decode(part.get_content_charset() or "utf-8", "replace")
    except (LookupError, UnicodeDecodeError):
        return payload.decode("utf-8", "replace")


def parse_eml(raw: bytes) -> dict:
    message = BytesParser(policy=policy.default).parsebytes(raw)
    subject = str(message.get("subject", "") or "")
    sender = str(message.get("from", "") or "")
    reply_to = str(message.get("reply-to", "") or "")
    return_path = str(message.get("return-path", "") or "")
    auth_results = str(message.get("authentication-results", "") or "")

    body = ""
    html_text, html_links = "", []
    attachments: list[dict[str, str]] = []
    for part in message.walk():
        content_type = part.get_content_type()
        filename = part.get_filename()
        payload = part.get_payload(decode=True)
        if filename and payload:
            from app.services.attachment_inspect import inspect_attachment

            attachments.append(
                {
                    "filename": filename,
                    "mime_type": content_type,
                    "sha256": hashlib.sha256(payload).hexdigest(),
                    "size": str(len(payload)),
                    # What's inside, read without opening or running it.
                    "findings": inspect_attachment(filename, payload),
                }
            )
        elif content_type == "text/plain" and payload:
            body += _decode(part, payload) + "\n"
        elif content_type == "text/html" and payload:
            text, links = html_to_text(_decode(part, payload))
            html_text += text + "\n"
            html_links += links
    # Many emails (most phishing) have only an HTML version: read its text then.
    if not body.strip():
        body = html_text
    # The real link targets behind clickable text, so the link checks see where links really go.
    hidden = [link for link in dict.fromkeys(html_links) if link not in body][:20]
    if hidden:
        body = body.rstrip() + "\nLinks: " + " ".join(hidden) + "\n"
    list_lines = [f"{name}: {message.get(name)}" for name in ("List-Id", "List-Post", "List-Unsubscribe")
                  if message.get(name)]
    return {
        "subject": subject,
        "sender": sender,
        "reply_to": reply_to,
        "return_path": return_path,
        "authentication_results": auth_results,
        "headers": str(message.items()),
        # Mailing-list headers, passed on so list mail isn't mistaken for a reply-to trick.
        "list_headers": "\n".join(list_lines),
        "body": body,
        "attachments": attachments,
    }


# Characters you can't see, used to split words so filters miss them ("Acc\u00adount").
INVISIBLE_CHARS = re.compile("[\u00ad\u034f\u200b-\u200f\u2060-\u2064\ufeff]")


def eml_headers(parsed: dict) -> str:
    """The header lines the checks use, from a parse_eml result."""
    return "\n".join(filter(None, [
        parsed.get("authentication_results") and f"Authentication-Results: {parsed['authentication_results']}",
        parsed.get("return_path") and f"Return-Path: {parsed['return_path']}",
        parsed.get("list_headers") or "",
    ]))


def defang_url(url: str) -> str:
    return (
        url.replace("http", "hxxp", 1)
        .replace(".", "[.]")
    )


def extract_sender_address(sender: str) -> str:
    match = re.search(r"<([^<>]+)>", sender)
    return (match.group(1) if match else sender).strip().casefold()


def extract_domain(address: str) -> str:
    return address.rsplit("@", 1)[-1].strip(".").casefold() if "@" in address else ""


HOMOGLYPHS = (("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"), ("@", "a"))


def _normalise_glyphs(value: str) -> str:
    for fake, real in HOMOGLYPHS:
        value = value.replace(fake, real)
    return value


def lookalike_domain_score(value: str, known: Iterable[str]) -> dict[str, str | int]:
    """Similarity (0-100) to the closest known domain; 100 means identical."""
    value = value.casefold().strip(".")
    best_name = ""
    best_score = 0
    for expected in known:
        expected = expected.casefold().strip(".")
        if not expected:
            continue
        if value == expected:
            return {"domain": value, "match": expected, "score": 100}
        if _normalise_glyphs(value) == _normalise_glyphs(expected):
            score = 95  # Only differs by look-alike characters, e.g. micros0ft.
        else:
            score = int(SequenceMatcher(None, value, expected).ratio() * 100)
        if score > best_score:
            best_score = score
            best_name = expected
    return {"domain": value, "match": best_name, "score": best_score}


EMBEDDED_BRANDS = (
    "microsoft", "office365", "outlook", "paypal", "docusign", "dropbox",
    "linkedin", "netflix", "icloud", "sparkasse", "commerzbank", "revolut",
)


def _base_domain(hostname: str) -> str:
    parts = hostname.casefold().strip(".").split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else hostname.casefold()


def _edit_distance(left: str, right: str) -> int:
    previous = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        current = [i]
        for j, b in enumerate(right, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (a != b)))
        previous = current
    return previous[-1]


def find_lookalike_domains(hostnames: Iterable[str], known: Iterable[str]) -> list[dict]:
    """Domains that closely resemble, but are not, a trusted domain.

    Compares the name part (``micros0ft`` in ``micros0ft.com``): look-alike
    characters, or a 1-2 letter difference on longer names. The same name on
    another country ending (google.de vs google.com) is not flagged.
    """
    known_bases = {_base_domain(domain) for domain in known if domain}
    known_labels = {base.split(".")[0]: base for base in known_bases}
    found: list[dict] = []
    for hostname in dict.fromkeys(h.casefold().strip(".") for h in hostnames if h):
        base = _base_domain(hostname)
        label = base.split(".")[0]
        if base in known_bases or label in known_labels:
            continue
        match = ""
        for known_label, known_base in known_labels.items():
            if len(known_label) < 3:
                continue
            same_glyphs = _normalise_glyphs(label) == _normalise_glyphs(known_label)
            # Short names (dhl, ups) only match on look-alike characters; longer ones also on typos.
            allowed = 2 if len(known_label) >= 8 else 1 if len(known_label) >= 5 else 0
            if same_glyphs or (allowed and _edit_distance(label, known_label) <= allowed):
                match = known_base
                break
        if not match:
            # Distinctive brand inside an unrelated name, e.g. microsoft-login-help.com.
            match = next((brand for brand in EMBEDDED_BRANDS if brand in label and brand != label), "")
        if not match:
            # A trusted name hidden in a longer one, e.g. medsupply-gmbh or stmarien-klinik-portal.
            squashed = label.replace("-", "")
            for known_label, known_base in known_labels.items():
                core = known_label.replace("-", "")
                if len(core) >= 7 and core in squashed and core != squashed:
                    match = known_base
                    break
        if match:
            found.append({"domain": hostname, "imitates": match})
    return found


LONG_EMAIL = 4000  # characters


def analyze_security_report(
    *,
    reporter_name: str,
    department: str,
    report_type: str,
    subject: str,
    sender: str,
    reply_to: str,
    body: str,
    raw_headers: str = "",
    eml_attachment_data: list[dict[str, str]] | None = None,
) -> SecurityReportRecord:
    hidden_characters = len(INVISIBLE_CHARS.findall(f"{subject} {body}"))
    # The wording checks read the subject too: that's where many scams put the hook.
    compact = re.sub(r"\s+", " ", INVISIBLE_CHARS.sub("", f"{subject}\n{body}")).casefold()
    indicators: list[dict[str, str]] = []
    score = 0
    if hidden_characters >= 3:
        score += 20
        indicators.append({
            "points": 20,
            "code": "hidden_characters",
            "title": "Hidden characters inside words",
            "detail": f"{hidden_characters} invisible characters split words up, a trick to get past spam filters.",
            "severity": "high",
        })

    auth_text = raw_headers.casefold()
    spf = "pass" if re.search(r"\bspf=(pass|ok)\b", auth_text) else None
    dkim = "pass" if re.search(r"\bdkim=(pass|ok)\b", auth_text) else None
    dmarc = "pass" if re.search(r"\bdmarc=(pass|ok)\b", auth_text) else None
    if spf is None and "spf=" in auth_text:
        score += 15
        indicators.append({
            "points": 15,
            "code": "spf_failed",
            "title": "SPF failure or missing pass",
            "detail": "The sending IP did not pass or did not publish SPF.",
            "severity": "medium",
        })
    if dkim is None and "dkim=" in auth_text:
        score += 15
        indicators.append({
            "points": 15,
            "code": "dkim_failed",
            "title": "DKIM failure or missing pass",
            "detail": "The message signature did not pass or was absent.",
            "severity": "medium",
        })
    if dmarc is None and "dmarc=" in auth_text:
        score += 15
        indicators.append({
            "points": 15,
            "code": "dmarc_failed",
            "title": "DMARC failure or missing pass",
            "detail": "The sender domain did not establish a passing DMARC result.",
            "severity": "medium",
        })

    sender_address = extract_sender_address(sender)
    reply_address = extract_sender_address(reply_to)
    sender_domain = extract_domain(sender_address)
    reply_domain = extract_domain(reply_address)
    # Mailing lists set Reply-To to the list's own posting address: that's not a trick.
    list_post = re.search(r"list-post:\s*<?mailto:([^>\s,]+)", raw_headers or "", re.I)
    replies_to_list = bool(list_post and reply_address == list_post.group(1).strip().casefold())
    if reply_address and reply_domain != sender_domain and not replies_to_list:
        score += 20
        indicators.append({
            "points": 20,
            "code": "reply_to_mismatch",
            "title": "Reply-to mismatch",
            "detail": f"The Reply-To domain differs from the sender domain ({sender_domain or 'unknown'}).",
            "severity": "high",
        })

    language_rules = (
        ("urgency", ("urgent", "immediately", "act now", "within 24 hours",
                     # German
                     "dringend", "sofort", "umgehend", "innerhalb von 24 stunden", "innerhalb von 48 stunden",
                     "heute noch", "eilüberweisung", "letzte mahnung"), 15),
        ("credential_request", ("password", "verification code", "otp", "login", "mfa", "sign in",
                                "log in", "username", "account is locked", "unlock your account",
                                "activate your account", "re-register", "social security number",
                                # German
                                "passwort", "kennwort", "zugangsdaten", "anmeldedaten", "benutzername",
                                "einloggen", "melden sie sich", "tan-verfahren", "verifizieren sie"), 20),
        ("payment_request", ("wire transfer", "gift card", "crypto", "iban", "invoice attached",
                             "bank details", "card details", "pay the", "pay within", "pay it online",
                             "fee of", "import duty", "postage due",
                             # German
                             "überweisen", "überweisung", "bankverbindung", "bankdaten", "kartendaten",
                             "kontodaten", "gutschein", "zahlen sie", "bezahlen sie", "zollgebühr",
                             "nachgebühr", "einfuhrgebühr", "bearbeitungsgebühr", "versandkosten"), 15),
        ("mailbox_warning", ("mailbox is full", "mailbox full", "mailbox quota", "email quota", "storage quota",
                             "quota reached", "quota exceeded", "storage is full", "storage full", "pending messages",
                             "pending emails", "pending incoming", "unreceived", "undelivered messages",
                             "messages on hold", "held messages", "will be deleted", "will be blocked",
                             "will be deactivated", "will be terminated", "will be disabled", "will be suspended",
                             "has been blacklisted", "been blacklisted",
                             "incoming mail error", "emails pending", "messages pending", "messages were rejected",
                             "stopped receiving incoming", "not delivered to your mailbox", "incoming messages are queued",
                             "email license", "e-mail license", "emails on hold", "release mail", "release messages",
                             "your account is on hold", "temporarily suspended your account", "reconfirm your account",
                             "current billing information", "payment details to avoid", "storage notification", "scheduled for deletion",
                             "sign-in detected", "unusual sign-in", "strange sign-in", "verify your account",
                             "confirm your account", "validate your account", "revalidate", "re-validate",
                             "password expires", "password will expire", "password expiry", "upgrade now",
                             "deactivation request", "account deactivation",
                             # German
                             "postfach ist voll", "speicherplatz", "postfach wird", "konto wird gesperrt",
                             "konto wird deaktiviert", "wird gelöscht", "bestätigen sie ihr konto",
                             "passwort läuft ab"), 20),
        ("threat", ("account suspended", "legal action", "arrest", "police", "will be published",
                    "decryption key", "do not contact the police",
                    # German
                    "gesperrt", "deaktiviert", "rechtliche schritte", "polizei", "veröffentlicht",
                    "verschlüsselt", "inkasso"), 20),
    )
    language_points = 0
    compact = UNCHANGED_BANK.sub(" ", compact)
    for code, phrases, weight in language_rules:
        if any(phrase in compact for phrase in phrases):
            language_points += weight
            indicators.append({
                "points": weight,
                "code": code,
                "title": code.replace("_", " ").title(),
                "detail": f"The message contains language commonly associated with {code.replace('_', ' ')}.",
                "severity": "high" if weight >= 20 else "medium",
            })

    urls = list(dict.fromkeys(URL_PATTERN.findall(body)))
    ips = list(dict.fromkeys(IP_PATTERN.findall(body)))
    with SessionLocal() as session:
        threat_domains = [
            row.value.casefold()
            for row in session.scalars(
                select(ThreatIndicatorRecord).where(
                    ThreatIndicatorRecord.status == "Active",
                    ThreatIndicatorRecord.indicator_type.in_(["domain", "url"]),
                )
            )
        ]
    for url in urls:
        hostname = urlparse(url).hostname
        if hostname:
            if hostname.casefold() in threat_domains:
                score += 60
                indicators.append({
                    "points": 60,
                    "code": "known_malicious_url",
                    "title": "Known malicious indicator",
                    "detail": f"{defang_url(url)} matches an internal threat indicator.",
                    "severity": "high",
                })

    # Public feeds (OpenPhish, URLhaus): one finding per link, strongest match first.
    from app.services.threat_feeds import feed_hits

    flagged = {item["detail"].split(" ", 1)[0] for item in indicators if item["code"] == "known_malicious_url"}
    reported = set()
    for hit in sorted(feed_hits(urls), key=lambda h: h["match"] != "link"):
        if hit["url"] in reported or defang_url(hit["url"]) in flagged:
            continue
        reported.add(hit["url"])
        points = 60 if hit["match"] == "link" else 40
        score += points
        where = "This exact link" if hit["match"] == "link" else "This link's website"
        indicators.append({
            "points": points,
            "code": "public_feed_url",
            "title": "Listed in a public threat feed",
            "detail": f"{where} ({defang_url(hit['url'])}) is on the {hit['source']} {hit['threat']} list.",
            "severity": "high",
        })

    with SessionLocal() as session:
        supplier_domains = [
            domain
            for supplier in session.scalars(select(SupplierRecord))
            for domain in (supplier.known_domains or [])
        ]
    from app.services.exposure_monitor import monitored_domains
    from app.services import sender_signals

    hosts = sender_signals.link_hosts(body)
    hostnames = [sender_domain, reply_domain] + hosts
    own_domains = monitored_domains()
    trusted = [*WELL_KNOWN_DOMAINS, *supplier_domains, *own_domains]
    trusted_bases = {sender_signals.base_domain(domain) for domain in trusted if domain}
    # A verified sender: a known domain that passed SPF, DKIM and DMARC, with no reply-to trick.
    sender_trusted = (
        sender_signals.is_trusted(sender_domain, trusted_bases)
        and spf == dkim == dmarc == "pass"
        and not (reply_address and reply_domain != sender_domain)
    )
    # A genuine mailing list: both list headers and no failed sender check. Real phishing rarely has both
    # (1 in 419 in our practice sample). Only wording-based points are halved; sender checks,
    # attachments and known bad links still count in full, so faking the headers doesn't hide those.
    failed_checks = {item["code"] for item in indicators} & {"spf_failed", "dkim_failed", "dmarc_failed"}
    genuine_list = bool(re.search(r"list-id:", auth_text) and list_post) and not failed_checks
    # Newsletters are long and mention logins, prices and links in passing; phishing is short. Wording in
    # a long email counts half, as long as no sender check failed. Sender, attachment and bad-link checks
    # still count in full, so padding a scam with text doesn't hide those.
    long_text = len(body) > LONG_EMAIL and not failed_checks
    relaxed = sender_trusted or genuine_list or long_text
    if relaxed:
        # Normal mail from our own or known senders, and list discussions, often mention passwords or invoices.
        language_points //= 2
        for indicator in indicators:
            if indicator["code"] in {"urgency", "credential_request", "payment_request", "threat", "mailbox_warning"}:
                indicator["points"] //= 2
    score += language_points
    for indicator, points in sender_signals.context_signals(
        channel=report_type,
        sender=sender,
        sender_domain=sender_domain,
        body=body,
        subject=subject,
        hosts=hosts,
        trusted=trusted_bases,
        org_domains={sender_signals.base_domain(domain) for domain in own_domains},
        sender_trusted=sender_trusted,
    ):
        if (genuine_list or long_text) and indicator["code"] in {"link_action", "document_lure"}:
            points //= 2  # list mail is full of "click here" links to project sites
        score += points
        indicator["points"] = points
        indicators.append(indicator)
    lookalikes = find_lookalike_domains(hostnames, trusted)
    for lookalike in lookalikes:
        score += 40
        indicators.append({
            "points": 40,
            "code": "lookalike_domain",
            "title": "Lookalike domain",
            "detail": f"{defang_url(lookalike['domain'])} imitates {lookalike['imitates']}.",
            "severity": "high",
        })
    asks = {item["code"] for item in indicators} & {"credential_request", "payment_request"}
    if lookalikes and asks:
        # A fake domain asking for a password or money is a strong phishing signal.
        score += 20
        indicators.append({
            "points": 20,
            "code": "lookalike_with_request",
            "title": "Fake domain asking for a password or money",
            "detail": "A lookalike domain combined with a request for credentials or payment.",
            "severity": "high",
        })

    attachments = eml_attachment_data or []
    for indicator, points in sender_signals.attachment_signals(attachments, sender_trusted):
        score += points
        indicator["points"] = points
        indicators.append(indicator)
    from app.services.file_reputation import add_reputation

    add_reputation(attachments)  # VirusTotal fingerprint lookup, only when a key is set
    for attachment in attachments:
        for finding in (attachment.get("findings") or [])[:4] if isinstance(attachment, dict) else []:
            points = int(finding.get("points", 0))
            score += points
            indicators.append({"points": points, "code": finding["code"], "title": finding["title"],
                               "detail": finding["detail"], "severity": "high" if points >= 40 else "medium"})
    for attachment in attachments:
        # An Office file whose declared type doesn't match its name.
        filename = attachment.get("filename", "")
        mime_type = attachment.get("mime_type", "")
        extension = filename.rsplit(".", 1)[-1].casefold() if "." in filename else ""
        if extension in {"doc", "docx", "xls", "xlsx", "ppt", "pptx"} and mime_type and mime_type not in {
            "application/msword",
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            "application/vnd.ms-excel",
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            "application/vnd.ms-powerpoint",
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        }:
            score += 40
            indicators.append({
                "points": 40,
                "code": "dangerous_attachment",
                "title": "Potentially dangerous attachment",
                "detail": f"{filename} claims to be an Office file but its type is {mime_type}.",
                "severity": "high",
            })

    mitre = []
    if any(
        indicator["code"] in {"urgency", "credential_request", "payment_request", "threat", "mailbox_warning"}
        for indicator in indicators
    ):
        mitre.append("T1566 - Phishing")
    if any(indicator["code"] in {"credential_request", "threat"} for indicator in indicators):
        mitre.append("T1056 - Input Capture")
    if any(indicator["code"] in {"payment_request"} for indicator in indicators):
        mitre.append("T1657 - Financial Theft")

    codes = {item["code"] for item in indicators} | {
        f"brand_{item['kind']}" for item in indicators if item.get("kind")
    }
    threat = classify_threat(subject, body, sender, codes)
    if threat["key"] != "unclassified" and threat["confidence"] in {"high", "medium"}:
        pattern_points = 30 if threat["confidence"] == "high" else 15
        pattern_points = pattern_points // 2 if relaxed else pattern_points
        score += pattern_points
        indicators.append({
            "points": pattern_points,
            "code": "scam_pattern",
            "title": f"Matches a known scam: {threat['label'].lower()}",
            "detail": "Typical wording: " + ", ".join(f'"{clue}"' for clue in threat["clues"][:4]) + ".",
            "severity": "high" if threat["confidence"] == "high" else "medium",
        })
    if threat["key"] == "qr_phishing" and "T1566 - Phishing" not in mitre:
        mitre.append("T1566 - Phishing")

    score = min(100, score)
    risk_level = "high" if score >= 70 else "medium" if score >= 30 else "low"
    verdict = (
        "Malicious" if risk_level == "high"
        else "Suspicious" if risk_level == "medium"
        else "No threats found" if score < 10
        else "Needs review"
    )
    # Only keep a scam label when the evidence supports it.
    category = threat["key"] if threat["confidence"] in {"high", "medium"} or score >= 30 else "unclassified"

    with SessionLocal() as session:
        record = SecurityReportRecord(
            reporter_name=reporter_name,
            department=department,
            report_type=report_type,
            subject=subject,
            sender=sender,
            reply_to=reply_to,
            raw_headers=raw_headers,
            raw_content=body,
            score=score,
            risk_level=risk_level,
            verdict=verdict,
            indicators=indicators,
            extracted_urls=urls,
            extracted_ips=ips,
            attachment_hashes=attachments,
            mitre_techniques=mitre,
            threat_category=category,
        )
        session.add(record)
        session.commit()
        session.refresh(record)
        from app.services.fraudshield_simulations import match_simulation_report

        if match_simulation_report(f"{subject}\n{body}"):
            # A staff member reported our own phishing test: a success, not a threat.
            record.verdict = "Phishing test"
            record.status = "Closed"
            session.commit()
        else:
            correlate_campaign(record)
        session.refresh(record)
        add_audit_entry(
            "security_report_created",
            "security_report",
            record.id,
            f"{report_type} report scored {record.score}/100",
        )
        from app.services.webhooks import notify_report

        notify_report(record)
        return record


def correlate_campaign(report: SecurityReportRecord) -> SecurityCampaignRecord:
    sender_domain = extract_domain(extract_sender_address(report.sender))
    indicator_codes = sorted(
        {indicator["code"] for indicator in (report.indicators or [])}
    )
    fingerprint_source = "|".join(
        [
            report.subject.casefold().strip(),
            sender_domain,
            ",".join(indicator_codes),
        ]
    )
    fingerprint = hashlib.sha256(fingerprint_source.encode("utf-8")).hexdigest()
    with SessionLocal() as session:
        campaign = session.scalar(
            select(SecurityCampaignRecord).where(
                SecurityCampaignRecord.fingerprint == fingerprint
            )
        )
        if campaign is None:
            campaign = SecurityCampaignRecord(
                title=report.subject or f"{sender_domain or 'Unknown sender'} campaign",
                fingerprint=fingerprint,
                summary=(
                    f"Correlated reports sharing the same subject, sender domain, "
                    f"and indicator pattern."
                ),
                severity=report.risk_level,
                report_count=1,
                department_count=1,
                mitre_techniques=report.mitre_techniques or [],
            )
            session.add(campaign)
            session.flush()
        else:
            report_rows = session.scalars(
                select(SecurityReportRecord).where(
                    SecurityReportRecord.campaign_id == campaign.id
                )
            ).all()
            departments = {
                item.department
                for item in report_rows
                if item.department
            }
            departments.add(report.department)
            campaign.report_count = len(report_rows) + 1
            campaign.department_count = len(departments)
            if report.risk_level == "high":
                campaign.severity = "high"
        report_record = session.get(SecurityReportRecord, report.id)
        if report_record is not None:
            report_record.campaign_id = campaign.id
        session.commit()
        session.refresh(campaign)
        return campaign


def list_security_reports() -> list[SecurityReportRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(SecurityReportRecord).order_by(
                    SecurityReportRecord.created_at.desc()
                )
            ).all()
        )


def list_security_campaigns() -> list[SecurityCampaignRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(SecurityCampaignRecord).order_by(
                    SecurityCampaignRecord.created_at.desc()
                )
            ).all()
        )


def save_supplier(
    name: str,
    domains: list[str],
    ibans: list[str],
    contacts: list[str],
) -> SupplierRecord:
    normalized = name.strip()
    if not normalized:
        raise ValueError("Supplier name is required.")
    with SessionLocal() as session:
        supplier = session.scalar(
            select(SupplierRecord).where(SupplierRecord.name == normalized)
        )
        if supplier is None:
            supplier = SupplierRecord(
                name=normalized,
                known_domains=[item.strip().casefold() for item in domains if item.strip()],
                known_ibans=[item.strip().upper() for item in ibans if item.strip()],
                known_contacts=[item.strip() for item in contacts if item.strip()],
                document_count=0,
                amount_history=[],
            )
            session.add(supplier)
        else:
            supplier.known_domains = list({
                *supplier.known_domains,
                *[item.strip().casefold() for item in domains if item.strip()],
            })
            supplier.known_ibans = list({
                *supplier.known_ibans,
                *[item.strip().upper() for item in ibans if item.strip()],
            })
            supplier.known_contacts = list({
                *supplier.known_contacts,
                *[item.strip() for item in contacts if item.strip()],
            })
            supplier.updated_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(supplier)
        return supplier


def list_suppliers() -> list[SupplierRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(SupplierRecord).order_by(SupplierRecord.name.asc())
            ).all()
        )


def add_threat_indicator(
    indicator_type: str,
    value: str,
    source: str,
    confidence: int,
) -> ThreatIndicatorRecord:
    if indicator_type not in {"domain", "url", "ip", "hash"}:
        raise ValueError("Unsupported threat indicator type.")
    value = value.strip()
    if not value:
        raise ValueError("Indicator value is required.")
    with SessionLocal() as session:
        indicator = ThreatIndicatorRecord(
            indicator_type=indicator_type,
            value=value,
            source=source.strip() or "Local",
            confidence=max(0, min(100, confidence)),
        )
        session.add(indicator)
        session.commit()
        session.refresh(indicator)
        return indicator


def list_threat_indicators() -> list[ThreatIndicatorRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(ThreatIndicatorRecord).order_by(
                    ThreatIndicatorRecord.created_at.desc()
                )
            ).all()
        )


def seed_playbooks() -> int:
    playbooks = [
        (
            "Phishing response",
            "Phishing",
            "1. Preserve the original report and headers. "
            "2. Block confirmed malicious indicators after analyst approval. "
            "3. Warn impacted departments. "
            "4. Review authentication and session exposure.",
            ["T1566 - Phishing"],
        ),
        (
            "Credential compromise",
            "Credential",
            "1. Reset or revoke the affected account. "
            "2. Review sign-in and MFA events. "
            "3. Revoke active sessions. "
            "4. Notify the account owner and incident lead.",
            ["T1056 - Input Capture"],
        ),
        (
            "Payment fraud",
            "Payment",
            "1. Pause the payment and preserve evidence. "
            "2. Verify bank details using a known official contact. "
            "3. Notify finance and security. "
            "4. Document the response and regulatory impact.",
            ["T1657 - Financial Theft"],
        ),
        (
            "Malware or harmful attachment",
            "Malware",
            "1. Disconnect the device from the network (unplug or turn off Wi-Fi); don't switch it off. "
            "2. Tell IT security which file or program was opened and when. "
            "3. Run a full scan and remove any remote-access tool that was installed. "
            "4. Reset the user's passwords from a clean device and watch for spread to other computers.",
            ["T1204 - User Execution", "T1219 - Remote Access Software"],
        ),
        (
            "Ransomware",
            "Ransomware",
            "1. Isolate affected systems and shared drives at once; keep them powered on for evidence. "
            "2. Start the major-incident plan and switch clinical work to downtime procedures. "
            "3. Protect backups: disconnect them and check they are clean before restoring. "
            "4. Don't pay or reply to the attackers; report to the police and the BSI (NIS2) and inform "
            "the data protection officer.",
            ["T1486 - Data Encrypted for Impact"],
        ),
        (
            "Lost or stolen device",
            "Device",
            "1. Report it to IT security immediately with when and where it was last seen. "
            "2. Lock or wipe the device remotely and sign it out of email and apps. "
            "3. Reset the passwords used on it. "
            "4. Check whether it held unencrypted patient data; if so, tell the data protection officer "
            "(possible GDPR breach, 72 hours).",
            ["T1078 - Valid Accounts"],
        ),
        (
            "Data sent to the wrong person",
            "Data leak",
            "1. Ask the recipient to delete it and confirm in writing; recall the email if possible. "
            "2. Record what data was sent, to whom and when. "
            "3. Tell the data protection officer the same day: a breach may need reporting within 72 hours "
            "(GDPR Art. 33). "
            "4. Inform the affected people if the risk to them is high, and fix the cause (address book, CC).",
            ["T1567 - Exfiltration Over Web Service"],
        ),
    ]
    created = 0
    with SessionLocal() as session:
        for name, trigger_type, content, mitre in playbooks:
            existing = session.scalar(
                select(SecurityPlaybookRecord).where(
                    SecurityPlaybookRecord.name == name
                )
            )
            if existing is None:
                session.add(
                    SecurityPlaybookRecord(
                        name=name,
                        trigger_type=trigger_type,
                        content=content,
                        mitre_techniques=mitre,
                    )
                )
                created += 1
        session.commit()
    return created


def list_playbooks() -> list[SecurityPlaybookRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(SecurityPlaybookRecord).order_by(
                    SecurityPlaybookRecord.name.asc()
                )
            ).all()
        )


# Response deadline per severity, in hours.
INCIDENT_SLA_HOURS = {"high": 24, "medium": 72, "low": 168}
DEFAULT_INCIDENT_TASKS = [
    "Confirm which people and systems are affected",
    "Contain the threat (block sender, domain or link)",
    "Check whether personal data was exposed (notify DPO if so)",
    "Tell affected staff what to do",
    "Write a short lessons-learned note",
]


def create_incident(
    title: str,
    summary: str,
    severity: str,
    report_ids: list[int],
) -> IncidentRecord:
    if not title.strip():
        raise ValueError("Incident title is required.")
    proposed = [
        {"action": "Block confirmed malicious domain", "status": "Pending"},
        {"action": "Notify impacted departments", "status": "Pending"},
        {"action": "Preserve evidence and response timeline", "status": "Pending"},
    ]
    with SessionLocal() as session:
        incident = IncidentRecord(
            title=title.strip(),
            summary=summary.strip(),
            severity=severity if severity in {"low", "medium", "high"} else "medium",
            status="Open",
            report_ids=report_ids,
            timeline=[{
                "time": datetime.now(timezone.utc).isoformat(),
                "event": "Incident created",
            }],
            proposed_actions=proposed,
            regulatory_tags=["NIS2 review"],
            due_at=datetime.now(timezone.utc) + timedelta(hours=INCIDENT_SLA_HOURS.get(severity, 72)),
            tasks=[{"text": text, "done": False} for text in DEFAULT_INCIDENT_TASKS],
        )
        session.add(incident)
        session.commit()
        session.refresh(incident)
        from app.services.webhooks import notify_incident

        notify_incident(incident)
        return incident


def list_incidents() -> list[IncidentRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(IncidentRecord).order_by(
                    IncidentRecord.created_at.desc()
                )
            ).all()
        )


def update_report_verdict(report_id: int, verdict: str) -> bool:
    if verdict not in {"Malicious", "Suspicious", "Benign", "Needs review"}:
        raise ValueError("Unsupported analyst verdict.")
    with SessionLocal() as session:
        report = session.get(SecurityReportRecord, report_id)
        if report is None:
            return False
        report.verdict = verdict
        if verdict == "Benign":
            report.status = "Closed"
        elif verdict == "Malicious":
            report.status = "Escalated"
        else:
            report.status = "Needs review"
        session.commit()
        return True


def mark_report_investigated(report_id: int, actor: str = "") -> bool:
    """An analyst has finished looking at a report; the verdict stays as it is."""
    with SessionLocal() as session:
        report = session.get(SecurityReportRecord, report_id)
        if report is None:
            return False
        report.status = "Investigated"
        session.commit()
    add_audit_entry("report_investigated", "security_report", report_id, "Marked as investigated", actor=actor)
    return True


def record_analyst_feedback(
    report_id: int,
    analyst_verdict: str,
    notes: str = "",
) -> AnalystFeedbackRecord:
    with SessionLocal() as session:
        report = session.get(SecurityReportRecord, report_id)
        if report is None:
            raise ValueError("Security report no longer exists.")
        if analyst_verdict not in {"Malicious", "Suspicious", "Benign", "Needs review"}:
            raise ValueError("Unsupported analyst verdict.")
        feedback = AnalystFeedbackRecord(
            report_id=report_id,
            predicted_verdict=report.verdict,
            analyst_verdict=analyst_verdict,
            notes=notes.strip()[:2000],
        )
        session.add(feedback)
        report.verdict = analyst_verdict
        session.commit()
        session.refresh(feedback)
        add_audit_entry(
            "analyst_feedback_recorded",
            "security_report",
            report_id,
            f"Analyst verdict: {analyst_verdict}",
        )
        return feedback


def dispute_verdict(report_id: int, opinion: str, note: str, author: str) -> None:
    """The reporter disagrees with the automatic verdict: send it back for analyst review.

    The verdict itself is not changed; only an analyst can do that.
    """
    if opinion not in {"I think it's safe", "I think it's dangerous"}:
        raise ValueError("Unsupported opinion.")
    note = " ".join((note or "").split())[:500]
    with SessionLocal() as session:
        report = session.get(SecurityReportRecord, report_id)
        if report is None:
            raise ValueError("Security report no longer exists.")
        report.reporter_feedback = f"{opinion} ({author})" + (f": {note}" if note else "")
        if report.status not in {"Escalated"}:
            report.status = "Needs review"
        session.commit()
    add_audit_entry("verdict_disputed", "security_report", report_id, opinion, actor=author)


HEADER_LINE = re.compile(r"^(from|subject|reply-to|to|date|authentication-results|return-path|received)\s*:\s*(.*)$", re.I)


def parse_pasted_message(text: str) -> dict[str, str]:
    """Split a pasted email into header fields and body.

    Reads ``From:``, ``Subject:``, ``Reply-To:`` and authentication lines at
    the top (until the first blank line); everything else is the body.
    """
    lines = (text or "").replace("\r\n", "\n").split("\n")
    fields: dict[str, str] = {}
    raw_headers: list[str] = []
    index = 0
    while index < len(lines):
        line = lines[index]
        match = HEADER_LINE.match(line.strip())
        if not match:
            break
        name = match.group(1).casefold()
        raw_headers.append(line.strip())
        fields.setdefault(name, match.group(2).strip())
        index += 1
    if not raw_headers:
        index = 0
    body = "\n".join(lines[index:]).strip()
    return {
        "subject": fields.get("subject", ""),
        "sender": fields.get("from", ""),
        "reply_to": fields.get("reply-to", ""),
        "raw_headers": "\n".join(line for line in raw_headers if not line.casefold().startswith(("from:", "subject:", "to:", "date:"))),
        "body": body,
    }


def list_analyst_feedback() -> list[AnalystFeedbackRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(AnalystFeedbackRecord).order_by(
                    AnalystFeedbackRecord.created_at.desc()
                )
            ).all()
        )


def update_incident_action(
    incident_id: int,
    action_index: int,
    status: str,
    author: str = "",
) -> bool:
    if status not in {"Pending", "Approved", "Rejected", "Completed"}:
        raise ValueError("Unsupported incident action status.")
    with SessionLocal() as session:
        incident = session.get(IncidentRecord, incident_id)
        if incident is None:
            return False
        actions = list(incident.proposed_actions)
        if action_index < 0 or action_index >= len(actions):
            raise ValueError("Action index is out of range.")
        actions[action_index]["status"] = status
        incident.proposed_actions = actions
        if author:
            actions[action_index]["decided_by"] = author
        incident.timeline = [
            *incident.timeline,
            {
                "time": datetime.now(timezone.utc).isoformat(),
                "event": f"{actions[action_index]['action']} marked {status}" + (f" by {author}" if author else ""),
            },
        ]
        action_name = actions[action_index]["action"]
        session.commit()
    add_audit_entry(f"action_{status.casefold()}", "security_incident", incident_id, action_name, actor=author)
    return True


def seed_fraudshield_demo() -> dict[str, int]:
    save_supplier(
        "Northstar Medical Supply",
        ["northstar-medical.example", "northstar.example"],
        ["DE89370400440532013000"],
        ["finance@northstar-medical.example"],
    )
    add_threat_indicator(
        "domain",
        "login-northstar.example",
        "Synthetic threat feed",
        95,
    )
    seed_playbooks()

    seed_reports = [
        ("Nurse Station A", "Email", "Urgent payroll verification", "security@northstarr.example", "login-northstarr.example"),
        ("Radiology", "Email", "Urgent payroll verification", "security@northstar-medical.example", "login-northstar.example"),
        ("Administration", "Chat", "Payment details require immediate action", "billing@northstar.example", "northstar-pay.example"),
    ]
    created = 0
    for department, report_type, subject, sender, domain in seed_reports:
        body = (
            f"URGENT: your account is suspended. Send the verification code and "
            f"complete a wire transfer immediately through https://{domain}/verify"
        )
        record = analyze_security_report(
            reporter_name="Demo Reporter",
            department=department,
            report_type=report_type,
            subject=subject,
            sender=f"{sender}",
            reply_to="",
            body=body,
            raw_headers="spf=fail dkim=none dmarc=fail",
            eml_attachment_data=[],
        )
        created += 1

    campaigns = list_security_campaigns()
    reports = list_security_reports()
    if reports:
        create_incident(
            "Synthetic credential and payment campaign",
            "Multiple staff received urgent payment or credential requests.",
            "high",
            [item.id for item in reports[:3]],
        )
    return {
        "reports": created,
        "campaigns": len(campaigns),
        "suppliers": len(list_suppliers()),
        "threat_indicators": len(list_threat_indicators()),
        "incidents": len(list_incidents()),
    }


# Everyday words people use for the situation each playbook covers. The playbook
# texts are written as steps, so without these a question like "she typed her
# password into a fake page" shares no useful word with "Credential compromise".
PLAYBOOK_WHEN_TO_USE = {
    "Phishing": "phishing email mail message link sms text scam spam suspicious sender "
                "spoofed impersonation campaign attachment report reported block domain",
    "Credential": "password passwords login log credentials username account hacked compromised "
                  "mfa 2fa sign signin session sessions token stolen entered typed gave",
    "Payment": "payment invoice invoices iban bank account number transfer wire money paid pay "
               "supplier finance fraud ceo director boss",
    "Malware": "malware virus antivirus macro macros enabled opened attachment file download downloaded "
               "program exe installed install software remote access infected trojan scan",
    "Ransomware": "ransomware ransom encrypted encrypt locked unlock files bitcoin demand demanding "
                  "extortion publish leak threaten servers backup",
    "Device": "lost stolen missing laptop phone tablet device usb stick left forgot find wipe",
    "Data leak": "wrong recipient wrong person sent emailed faxed posted shared outside address patient "
                 "records data letter cc bcc gdpr breach privacy salaries spreadsheet",
}
STOPWORDS = set(
    "a an the and or of to in on at for from by with is are was were be been it its this that "
    "what which who how do does did we our us you your i my me he she her his they them their "
    "should can could would will now today same some many several after before about into than "
    "got get has have had not no if as so up out".split()
)


def _terms(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9]+", text.casefold())
    return {w[:-1] if len(w) > 4 and w.endswith("s") else w for w in words if w not in STOPWORDS}


def search_playbooks(query: str, limit: int = 3) -> list[dict[str, str]]:
    """Rank playbooks by shared words, weighting rare words more (IDF)."""
    query_terms = _terms(query)
    if not query_terms:
        return []
    playbooks = list_playbooks()
    term_sets = [
        _terms(f"{p.name} {p.trigger_type} {p.content} {PLAYBOOK_WHEN_TO_USE.get(p.trigger_type, '')}")
        for p in playbooks
    ]
    count = len(playbooks)
    weight = {t: math.log(1 + count / sum(t in s for s in term_sets)) for t in query_terms
              if any(t in s for s in term_sets)}
    ranked: list[dict[str, str | float]] = []
    for playbook, terms in zip(playbooks, term_sets):
        score = sum(weight[t] for t in query_terms & terms)
        if score:
            ranked.append({
                "name": playbook.name,
                "trigger_type": playbook.trigger_type,
                "content": playbook.content,
                "mitre": ", ".join(playbook.mitre_techniques),
                "score": score,
            })
    ranked.sort(key=lambda item: item["score"], reverse=True)
    return [
        {
            "name": str(item["name"]),
            "trigger_type": str(item["trigger_type"]),
            "content": str(item["content"]),
            "mitre": str(item["mitre"]),
        }
        for item in ranked[:limit]
    ]


def get_security_evaluation() -> dict[str, float | int]:
    reports = list_security_reports()
    feedback = list_analyst_feedback()
    labelled = [
        report
        for report in reports
        if report.verdict in {"Malicious", "Suspicious", "Benign", "Needs review", "No threats found"}
    ]
    true_positives = sum(
        report.risk_level in {"high", "medium"}
        and report.verdict in {"Malicious", "Suspicious"}
        for report in labelled
    )
    predicted_positives = sum(
        report.risk_level in {"high", "medium"}
        for report in labelled
    )
    actual_positives = sum(
        report.verdict in {"Malicious", "Suspicious"}
        for report in labelled
    )
    false_positives = sum(
        report.risk_level in {"high", "medium"}
        and report.verdict == "Benign"
        for report in labelled
    )
    precision = true_positives / predicted_positives if predicted_positives else 0.0
    recall = true_positives / actual_positives if actual_positives else 0.0
    false_positive_rate = (
        false_positives / len(labelled)
        if labelled
        else 0.0
    )
    agreement = (
        sum(item.predicted_verdict == item.analyst_verdict for item in feedback)
        / len(feedback)
        if feedback
        else 0.0
    )
    return {
        "labelled_reports": len(labelled),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "false_positive_rate": round(false_positive_rate, 3),
        "analyst_agreement": round(agreement, 3),
    }


def build_siem_events() -> list[dict[str, str | int]]:
    events: list[dict[str, str | int]] = []
    for report in list_security_reports():
        events.append({
            "event_type": "security.report",
            "source": "FraudShield",
            "report_id": report.id,
            "department": report.department,
            "severity": report.risk_level,
            "score": report.score,
            "verdict": report.verdict,
            "sender": report.sender,
            "timestamp": report.created_at.isoformat(),
        })
    for incident in list_incidents():
        events.append({
            "event_type": "security.incident",
            "source": "FraudShield",
            "incident_id": incident.id,
            "severity": incident.severity,
            "status": incident.status,
            "timestamp": incident.created_at.isoformat(),
        })
    return events


def get_observability_summary() -> dict[str, int | float]:
    reports = list_security_reports()
    incidents = list_incidents()
    campaigns = list_security_campaigns()
    avg_score = (
        sum(item.score for item in reports) / len(reports)
        if reports
        else 0.0
    )
    return {
        "reports": len(reports),
        "campaigns": len(campaigns),
        "incidents": len(incidents),
        "open_incidents": sum(item.status == "Open" for item in incidents),
        "average_risk_score": round(avg_score, 1),
        "high_risk_reports": sum(item.risk_level == "high" for item in reports),
    }
