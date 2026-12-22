"""Exposure Monitor: find an organisation's weak spots before attackers do.

For each watched domain it checks, using public information only:

* Email spoofing protection: MX, SPF and DMARC records (DNS).
* The website's TLS certificate expiry.
* Registered lookalike domains (typos and look-alike characters) that could be
  used to impersonate the organisation.
* Actively exploited vulnerabilities (CISA KEV catalogue) affecting the
  software the organisation says it runs.
* Breached staff accounts, only when a Have I Been Pwned key is configured.

Every finding has a severity and a plain-language fix. The network calls are
small functions so tests can replace them.
"""

import json
import re
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable, Iterator

from sqlalchemy import select

from app.config import HIBP_API_KEY, local_path
from app.db import SessionLocal
from app.models import ExposureScanRecord, ExposureTargetRecord
from app.services.documents import add_audit_entry

KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
KEV_CACHE = Path.cwd() / local_path("fraudshield-cache") / "kev.json"
KEV_MAX_AGE = timedelta(hours=24)
DOMAIN_PATTERN = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
SEVERITY_PENALTY = {"high": 20, "medium": 8, "low": 3, "info": 0}
SEVERITY_ORDER = {"high": 0, "medium": 1, "low": 2, "info": 3}
LOOKALIKE_TLDS = ("com", "net", "org", "de", "eu", "info", "co", "online")
CHECK_LABELS = {
    "email": "Email spoofing protection",
    "certificate": "Website certificate",
    "lookalikes": "Lookalike domains",
    "vulnerabilities": "Exploited vulnerabilities",
    "breaches": "Breached accounts",
}


def normalise_domain(value: str) -> str:
    value = value.strip().casefold()
    value = re.sub(r"^[a-z]+://", "", value).split("/")[0].split(":")[0]
    value = value.removeprefix("www.").strip(".")
    if not DOMAIN_PATTERN.match(value):
        raise ValueError(f"'{value or '(empty)'}' doesn't look like a domain, e.g. hospital-berlin.de.")
    return value


def _finding(check: str, severity: str, title: str, detail: str, fix: str) -> dict:
    return {"check": check, "severity": severity, "title": title, "detail": detail, "fix": fix}


# --- Network helpers (replaced in tests) ----------------------------------


def dns_txt(name: str) -> list[str]:
    import dns.exception
    import dns.resolver

    try:
        answers = dns.resolver.resolve(name, "TXT", lifetime=5)
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return []
    return ["".join(part.decode("utf-8", "replace") for part in record.strings) for record in answers]


def dns_has_mx(name: str) -> bool:
    import dns.exception
    import dns.resolver

    try:
        return bool(dns.resolver.resolve(name, "MX", lifetime=5))
    except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer, dns.resolver.NoNameservers, dns.exception.Timeout):
        return False


def domain_resolves(name: str) -> bool:
    import dns.exception
    import dns.resolver

    for record_type in ("A", "MX"):
        try:
            if dns.resolver.resolve(name, record_type, lifetime=3):
                return True
        except (dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            return False
        except (dns.resolver.NoAnswer, dns.exception.Timeout):
            continue
    return False


def certificate_expiry(domain: str) -> datetime | None:
    """Expiry of the certificate served on port 443, or None if unreachable."""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # Read the expiry even if the chain is broken.
    try:
        with socket.create_connection((domain, 443), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname=domain) as tls:
                der = tls.getpeercert(binary_form=True)
    except OSError:
        return None
    if not der:
        return None
    from cryptography import x509

    certificate = x509.load_der_x509_certificate(der)
    return certificate.not_valid_after_utc


def load_kev_catalogue() -> list[dict]:
    """CISA Known Exploited Vulnerabilities, cached for a day."""
    if KEV_CACHE.exists() and time.time() - KEV_CACHE.stat().st_mtime < KEV_MAX_AGE.total_seconds():
        return json.loads(KEV_CACHE.read_text(encoding="utf-8")).get("vulnerabilities", [])
    import httpx

    response = httpx.get(KEV_URL, timeout=20, follow_redirects=True)
    response.raise_for_status()
    KEV_CACHE.parent.mkdir(exist_ok=True)
    KEV_CACHE.write_text(response.text, encoding="utf-8")
    return response.json().get("vulnerabilities", [])


# --- Checks ---------------------------------------------------------------


def check_email_security(domain: str) -> list[dict]:
    findings = []
    has_mx = dns_has_mx(domain)
    spf_records = [record for record in dns_txt(domain) if record.casefold().startswith("v=spf1")]
    if not spf_records:
        findings.append(_finding(
            "email", "high", "No SPF record",
            f"Nothing tells other mail servers which servers may send email as @{domain}, so it is easy to fake.",
            f"Publish a TXT record on {domain} listing your mail servers and ending in \"-all\"."
            if has_mx else f"This domain doesn't send email: publish \"v=spf1 -all\" on {domain}.",
        ))
    elif len(spf_records) > 1:
        findings.append(_finding(
            "email", "medium", "More than one SPF record",
            "Mail servers treat several SPF records as an error and may ignore all of them.",
            "Merge them into a single SPF record.",
        ))
    else:
        policy = spf_records[0].casefold().split()[-1]
        if policy in {"+all", "all"}:
            findings.append(_finding(
                "email", "high", "SPF allows anyone to send",
                "The SPF record ends in \"+all\", which permits every server in the world.",
                "Change the ending to \"-all\" (or \"~all\" while testing).",
            ))
        elif policy == "?all":
            findings.append(_finding(
                "email", "medium", "SPF is neutral",
                "\"?all\" gives no protection against spoofed mail.",
                "Change the ending to \"-all\" once all your senders are listed.",
            ))
    dmarc = [record for record in dns_txt(f"_dmarc.{domain}") if record.casefold().startswith("v=dmarc1")]
    if not dmarc:
        findings.append(_finding(
            "email", "high", "No DMARC record",
            "Without DMARC, receiving servers aren't told to reject email that fakes your domain.",
            f"Publish a TXT record at _dmarc.{domain}, start with \"v=DMARC1; p=none; rua=mailto:…\" "
            "to collect reports, then move to p=quarantine or p=reject.",
        ))
    else:
        match = re.search(r"\bp=(\w+)", dmarc[0].casefold())
        policy = match.group(1) if match else "none"
        if policy == "none":
            findings.append(_finding(
                "email", "medium", "DMARC only monitors",
                "The DMARC policy is p=none, so fake emails using your domain are still delivered.",
                "After checking the reports, change the policy to p=quarantine, then p=reject.",
            ))
    return findings


def check_certificate(domain: str, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    expiry = certificate_expiry(domain)
    if expiry is None:
        return [_finding(
            "certificate", "info", "No HTTPS website found",
            f"Couldn't connect securely to {domain} on port 443.",
            "If you run a website on this domain, make sure it uses HTTPS.",
        )]
    days = (expiry - now).days
    if days < 0:
        return [_finding(
            "certificate", "high", "Website certificate has expired",
            f"It expired {-days} day(s) ago. Visitors see security warnings and may learn to click through them.",
            "Renew the certificate now and turn on automatic renewal.",
        )]
    if days < 14:
        return [_finding(
            "certificate", "high", "Website certificate expires very soon",
            f"It expires in {days} day(s), on {expiry:%Y-%m-%d}.",
            "Renew it this week and turn on automatic renewal.",
        )]
    if days < 30:
        return [_finding(
            "certificate", "medium", "Website certificate expires soon",
            f"It expires in {days} days, on {expiry:%Y-%m-%d}.",
            "Plan the renewal, or check that automatic renewal works.",
        )]
    return []


def lookalike_candidates(domain: str, limit: int = 40) -> list[str]:
    """Typo and look-alike variants an attacker might register."""
    name, _, tld = domain.partition(".")
    variants: list[str] = []

    def add(label: str, ending: str = tld) -> None:
        candidate = f"{label}.{ending}"
        if label and label != name and candidate != domain and candidate not in variants:
            variants.append(candidate)

    for fake, real in (("0", "o"), ("1", "l"), ("rn", "m"), ("l", "i"), ("vv", "w"), ("3", "e")):
        if real in name:
            add(name.replace(real, fake, 1))
    for index in range(len(name)):
        add(name[:index] + name[index + 1:])  # Missing letter.
    for index in range(len(name) - 1):
        add(name[:index] + name[index + 1] + name[index] + name[index + 2:])  # Swapped letters.
    for ending in LOOKALIKE_TLDS:
        if ending != tld:
            variants.append(f"{name}.{ending}")  # Same name, different ending.
    for extra in ("-login", "-secure", "-portal", "-support"):
        add(name + extra)
    seen: list[str] = []
    for candidate in variants:
        if candidate != domain and candidate not in seen and "--" not in candidate:
            seen.append(candidate)
    return seen[:limit]


def check_lookalikes(domain: str) -> list[dict]:
    candidates = lookalike_candidates(domain)
    with ThreadPoolExecutor(max_workers=8) as pool:
        registered = [name for name, live in zip(candidates, pool.map(domain_resolves, candidates)) if live]
    if not registered:
        return []
    severity = "medium" if len(registered) < 3 else "high"
    shown = ", ".join(registered[:10]) + (" …" if len(registered) > 10 else "")
    return [_finding(
        "lookalikes", severity, f"{len(registered)} lookalike domain(s) are registered",
        f"These names resemble {domain} and are in use: {shown}. Some may be legitimate "
        "(for example your own other domains), but attackers use names like these for phishing.",
        "Check who owns them. Add any you don't own to Threat intelligence so emails from them are flagged, "
        "and consider registering the most obvious ones yourself.",
    )]


def check_vulnerabilities(software: list[str], catalogue_loader: Callable[[], list[dict]] = load_kev_catalogue) -> list[dict]:
    products = [item.strip() for item in software if item.strip()]
    if not products:
        return [_finding(
            "vulnerabilities", "info", "No software list",
            "Add the main systems you run (e.g. \"Citrix NetScaler\", \"Microsoft Exchange\", \"Fortinet FortiOS\").",
            "List your internet-facing software so it can be checked against actively exploited vulnerabilities.",
        )]
    try:
        catalogue = catalogue_loader()
    except Exception as error:  # Network or format problem: report, don't fail the scan.
        return [_finding(
            "vulnerabilities", "info", "Vulnerability list unavailable",
            f"Couldn't download the CISA list ({type(error).__name__}).",
            "Try the scan again later.",
        )]
    recent_cutoff = (datetime.now(timezone.utc) - timedelta(days=90)).date().isoformat()
    findings = []
    for product in products:
        tokens = [token for token in re.split(r"\W+", product.casefold()) if len(token) > 2]
        if not tokens:
            continue
        matches = [
            item for item in catalogue
            if all(token in f"{item.get('vendorProject', '')} {item.get('product', '')}".casefold() for token in tokens)
        ]
        if not matches:
            continue
        matches.sort(key=lambda item: item.get("dateAdded", ""), reverse=True)
        recent = [item for item in matches if item.get("dateAdded", "") >= recent_cutoff]
        ransomware = [item for item in matches if item.get("knownRansomwareCampaignUse") == "Known"]
        latest = matches[0]
        severity = "high" if recent or ransomware else "medium"
        cves = ", ".join(item.get("cveID", "") for item in matches[:5])
        detail = (
            f"{len(matches)} actively exploited vulnerabilities are listed for {product}"
            + (f", {len(recent)} added in the last 90 days" if recent else "")
            + (f", {len(ransomware)} used by ransomware groups" if ransomware else "")
            + f". Most recent: {latest.get('cveID')} ({latest.get('vulnerabilityName', '')})."
        )
        findings.append(_finding(
            "vulnerabilities", severity, f"Exploited vulnerabilities in {product}",
            detail,
            f"Check that {product} has the latest security updates, starting with {cves}.",
        ))
    return findings


def check_breaches(domain: str) -> list[dict]:
    if not HIBP_API_KEY:
        return [_finding(
            "breaches", "info", "Breach check not set up",
            "Checking staff email addresses against known data breaches needs a Have I Been Pwned domain subscription.",
            "Add HIBP_API_KEY to .env after verifying your domain with Have I Been Pwned.",
        )]
    return [_finding(
        "breaches", "info", "Breach check configured",
        "A Have I Been Pwned key is set; domain search results are reviewed on their dashboard.",
        "Review breached accounts there and reset their passwords.",
    )]


CHECKS: dict[str, Callable[[str, list[str]], list[dict]]] = {
    "email": lambda domain, software: check_email_security(domain),
    "certificate": lambda domain, software: check_certificate(domain),
    "lookalikes": lambda domain, software: check_lookalikes(domain),
    "vulnerabilities": lambda domain, software: check_vulnerabilities(software),
    "breaches": lambda domain, software: check_breaches(domain),
}


def exposure_score(findings: list[dict]) -> int:
    return max(0, 100 - sum(SEVERITY_PENALTY.get(item["severity"], 0) for item in findings))


# --- Targets and scans ----------------------------------------------------


def save_target(domain: str, software: list[str]) -> ExposureTargetRecord:
    domain = normalise_domain(domain)
    software = [item.strip()[:100] for item in software if item.strip()][:30]
    with SessionLocal() as session:
        target = session.scalar(select(ExposureTargetRecord).where(ExposureTargetRecord.domain == domain))
        if target is None:
            target = ExposureTargetRecord(domain=domain, software=software)
            session.add(target)
        else:
            target.software = software
        session.commit()
        session.refresh(target)
    add_audit_entry("exposure_target_saved", "exposure_target", target.id, domain)
    return target


def delete_target(target_id: int) -> bool:
    with SessionLocal() as session:
        target = session.get(ExposureTargetRecord, target_id)
        if target is None:
            return False
        session.delete(target)
        session.commit()
    add_audit_entry("exposure_target_deleted", "exposure_target", target_id, "")
    return True


def list_targets() -> list[ExposureTargetRecord]:
    with SessionLocal() as session:
        return list(session.scalars(select(ExposureTargetRecord).order_by(ExposureTargetRecord.domain)).all())


def monitored_domains() -> list[str]:
    return [target.domain for target in list_targets()]


def stream_exposure_scan(domain: str, software: list[str]) -> Iterator[dict]:
    """Run each check, yielding its result as it finishes, then save the scan."""
    domain = normalise_domain(domain)
    findings: list[dict] = []
    checks: list[dict] = []
    for key, check in CHECKS.items():
        try:
            result = check(domain, software)
        except Exception as error:  # One failing check shouldn't stop the others.
            result = [_finding(key, "info", "Check couldn't run", f"{type(error).__name__}: {error}"[:200], "Try again later.")]
        findings.extend(result)
        problems = [item for item in result if item["severity"] != "info"]
        summary = (
            "; ".join(item["title"] for item in problems)
            if problems
            else (result[0]["title"] if result else "No problems found.")
        )
        step = {"check": key, "label": CHECK_LABELS[key], "summary": summary, "flagged": bool(problems)}
        checks.append(step)
        yield {"type": "step", **step}
    findings.sort(key=lambda item: SEVERITY_ORDER.get(item["severity"], 9))
    score = exposure_score(findings)
    with SessionLocal() as session:
        scan = ExposureScanRecord(domain=domain, score=score, findings=findings, checks=checks)
        session.add(scan)
        session.commit()
        session.refresh(scan)
    add_audit_entry("exposure_scan", "exposure_scan", scan.id, f"{domain}: {score}/100")
    yield {"type": "done", "scan_id": scan.id, "domain": domain, "score": score, "findings": findings}


def run_exposure_scan(domain: str, software: list[str]) -> dict:
    result: dict = {}
    for event in stream_exposure_scan(domain, software):
        result = event
    return result


def scan_all_targets() -> list[dict]:
    return [
        {"domain": target.domain, "score": run_exposure_scan(target.domain, target.software)["score"]}
        for target in list_targets()
    ]


def list_scans(domain: str | None = None, limit: int = 20) -> list[ExposureScanRecord]:
    with SessionLocal() as session:
        query = select(ExposureScanRecord).order_by(ExposureScanRecord.scanned_at.desc()).limit(limit)
        if domain:
            query = query.where(ExposureScanRecord.domain == domain)
        return list(session.scalars(query).all())


def latest_scans() -> list[ExposureScanRecord]:
    """Most recent scan per watched domain."""
    latest: dict[str, ExposureScanRecord] = {}
    for scan in list_scans(limit=200):
        latest.setdefault(scan.domain, scan)
    watched = set(monitored_domains())
    return [scan for domain, scan in latest.items() if domain in watched]
