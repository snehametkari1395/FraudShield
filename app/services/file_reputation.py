"""Ask VirusTotal whether an attachment is already known to be harmful.

Only the file's SHA-256 fingerprint is sent, never the file, so no patient or
staff data leaves the hospital. Needs VIRUSTOTAL_API_KEY (a free key allows
about 4 lookups a minute); without it nothing is looked up. Answers are
remembered for an hour, so the same attachment sent to many people costs one
lookup. Evaluation runs switch lookups off so their results don't depend on
the internet.
"""

import os
import time
from collections import OrderedDict

MAX_LOOKUPS_PER_MESSAGE = 3
CACHE_SECONDS = 3600
CACHE_SIZE = 2000
OFFLINE = False  # set by evaluation runs
_cache: OrderedDict[str, tuple[float, dict]] = OrderedDict()


def is_configured() -> bool:
    return bool(os.getenv("VIRUSTOTAL_API_KEY"))


def _lookup(sha256: str) -> dict:
    from app.services.production_adapters import lookup_virustotal_hash

    now = time.time()
    cached = _cache.get(sha256)
    if cached and now - cached[0] < CACHE_SECONDS:
        return cached[1]
    result = lookup_virustotal_hash(sha256)
    if result.get("queried"):  # don't remember failures (rate limit, network), try again next time
        _cache[sha256] = (now, result)
        _cache.move_to_end(sha256)
        while len(_cache) > CACHE_SIZE:
            _cache.popitem(last=False)
    return result


def reputation_findings(filename: str, sha256: str) -> list[dict]:
    if OFFLINE or not is_configured() or len(sha256 or "") != 64:
        return []
    result = _lookup(sha256)
    if not result.get("found"):
        return []
    malicious, suspicious = int(result.get("malicious", 0)), int(result.get("suspicious", 0))
    if malicious >= 3:
        return [{"code": "attachment_known_malware", "title": "Known harmful file",
                 "detail": f"{filename} is known malware: {malicious} antivirus engines on VirusTotal flag it.",
                 "points": 70}]
    if malicious or suspicious:
        return [{"code": "attachment_flagged_by_some", "title": "Some antivirus engines flag this file",
                 "detail": f"{filename} is flagged by {malicious + suspicious} antivirus engine(s) on VirusTotal.",
                 "points": 25}]
    return []


def add_reputation(attachments: list[dict]) -> list[dict]:
    """Put VirusTotal findings first in each attachment's findings (at most 3 lookups per message)."""
    looked_up = 0
    for attachment in attachments:
        if looked_up >= MAX_LOOKUPS_PER_MESSAGE or not isinstance(attachment, dict):
            break
        if not attachment.get("sha256") or OFFLINE or not is_configured():
            continue
        looked_up += 1
        found = reputation_findings(attachment.get("filename", "attachment"), attachment["sha256"])
        if found:
            attachment["findings"] = found + list(attachment.get("findings") or [])
    return attachments
