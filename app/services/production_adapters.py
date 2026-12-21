import os
from dataclasses import dataclass

import httpx


@dataclass(frozen=True)
class AdapterStatus:
    name: str
    enabled: bool
    mode: str
    detail: str


def adapter_statuses() -> list[AdapterStatus]:
    gmail = bool(os.getenv("GMAIL_CLIENT_ID") and os.getenv("GMAIL_CLIENT_SECRET"))
    microsoft = bool(os.getenv("MICROSOFT_CLIENT_ID") and os.getenv("MICROSOFT_CLIENT_SECRET"))
    urlhaus = bool(os.getenv("URLHAUS_API_KEY"))
    otx = bool(os.getenv("OTX_API_KEY"))
    abuseipdb = bool(os.getenv("ABUSEIPDB_API_KEY"))
    virustotal = bool(os.getenv("VIRUSTOTAL_API_KEY"))
    sandbox = bool(os.getenv("SANDBOX_API_URL") and os.getenv("SANDBOX_API_KEY"))
    siem = bool(os.getenv("SIEM_WEBHOOK_URL"))
    postgres = bool(os.getenv("POSTGRES_URL"))
    redis = bool(os.getenv("REDIS_URL"))
    langfuse = bool(os.getenv("LANGFUSE_HOST") and os.getenv("LANGFUSE_PUBLIC_KEY"))
    langsmith = bool(os.getenv("LANGSMITH_API_KEY"))
    return [
        AdapterStatus("Gmail mailbox", gmail, "Live" if gmail else "Demo", "OAuth client credentials"),
        AdapterStatus("Microsoft mailbox", microsoft, "Live" if microsoft else "Demo", "OAuth application credentials"),
        AdapterStatus("URLhaus", urlhaus, "Live" if urlhaus else "Demo", "API credential"),
        AdapterStatus("AlienVault OTX", otx, "Live" if otx else "Demo", "API credential"),
        AdapterStatus("AbuseIPDB", abuseipdb, "Live" if abuseipdb else "Demo", "API credential"),
        AdapterStatus("VirusTotal", virustotal, "Live" if virustotal else "Demo", "API credential"),
        AdapterStatus("Malware sandbox", sandbox, "Live" if sandbox else "Demo", "Sandbox URL and API key"),
        AdapterStatus("SIEM webhook", siem, "Live" if siem else "Demo", "Webhook URL"),
        AdapterStatus("PostgreSQL", postgres, "Production" if postgres else "SQLite", "POSTGRES_URL"),
        AdapterStatus("Redis workers", redis, "Production" if redis else "Disabled", "REDIS_URL"),
        AdapterStatus("Langfuse", langfuse, "Live" if langfuse else "Demo", "Host and API keys"),
        AdapterStatus("LangSmith", langsmith, "Live" if langsmith else "Demo", "LANGSMITH_API_KEY"),
    ]


def post_siem_event(event: dict) -> dict:
    webhook = os.getenv("SIEM_WEBHOOK_URL", "")
    if not webhook:
        return {"sent": False, "reason": "SIEM_WEBHOOK_URL is not configured"}
    try:
        response = httpx.post(webhook, json=event, timeout=10)
        response.raise_for_status()
        return {"sent": True, "reason": "accepted"}
    except httpx.HTTPError as error:
        return {"sent": False, "reason": error.__class__.__name__}


def submit_mailbox_report(source: str) -> dict:
    gmail = bool(os.getenv("GMAIL_CLIENT_ID") and os.getenv("GMAIL_CLIENT_SECRET"))
    microsoft = bool(
        os.getenv("MICROSOFT_CLIENT_ID")
        and os.getenv("MICROSOFT_CLIENT_SECRET")
    )
    if source == "gmail" and gmail:
        return {
            "accepted": False,
            "reason": "Gmail OAuth is configured but mailbox polling is not executed without a consent flow.",
        }
    if source == "microsoft" and microsoft:
        return {
            "accepted": False,
            "reason": "Microsoft OAuth is configured but Graph polling is not executed without a consent flow.",
        }
    return {
        "accepted": False,
        "reason": "Mailbox adapter credentials are missing.",
    }


def submit_sandbox_attachment(filename: str, sha256: str) -> dict:
    sandbox_url = os.getenv("SANDBOX_API_URL", "")
    sandbox_key = os.getenv("SANDBOX_API_KEY", "")
    if not sandbox_url or not sandbox_key:
        return {
            "submitted": False,
            "reason": "Malware sandbox credentials are missing.",
            "filename": filename,
            "sha256": sha256,
        }
    try:
        response = httpx.post(
            sandbox_url,
            headers={"Authorization": f"Bearer {sandbox_key}"},
            json={"filename": filename, "sha256": sha256},
            timeout=10,
        )
        response.raise_for_status()
        return {
            "submitted": True,
            "reason": "submitted",
            "response": response.json(),
        }
    except (httpx.HTTPError, ValueError) as error:
        return {
            "submitted": False,
            "reason": error.__class__.__name__,
        }


def lookup_virustotal_hash(sha256: str) -> dict:
    api_key = os.getenv("VIRUSTOTAL_API_KEY", "")
    if not api_key:
        return {"queried": False, "reason": "VIRUSTOTAL_API_KEY is missing"}
    try:
        response = httpx.get(
            f"https://www.virustotal.com/api/v3/files/{sha256}",
            headers={"x-apikey": api_key},
            timeout=10,
        )
        if response.status_code == 404:
            return {"queried": True, "found": False}
        response.raise_for_status()
        payload = response.json()
        attributes = payload.get("data", {}).get("attributes", {})
        return {
            "queried": True,
            "found": True,
            "malicious": attributes.get("last_analysis_stats", {}).get("malicious", 0),
            "suspicious": attributes.get("last_analysis_stats", {}).get("suspicious", 0),
        }
    except (httpx.HTTPError, ValueError) as error:
        return {"queried": False, "reason": error.__class__.__name__}


def send_browser_push(subscription: dict, title: str, body: str) -> dict:
    public_key = os.getenv("VAPID_PUBLIC_KEY", "")
    private_key = os.getenv("VAPID_PRIVATE_KEY", "")
    if not public_key or not private_key:
        return {
            "sent": False,
            "reason": "VAPID_PUBLIC_KEY and VAPID_PRIVATE_KEY are missing",
        }
    try:
        from pywebpush import webpush, WebPushException

        webpush(
            subscription_info=subscription,
            data=body,
            vapid_private_key=private_key,
            vapid_claims={"sub": "mailto:security@example.invalid"},
        )
        return {"sent": True, "reason": "accepted"}
    except ImportError:
        return {"sent": False, "reason": "pywebpush is not installed"}
    except Exception as error:
        return {"sent": False, "reason": error.__class__.__name__}


def lookup_abuseipdb_ip(ip: str) -> dict:
    api_key = os.getenv("ABUSEIPDB_API_KEY", "")
    if not api_key:
        return {"queried": False, "reason": "ABUSEIPDB_API_KEY is missing"}
    try:
        response = httpx.get(
            "https://api.abuseipdb.com/api/v2/check",
            headers={"Key": api_key, "Accept": "application/json"},
            params={"ipAddress": ip, "maxAgeInDays": 90},
            timeout=10,
        )
        response.raise_for_status()
        data = response.json().get("data", {})
        return {
            "queried": True,
            "abuse_confidence": data.get("abuseConfidenceScore", 0),
            "country": data.get("countryCode"),
        }
    except (httpx.HTTPError, ValueError) as error:
        return {"queried": False, "reason": error.__class__.__name__}
