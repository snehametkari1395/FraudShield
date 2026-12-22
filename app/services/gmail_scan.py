"""Scan your own Gmail inbox for scams (personal mode).

- Read-only: the only permission asked is gmail.readonly, so FraudShield can
  never send, delete or change mail.
- Each new inbox message is checked by the same code checks as a pasted
  message. No email text is sent to an AI model.
- Results are saved as your personal checks; they never appear in the
  organisation's department statistics.

Setup (once): create an OAuth client of type "Desktop app" in Google Cloud,
enable the Gmail API, and save the downloaded JSON as gmail-client.json in the
project folder (or point FRAUDSHIELD_GMAIL_CLIENT_FILE at it). See docs/INTEGRATIONS.md.
"""

import base64
import json
import os
import re
from pathlib import Path

from app.config import _env

SCOPES = ["https://www.googleapis.com/auth/gmail.readonly"]
TOKEN_DIR = Path("fraudshield-gmail")
MAX_SCAN = 50
MAX_REMEMBERED = 2000


def client_file() -> str:
    return _env("FRAUDSHIELD_GMAIL_CLIENT_FILE", "gmail-client.json")


def is_configured() -> bool:
    return os.path.isfile(client_file())


def _safe(username: str) -> str:
    name = re.sub(r"[^a-z0-9_.-]", "_", (username or "").casefold())
    if not name.strip("._"):
        raise ValueError("Unknown user.")
    return name


def _token_path(username: str) -> Path:
    return TOKEN_DIR / f"{_safe(username)}.json"


def _seen_path(username: str) -> Path:
    return TOKEN_DIR / f"{_safe(username)}.seen.json"


def _credentials(username: str):
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    path = _token_path(username)
    if not path.exists():
        return None
    creds = Credentials.from_authorized_user_file(str(path), SCOPES)
    if not creds.valid and creds.expired and creds.refresh_token:
        creds.refresh(Request())
        path.write_text(creds.to_json(), encoding="utf-8")
    return creds if creds.valid else None


def is_connected(username: str) -> bool:
    try:
        return _credentials(username) is not None
    except Exception:  # a revoked or broken token counts as not connected
        return False


def connect(username: str) -> None:
    """Open Google's consent page in a browser on this computer and keep the token."""
    from google_auth_oauthlib.flow import InstalledAppFlow

    if not is_configured():
        raise RuntimeError("Gmail isn't set up yet: gmail-client.json is missing.")
    flow = InstalledAppFlow.from_client_secrets_file(client_file(), SCOPES)
    creds = flow.run_local_server(port=0, open_browser=True, timeout_seconds=180,
                                  authorization_prompt_message="", success_message=
                                  "FraudShield is connected to Gmail (read-only). You can close this tab.")
    TOKEN_DIR.mkdir(exist_ok=True)
    _token_path(username).write_text(creds.to_json(), encoding="utf-8")


def disconnect(username: str) -> None:
    """Forget the token on this computer (revoke access in your Google account to remove it fully)."""
    for path in (_token_path(username), _seen_path(username)):
        path.unlink(missing_ok=True)


def _service(username: str):
    from googleapiclient.discovery import build

    creds = _credentials(username)
    if creds is None:
        raise RuntimeError("Gmail isn't connected.")
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def _seen(username: str) -> list[str]:
    path = _seen_path(username)
    try:
        return json.loads(path.read_text(encoding="utf-8")) if path.exists() else []
    except (OSError, ValueError):
        return []


def _remember(username: str, ids: list[str]) -> None:
    TOKEN_DIR.mkdir(exist_ok=True)
    seen = list(dict.fromkeys(_seen(username) + ids))[-MAX_REMEMBERED:]
    _seen_path(username).write_text(json.dumps(seen), encoding="utf-8")


def scan_inbox(username: str, display_name: str, days: int = 7, limit: int = 20, service=None) -> list[dict]:
    """Check inbox messages from the last `days` days that weren't checked before."""
    from app.services.family_guardian import PERSONAL_DEPARTMENT
    from app.services.fraudshield import analyze_security_report, parse_eml

    service = service or _service(username)
    limit = max(1, min(limit, MAX_SCAN))
    listing = service.users().messages().list(
        userId="me", q=f"in:inbox newer_than:{max(1, min(days, 30))}d", maxResults=limit
    ).execute()
    seen = set(_seen(username))
    results, checked = [], []
    for item in listing.get("messages", []):
        message_id = item["id"]
        if message_id in seen:
            continue
        raw = service.users().messages().get(userId="me", id=message_id, format="raw").execute()
        parsed = parse_eml(base64.urlsafe_b64decode(raw["raw"].encode("ascii")))
        headers = "\n".join(filter(None, [
            parsed["authentication_results"] and f"Authentication-Results: {parsed['authentication_results']}",
            parsed["return_path"] and f"Return-Path: {parsed['return_path']}",
        ]))
        report = analyze_security_report(
            reporter_name=display_name,
            department=PERSONAL_DEPARTMENT,
            report_type="Gmail scan",
            subject=parsed["subject"],
            sender=parsed["sender"],
            reply_to=parsed["reply_to"],
            body=parsed["body"],
            raw_headers=headers,
            eml_attachment_data=parsed["attachments"],
        )
        checked.append(message_id)
        results.append({
            "report_id": report.id,
            "subject": parsed["subject"] or "(no subject)",
            "sender": parsed["sender"],
            "verdict": report.verdict,
            "score": report.score,
            "gmail_link": f"https://mail.google.com/mail/u/0/#inbox/{message_id}",
        })
    _remember(username, checked)
    return results
