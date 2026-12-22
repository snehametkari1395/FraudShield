"""Scan the organisation's Google Workspace mailboxes for scams (read-only).

FraudShield uses a Google Cloud *service account* that a Workspace super admin
allows, once, to act for staff ("domain-wide delegation") with two read-only
scopes:

- gmail.readonly: read mail. It can't send, delete or change mail.
- admin.directory.user.readonly: list staff and their department.

It's powerful, so:
- limit it to the mailboxes you name in GOOGLE_WORKSPACE_MAILBOXES;
- tell staff that incoming mail is checked for scams.

Each new inbox message is checked by the same code checks as a reported one and
filed under the person's department from the Google directory. No email text is
sent to an AI model. Nothing is changed in the mailbox.

Settings (.env): GOOGLE_WORKSPACE_SERVICE_ACCOUNT_FILE (the key JSON),
GOOGLE_WORKSPACE_ADMIN (an admin address to read the directory as),
GOOGLE_WORKSPACE_MAILBOXES (optional, comma-separated).
"""

import base64
import json
import os
from pathlib import Path

from app.config import _env

GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
DIRECTORY_SCOPE = "https://www.googleapis.com/auth/admin.directory.user.readonly"
STATE_FILE = Path("fraudshield-gws") / "seen.json"
MAX_MAILBOXES = 500
MAX_PER_MAILBOX = 50
MAX_REMEMBERED = 20_000
REPORT_TYPE = "Google Workspace scan"


def settings() -> dict:
    return {
        "key_file": _env("GOOGLE_WORKSPACE_SERVICE_ACCOUNT_FILE").strip(),
        "admin": _env("GOOGLE_WORKSPACE_ADMIN").strip(),
        "mailboxes": [part.strip().casefold() for part in _env("GOOGLE_WORKSPACE_MAILBOXES").split(",")
                      if part.strip()],
    }


def is_configured() -> bool:
    current = settings()
    return bool(current["key_file"] and os.path.isfile(current["key_file"]) and current["admin"])


class WorkspaceClient:
    """The Google APIs the scan needs, acting for one person at a time."""

    def __init__(self):
        from google.oauth2 import service_account

        current = settings()
        self._base = service_account.Credentials.from_service_account_file(
            current["key_file"], scopes=[GMAIL_SCOPE, DIRECTORY_SCOPE])
        self._admin = current["admin"]

    def _build(self, api: str, version: str, subject: str, scope: str):
        from googleapiclient.discovery import build

        credentials = self._base.with_scopes([scope]).with_subject(subject)
        return build(api, version, credentials=credentials, cache_discovery=False)

    def users(self) -> list[dict]:
        directory = self._build("admin", "directory_v1", self._admin, DIRECTORY_SCOPE)
        people, token = [], None
        while len(people) < MAX_MAILBOXES:
            page = directory.users().list(customer="my_customer", maxResults=500, pageToken=token,
                                          projection="full", orderBy="email").execute()
            people += page.get("users", [])
            token = page.get("nextPageToken")
            if not token:
                break
        return people

    def message_ids(self, email: str, days: int, limit: int) -> list[str]:
        gmail = self._build("gmail", "v1", email, GMAIL_SCOPE)
        listing = gmail.users().messages().list(userId="me", q=f"in:inbox newer_than:{days}d",
                                                maxResults=limit).execute()
        return [item["id"] for item in listing.get("messages", [])]

    def raw_message(self, email: str, message_id: str) -> bytes:
        gmail = self._build("gmail", "v1", email, GMAIL_SCOPE)
        raw = gmail.users().messages().get(userId="me", id=message_id, format="raw").execute()
        return base64.urlsafe_b64decode(raw["raw"].encode("ascii"))


def _department(user: dict) -> str:
    for organisation in user.get("organizations") or []:
        if (organisation.get("department") or "").strip():
            return organisation["department"].strip()
    return "Unassigned"


def list_mailboxes(client) -> list[dict]:
    """Active staff with a mailbox, limited to GOOGLE_WORKSPACE_MAILBOXES when that is set."""
    wanted = settings()["mailboxes"]
    people = []
    for user in client.users():
        mail = (user.get("primaryEmail") or "").casefold()
        if not mail or user.get("suspended") or user.get("archived"):
            continue
        if wanted and mail not in wanted:
            continue
        name = (user.get("name") or {}).get("fullName") or mail
        people.append({"mail": mail, "name": name, "department": _department(user)})
    return people[:MAX_MAILBOXES]


def _seen() -> list[str]:
    try:
        return json.loads(STATE_FILE.read_text(encoding="utf-8")) if STATE_FILE.exists() else []
    except (OSError, ValueError):
        return []


def _remember(keys: list[str]) -> None:
    STATE_FILE.parent.mkdir(exist_ok=True)
    seen = list(dict.fromkeys(_seen() + keys))[-MAX_REMEMBERED:]
    STATE_FILE.write_text(json.dumps(seen), encoding="utf-8")


def scan_mailboxes(days: int = 1, per_mailbox: int = 20, client=None) -> dict:
    """Check inbox mail from the last `days` days that wasn't checked before."""
    from app.services.fraudshield import analyze_security_report, parse_eml

    if client is None:
        if not is_configured():
            raise RuntimeError("Google Workspace isn't set up: add the service account file and admin to .env.")
        client = WorkspaceClient()
    days = max(1, min(days, 7))
    per_mailbox = max(1, min(per_mailbox, MAX_PER_MAILBOX))
    seen = set(_seen())
    summary = {"mailboxes": 0, "checked": 0, "flagged": [], "errors": []}
    for person in list_mailboxes(client):
        summary["mailboxes"] += 1
        checked = []
        try:
            for message_id in client.message_ids(person["mail"], days, per_mailbox)[:per_mailbox]:
                key = f"{person['mail']}:{message_id}"
                if key in seen:
                    continue
                parsed = parse_eml(client.raw_message(person["mail"], message_id))
                headers = "\n".join(filter(None, [
                    parsed["authentication_results"] and f"Authentication-Results: {parsed['authentication_results']}",
                    parsed["return_path"] and f"Return-Path: {parsed['return_path']}",
                ]))
                report = analyze_security_report(
                    reporter_name=person["name"], department=person["department"], report_type=REPORT_TYPE,
                    subject=parsed["subject"], sender=parsed["sender"], reply_to=parsed["reply_to"],
                    body=parsed["body"], raw_headers=headers, eml_attachment_data=parsed["attachments"],
                )
                checked.append(key)
                summary["checked"] += 1
                if report.verdict in {"Malicious", "Suspicious"}:
                    summary["flagged"].append({"report_id": report.id, "mailbox": person["mail"],
                                               "department": person["department"],
                                               "subject": parsed["subject"] or "(no subject)",
                                               "verdict": report.verdict, "score": report.score})
        except Exception as error:  # noqa: BLE001 - Google raises several error types; one mailbox never stops the rest
            summary["errors"].append(f"{person['mail']}: {error.__class__.__name__}")
        _remember(checked)
        seen.update(checked)
    return summary
