"""Scan the organisation's Microsoft 365 mailboxes for scams (read-only).

FraudShield signs in as an app (no user present) with Microsoft Graph
"application" permissions that an IT admin grants once:

- Mail.Read: read mail in the mailboxes. It can't send, delete or move mail.
- User.Read.All: list staff and their department.

It's a powerful permission, so:
- limit it to the mailboxes you name in M365_MAILBOXES, and ideally also with an
  Exchange "application access policy" (see docs/INTEGRATIONS.md);
- tell staff that incoming mail is checked for scams.

Each new inbox message is checked by the same code checks as a reported one,
filed under the person's department from Microsoft Entra ID. No email text is
sent to an AI model. Nothing is changed in the mailbox.

Settings (.env): M365_TENANT_ID, M365_CLIENT_ID, M365_CLIENT_SECRET (the last
two fall back to MICROSOFT_CLIENT_ID/MICROSOFT_CLIENT_SECRET), M365_MAILBOXES.
"""

import json
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote

import httpx

from app.config import _env

GRAPH = "https://graph.microsoft.com/v1.0"
STATE_FILE = Path("fraudshield-m365") / "seen.json"
MAX_MAILBOXES = 500
MAX_PER_MAILBOX = 50
MAX_REMEMBERED = 20_000
REPORT_TYPE = "Microsoft 365 scan"


def settings() -> dict:
    return {
        "tenant": _env("M365_TENANT_ID").strip(),
        "client_id": (_env("M365_CLIENT_ID") or _env("MICROSOFT_CLIENT_ID")).strip(),
        "secret": (_env("M365_CLIENT_SECRET") or _env("MICROSOFT_CLIENT_SECRET")).strip(),
        "mailboxes": [part.strip().casefold() for part in _env("M365_MAILBOXES").split(",") if part.strip()],
    }


def is_configured() -> bool:
    current = settings()
    return bool(current["tenant"] and current["client_id"] and current["secret"])


class GraphClient:
    """The few Microsoft Graph calls the scan needs, signed in as the app."""

    def __init__(self, http: httpx.Client | None = None):
        self.http = http or httpx.Client(timeout=30)
        self._token, self._expires = "", 0.0

    def _auth(self) -> dict:
        if time.time() > self._expires - 60:
            current = settings()
            response = self.http.post(
                f"https://login.microsoftonline.com/{quote(current['tenant'])}/oauth2/v2.0/token",
                data={"grant_type": "client_credentials", "client_id": current["client_id"],
                      "client_secret": current["secret"], "scope": "https://graph.microsoft.com/.default"},
            )
            payload = response.json()
            if "access_token" not in payload:
                # Microsoft's error codes (e.g. AADSTS7000215 wrong secret) are safe to show.
                raise RuntimeError("Microsoft sign-in failed: " + str(payload.get("error_description", ""))[:200])
            self._token = payload["access_token"]
            self._expires = time.time() + int(payload.get("expires_in", 3600))
        return {"Authorization": f"Bearer {self._token}"}

    def get_json(self, url: str, params: dict | None = None) -> dict:
        response = self.http.get(url if url.startswith("https://") else GRAPH + url,
                                 params=params, headers=self._auth())
        if response.status_code == 429:  # Graph asks us to slow down
            time.sleep(min(int(response.headers.get("Retry-After", "5")), 30))
            response = self.http.get(url if url.startswith("https://") else GRAPH + url,
                                     params=params, headers=self._auth())
        response.raise_for_status()
        return response.json()

    def get_bytes(self, path: str) -> bytes:
        response = self.http.get(GRAPH + path, headers=self._auth())
        response.raise_for_status()
        return response.content


def list_mailboxes(client: GraphClient) -> list[dict]:
    """Staff with a mailbox, limited to M365_MAILBOXES when that is set."""
    wanted = settings()["mailboxes"]
    people, url = [], "/users"
    params = {"$select": "id,displayName,mail,department,accountEnabled", "$top": "999"}
    while url and len(people) < MAX_MAILBOXES:
        page = client.get_json(url, params)
        for user in page.get("value", []):
            mail = (user.get("mail") or "").casefold()
            if mail and user.get("accountEnabled", True) and (not wanted or mail in wanted):
                people.append({"id": user["id"], "name": user.get("displayName") or mail, "mail": mail,
                               "department": (user.get("department") or "").strip() or "Unassigned"})
        url, params = page.get("@odata.nextLink"), None  # the next link already carries the query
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


def scan_mailboxes(hours: int = 24, per_mailbox: int = 20, client: GraphClient | None = None) -> dict:
    """Check inbox mail from the last `hours` hours that wasn't checked before."""
    from app.services.fraudshield import analyze_security_report, parse_eml

    if client is None:
        if not is_configured():
            raise RuntimeError("Microsoft 365 isn't set up: add M365_TENANT_ID, client ID and secret to .env.")
        client = GraphClient()
    since = (datetime.now(timezone.utc) - timedelta(hours=max(1, min(hours, 24 * 7)))).strftime("%Y-%m-%dT%H:%M:%SZ")
    per_mailbox = max(1, min(per_mailbox, MAX_PER_MAILBOX))
    seen = set(_seen())
    summary = {"mailboxes": 0, "checked": 0, "flagged": [], "errors": []}
    for person in list_mailboxes(client):
        summary["mailboxes"] += 1
        checked = []
        try:
            listing = client.get_json(f"/users/{person['id']}/mailFolders/inbox/messages", {
                "$filter": f"receivedDateTime ge {since}", "$orderby": "receivedDateTime desc",
                "$select": "id", "$top": str(per_mailbox)})
            for item in listing.get("value", [])[:per_mailbox]:
                key = f"{person['id']}:{item['id']}"
                if key in seen:
                    continue
                parsed = parse_eml(client.get_bytes(f"/users/{person['id']}/messages/{item['id']}/$value"))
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
        except (httpx.HTTPError, RuntimeError, ValueError, KeyError) as error:
            # One mailbox failing (e.g. no licence, blocked by policy) never stops the rest.
            summary["errors"].append(f"{person['mail']}: {error.__class__.__name__}")
        _remember(checked)
        seen.update(checked)
    return summary
