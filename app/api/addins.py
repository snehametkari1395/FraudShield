"""'Report to FraudShield' buttons for Outlook and Gmail.

- POST /fraudshield/addin/report: the add-ins send the open email here and
  show the plain answer. Needs FRAUDSHIELD_API_KEY: the server refuses add-in
  reports until a key is set, because add-ins reach it over the internet.
- GET /addin/outlook/...: the Outlook add-in's task pane, script, icons and a
  manifest that points at this server (FRAUDSHIELD_PUBLIC_URL).

The Gmail add-on lives in integrations/gmail_addon (Google Apps Script).
"""

from pathlib import Path
from xml.sax.saxutils import escape

from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, Response

from app.config import FRAUDSHIELD_PUBLIC_URL, _env
from app.services.threat_classifier import THREAT_TYPES

router = APIRouter()
ADDIN_DIR = Path(__file__).resolve().parents[2] / "integrations" / "outlook_addin"
MAX_FIELD = {"subject": 500, "sender": 320, "reply_to": 320, "body": 100_000, "raw_headers": 50_000,
             "reporter": 255, "department": 100}
ANSWERS = {
    "Malicious": ("Don't click anything", "This is a scam. Delete it; the security team has been told."),
    "Suspicious": ("Be careful", "This looks like a scam. Don't click links or open attachments."),
    "Needs review": ("Not sure yet", "Something about it is unusual. The security team will take a look."),
    "No threats found": ("Looks safe", "We found nothing wrong. Thanks for checking."),
    "Phishing test": ("Well spotted!", "This was a practice test from IT."),
}
# Outlook on the web and desktop show the task pane in a frame from these sites.
OFFICE_FRAME_ANCESTORS = (
    "https://*.office.com https://*.office365.com https://*.outlook.com https://outlook.live.com "
    "https://*.officeapps.live.com https://*.microsoft.com"
)
TASKPANE_CSP = (
    "default-src 'self'; script-src 'self' https://appsforoffice.microsoft.com; "
    "style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; "
    f"frame-ancestors 'self' {OFFICE_FRAME_ANCESTORS}"
)


@router.post("/fraudshield/addin/report")
def addin_report(report: dict):
    # The key itself is checked by the API middleware for every POST once it is set.
    if not _env("FRAUDSHIELD_API_KEY"):
        raise HTTPException(status_code=503, detail="Set FRAUDSHIELD_API_KEY on the server before connecting add-ins.")
    from app.services.fraudshield import analyze_security_report

    fields = {name: str(report.get(name) or "")[:limit] for name, limit in MAX_FIELD.items()}
    if not (fields["body"].strip() or fields["subject"].strip()):
        raise HTTPException(status_code=422, detail="The email is empty.")
    source = "Gmail add-on" if str(report.get("source", "")).casefold() == "gmail" else "Outlook add-in"
    record = analyze_security_report(
        reporter_name=fields["reporter"] or source,
        department=fields["department"] or "Reported via add-in",
        report_type=source,
        subject=fields["subject"],
        sender=fields["sender"],
        reply_to=fields["reply_to"],
        body=fields["body"],
        raw_headers=fields["raw_headers"],
    )
    headline, message = ANSWERS.get(record.verdict, ("Checked", ""))
    category = THREAT_TYPES.get(record.threat_category or "", {})
    signs = [item["title"] for item in sorted(record.indicators or [], key=lambda i: -int(i.get("points", 0)))[:3]
             if int(item.get("points", 0)) > 0]
    return {
        "report_id": record.id,
        "verdict": record.verdict,
        "score": record.score,
        "headline": headline,
        "message": message,
        "scam_type": category.get("label", "") if record.verdict in {"Malicious", "Suspicious"} else "",
        "advice": category.get("advice", "") if record.verdict in {"Malicious", "Suspicious"} else "",
        "warning_signs": signs,
        "in_campaign": bool(record.campaign_id),
    }


def _taskpane_file(name: str, media_type: str) -> FileResponse:
    response = FileResponse(ADDIN_DIR / name, media_type=media_type)
    response.headers["Content-Security-Policy"] = TASKPANE_CSP
    return response


@router.get("/addin/outlook/taskpane.html", include_in_schema=False)
def outlook_taskpane():
    return _taskpane_file("taskpane.html", "text/html")


@router.get("/addin/outlook/taskpane.js", include_in_schema=False)
def outlook_script():
    return _taskpane_file("taskpane.js", "text/javascript")


@router.get("/addin/outlook/icon-{size}.png", include_in_schema=False)
def outlook_icon(size: int):
    if size not in {16, 32, 64, 80, 128}:
        raise HTTPException(status_code=404)
    return FileResponse(ADDIN_DIR / f"icon-{size}.png", media_type="image/png")


@router.get("/addin/outlook/manifest.xml", include_in_schema=False)
def outlook_manifest():
    """The add-in manifest, pointing at this server. Sideload it in Outlook (docs/INTEGRATIONS.md)."""
    template = (ADDIN_DIR / "manifest.template.xml").read_text(encoding="utf-8")
    base = escape(FRAUDSHIELD_PUBLIC_URL)
    return Response(template.replace("{BASE_URL}", base), media_type="application/xml",
                    headers={"Content-Disposition": 'attachment; filename="fraudshield-outlook-manifest.xml"'})
