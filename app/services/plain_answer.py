"""The short, everyday answer staff see after a check (add-ins, Telegram bot)."""

from app.services.threat_classifier import THREAT_TYPES

ANSWERS = {
    "Malicious": ("Don't click anything", "This is a scam. Delete it; the security team has been told."),
    "Suspicious": ("Be careful", "This looks like a scam. Don't click links or open attachments."),
    "Needs review": ("Not sure yet", "Something about it is unusual. The security team will take a look."),
    "No threats found": ("No warning signs found", "We can't be sure it's safe. If it asks for money, a password or a bank change, "
                         "phone the person on a number you already have."),
    "Phishing test": ("Well spotted!", "This was a practice test from IT."),
}
FLAGGED = {"Malicious", "Suspicious"}


def shown_verdict(verdict: str) -> str:
    """The verdict as people read it. Reports are stored with "No threats found", which sounds like a
    promise; the checks can only say that they saw no warning signs."""
    return "No warning signs" if verdict == "No threats found" else verdict


def plain_answer(record) -> dict:
    headline, message = ANSWERS.get(record.verdict, ("Checked", ""))
    category = THREAT_TYPES.get(record.threat_category or "", {}) if record.verdict in FLAGGED else {}
    signs = [
        item["title"]
        for item in sorted(record.indicators or [], key=lambda i: -int(i.get("points", 0)))
        if int(item.get("points", 0)) > 0
    ][:3]
    return {
        "report_id": record.id,
        "verdict": record.verdict,
        "score": record.score,
        "headline": headline,
        "message": message,
        "scam_type": category.get("label", ""),
        "advice": category.get("advice", ""),
        "warning_signs": signs,
        "in_campaign": bool(record.campaign_id),
    }
