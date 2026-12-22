"""The short, everyday answer staff see after a check (add-ins, Telegram bot)."""

from app.services.threat_classifier import THREAT_TYPES

ANSWERS = {
    "Malicious": ("Don't click anything", "This is a scam. Delete it; the security team has been told."),
    "Suspicious": ("Be careful", "This looks like a scam. Don't click links or open attachments."),
    "Needs review": ("Not sure yet", "Something about it is unusual. The security team will take a look."),
    "No threats found": ("Looks safe", "We found nothing wrong. Thanks for checking."),
    "Phishing test": ("Well spotted!", "This was a practice test from IT."),
}
FLAGGED = {"Malicious", "Suspicious"}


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
