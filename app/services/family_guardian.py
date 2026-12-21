"""Personal mode helpers: a trusted family contact and the alerts they would get.

SentinelDesk does not send texts or emails yet. Alerts are recorded so the
person (and a demo) can see exactly what the contact would have been told.
"""

import copy
from datetime import date, timedelta

from sqlalchemy import select

from app.db import SessionLocal
from app.models import NotificationRecord, SecurityReportRecord
from app.services.app_settings import get_setting, save_settings
from app.services.documents import list_obligations

PERSONAL_DEPARTMENT = "Personal"
RISKY = {"Malicious", "Suspicious"}


def _category(username: str) -> str:
    return f"guardian:{username}"[:40]


def get_guardian(username: str) -> dict | None:
    return (get_setting("family_guardians") or {}).get(username)


def set_guardian(username: str, name: str, relation: str = "", phone: str = "") -> None:
    name = name.strip()
    guardians = copy.deepcopy(get_setting("family_guardians") or {})
    if name:
        guardians[username] = {"name": name[:80], "relation": relation.strip()[:40], "phone": phone.strip()[:40]}
    else:
        guardians.pop(username, None)
    save_settings({"family_guardians": guardians}, username)


def record_guardian_alert(username: str, display_name: str, reason: str, report_id: int | None = None) -> NotificationRecord | None:
    """Record what the trusted contact would be told. Returns None when no contact is set."""
    guardian = get_guardian(username)
    if guardian is None:
        return None
    first = (display_name or username).split()[0]
    with SessionLocal() as session:
        record = NotificationRecord(
            category=_category(username),
            title=f"{guardian['name']} would be told: {first} {reason}",
            detail=f"report:{report_id}" if report_id else "",
            severity="high",
            status="Unread",
        )
        session.add(record)
        session.commit()
        session.refresh(record)
        return record


def list_guardian_alerts(username: str, limit: int = 10) -> list[NotificationRecord]:
    with SessionLocal() as session:
        return list(session.scalars(
            select(NotificationRecord)
            .where(NotificationRecord.category == _category(username))
            .order_by(NotificationRecord.created_at.desc())
            .limit(limit)
        ).all())


def personal_checks(display_name: str, limit: int = 10) -> list[SecurityReportRecord]:
    with SessionLocal() as session:
        return list(session.scalars(
            select(SecurityReportRecord)
            .where(
                SecurityReportRecord.department == PERSONAL_DEPARTMENT,
                SecurityReportRecord.reporter_name == display_name,
            )
            .order_by(SecurityReportRecord.created_at.desc())
            .limit(limit)
        ).all())


def bills_due(owner: str, days: int = 30, today: date | None = None) -> list[dict]:
    """Open bills due within `days`, plus anything already overdue."""
    today = today or date.today()
    horizon = today + timedelta(days=days)
    return [
        {"id": item.id, "provider": item.provider or "Unknown", "amount": item.amount,
         "currency": item.currency, "due": item.due_date, "days_left": (item.due_date - today).days}
        for item in list_obligations(owner=owner)
        if item.status in {"Open", "Needs review"} and item.due_date <= horizon
    ]


EXAMPLE_BILLS = (
    ("Stadtwerke (electricity)", "Bill", 84.50, 5),
    ("Telekom (phone and internet)", "Bill", 39.99, -2),
    ("Home insurance", "Insurance", 212.00, 19),
)


def load_example_bills(owner: str, today: date | None = None) -> int:
    """Add a few made-up bills to one person's workspace, for trying personal mode."""
    from app.services.documents import create_obligation

    today = today or date.today()
    for provider, kind, amount, days in EXAMPLE_BILLS:
        create_obligation(provider, kind, amount, "EUR", today + timedelta(days=days), owner=owner)
    return len(EXAMPLE_BILLS)
