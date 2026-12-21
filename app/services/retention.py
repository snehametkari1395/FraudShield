from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select

from app.db import SessionLocal
from app.models import (
    SecurityReportRecord,
    SecurityEmailEventRecord,
)


def apply_retention_policy(retention_days: int) -> dict[str, int]:
    if retention_days < 30:
        raise ValueError("Retention period must be at least 30 days.")
    cutoff = datetime.now(timezone.utc) - timedelta(days=retention_days)
    deleted_reports = 0
    deleted_events = 0
    with SessionLocal() as session:
        for report in session.scalars(
            select(SecurityReportRecord).where(
                SecurityReportRecord.created_at < cutoff
            )
        ):
            session.delete(report)
            deleted_reports += 1
        for event in session.scalars(
            select(SecurityEmailEventRecord).where(
                SecurityEmailEventRecord.created_at < cutoff
            )
        ):
            session.delete(event)
            deleted_events += 1
        session.commit()
    return {
        "deleted_reports": deleted_reports,
        "deleted_events": deleted_events,
    }
