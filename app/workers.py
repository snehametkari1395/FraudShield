import os
from datetime import datetime, timezone

from celery import Celery
from celery.schedules import crontab


REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
celery_app = Celery(
    "fraudshield",
    broker=REDIS_URL,
    backend=REDIS_URL,
)
celery_app.conf.task_track_started = True
celery_app.conf.timezone = "UTC"
celery_app.conf.beat_schedule = {
    "daily-exposure-scan": {
        "task": "fraudshield.daily_exposure_scan",
        "schedule": crontab(hour=5, minute=0),
    },
    "poll-mailboxes": {
        "task": "fraudshield.poll_mailbox",
        "schedule": crontab(minute="*/30"),
    },
    "refresh-threat-feeds": {
        "task": "fraudshield.refresh_threat_feeds",
        "schedule": crontab(minute=0, hour="*/6"),
    },
}


@celery_app.task(name="fraudshield.daily_exposure_scan")
def daily_exposure_scan() -> dict:
    from app.db import initialize_database
    from app.services.exposure_monitor import scan_all_targets

    initialize_database()
    return {
        "scans": scan_all_targets(),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@celery_app.task(name="fraudshield.poll_mailbox")
def poll_mailbox() -> dict:
    """Check new mail in the organisation's Microsoft 365 and Google Workspace mailboxes (read-only)."""
    from app.db import initialize_database
    from app.services import google_workspace_scan, m365_scan

    checked_at = datetime.now(timezone.utc).isoformat()
    scanners = {"microsoft_365": (m365_scan, {"hours": 2}), "google_workspace": (google_workspace_scan, {"days": 1})}
    ready = {name: item for name, item in scanners.items() if item[0].is_configured()}
    if not ready:
        return {"ran": False, "reason": "Mailbox scanning is not set up", "checked_at": checked_at}
    initialize_database()
    results = {}
    for name, (module, options) in ready.items():
        summary = module.scan_mailboxes(**options)
        results[name] = {"mailboxes": summary["mailboxes"], "checked": summary["checked"],
                         "flagged": len(summary["flagged"]), "errors": len(summary["errors"])}
    return {"ran": True, **results, "checked_at": checked_at}


@celery_app.task(name="fraudshield.refresh_threat_feeds")
def refresh_threat_feeds() -> dict:
    from app.db import initialize_database
    from app.services.threat_feeds import refresh_feeds

    initialize_database()
    return {"feeds": refresh_feeds(), "checked_at": datetime.now(timezone.utc).isoformat()}
