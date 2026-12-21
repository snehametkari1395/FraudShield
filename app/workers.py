import os
from datetime import datetime, timezone

from celery import Celery
from celery.schedules import crontab


REDIS_URL = os.getenv("REDIS_URL", "redis://redis:6379/0")
celery_app = Celery(
    "sentineldesk",
    broker=REDIS_URL,
    backend=REDIS_URL,
)
celery_app.conf.task_track_started = True
celery_app.conf.timezone = "UTC"
celery_app.conf.beat_schedule = {
    "daily-exposure-scan": {
        "task": "sentineldesk.daily_exposure_scan",
        "schedule": crontab(hour=5, minute=0),
    },
    "refresh-threat-feeds": {
        "task": "sentineldesk.refresh_threat_feeds",
        "schedule": crontab(minute=0, hour="*/6"),
    },
}


@celery_app.task(name="sentineldesk.daily_exposure_scan")
def daily_exposure_scan() -> dict:
    from app.db import initialize_database
    from app.services.exposure_monitor import scan_all_targets

    initialize_database()
    return {
        "scans": scan_all_targets(),
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@celery_app.task(name="sentineldesk.poll_mailbox")
def poll_mailbox() -> dict:
    gmail_configured = bool(
        os.getenv("GMAIL_CLIENT_ID")
        and os.getenv("GMAIL_CLIENT_SECRET")
    )
    microsoft_configured = bool(
        os.getenv("MICROSOFT_CLIENT_ID")
        and os.getenv("MICROSOFT_CLIENT_SECRET")
    )
    if not gmail_configured and not microsoft_configured:
        return {
            "ran": False,
            "reason": "Mailbox OAuth credentials are not configured",
            "checked_at": datetime.now(timezone.utc).isoformat(),
        }
    return {
        "ran": False,
        "reason": "Mailbox adapter implemented; live polling requires provider consent",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }


@celery_app.task(name="sentineldesk.refresh_threat_feeds")
def refresh_threat_feeds() -> dict:
    configured = [
        name
        for name, environment in (
            ("URLhaus", "URLHAUS_API_KEY"),
            ("OTX", "OTX_API_KEY"),
            ("AbuseIPDB", "ABUSEIPDB_API_KEY"),
            ("VirusTotal", "VIRUSTOTAL_API_KEY"),
        )
        if os.getenv(environment)
    ]
    return {
        "ran": bool(configured),
        "feeds": configured,
        "reason": "" if configured else "No threat-feed credentials configured",
        "checked_at": datetime.now(timezone.utc).isoformat(),
    }
