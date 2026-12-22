"""What needs someone's attention right now: new campaigns, waiting approvals,
overdue incidents and signs that detection quality is drifting.

Built from existing records on each call; nothing is stored or sent.
"""

from datetime import datetime, timedelta, timezone

from app.services.detection_test import list_detection_runs
from app.services.fraudshield import list_analyst_feedback, list_incidents, list_security_campaigns
from app.services.fraudshield_workflows import incident_deadline_status

RESPONDER_ROLES = {"Admin", "Security analyst"}
DRIFT_DROP = 0.05           # recall falling by 5 points between saved test runs
DISAGREEMENT_LIMIT = 0.25   # analysts overruling more than 1 in 4 verdicts
MIN_REVIEWS = 8             # ... out of at least this many recent reviews


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def _item(key: str, kind: str, title: str, detail: str, when: datetime, page: str = "") -> dict:
    return {"key": key, "kind": kind, "title": title, "detail": detail, "time": _aware(when), "page": page}


def campaign_alerts(days: int = 7) -> list[dict]:
    since = datetime.now(timezone.utc) - timedelta(days=days)
    return [
        _item(
            f"campaign-{campaign.id}", "campaign", f"New campaign: {campaign.title}",
            f"{campaign.report_count} report(s) across {campaign.department_count} department(s)",
            campaign.created_at, "campaigns",
        )
        for campaign in list_security_campaigns()
        # One report is not a campaign; a safe look-alike group is not news.
        if campaign.report_count >= 2 and campaign.severity != "low" and _aware(campaign.created_at) >= since
    ]


def approval_alerts() -> list[dict]:
    items = []
    for incident in list_incidents():
        if incident.status == "Closed":
            continue
        waiting = [a for a in incident.proposed_actions or [] if a.get("status") == "Pending"]
        if waiting:
            items.append(_item(
                f"approval-{incident.id}-{len(waiting)}", "approval",
                f"{len(waiting)} action(s) waiting for approval",
                f"Incident #{incident.id}: {incident.title}", incident.created_at, "incidents",
            ))
    return items


def overdue_alerts(username: str) -> list[dict]:
    items = []
    for incident in list_incidents():
        if incident.status == "Closed" or incident.assignee != username:
            continue
        if incident_deadline_status(incident)["state"] == "overdue":
            items.append(_item(
                f"overdue-{incident.id}", "overdue", "Your incident is past its deadline",
                f"Incident #{incident.id}: {incident.title}", incident.due_at or incident.created_at, "incidents",
            ))
    return items


def drift_alerts() -> list[dict]:
    items = []
    runs = [run for run in list_detection_runs(limit=10) if "practice" not in run.dataset_version]
    if len(runs) >= 2:
        latest, previous = runs[0], runs[1]
        if previous.recall - latest.recall >= DRIFT_DROP:
            items.append(_item(
                f"drift-recall-{latest.id}", "drift", "Detection got worse",
                f"Scams caught fell from {previous.recall:.0%} to {latest.recall:.0%} in the last test run",
                latest.created_at, "ai_ops",
            ))
        if latest.false_positive_rate - previous.false_positive_rate >= DRIFT_DROP:
            items.append(_item(
                f"drift-fpr-{latest.id}", "drift", "More false alarms",
                f"False alarms rose from {previous.false_positive_rate:.0%} to "
                f"{latest.false_positive_rate:.0%} in the last test run",
                latest.created_at, "ai_ops",
            ))
    since = datetime.now(timezone.utc) - timedelta(days=30)
    reviews = [item for item in list_analyst_feedback() if _aware(item.created_at) >= since]
    if len(reviews) >= MIN_REVIEWS:
        overruled = sum(1 for item in reviews if item.analyst_verdict != item.predicted_verdict)
        if overruled / len(reviews) > DISAGREEMENT_LIMIT:
            items.append(_item(
                f"drift-review-{len(reviews)}-{overruled}", "drift", "Analysts often disagree with the verdict",
                f"{overruled} of {len(reviews)} reviews in 30 days changed the verdict",
                max(_aware(item.created_at) for item in reviews), "ai_ops",
            ))
    return items


def notifications_for(username: str, role: str) -> list[dict]:
    items = campaign_alerts()
    if role in RESPONDER_ROLES or role == "Finance":
        items += approval_alerts() + overdue_alerts(username)
    if role in RESPONDER_ROLES:
        items += drift_alerts()
    return sorted(items, key=lambda item: item["time"], reverse=True)


def seen_keys(username: str) -> set[str]:
    from app.services.app_settings import get_setting

    return set((get_setting("notifications_seen") or {}).get(username, []))


def mark_seen(username: str, keys: set[str]) -> None:
    """Remember read notifications across sign-ins (last 300 per person)."""
    import copy

    from app.services.app_settings import get_setting, save_settings

    everyone = copy.deepcopy(get_setting("notifications_seen") or {})
    merged = list(dict.fromkeys([*everyone.get(username, []), *sorted(keys)]))[-300:]
    everyone[username] = merged
    save_settings({"notifications_seen": everyone}, username)


def attention_counts() -> dict[str, int]:
    """Numbers for the sidebar badges: things waiting for a person to act."""
    from app.services.fraudshield_workflows import list_payment_checks

    pending_actions = sum(
        1
        for incident in list_incidents()
        if incident.status != "Closed"
        for action in incident.proposed_actions or []
        if action.get("status") == "Pending"
    )
    return {
        "approvals": pending_actions,
        # Same rule as campaign_alerts: a single report is not a campaign.
        "campaigns": sum(
            1 for campaign in list_security_campaigns()
            if campaign.status == "Monitoring" and campaign.report_count >= 2
        ),
        "payments": sum(1 for check in list_payment_checks() if check.decision == "Pending"),
    }
