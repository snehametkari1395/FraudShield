"""One 0-100 security score for the organisation, with the reasons behind it.

Starts at 100 and subtracts capped penalties, so one problem area can't hide
the others and every lost point has a plain-language reason.
"""

from app.services.exposure_monitor import latest_scans
from app.services.fraudshield import list_incidents, list_security_campaigns, list_security_reports
from app.services.fraudshield_simulations import department_test_results
from app.services.fraudshield_workflows import incident_deadline_status


def _part(area: str, lost: float, cap: int, reason: str, page: str) -> dict:
    return {"area": area, "lost": round(min(cap, lost)), "max": cap, "reason": reason, "page": page}


def compute_security_score() -> dict:
    parts: list[dict] = []

    scans = latest_scans()
    if scans:
        average = sum(scan.score for scan in scans) / len(scans)
        problems = sum(1 for scan in scans for item in scan.findings if item["severity"] in {"high", "medium"})
        parts.append(_part(
            "Exposure", (100 - average) * 0.3, 30,
            f"{problems} weak spot(s) found on your domains." if problems else "No weak spots found on your domains.",
            "Exposure monitor",
        ))
    else:
        parts.append(_part("Exposure", 10, 30, "Your domains haven't been scanned yet.", "Exposure monitor"))

    reports = list_security_reports()
    waiting = [r for r in reports if r.risk_level == "high" and r.status in {"Open", "Needs review"}]
    parts.append(_part(
        "Unreviewed reports", len(waiting) * 5, 20,
        f"{len(waiting)} high-risk report(s) are waiting for review." if waiting else "All high-risk reports are reviewed.",
        "Report a threat",
    ))

    incidents = list_incidents()
    overdue = [i for i in incidents if incident_deadline_status(i)["state"] == "overdue"]
    parts.append(_part(
        "Incident response", len(overdue) * 10, 20,
        f"{len(overdue)} incident(s) are past their deadline." if overdue else "No incidents are overdue.",
        "Incident response",
    ))

    active = [c for c in list_security_campaigns() if c.status == "Monitoring" and c.report_count >= 2]
    parts.append(_part(
        "Active campaigns", len(active) * 5, 15,
        f"{len(active)} campaign(s) are still unhandled." if active else "No unhandled campaigns.",
        "Campaigns",
    ))

    tests = department_test_results()
    if tests:
        people = sum(item["people"] for item in tests)
        clicked = sum(item["clicked"] for item in tests)
        rate = clicked / people if people else 0.0
        parts.append(_part(
            "Staff awareness", rate * 30, 15,
            f"{rate:.0%} of staff clicked the link in phishing tests.",
            "Phishing tests",
        ))
    else:
        parts.append(_part("Staff awareness", 5, 15, "No phishing test has been run yet.", "Phishing tests"))

    score = max(0, 100 - sum(part["lost"] for part in parts))
    grade = "Good" if score >= 80 else "Needs attention" if score >= 60 else "At risk"
    color = "green" if score >= 80 else "orange" if score >= 60 else "red"
    parts.sort(key=lambda part: part["lost"], reverse=True)
    return {"score": score, "grade": grade, "color": color, "parts": parts}
