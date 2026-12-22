"""Risk per department, never per person.

Counts reports, scams received and "I clicked" reports per department, plus
phishing-test click and report rates. Test rates for groups smaller than
MIN_GROUP are hidden, so nobody can be singled out.
"""

from collections import defaultdict
from datetime import date, datetime, timedelta, timezone

from app.services.fraudshield import list_security_reports
from app.services.fraudshield_simulations import department_test_results

MIN_GROUP = 3
THREATS = {"Malicious", "Suspicious"}
EXCLUDED = {"Personal"}  # personal-mode checks are private, not the organisation's


def _aware(moment: datetime) -> datetime:
    return moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)


def department_risk(days: int = 90, today: date | None = None) -> list[dict]:
    today = today or date.today()
    since = datetime.combine(today - timedelta(days=days), datetime.min.time(), tzinfo=timezone.utc)
    stats: dict[str, dict] = defaultdict(lambda: {"reports": 0, "scams": 0, "malicious": 0, "clicked": 0})
    for report in list_security_reports():
        if report.department in EXCLUDED or report.verdict == "Phishing test" or _aware(report.created_at) < since:
            continue
        row = stats[report.department or "General"]
        row["reports"] += 1
        row["scams"] += report.verdict in THREATS
        row["malicious"] += report.verdict == "Malicious"
        row["clicked"] += "Reporter says they" in (report.reporter_feedback or "")
    tests = {item["department"] or "General": item for item in department_test_results()}
    result = []
    for name in sorted(set(stats) | set(tests)):
        row = {"department": name, **stats[name]}
        test = tests.get(name)
        if test and test["people"] >= MIN_GROUP:
            row.update(tested=test["people"], test_click_rate=test["click_rate"], test_report_rate=test["report_rate"])
        else:
            row.update(tested=test["people"] if test else 0, test_click_rate=None, test_report_rate=None)
        result.append(row)
    return sorted(result, key=lambda r: (r["malicious"], r["scams"], r["test_click_rate"] or 0), reverse=True)


def weekly_scams(weeks: int = 8, today: date | None = None) -> dict:
    """Scams received per department per week, for the heatmap."""
    today = today or date.today()
    monday = today - timedelta(days=today.weekday())
    starts = [monday - timedelta(weeks=n) for n in range(weeks - 1, -1, -1)]
    counts: dict[str, list[int]] = defaultdict(lambda: [0] * weeks)
    for report in list_security_reports():
        if report.department in EXCLUDED or report.verdict not in THREATS:
            continue
        day = _aware(report.created_at).date()
        for index in range(weeks - 1, -1, -1):
            if day >= starts[index]:
                if index < weeks and day < starts[index] + timedelta(days=7):
                    counts[report.department or "General"][index] += 1
                break
    return {"weeks": [f"{start:%d %b}" for start in starts], "departments": dict(sorted(counts.items()))}
