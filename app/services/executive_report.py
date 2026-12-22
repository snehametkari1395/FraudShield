"""One-page monthly security summary for a director who is not a security expert.

Every number comes from FraudShield records. Scams nobody reported are not
counted, and the page says so.
"""

import io
from collections import Counter
from datetime import date, datetime, timezone

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.pdfgen import canvas

from app.config import ORGANISATION_NAME
from app.services.security_score import compute_security_score
from app.services.fraudshield import list_incidents, list_security_reports
from app.services.fraudshield_simulations import department_test_results
from app.services.fraudshield_workflows import incident_deadline_status, list_payment_checks
from app.services.threat_classifier import label_for

THREAT_VERDICTS = {"Malicious", "Suspicious"}


def _month_bounds(month: date) -> tuple[datetime, datetime]:
    start = datetime(month.year, month.month, 1, tzinfo=timezone.utc)
    end = datetime(month.year + (month.month == 12), month.month % 12 + 1, 1, tzinfo=timezone.utc)
    return start, end


def _previous(month: date) -> date:
    return date(month.year - (month.month == 1), (month.month - 2) % 12 + 1, 1)


def _in(moment: datetime, start: datetime, end: datetime) -> bool:
    moment = moment if moment.tzinfo else moment.replace(tzinfo=timezone.utc)
    return start <= moment < end


def _counts(month: date) -> dict:
    start, end = _month_bounds(month)
    reports = [
        r for r in list_security_reports()
        if r.verdict != "Phishing test" and _in(r.created_at, start, end)
    ]
    threats = [r for r in reports if r.verdict in THREAT_VERDICTS]
    payments = [p for p in list_payment_checks(limit=10000) if _in(p.created_at, start, end)]
    stopped = [p for p in payments if p.verdict == "high_risk" or p.decision == "Fraud confirmed"]
    incidents = [i for i in list_incidents() if _in(i.created_at, start, end)]
    return {
        "reports": len(reports),
        "threats": len(threats),
        "payments_stopped": len(stopped),
        "money_protected": sum(p.amount or 0 for p in stopped),
        "incidents": len(incidents),
        "types": Counter(label_for(r.threat_category or "unclassified") for r in threats).most_common(5),
        "departments": Counter(r.department for r in threats).most_common(3),
    }


def monthly_summary(month: date | None = None) -> dict:
    month = (month or date.today()).replace(day=1)
    now = _counts(month)
    before = _counts(_previous(month))
    score = compute_security_score()
    open_incidents = [i for i in list_incidents() if i.status != "Closed"]
    overdue = [i for i in open_incidents if incident_deadline_status(i)["state"] == "overdue"]
    tests = department_test_results()
    people = sum(item["people"] for item in tests)
    clicked = sum(item["clicked"] for item in tests)

    if now["threats"] == 0:
        headline = "No scams were reported this month."
    else:
        top = now["types"][0][0].lower() if now["types"] else "scam"
        headline = (
            f"Staff reported {now['threats']} scam(s) this month; the most common was {top}. "
            + (f"{now['payments_stopped']} suspicious payment request(s) were stopped." if now["payments_stopped"]
               else "No payment fraud attempts were recorded.")
        )

    asks = [part["reason"] for part in score["parts"] if part["lost"] > 0][:3]
    if overdue:
        asks.insert(0, f"{len(overdue)} incident(s) are past their deadline and need an owner's attention.")

    return {
        "month": month,
        "organisation": ORGANISATION_NAME,
        "headline": headline,
        "now": now,
        "before": before,
        "score": score,
        "open_incidents": len(open_incidents),
        "overdue": len(overdue),
        "click_rate": clicked / people if people else None,
        "tested_people": people,
        "asks": asks[:3] or ["Nothing urgent. Keep encouraging staff to report suspicious messages."],
    }


def _change(now: float, before: float) -> str:
    if now == before:
        return "same as last month"
    return f"{'up' if now > before else 'down'} from {before:g} last month"


def kpis(summary: dict) -> list[dict]:
    now, before = summary["now"], summary["before"]
    return [
        {"label": "Scams reported", "value": str(now["threats"]), "note": _change(now["threats"], before["threats"])},
        {"label": "Payments stopped", "value": str(now["payments_stopped"]),
         "note": f"€{now['money_protected']:,.0f} protected" if now["money_protected"] else
         _change(now["payments_stopped"], before["payments_stopped"])},
        {"label": "Incidents opened", "value": str(now["incidents"]),
         "note": f"{summary['open_incidents']} open, {summary['overdue']} overdue"},
        {"label": "Security score", "value": f"{summary['score']['score']}/100", "note": summary["score"]["grade"] + " (today)"},
    ]


def build_executive_pdf(summary: dict) -> bytes:
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    ink, muted, accent, line = HexColor("#111827"), HexColor("#6b7280"), HexColor("#0f766e"), HexColor("#e2e6ea")
    margin = 48

    pdf.setFillColor(accent)
    pdf.rect(0, height - 92, width, 92, stroke=0, fill=1)
    pdf.setFillColor(HexColor("#ffffff"))
    pdf.setFont("Helvetica-Bold", 20)
    pdf.drawString(margin, height - 50, "Security summary")
    pdf.setFont("Helvetica", 11)
    pdf.drawString(margin, height - 70, f"{summary['organisation']} · {summary['month']:%B %Y}")

    y = height - 124
    pdf.setFillColor(ink)
    pdf.setFont("Helvetica-Bold", 12)
    for row in _wrap(summary["headline"], 88):
        pdf.drawString(margin, y, row)
        y -= 16

    y -= 12
    box_width = (width - 2 * margin - 3 * 10) / 4
    for index, item in enumerate(kpis(summary)):
        x = margin + index * (box_width + 10)
        pdf.setStrokeColor(line)
        pdf.roundRect(x, y - 70, box_width, 70, 6, stroke=1, fill=0)
        pdf.setFillColor(muted)
        pdf.setFont("Helvetica", 8.5)
        pdf.drawString(x + 10, y - 18, item["label"].upper())
        pdf.setFillColor(ink)
        pdf.setFont("Helvetica-Bold", 20)
        pdf.drawString(x + 10, y - 44, item["value"])
        pdf.setFillColor(muted)
        pdf.setFont("Helvetica", 8)
        pdf.drawString(x + 10, y - 60, item["note"][:30])
    y -= 100

    def heading(text: str) -> None:
        nonlocal y
        pdf.setFillColor(ink)
        pdf.setFont("Helvetica-Bold", 12)
        pdf.drawString(margin, y, text)
        y -= 20

    heading("What kind of scams")
    types = summary["now"]["types"]
    if types:
        biggest = max(count for _, count in types)
        bar_space = width - 2 * margin - 210
        for name, count in types:
            pdf.setFillColor(ink)
            pdf.setFont("Helvetica", 10)
            pdf.drawString(margin, y, name[:34])
            pdf.setFillColor(accent)
            pdf.rect(margin + 180, y - 2, max(4, bar_space * count / biggest), 11, stroke=0, fill=1)
            pdf.setFillColor(ink)
            pdf.drawString(margin + 186 + bar_space * count / biggest, y, str(count))
            y -= 18
    else:
        pdf.setFont("Helvetica", 10)
        pdf.drawString(margin, y, "None reported.")
        y -= 18
    y -= 10

    heading("Most targeted departments")
    pdf.setFont("Helvetica", 10)
    departments = summary["now"]["departments"]
    text = ", ".join(f"{name} ({count})" for name, count in departments) or "None this month."
    pdf.setFillColor(ink)
    pdf.drawString(margin, y, text[:100])
    y -= 18
    if summary["click_rate"] is not None:
        pdf.drawString(
            margin, y,
            f"Phishing tests: {summary['click_rate']:.0%} of {summary['tested_people']} tested staff clicked the link.",
        )
        y -= 18
    y -= 12

    heading("What we need from you")
    pdf.setFont("Helvetica", 10)
    for number, ask in enumerate(summary["asks"], start=1):
        for index, row in enumerate(_wrap(ask, 92)):
            pdf.drawString(margin + (0 if index == 0 else 14), y, f"{number}. {row}" if index == 0 else row)
            y -= 14
        y -= 4

    pdf.setFillColor(muted)
    pdf.setFont("Helvetica", 8)
    pdf.drawString(margin, 40, "Counts are reports staff sent to FraudShield; scams nobody reported are not included.")
    pdf.drawString(margin, 28, f"Generated {datetime.now(timezone.utc):%d %b %Y} by FraudShield.")
    pdf.showPage()
    pdf.save()
    return buffer.getvalue()


def _wrap(text: str, width: int) -> list[str]:
    rows, current = [], ""
    for word in text.split():
        if current and len(current) + len(word) + 1 > width:
            rows.append(current)
            current = word
        else:
            current = f"{current} {word}".strip()
    return rows + ([current] if current else [])
