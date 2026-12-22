import io
import json
from datetime import datetime, timezone

from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfgen import canvas

from app.services.fraudshield import (
    list_analyst_feedback,
    list_incidents,
    list_security_campaigns,
    list_security_reports,
)


def build_fraudshield_json_report() -> bytes:
    reports = list_security_reports()
    campaigns = list_security_campaigns()
    incidents = list_incidents()
    feedback = list_analyst_feedback()
    payload = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "summary": {
            "reports": len(reports),
            "high_risk": sum(item.risk_level == "high" for item in reports),
            "campaigns": len(campaigns),
            "incidents": len(incidents),
            "open_incidents": sum(item.status == "Open" for item in incidents),
        },
        "reports": [
            {
                "id": item.id,
                "department": item.department,
                "sender": item.sender,
                "subject": item.subject,
                "risk_level": item.risk_level,
                "score": item.score,
                "verdict": item.verdict,
                "indicators": item.indicators,
                "mitre": item.mitre_techniques,
            }
            for item in reports
        ],
        "campaigns": [
            {
                "id": item.id,
                "title": item.title,
                "severity": item.severity,
                "report_count": item.report_count,
                "departments": item.department_count,
            }
            for item in campaigns
        ],
        "feedback": [
            {
                "report_id": item.report_id,
                "predicted": item.predicted_verdict,
                "analyst": item.analyst_verdict,
                "notes": item.notes,
            }
            for item in feedback
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=True).encode("utf-8")


def build_fraudshield_pdf_report() -> bytes:
    payload = json.loads(build_fraudshield_json_report())
    buffer = io.BytesIO()
    pdf = canvas.Canvas(buffer, pagesize=A4)
    width, height = A4
    y = height - 50
    pdf.setTitle("FraudShield Management Report")
    pdf.setFont("Helvetica-Bold", 18)
    pdf.drawString(50, y, "FraudShield Management Report")
    y -= 34
    pdf.setFont("Helvetica", 10)
    pdf.drawString(
        50,
        y,
        f"Generated: {payload['generated_at']}",
    )
    y -= 30
    summary = payload["summary"]
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(50, y, "Executive summary")
    y -= 20
    pdf.setFont("Helvetica", 10)
    for label, value in summary.items():
        pdf.drawString(50, y, f"{label.replace('_', ' ').title()}: {value}")
        y -= 16
    y -= 12
    pdf.setFont("Helvetica-Bold", 12)
    pdf.drawString(50, y, "Highest-risk reports")
    y -= 20
    pdf.setFont("Helvetica", 9)
    reports = sorted(
        payload["reports"],
        key=lambda item: item["score"],
        reverse=True,
    )
    for report in reports[:15]:
        line = (
            f"#{report['id']} | {report['department']} | "
            f"{report['risk_level']} | score {report['score']} | "
            f"{report['verdict']}"
        )
        pdf.drawString(50, y, line[:120])
        y -= 14
        if y < 50:
            pdf.showPage()
            y = height - 50
    pdf.save()
    return buffer.getvalue()
