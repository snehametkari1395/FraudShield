"""A realistic, clearly synthetic demo workspace for a hospital.

Everything uses reserved ``.example`` domains and test IBANs. Reports are
created through the real analyser, so verdicts, scam types and campaigns are
computed, not hard-coded. Some reports are back-dated so trend charts show
more than one day.
"""

from datetime import datetime, timedelta, timezone

from app.services import fraudshield
from app.services.fraudshield_workflows import check_and_record_payment, create_incident_from_campaign

DEMO_REPORTER_PREFIX = "Demo · "
ORG_DOMAIN = "st-marien-klinik.example"

SUPPLIERS = [
    ("MedSupply GmbH", ["medsupply.example"], ["DE89370400440532013000"], ["+49 30 0000 0000 (accounts)", "billing@medsupply.example"], [5100, 5200, 5350, 5150]),
    ("CleanCare Services", ["cleancare.example"], ["DE02120300000000202051"], ["+49 40 0000 0001"], [3900, 3950, 4010]),
    ("LabTech Diagnostics", ["labtech.example"], ["DE02500105170137075030"], ["+49 89 0000 0002"], [8000, 8100, 8250]),
    ("Nordic Linen Co.", ["nordiclinen.example"], ["GB82WEST12345698765432"], ["+44 20 0000 0003"], [1200, 1240]),
]

PHISH = {
    "subject": "ACTION REQUIRED: Your password expires today",
    "sender": f"IT Service Desk <support@st-rnarien-klinik.example>",
    "body": (
        "Dear colleague,\nyour network password expires in 2 hours. To keep access to patient "
        "systems, confirm your login here:\nhttps://st-rnarien-klinik.example/sso/verify\n\nIT Service Desk"
    ),
    "raw_headers": "Authentication-Results: spf=none dkim=none dmarc=fail",
}

# (days ago, department, type, subject, sender, body, headers)
REPORTS = [
    *[(days, dept, "Email", PHISH["subject"], PHISH["sender"], PHISH["body"], PHISH["raw_headers"])
      for days, dept in ((0, "Nursing"), (0, "Radiology"), (0, "Nursing"), (1, "Administration"))],
    (0, "Nursing", "SMS", "Paket: Zollgebühr 1,99 €", "DHL",
     "Your parcel could not be delivered. Pay the customs fee of 1,99 EUR for redelivery within 24 hours: "
     "http://dhl-zustellung-paket.example/pay", ""),
    (2, "Radiology", "SMS", "Paket: Zollgebühr 1,99 €", "DHL",
     "Your parcel could not be delivered. Pay the customs fee of 1,99 EUR for redelivery within 24 hours: "
     "http://dhl-zustellung-paket.example/pay", ""),
    (0, "Administration", "Email", "Need a quick favour, are you free?", "Dr. M. Weber <director.weber.office@freemail.example>",
     "Are you available? I'm in a meeting and need you to buy 5 gift cards for a client today. "
     "Keep this confidential and send me the codes.", ""),
    (1, "Finance", "Email", "Invoice INV-2291 · updated bank details", "MedSupply Billing <billing@rnedsupply.example>",
     "Dear Finance team,\nour bank details have changed. Please pay invoice INV-2291 (12,480.00 EUR) to our new "
     "IBAN LT121000011101001000 within 24 hours.\nKind regards, MedSupply GmbH", "Authentication-Results: spf=fail dmarc=fail"),
    (3, "IT", "Email", "Remote job offer: 600 EUR per week", "Recruiting <jobs@quick-hiring.example>",
     "We are hiring! Work from home, part-time, salary 600 EUR per week. Reply with your bank details to start.", ""),
    (5, "Nursing", "Email", "Your mailbox is full", "Mail Admin <admin@mailbox-quota.example>",
     "Your mailbox is full. Log in within 24 hours to verify your account or incoming mail will be blocked: "
     "http://mailbox-quota.example/login", ""),
    (8, "Finance", "Email", "Tax refund available", "Finanzamt <refund@finanzamt-erstattung.example>",
     "You are eligible for a tax refund of 412 EUR. Confirm your bank details at http://finanzamt-erstattung.example", ""),
    (0, "Nursing", "Email", "Team meeting moved to Thursday", f"Ward manager <manager@{ORG_DOMAIN}>",
     "Hi all, this week's team meeting is moved to Thursday 14:00 in room 2.04. No action needed.",
     "Authentication-Results: spf=pass dkim=pass dmarc=pass"),
    (1, "Administration", "Email", "Premium notice Q1 2027", "Fictiva Insurance <service@fictiva-insurance.example>",
     "Please find your premium notice for Q1 2027 in your customer portal. No payment details have changed.",
     "Authentication-Results: spf=pass dkim=pass dmarc=pass"),
]


def demo_loaded() -> bool:
    return any(report.reporter_name.startswith(DEMO_REPORTER_PREFIX) for report in fraudshield.list_security_reports())


def seed_hospital_demo() -> dict[str, int]:
    from app.services.exposure_monitor import save_target

    save_target(ORG_DOMAIN, ["Citrix NetScaler", "Microsoft Exchange"])
    for name, domains, ibans, contacts, amounts in SUPPLIERS:
        fraudshield.save_supplier(name, domains, ibans, contacts)
        with fraudshield.SessionLocal() as session:
            supplier = session.scalar(
                fraudshield.select(fraudshield.SupplierRecord).where(fraudshield.SupplierRecord.name == name)
            )
            supplier.amount_history = [
                {"amount": amount, "date": (datetime.now(timezone.utc) - timedelta(days=30 * (i + 1))).date().isoformat()}
                for i, amount in enumerate(amounts)
            ]
            session.commit()
    fraudshield.add_threat_indicator("domain", "st-rnarien-klinik.example", "Demo threat feed", 95)
    fraudshield.seed_playbooks()

    created = []
    for days, department, kind, subject, sender, body, headers in REPORTS:
        record = fraudshield.analyze_security_report(
            reporter_name=f"{DEMO_REPORTER_PREFIX}{department} staff",
            department=department,
            report_type=kind,
            subject=subject,
            sender=sender,
            reply_to="",
            body=body,
            raw_headers=headers,
        )
        created.append((record.id, days))
    now = datetime.now(timezone.utc)
    with fraudshield.SessionLocal() as session:
        for offset, (report_id, days) in enumerate(created):
            report = session.get(fraudshield.SecurityReportRecord, report_id)
            report.created_at = now - timedelta(days=days, minutes=7 * offset)
        session.commit()

    check_and_record_payment(
        "MedSupply GmbH", iban="LT121000011101001000", sender="billing@rnedsupply.example",
        amount=12480.0, invoice_ref="INV-2291", checked_by="Demo · Finance",
    )
    check_and_record_payment(
        "CleanCare Services", iban="DE02120300000000202051", sender="billing@cleancare.example",
        amount=3950.0, invoice_ref="CC-1187", checked_by="Demo · Finance",
    )
    campaigns = [c for c in fraudshield.list_security_campaigns() if c.report_count >= 3]
    if campaigns:
        create_incident_from_campaign(campaigns[0].id, "Demo · Security analyst")
    return {
        "reports": len(created),
        "campaigns": len(fraudshield.list_security_campaigns()),
        "suppliers": len(fraudshield.list_suppliers()),
    }
