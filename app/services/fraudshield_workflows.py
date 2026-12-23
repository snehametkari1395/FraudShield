"""Analyst workflows on top of the FraudShield data model.

Incident lifecycle and notes, escalation of reports and campaigns into
incidents, supplier maintenance, payment-request verification against known
supplier records, report filtering, and dashboard trend aggregates.
"""

from collections import Counter
from datetime import date, datetime, timedelta, timezone
from statistics import median

from sqlalchemy import select

from app.db import SessionLocal
from app.models import (
    IncidentRecord,
    PaymentCheckRecord,
    SecurityCampaignRecord,
    SecurityReportRecord,
    SupplierRecord,
)
from app.services import documents
from app.services.documents import add_audit_entry, is_valid_iban
from app.services.fraudshield import (
    create_incident,
    extract_domain,
    extract_sender_address,
    lookalike_domain_score,
)

INCIDENT_STATUSES = ["Open", "Investigating", "Contained", "Resolved", "Closed"]
CAMPAIGN_STATUSES = ["Monitoring", "Escalated", "Closed"]
REPORT_STATUSES = ["Open", "Needs review", "Escalated", "Closed"]


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _event(text: str) -> dict[str, str]:
    return {"time": _now(), "event": text}


# --- Incidents -------------------------------------------------------------


def get_incident(incident_id: int) -> IncidentRecord | None:
    with SessionLocal() as session:
        return session.get(IncidentRecord, incident_id)


def update_incident_status(incident_id: int, status: str, author: str = "") -> bool:
    if status not in INCIDENT_STATUSES:
        raise ValueError("Unsupported incident status.")
    with SessionLocal() as session:
        incident = session.get(IncidentRecord, incident_id)
        if incident is None:
            return False
        if incident.status == status:
            return True
        previous = incident.status
        incident.status = status
        by = f" by {author}" if author else ""
        incident.timeline = [*incident.timeline, _event(f"Status changed from {previous} to {status}{by}")]
        session.commit()
    add_audit_entry("incident_status_changed", "security_incident", incident_id, f"{previous} -> {status}", actor=author)
    return True


def add_incident_note(incident_id: int, note: str, author: str = "") -> bool:
    note = " ".join(note.split())
    if not note:
        raise ValueError("Note text is required.")
    with SessionLocal() as session:
        incident = session.get(IncidentRecord, incident_id)
        if incident is None:
            return False
        who = author or "Analyst"
        incident.timeline = [*incident.timeline, _event(f"Note from {who}: {note[:2000]}")]
        session.commit()
    add_audit_entry("incident_note_added", "security_incident", incident_id, note[:200], actor=author)
    return True


def _as_utc(value: datetime | None) -> datetime | None:
    if value is None:
        return None
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


def assign_incident(
    incident_id: int,
    assignee: str,
    due_at: datetime | None,
    author: str = "",
) -> bool:
    """Set who owns an incident and when the response is due."""
    assignee = assignee.strip()
    due_at = _as_utc(due_at)
    with SessionLocal() as session:
        incident = session.get(IncidentRecord, incident_id)
        if incident is None:
            return False
        changes = []
        if assignee != (incident.assignee or ""):
            changes.append(f"assigned to {assignee}" if assignee else "unassigned")
            incident.assignee = assignee
        if due_at != _as_utc(incident.due_at):
            changes.append(f"due {due_at:%Y-%m-%d %H:%M} UTC" if due_at else "deadline removed")
            incident.due_at = due_at
        if not changes:
            return True
        by = f" by {author}" if author else ""
        incident.timeline = [*incident.timeline, _event(f"Incident {', '.join(changes)}{by}")]
        session.commit()
    add_audit_entry("incident_assigned", "security_incident", incident_id, "; ".join(changes), actor=author)
    return True


def incident_deadline_status(incident: IncidentRecord, now: datetime | None = None) -> dict:
    """Plain-language deadline state: on track, due soon (<4h), overdue or done."""
    now = now or datetime.now(timezone.utc)
    due = _as_utc(incident.due_at)
    if incident.status in {"Resolved", "Closed"}:
        return {"state": "done", "label": "Response complete", "color": "green"}
    if due is None:
        return {"state": "none", "label": "No deadline", "color": "gray"}
    remaining = due - now
    hours = abs(remaining.total_seconds()) / 3600
    span = f"{hours:.0f}h" if hours < 48 else f"{hours / 24:.0f}d"
    if remaining.total_seconds() < 0:
        return {"state": "overdue", "label": f"Overdue by {span}", "color": "red"}
    if hours < 4:
        return {"state": "due_soon", "label": f"Due in {span}", "color": "orange"}
    return {"state": "on_track", "label": f"Due in {span}", "color": "blue"}


def _update_tasks(incident_id: int, change, audit_action: str, detail: str, author: str) -> bool:
    with SessionLocal() as session:
        incident = session.get(IncidentRecord, incident_id)
        if incident is None:
            return False
        tasks = [dict(task) for task in (incident.tasks or [])]
        event = change(tasks)
        incident.tasks = tasks
        if event:
            by = f" by {author}" if author else ""
            incident.timeline = [*incident.timeline, _event(f"{event}{by}")]
        session.commit()
    add_audit_entry(audit_action, "security_incident", incident_id, detail[:200], actor=author)
    return True


def add_incident_task(incident_id: int, text: str, author: str = "") -> bool:
    text = " ".join(text.split())[:300]
    if not text:
        raise ValueError("Task text is required.")

    def change(tasks):
        tasks.append({"text": text, "done": False})
        return f"Task added: {text}"

    return _update_tasks(incident_id, change, "incident_task_added", text, author)


def set_incident_task_done(incident_id: int, index: int, done: bool, author: str = "") -> bool:
    def change(tasks):
        if not 0 <= index < len(tasks):
            raise ValueError("Task no longer exists.")
        if tasks[index].get("done") == done:
            return ""
        tasks[index]["done"] = done
        tasks[index]["done_by"] = author if done else ""
        return f"Task {'completed' if done else 'reopened'}: {tasks[index]['text']}"

    return _update_tasks(incident_id, change, "incident_task_updated", f"#{index} done={done}", author)


def remove_incident_task(incident_id: int, index: int, author: str = "") -> bool:
    def change(tasks):
        if not 0 <= index < len(tasks):
            raise ValueError("Task no longer exists.")
        removed = tasks.pop(index)
        return f"Task removed: {removed['text']}"

    return _update_tasks(incident_id, change, "incident_task_removed", f"#{index}", author)


def task_progress(incident: IncidentRecord) -> tuple[int, int]:
    tasks = incident.tasks or []
    return sum(1 for task in tasks if task.get("done")), len(tasks)


def _mark_reports_escalated(session, report_ids: list[int]) -> None:
    for report_id in report_ids:
        report = session.get(SecurityReportRecord, report_id)
        if report is not None and report.status != "Closed":
            report.status = "Escalated"


def create_incident_from_report(report_id: int, author: str = "") -> IncidentRecord:
    with SessionLocal() as session:
        report = session.get(SecurityReportRecord, report_id)
        if report is None:
            raise ValueError("Security report no longer exists.")
        title = f"Report #{report.id}: {report.subject or report.report_type}"
        evidence = "; ".join(item.get("title", "") for item in (report.indicators or [])[:5])
        summary = (
            f"Escalated from a {report.report_type.lower()} reported by "
            f"{report.reporter_name or 'staff'} ({report.department}). "
            f"Sender: {report.sender or 'unknown'}. Risk score {report.score}/100."
            + (f" Evidence: {evidence}." if evidence else "")
        )
        severity = report.risk_level
    incident = create_incident(title, summary, severity, [report_id])
    with SessionLocal() as session:
        _mark_reports_escalated(session, [report_id])
        session.commit()
    if author:
        add_incident_note(incident.id, "Created from a security report.", author)
    add_audit_entry("incident_created_from_report", "security_report", report_id, f"Incident #{incident.id}", actor=author)
    return get_incident(incident.id) or incident


CLICK_ACTIONS = {
    "opened the link": False,
    "typed a password": True,
    "opened an attachment": True,
    "shared bank or card details": True,
    "replied to the sender": False,
}


def report_click(report_id: int, actions: list[str], author: str = "") -> IncidentRecord | None:
    """A staff member says they acted on a reported message.

    The report goes to the security team; typing a password, opening an
    attachment or sharing bank details opens an incident straight away.
    """
    unknown = set(actions) - set(CLICK_ACTIONS)
    if unknown:
        raise ValueError(f"Unknown action(s): {', '.join(sorted(unknown))}")
    note = "Reporter says they " + (", ".join(actions) if actions else "clicked something") + "."
    with SessionLocal() as session:
        report = session.get(SecurityReportRecord, report_id)
        if report is None:
            raise ValueError("Security report no longer exists.")
        report.reporter_feedback = "\n".join(filter(None, [report.reporter_feedback, note]))
        if report.status == "Closed":
            report.status = "Needs review"
        session.commit()
    add_audit_entry("reporter_clicked", "security_report", report_id, note, actor=author)
    if any(CLICK_ACTIONS[action] for action in actions):
        incident = create_incident_from_report(report_id, author=author)
        add_incident_note(incident.id, note, author or "staff")
        return incident
    return None


def create_incident_from_campaign(campaign_id: int, author: str = "") -> IncidentRecord:
    with SessionLocal() as session:
        campaign = session.get(SecurityCampaignRecord, campaign_id)
        if campaign is None:
            raise ValueError("Campaign no longer exists.")
        report_ids = list(
            session.scalars(
                select(SecurityReportRecord.id).where(
                    SecurityReportRecord.campaign_id == campaign_id
                )
            ).all()
        )
        title = f"Campaign: {campaign.title}"
        summary = (
            f"{campaign.report_count} related reports across "
            f"{campaign.department_count} department(s). {campaign.summary}"
        )
        severity = campaign.severity
    incident = create_incident(title, summary, severity, report_ids)
    with SessionLocal() as session:
        _mark_reports_escalated(session, report_ids)
        campaign = session.get(SecurityCampaignRecord, campaign_id)
        if campaign is not None:
            campaign.status = "Escalated"
        session.commit()
    if author:
        add_incident_note(incident.id, "Created from a correlated campaign.", author)
    add_audit_entry("incident_created_from_campaign", "security_campaign", campaign_id, f"Incident #{incident.id}", actor=author)
    return get_incident(incident.id) or incident


def update_campaign_status(campaign_id: int, status: str) -> bool:
    if status not in CAMPAIGN_STATUSES:
        raise ValueError("Unsupported campaign status.")
    with SessionLocal() as session:
        campaign = session.get(SecurityCampaignRecord, campaign_id)
        if campaign is None:
            return False
        campaign.status = status
        session.commit()
    add_audit_entry("campaign_status_changed", "security_campaign", campaign_id, status)
    return True


# --- Reports ---------------------------------------------------------------


def get_security_report(report_id: int) -> SecurityReportRecord | None:
    with SessionLocal() as session:
        return session.get(SecurityReportRecord, report_id)


def filter_security_reports(
    reports: list[SecurityReportRecord],
    risk_levels: list[str] | None = None,
    statuses: list[str] | None = None,
    departments: list[str] | None = None,
    text: str = "",
    reporter: str = "",
) -> list[SecurityReportRecord]:
    """Filter reports; an empty filter list means 'all'."""
    needle = text.casefold().strip()
    result = []
    for report in reports:
        if risk_levels and report.risk_level not in risk_levels:
            continue
        if statuses and report.status not in statuses:
            continue
        if departments and report.department not in departments:
            continue
        if reporter and report.reporter_name.casefold() != reporter.casefold():
            continue
        if needle and needle not in " ".join(
            [report.subject, report.sender, report.reply_to, report.raw_content[:2000]]
        ).casefold():
            continue
        result.append(report)
    return result


def report_status_message(report: SecurityReportRecord) -> str:
    """Plain-language status for the staff member who sent the report."""
    if report.verdict == "Phishing test":
        return "Well spotted! This was a phishing test from your security team. Reporting it was exactly right."
    if report.verdict == "No threats found" and report.status != "Escalated":
        return "Checked: no warning signs found, but we can't be sure it's safe. The security team may still review it."
    if report.status == "Closed" or report.verdict == "Benign":
        return "Reviewed: the security team found this message safe."
    if report.status == "Escalated" or report.verdict == "Malicious":
        return "Confirmed threat: the security team is handling it. Do not interact with the message."
    if report.verdict == "Suspicious":
        return "Treated as suspicious: do not click links or reply while it is reviewed."
    return "Received: waiting for analyst review."


# --- Suppliers -------------------------------------------------------------


def _clean(values: list[str], transform) -> list[str]:
    cleaned: list[str] = []
    for item in values:
        item = transform(item.strip())
        if item and item not in cleaned:
            cleaned.append(item)
    return cleaned


def update_supplier(
    supplier_id: int,
    name: str,
    domains: list[str],
    ibans: list[str],
    contacts: list[str],
) -> SupplierRecord:
    name = name.strip()
    if not name:
        raise ValueError("Supplier name is required.")
    clean_ibans = _clean(ibans, lambda value: value.replace(" ", "").upper())
    invalid = [item for item in clean_ibans if not is_valid_iban(item)]
    if invalid:
        raise ValueError(f"Invalid IBAN checksum: {', '.join('****' + item[-4:] for item in invalid)}")
    with SessionLocal() as session:
        supplier = session.get(SupplierRecord, supplier_id)
        if supplier is None:
            raise ValueError("Supplier no longer exists.")
        clash = session.scalar(
            select(SupplierRecord).where(
                SupplierRecord.name == name, SupplierRecord.id != supplier_id
            )
        )
        if clash is not None:
            raise ValueError("Another supplier already has that name.")
        supplier.name = name
        supplier.known_domains = _clean(domains, str.casefold)
        supplier.known_ibans = clean_ibans
        supplier.known_contacts = _clean(contacts, lambda value: value)
        supplier.updated_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(supplier)
    add_audit_entry("supplier_updated", "supplier", supplier_id, name)
    return supplier


def delete_supplier(supplier_id: int) -> bool:
    with SessionLocal() as session:
        supplier = session.get(SupplierRecord, supplier_id)
        if supplier is None:
            return False
        name = supplier.name
        session.delete(supplier)
        session.commit()
    add_audit_entry("supplier_deleted", "supplier", supplier_id, name)
    return True


def _find_supplier(name: str) -> SupplierRecord | None:
    wanted = name.casefold().strip()
    if not wanted:
        return None
    with SessionLocal() as session:
        suppliers = list(session.scalars(select(SupplierRecord)).all())
    exact = [item for item in suppliers if item.name.casefold() == wanted]
    if exact:
        return exact[0]
    partial = [
        item for item in suppliers
        if wanted in item.name.casefold() or item.name.casefold() in wanted
    ]
    return partial[0] if len(partial) == 1 else None


def verify_payment_request(
    supplier_name: str,
    iban: str = "",
    sender: str = "",
    amount: float | None = None,
) -> dict:
    """Compare a payment request with supplier records and saved documents.

    Returns a verdict (verified, caution, or high_risk) with the findings that
    led to it. This is a triage aid: always confirm changed payment details
    through a known phone number or contact, never through the request itself.
    """
    findings: list[dict[str, str]] = []
    supplier = _find_supplier(supplier_name)
    known_ibans: set[str] = set()
    known_domains: set[str] = set()
    amounts: list[float] = []
    if supplier is not None:
        known_ibans.update(supplier.known_ibans or [])
        known_domains.update(supplier.known_domains or [])
        amounts.extend(
            float(item["amount"]) for item in (supplier.amount_history or [])
            if isinstance(item, dict) and item.get("amount") is not None
        )
    for profile in documents.list_provider_profiles():
        if supplier_name and (
            supplier_name.casefold() in profile.display_name.casefold()
            or profile.display_name.casefold() in supplier_name.casefold()
        ):
            known_ibans.update(profile.observed_ibans or [])
            known_domains.update(profile.observed_domains or [])
            amounts.extend(
                float(item["amount"]) for item in (profile.amount_history or [])
                if isinstance(item, dict) and item.get("amount") is not None
            )

    if supplier is None and not known_ibans and not known_domains:
        findings.append({
            "severity": "high",
            "title": "Unknown supplier",
            "detail": "No supplier record or saved document matches this name.",
        })

    normalized_iban = iban.replace(" ", "").upper()
    if normalized_iban:
        if not is_valid_iban(normalized_iban):
            findings.append({
                "severity": "high",
                "title": "Invalid IBAN",
                "detail": "The IBAN checksum is wrong; it may be mistyped or fabricated.",
            })
        elif known_ibans and normalized_iban not in known_ibans:
            findings.append({
                "severity": "high",
                "title": "Changed bank details",
                "detail": "This IBAN is not one the supplier has used before.",
            })
        elif normalized_iban in known_ibans:
            findings.append({
                "severity": "ok",
                "title": "Known bank details",
                "detail": "The IBAN matches the supplier's records.",
            })

    sender_domain = extract_domain(extract_sender_address(sender)) if sender else ""
    if sender_domain:
        if sender_domain in known_domains:
            findings.append({
                "severity": "ok",
                "title": "Known sender domain",
                "detail": f"{sender_domain} is a recorded supplier domain.",
            })
        elif known_domains:
            match = lookalike_domain_score(sender_domain, known_domains)
            if int(match["score"]) >= 70:
                findings.append({
                    "severity": "high",
                    "title": "Lookalike sender domain",
                    "detail": f"{sender_domain} imitates {match['match']}.",
                })
            else:
                findings.append({
                    "severity": "medium",
                    "title": "Unrecognised sender domain",
                    "detail": f"{sender_domain} is not a recorded supplier domain.",
                })

    if amount is not None and amounts:
        typical = median(amounts)
        if typical > 0 and amount > typical * 1.5:
            findings.append({
                "severity": "medium",
                "title": "Unusual amount",
                "detail": f"{amount:.2f} is well above the typical {typical:.2f}.",
            })

    severities = {item["severity"] for item in findings}
    verdict = (
        "high_risk" if "high" in severities
        else "caution" if "medium" in severities or not findings
        else "verified"
    )
    return {
        "supplier": supplier.name if supplier is not None else supplier_name,
        "verdict": verdict,
        "findings": findings,
        "advice": (
            "Matches the supplier's records. Still confirm large or first-time payments."
            if verdict == "verified"
            else "Do not pay yet. Confirm the request by calling the supplier on a "
            "number from your own records, not from this message."
        ),
    }


# --- Dashboard trends ------------------------------------------------------


def security_trends(reports: list[SecurityReportRecord], days: int = 30) -> dict:
    today = date.today()
    start = today - timedelta(days=days - 1)
    per_day: Counter[date] = Counter()
    for report in reports:
        created = report.created_at.date()
        if created >= start:
            per_day[created] += 1
    daily = [
        {"day": (start + timedelta(days=offset)).isoformat(), "reports": per_day[start + timedelta(days=offset)]}
        for offset in range(days)
    ]
    risk = Counter(report.risk_level for report in reports)
    departments = Counter(report.department for report in reports)
    return {
        "daily": daily,
        "risk": [{"risk": level.title(), "reports": risk.get(level, 0)} for level in ("high", "medium", "low")],
        "departments": [
            {"department": name, "reports": count} for name, count in departments.most_common(8)
        ],
        "this_week": sum(item["reports"] for item in daily[-7:]),
        "previous_week": sum(item["reports"] for item in daily[-14:-7]),
    }


# --- Payment checks and decisions -------------------------------------------

PAYMENT_DECISIONS = ("Pending", "Paid", "Fraud confirmed", "Genuine change")


def mask_iban(iban: str) -> str:
    iban = (iban or "").replace(" ", "").upper()
    if len(iban) < 8:
        return iban
    return f"{iban[:4]} •••• •••• {iban[-4:]}"


def check_and_record_payment(
    supplier_name: str,
    iban: str = "",
    sender: str = "",
    amount: float | None = None,
    invoice_ref: str = "",
    checked_by: str = "",
) -> PaymentCheckRecord:
    """Run verify_payment_request and keep the result, so blocked payments are tracked."""
    result = verify_payment_request(supplier_name, iban=iban, sender=sender, amount=amount)
    with SessionLocal() as session:
        record = PaymentCheckRecord(
            supplier_name=result["supplier"] or supplier_name,
            sender=sender.strip()[:255],
            iban=iban.replace(" ", "").upper()[:64],
            amount=amount,
            invoice_ref=invoice_ref.strip()[:100],
            verdict=result["verdict"],
            findings=result["findings"],
            decision="Pending" if result["verdict"] != "verified" else "Paid",
            checked_by=checked_by,
        )
        session.add(record)
        session.commit()
        session.refresh(record)
    if record.verdict == "verified" and amount:
        _remember_amount(record.supplier_name, amount)
    add_audit_entry(
        "payment_checked", "payment_check", record.id,
        f"{record.supplier_name}: {record.verdict}",
        actor=checked_by,
    )
    return record


def _remember_amount(supplier_name: str, amount: float) -> None:
    supplier = _find_supplier(supplier_name)
    if supplier is None:
        return
    with SessionLocal() as session:
        stored = session.get(SupplierRecord, supplier.id)
        stored.amount_history = [
            *(stored.amount_history or []),
            {"amount": float(amount), "date": date.today().isoformat()},
        ][-50:]
        session.commit()


def decide_payment_check(check_id: int, decision: str, author: str) -> PaymentCheckRecord:
    """Record the human decision after phoning the supplier.

    Fraud confirmed: the sender domain becomes a threat indicator and an
    incident is opened. Genuine change: the new IBAN (and sender domain) are
    added to the supplier's record so future invoices match.
    """
    if decision not in {"Fraud confirmed", "Genuine change"}:
        raise ValueError("Unsupported decision.")
    with SessionLocal() as session:
        check = session.get(PaymentCheckRecord, check_id)
        if check is None:
            raise ValueError("Payment check no longer exists.")
        if check.decision != "Pending":
            raise ValueError(f"Already decided: {check.decision}.")
        check.decision = decision
        check.decided_by = author
        check.decided_at = datetime.now(timezone.utc)
        session.commit()
        session.refresh(check)
    sender_domain = extract_domain(extract_sender_address(check.sender)) if check.sender else ""
    if decision == "Fraud confirmed":
        from app.services.fraudshield import add_threat_indicator

        if sender_domain:
            add_threat_indicator("domain", sender_domain, f"Payment fraud: {check.supplier_name}", 90)
        amount = f" for {check.amount:,.2f}" if check.amount else ""
        create_incident(
            f"Payment fraud attempt: {check.supplier_name}",
            f"A payment request{amount} asked to pay {mask_iban(check.iban) or 'an unknown account'}"
            f" from {check.sender or 'an unknown sender'}. Confirmed as fraud by {author} after "
            "calling the supplier. Payment was blocked.",
            "high",
            [],
        )
    else:
        supplier = _find_supplier(check.supplier_name)
        if supplier is not None:
            with SessionLocal() as session:
                stored = session.get(SupplierRecord, supplier.id)
                if check.iban and check.iban not in (stored.known_ibans or []):
                    stored.known_ibans = [*(stored.known_ibans or []), check.iban]
                if sender_domain and sender_domain not in (stored.known_domains or []):
                    stored.known_domains = [*(stored.known_domains or []), sender_domain]
                session.commit()
            if check.amount:
                _remember_amount(check.supplier_name, check.amount)
    add_audit_entry("payment_decided", "payment_check", check_id, decision, actor=author)
    return check


def list_payment_checks(supplier_name: str | None = None, limit: int = 100) -> list[PaymentCheckRecord]:
    with SessionLocal() as session:
        query = select(PaymentCheckRecord).order_by(PaymentCheckRecord.created_at.desc()).limit(limit)
        if supplier_name:
            query = query.where(PaymentCheckRecord.supplier_name == supplier_name)
        return list(session.scalars(query).all())


def money_protected(days: int = 30, now: datetime | None = None) -> dict:
    """Amounts of payments that were stopped (high risk, not later confirmed genuine)."""
    now = now or datetime.now(timezone.utc)
    cutoff = now - timedelta(days=days)
    stopped = [
        check for check in list_payment_checks(limit=1000)
        if check.verdict == "high_risk"
        and check.decision != "Genuine change"
        and (check.created_at if check.created_at.tzinfo else check.created_at.replace(tzinfo=timezone.utc)) >= cutoff
    ]
    return {
        "amount": sum(check.amount or 0 for check in stopped),
        "count": len(stopped),
        "confirmed": sum(1 for check in stopped if check.decision == "Fraud confirmed"),
    }


def supplier_summary(supplier: SupplierRecord) -> dict:
    """Usual amount, last check and current status for the suppliers table."""
    amounts = [
        float(item["amount"]) for item in (supplier.amount_history or [])
        if isinstance(item, dict) and item.get("amount") is not None
    ]
    checks = list_payment_checks(supplier.name, limit=20)
    latest = checks[0] if checks else None
    if latest is None:
        status = ("No checks yet", "gray")
    elif latest.decision == "Pending" and latest.verdict == "high_risk":
        status = ("Bank change blocked" if any(f["title"] == "Changed bank details" for f in latest.findings) else "Payment blocked", "red")
    elif latest.decision == "Fraud confirmed":
        status = ("Fraud confirmed", "red")
    elif latest.verdict == "caution" and latest.decision == "Pending":
        title = next((f["title"] for f in latest.findings if f["severity"] == "medium"), "Needs confirmation")
        status = (title, "orange")
    else:
        status = ("Matches records", "green")
    return {
        "usual_amount": median(amounts) if amounts else None,
        "last_check": latest.created_at if latest else None,
        "status": status,
        "checks": len(checks),
    }
