"""Phishing awareness tests (simulations).

The security team picks a harmless template and a list of staff. Each person
gets a unique training link. If they click it they land on a short training
page; if they report the email through FraudShield instead, that counts as a
success. Results are shown per department so training can be targeted.

No real email is sent by this module: the analyst page shows each person's
message preview so it can be delivered through the organisation's own mail
tooling. Sender domains use the reserved ``.example`` TLD.
"""

import html
import re
import secrets
from collections import defaultdict
from datetime import datetime, timezone

from sqlalchemy import select

from app.config import FRAUDSHIELD_PUBLIC_URL
from app.db import SessionLocal
from app.models import PhishingSimulationRecord, SimulationTargetRecord
from app.services.documents import add_audit_entry

SIMULATION_STATUSES = ["Draft", "Running", "Completed"]
TOKEN_PATTERN = re.compile(r"/simulation/([A-Za-z0-9_-]{12,64})")

SIMULATION_TEMPLATES: dict[str, dict] = {
    "password_expiry": {
        "label": "Password expires today (fake IT support)",
        "sender": "IT Service Desk <it-support@helpdesk-portal.example>",
        "subject": "Action required: your password expires today",
        "body": (
            "Hello {name},\n\n"
            "Your network password expires in 2 hours. To keep access to email "
            "and patient systems, confirm your password now:\n\n{link}\n\n"
            "If you do not act today your account will be locked.\n\n"
            "IT Service Desk"
        ),
        "red_flags": [
            "Urgent deadline and a threat (\"your account will be locked\").",
            "The sender domain is not your organisation's real domain.",
            "Real IT teams never ask you to confirm your password through a link.",
        ],
    },
    "shared_document": {
        "label": "Shared document (fake file share)",
        "sender": "Document Share <no-reply@docs-share-online.example>",
        "subject": "{name}, a document was shared with you: Updated shift rota",
        "body": (
            "Hi {name},\n\n"
            "A colleague shared \"Updated shift rota - December.xlsx\" with you.\n\n"
            "Open document: {link}\n\n"
            "You may need to sign in with your work account to view it."
        ),
        "red_flags": [
            "It doesn't say which colleague shared the file.",
            "It asks you to sign in after clicking a link in an email.",
            "The sender is an outside file-sharing domain, not your usual one.",
        ],
    },
    "invoice_change": {
        "label": "Supplier bank details changed (fake invoice)",
        "sender": "Accounts <accounts@medsupply-invoices.example>",
        "subject": "Updated bank details for your next payment",
        "body": (
            "Dear {name},\n\n"
            "Please note our bank account has changed. Use the new details for "
            "the attached invoice, which is due tomorrow. Download the updated "
            "invoice and bank letter here:\n\n{link}\n\n"
            "Kind regards,\nAccounts Receivable"
        ),
        "red_flags": [
            "A change of bank details by email is the classic invoice-fraud trick.",
            "Pressure to pay quickly (\"due tomorrow\").",
            "Always confirm bank changes by phoning the supplier on a number you already have.",
        ],
    },
    "parcel_delivery": {
        "label": "Missed parcel delivery",
        "sender": "Parcel Service <tracking@parcel-redelivery.example>",
        "subject": "We could not deliver your parcel",
        "body": (
            "Hello {name},\n\n"
            "We tried to deliver a parcel to your workplace today. Choose a new "
            "delivery slot within 24 hours or it will be returned:\n\n{link}\n\n"
            "A small redelivery fee may apply."
        ),
        "red_flags": [
            "You weren't expecting a parcel.",
            "Short deadline and a small fee are used to rush you into paying.",
            "The link goes to an unknown domain, not the courier's real website.",
        ],
    },
    "boss_gift_cards": {
        "label": "Boss asks for gift cards (CEO fraud)",
        "sender": "Dr. Weber <director.weber.office@freemail-mailbox.example>",
        "subject": "Quick favour, {name}",
        "body": (
            "Hi {name},\n\n"
            "I'm stuck in meetings all day and need a favour. Can you buy five 100 EUR "
            "gift cards for a staff thank-you? Keep it between us for now, it's a surprise.\n\n"
            "Details of which cards to buy are here: {link}\n\n"
            "Thanks, Dr. Weber"
        ),
        "red_flags": [
            "A senior person writing from a private freemail address, not the work one.",
            "Secrecy (\"keep it between us\") and gift cards are classic boss-fraud signs.",
            "Check any unusual request in person or by phone before doing anything.",
        ],
    },
    "mailbox_full": {
        "label": "Mailbox full, sign in for more space",
        "sender": "Mail Administrator <postmaster@mail-quota-center.example>",
        "subject": "Your mailbox is 99% full",
        "body": (
            "Dear {name},\n\n"
            "Your mailbox has reached its limit and new emails, including patient "
            "messages, will be rejected. Sign in to increase your storage for free:\n\n{link}\n\n"
            "Mail Administrator"
        ),
        "red_flags": [
            "\"Mail Administrator\" from an outside domain, not your IT team.",
            "It tries to scare you about losing important messages.",
            "Never sign in through a link in an email; use the portal you normally use.",
        ],
    },
    "hr_salary_update": {
        "label": "Salary update from HR (fake document)",
        "sender": "HR Department <hr-payroll@staff-portal-docs.example>",
        "subject": "Confidential: 2027 salary adjustment for {name}",
        "body": (
            "Hello {name},\n\n"
            "Your salary adjustment letter for 2027 is ready. Please review and sign it "
            "by Friday:\n\n{link}\n\n"
            "HR Department"
        ),
        "red_flags": [
            "Money and \"confidential\" in the subject make you curious and hurried.",
            "HR letters come through the HR system you know, not an outside link.",
            "The sender domain isn't your organisation's.",
        ],
    },
    "voicemail": {
        "label": "New voicemail (fake audio message)",
        "sender": "Voice Mail <voicemail@cloud-phone-notify.example>",
        "subject": "You have 1 new voicemail (0:42)",
        "body": (
            "Hello {name},\n\n"
            "You received a new voicemail from an external number.\n\n"
            "Listen to message: {link}\n\n"
            "This message will be deleted in 24 hours."
        ),
        "red_flags": [
            "Voicemail by email from a service your hospital doesn't use.",
            "A deadline (\"deleted in 24 hours\") to rush you.",
            "Listening shouldn't require clicking an unknown link or signing in.",
        ],
    },
}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def training_link(token: str) -> str:
    return f"{FRAUDSHIELD_PUBLIC_URL}/simulation/{token}"


def _clean_targets(targets: list[dict]) -> list[dict[str, str]]:
    cleaned: list[dict[str, str]] = []
    seen: set[str] = set()
    for item in targets:
        name = " ".join(str(item.get("name") or "").split())[:255]
        email = str(item.get("email") or "").strip().lower()[:255]
        department = " ".join(str(item.get("department") or "").split())[:120] or "Unassigned"
        if not name:
            continue
        if email and "@" not in email:
            raise ValueError(f"'{email}' is not a valid email address.")
        key = email or name.casefold()
        if key in seen:
            continue
        seen.add(key)
        cleaned.append({"name": name, "email": email, "department": department})
    return cleaned


def create_simulation(
    name: str,
    template_key: str,
    targets: list[dict],
    created_by: str = "",
) -> PhishingSimulationRecord:
    name = " ".join(name.split())
    if not name:
        raise ValueError("Give the phishing test a name.")
    if template_key not in SIMULATION_TEMPLATES:
        raise ValueError("Unknown phishing test template.")
    people = _clean_targets(targets)
    if not people:
        raise ValueError("Add at least one person to the test.")
    with SessionLocal() as session:
        simulation = PhishingSimulationRecord(
            name=name[:255], template_key=template_key, created_by=created_by
        )
        session.add(simulation)
        session.flush()
        for person in people:
            session.add(
                SimulationTargetRecord(
                    simulation_id=simulation.id,
                    token=secrets.token_urlsafe(16),
                    **person,
                )
            )
        session.commit()
        session.refresh(simulation)
    add_audit_entry(
        "phishing_test_created", "phishing_simulation", simulation.id,
        f"{template_key} with {len(people)} people",
    )
    return simulation


def set_simulation_status(simulation_id: int, status: str, author: str = "") -> bool:
    if status not in SIMULATION_STATUSES:
        raise ValueError("Unsupported phishing test status.")
    with SessionLocal() as session:
        simulation = session.get(PhishingSimulationRecord, simulation_id)
        if simulation is None:
            return False
        simulation.status = status
        if status == "Running" and simulation.launched_at is None:
            simulation.launched_at = _now()
        session.commit()
    add_audit_entry("phishing_test_status", "phishing_simulation", simulation_id, status, actor=author)
    return True


def delete_simulation(simulation_id: int) -> bool:
    with SessionLocal() as session:
        simulation = session.get(PhishingSimulationRecord, simulation_id)
        if simulation is None:
            return False
        for target in session.scalars(
            select(SimulationTargetRecord).where(SimulationTargetRecord.simulation_id == simulation_id)
        ):
            session.delete(target)
        session.delete(simulation)
        session.commit()
    add_audit_entry("phishing_test_deleted", "phishing_simulation", simulation_id, "")
    return True


def list_simulations() -> list[PhishingSimulationRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(PhishingSimulationRecord).order_by(PhishingSimulationRecord.created_at.desc())
            ).all()
        )


def list_simulation_targets(simulation_id: int) -> list[SimulationTargetRecord]:
    with SessionLocal() as session:
        return list(
            session.scalars(
                select(SimulationTargetRecord)
                .where(SimulationTargetRecord.simulation_id == simulation_id)
                .order_by(SimulationTargetRecord.department, SimulationTargetRecord.name)
            ).all()
        )


def render_simulation_email(template_key: str, target: SimulationTargetRecord) -> dict[str, str]:
    template = SIMULATION_TEMPLATES[template_key]
    first_name = target.name.split()[0]
    values = {"name": first_name, "link": training_link(target.token)}
    return {
        "to": target.email or target.name,
        "sender": template["sender"],
        "subject": template["subject"].format(**values),
        "body": template["body"].format(**values),
    }


def _running_target(session, token: str) -> tuple[SimulationTargetRecord, PhishingSimulationRecord] | None:
    target = session.scalars(
        select(SimulationTargetRecord).where(SimulationTargetRecord.token == token)
    ).first()
    if target is None:
        return None
    simulation = session.get(PhishingSimulationRecord, target.simulation_id)
    if simulation is None:
        return None
    return target, simulation


def record_simulation_click(token: str) -> dict | None:
    """Record the first click on a training link. Returns template info for the page."""
    with SessionLocal() as session:
        found = _running_target(session, token)
        if found is None:
            return None
        target, simulation = found
        if simulation.status == "Running" and target.clicked_at is None:
            target.clicked_at = _now()
            session.commit()
            add_audit_entry("phishing_test_clicked", "phishing_simulation", simulation.id, target.department)
        return {"template_key": simulation.template_key, "simulation_id": simulation.id}


def match_simulation_report(text: str) -> dict | None:
    """If reported text contains a phishing-test link, record the report as a success."""
    for token in TOKEN_PATTERN.findall(text or ""):
        with SessionLocal() as session:
            found = _running_target(session, token)
            if found is None:
                continue
            target, simulation = found
            if simulation.status == "Running" and target.reported_at is None:
                target.reported_at = _now()
                session.commit()
                add_audit_entry("phishing_test_reported", "phishing_simulation", simulation.id, target.department)
            return {"simulation_id": simulation.id, "template_key": simulation.template_key}
    return None


def _rates(rows: list[SimulationTargetRecord]) -> dict:
    total = len(rows)
    clicked = sum(1 for row in rows if row.clicked_at)
    reported = sum(1 for row in rows if row.reported_at)
    return {
        "people": total,
        "clicked": clicked,
        "reported": reported,
        "click_rate": clicked / total if total else 0.0,
        "report_rate": reported / total if total else 0.0,
    }


def simulation_results(simulation_id: int) -> dict:
    targets = list_simulation_targets(simulation_id)
    by_department: dict[str, list[SimulationTargetRecord]] = defaultdict(list)
    for target in targets:
        by_department[target.department].append(target)
    return {
        **_rates(targets),
        "departments": [
            {"department": department, **_rates(rows)}
            for department, rows in sorted(by_department.items())
        ],
    }


def department_test_results() -> list[dict]:
    """Click and report rates per department across all launched tests (no names)."""
    with SessionLocal() as session:
        rows = session.execute(
            select(SimulationTargetRecord)
            .join(PhishingSimulationRecord, PhishingSimulationRecord.id == SimulationTargetRecord.simulation_id)
            .where(PhishingSimulationRecord.status.in_(["Running", "Completed"]))
        ).scalars().all()
    by_department: dict[str, list[SimulationTargetRecord]] = defaultdict(list)
    for row in rows:
        by_department[row.department].append(row)
    results = [{"department": dep, **_rates(items)} for dep, items in by_department.items()]
    return sorted(results, key=lambda item: item["click_rate"], reverse=True)


def training_page_html(template_key: str | None) -> str:
    """Standalone training page shown after a click. No scripts, inline CSS only."""
    template = SIMULATION_TEMPLATES.get(template_key or "")
    if template is None:
        heading = "This link is no longer active"
        flags_html = ""
        intro = "If you received a suspicious email, report it to your security team."
    else:
        heading = "This was a phishing test from your security team"
        intro = (
            "Nothing bad happened, and no information was collected beyond the click. "
            "Real attackers use emails just like this one. Here's what gave it away:"
        )
        flags_html = "<ul>" + "".join(
            f"<li>{html.escape(flag)}</li>" for flag in template["red_flags"]
        ) + "</ul>"
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>FraudShield phishing test</title>
<style>
body{{font-family:system-ui,-apple-system,Segoe UI,sans-serif;background:#f5f7fa;color:#1f2933;margin:0;padding:32px 16px}}
main{{max-width:620px;margin:0 auto;background:#fff;border-radius:12px;padding:28px 32px;box-shadow:0 1px 4px rgba(0,0,0,.08)}}
h1{{font-size:1.4rem;margin-top:0}} li{{margin:.5rem 0}}
.tip{{background:#eef6ff;border-radius:8px;padding:12px 16px;margin-top:20px}}
</style></head>
<body><main>
<p>&#128737; FraudShield</p>
<h1>{html.escape(heading)}</h1>
<p>{html.escape(intro)}</p>
{flags_html}
<div class="tip"><strong>Next time:</strong> don't click. Report the email in FraudShield
("Report a threat"). If you already entered a password on a real phishing page,
change it straight away and tell IT.</div>
</main></body></html>"""
