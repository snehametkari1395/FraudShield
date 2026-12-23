"""Awareness Academy: scam of the week and short quizzes from real reports.

Reported message text is untrusted: it is shortened, links are defanged, and
the UI shows it as plain text.
"""

import random
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from app.db import SessionLocal
from app.models import QuizAttemptRecord, SecurityReportRecord
from app.services.documents import add_audit_entry
from app.services.fraudshield import URL_PATTERN, defang_url, list_security_reports
from app.services.threat_classifier import THREAT_TYPES

SAFE_EXAMPLES = [
    {
        "subject": "Team meeting moved to Thursday",
        "sender": "Ward manager <manager@your-hospital.example>",
        "body": "Hi all, this week's team meeting is moved to Thursday 14:00 in room 2.04. No action needed.",
        "why": "It comes from a colleague's usual address, asks for nothing, and has no link or attachment.",
    },
    {
        "subject": "Your payslip is available",
        "sender": "HR <hr@your-hospital.example>",
        "body": "Your December payslip is now available in the HR portal you normally use. We will never ask for your password by email.",
        "why": "It points you to the portal you already use instead of a link, and asks for no details.",
    },
    {
        "subject": "Reminder: fire safety training",
        "sender": "Training team <training@your-hospital.example>",
        "body": "The annual fire safety training is due by the end of the month. Book a slot through the intranet training calendar.",
        "why": "No urgency or threats, no link to click, and it refers to a system you already know.",
    },
    {
        "subject": "Lab results ready for ward 3",
        "sender": "Laboratory <lab@your-hospital.example>",
        "body": "The results for this morning's samples are in the lab system. Please review them there as usual.",
        "why": "It comes from the hospital's own domain and sends you to the system you always use, not to a link.",
    },
    {
        "subject": "Your parcel was delivered",
        "sender": "Courier notifications",
        "body": "Your parcel was delivered to the post room at 10:42. No action needed.",
        "why": "It only tells you something, asks for no payment or details, and has no link.",
    },
    {
        "subject": "Car park B closed on Saturday",
        "sender": "Facilities <facilities@your-hospital.example>",
        "body": "Car park B is closed this Saturday for resurfacing. Please use car park C.",
        "why": "A plain notice from a known team: no urgency, no request, no link.",
    },
]

ACTION_QUESTIONS = [
    {
        "prompt": "A supplier emails new bank details for next week's invoice. What do you do?",
        "options": [
            "Update the details and pay as normal",
            "Phone the supplier on a number you already have to confirm",
            "Reply to the email to ask if it's genuine",
        ],
        "answer": 1,
        "explanation": "Replying reaches the attacker. Only a phone call to a number you already trust confirms a bank change.",
    },
    {
        "prompt": "You clicked a link and typed your password before noticing the site looked odd. What first?",
        "options": [
            "Wait and see if anything happens",
            "Change your password now and tell IT",
            "Delete the email so nobody finds out",
        ],
        "answer": 1,
        "explanation": "Changing the password quickly stops the attacker using it. Telling IT protects everyone else.",
    },
    {
        "prompt": "Your manager emails: \"I'm in a meeting, buy 5 gift cards and send me the codes.\" What do you do?",
        "options": [
            "Buy them quickly, it sounds urgent",
            "Check with your manager in person or by phone first",
            "Buy one card to be safe",
        ],
        "answer": 1,
        "explanation": "Gift-card requests by email are a classic boss-fraud trick. Always check through another channel.",
    },
    {
        "prompt": "A QR code on a letter says \"scan to avoid a parking fine\". What's safest?",
        "options": [
            "Scan it and pay the fine",
            "Look up the authority's official website yourself",
            "Scan it but don't enter card details",
        ],
        "answer": 1,
        "explanation": "QR codes hide where they lead. Going to the official website yourself avoids fake payment pages.",
    },
    {
        "prompt": "Your phone keeps showing sign-in approval requests you didn't start. What do you do?",
        "options": [
            "Approve one so they stop",
            "Deny them and tell IT straight away",
            "Ignore them, they'll stop",
        ],
        "answer": 1,
        "explanation": "Someone has your password and hopes you'll approve by mistake. Deny, then IT can reset your password.",
    },
    {
        "prompt": "A caller says they're from IT and asks for the code your authenticator app shows. What do you do?",
        "options": [
            "Read it out, they're from IT",
            "Hang up and call IT on the number you know",
            "Give it if they know your name",
        ],
        "answer": 1,
        "explanation": "Real IT staff never ask for your codes. The code lets the caller sign in as you.",
    },
    {
        "prompt": "An email from \"HR\" asks you to open an attached Excel file and \"enable content\". What's safest?",
        "options": [
            "Enable content to read it",
            "Don't enable it; check with HR another way",
            "Forward it to colleagues to check",
        ],
        "answer": 1,
        "explanation": "\"Enable content\" runs macros, a common way to install malware. Ask HR through a channel you trust.",
    },
    {
        "prompt": "A patient's relative emails asking for test results and says it's urgent. What do you do?",
        "options": [
            "Send the results by email",
            "Follow the hospital's identity checks before sharing anything",
            "Send only a summary",
        ],
        "answer": 1,
        "explanation": "Scammers pose as relatives to get patient data. Identity checks protect the patient.",
    },
    {
        "prompt": "A text says your bank card is blocked and gives a link to unblock it. What do you do?",
        "options": [
            "Tap the link",
            "Open your bank's app or call the number on your card",
            "Reply STOP",
        ],
        "answer": 1,
        "explanation": "Banks don't unblock cards through texted links. Use the app or the number you already have.",
    },
    {
        "prompt": "You find a USB stick labelled \"Salaries 2027\" in the car park. What do you do?",
        "options": [
            "Plug it in to find the owner",
            "Hand it to IT without plugging it in",
            "Throw it away",
        ],
        "answer": 1,
        "explanation": "Dropped USB sticks are a known trick to run malware. IT can check it safely.",
    },
    {
        "prompt": "An email says your mailbox is full and you must sign in to get more space. What's the warning sign?",
        "options": [
            "It mentions your mailbox",
            "It asks you to sign in through a link in the email",
            "It has a logo",
        ],
        "answer": 1,
        "explanation": "Signing in through an emailed link is how passwords get stolen. Go to the portal you normally use.",
    },
    {
        "prompt": "Someone you don't know walks behind you through a staff-only door. What's best?",
        "options": [
            "Let it go, they look busy",
            "Politely ask who they're visiting or point them to reception",
            "Hold the door for them",
        ],
        "answer": 1,
        "explanation": "\"Tailgating\" gets people into secure areas. A friendly question is enough.",
    },
]


def _snippet(text: str, limit: int = 240) -> str:
    text = URL_PATTERN.sub(lambda match: defang_url(match.group(0)), " ".join((text or "").split()))
    return text[:limit] + ("…" if len(text) > limit else "")


def _scam_reports(reports: list[SecurityReportRecord]) -> list[SecurityReportRecord]:
    return [
        report for report in reports
        if report.threat_category in THREAT_TYPES
        and report.verdict not in {"Phishing test", "Benign"}
    ]


def scam_of_the_week(now: datetime | None = None) -> dict | None:
    """The most reported scam type in the last 7 days (or 30 if the week was quiet)."""
    now = now or datetime.now(timezone.utc)
    reports = _scam_reports(list_security_reports())

    def created(report):
        value = report.created_at
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)

    for days in (7, 30):
        recent = [r for r in reports if created(r) >= now - timedelta(days=days)]
        if recent:
            break
    else:
        return None
    category, count = Counter(r.threat_category for r in recent).most_common(1)[0]
    examples = [r for r in recent if r.threat_category == category]
    example = max(examples, key=lambda r: r.score)
    spec = THREAT_TYPES[category]
    return {
        "category": category,
        "label": spec["label"],
        "count": count,
        "days": days,
        "departments": sorted({r.department for r in examples}),
        "example_subject": _snippet(example.subject, 120),
        "example_sender": defang_url(example.sender or "Unknown sender"),
        "example_body": _snippet(example.raw_content, 600),
        "risk_level": example.risk_level,
        "warning_signs": [item["title"] for item in (example.indicators or [])][:5],
        "advice": spec["advice"],
    }


def build_quiz(seed: int, length: int = 5) -> list[dict]:
    """Mix of 'scam or safe?', 'what kind of scam?' and 'what do you do?' questions."""
    rng = random.Random(seed)
    scams = _scam_reports(list_security_reports())
    rng.shuffle(scams)
    questions: list[dict] = []

    for report in scams[:2]:
        questions.append({
            "prompt": "Real message reported here. Scam or safe?",
            "message": {
                "sender": defang_url(report.sender or "Unknown sender"),
                "subject": _snippet(report.subject, 120),
                "body": _snippet(report.raw_content),
            },
            "options": ["Scam", "Safe"],
            "answer": 0,
            "explanation": "Warning signs: " + (
                "; ".join(item["title"] for item in (report.indicators or [])[:4]) or "it matched a known scam pattern"
            ) + ".",
        })
    safe = rng.choice(SAFE_EXAMPLES)
    questions.append({
        "prompt": "Scam or safe?",
        "message": {"sender": safe["sender"], "subject": safe["subject"], "body": safe["body"]},
        "options": ["Scam", "Safe"],
        "answer": 1,
        "explanation": safe["why"],
    })
    if scams:
        report = scams[-1]
        correct = THREAT_TYPES[report.threat_category]["label"]
        others = [spec["label"] for key, spec in THREAT_TYPES.items() if key != report.threat_category]
        options = [correct, *rng.sample(others, 2)]
        rng.shuffle(options)
        questions.append({
            "prompt": "What kind of scam is this real reported message?",
            "message": {
                "sender": defang_url(report.sender or "Unknown sender"),
                "subject": _snippet(report.subject, 120),
                "body": _snippet(report.raw_content),
            },
            "options": options,
            "answer": options.index(correct),
            "explanation": f"It's {correct.lower()}. {THREAT_TYPES[report.threat_category]['advice']}",
        })
    actions = ACTION_QUESTIONS[:]
    rng.shuffle(actions)
    for action in actions[: max(1, length - len(questions))]:
        # Shuffle the answers too, so the right one isn't always in the same place.
        order = list(range(len(action["options"])))
        rng.shuffle(order)
        questions.append({
            **action,
            "options": [action["options"][i] for i in order],
            "answer": order.index(action["answer"]),
        })
    return questions[:length]


def record_quiz_attempt(username: str, department: str, correct: int, total: int) -> None:
    with SessionLocal() as session:
        session.add(QuizAttemptRecord(
            username=username, department=department or "Unassigned", correct=correct, total=total
        ))
        session.commit()
    add_audit_entry("awareness_quiz_completed", "quiz", None, f"{department}: {correct}/{total}")


def department_quiz_scores() -> list[dict]:
    """Average quiz score per department (no names)."""
    with SessionLocal() as session:
        attempts = session.scalars(select(QuizAttemptRecord)).all()
    totals: dict[str, list[int]] = defaultdict(lambda: [0, 0, 0])
    for attempt in attempts:
        bucket = totals[attempt.department]
        bucket[0] += attempt.correct
        bucket[1] += attempt.total
        bucket[2] += 1
    return sorted(
        (
            {"department": dep, "score": correct / total if total else 0.0, "attempts": count}
            for dep, (correct, total, count) in totals.items()
        ),
        key=lambda item: item["score"],
    )
