from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.db import Base
from app.services import documents, exposure_monitor, fraudshield, fraudshield_simulations
from app.services.fraudshield import analyze_security_report


@contextmanager
def isolated_security_database() -> Iterator[None]:
    """Run security analysis against a throwaway in-memory database.

    Evaluation cases are scored by the real analyser, which saves reports;
    this keeps them out of the organisation's data.
    """
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    modules = (fraudshield, documents, fraudshield_simulations, exposure_monitor)
    originals = [module.SessionLocal for module in modules]
    for module in modules:
        module.SessionLocal = factory
    from app.services import file_reputation

    was_offline, file_reputation.OFFLINE = file_reputation.OFFLINE, True  # results mustn't depend on the internet
    try:
        yield
    finally:
        file_reputation.OFFLINE = was_offline
        for module, original in zip(modules, originals):
            module.SessionLocal = original
        engine.dispose()


@dataclass(frozen=True)
class LabelledCase:
    name: str
    malicious: bool
    subject: str
    sender: str
    reply_to: str
    body: str
    raw_headers: str


LABELLED_CASES = [
    LabelledCase(
        "credential phish",
        True,
        "Urgent account verification",
        "security@hospital-support.example",
        "verify@different.example",
        "URGENT: send your OTP and password immediately.",
        "spf=fail dkim=fail dmarc=fail",
    ),
    LabelledCase(
        "payment redirect",
        True,
        "Updated invoice payment details",
        "finance@northstar-medical.example",
        "payments@different.example",
        "Wire transfer to a new IBAN immediately.",
        "spf=fail dkim=none dmarc=fail",
    ),
    LabelledCase(
        "legitimate payroll",
        False,
        "Payroll statement available",
        "payroll@hospital.example",
        "payroll@hospital.example",
        "Your monthly payroll statement is available in the staff portal.",
        "spf=pass dkim=pass dmarc=pass",
    ),
    LabelledCase(
        "legitimate supplier",
        False,
        "Invoice 2026-001",
        "billing@northstar-medical.example",
        "billing@northstar-medical.example",
        "Please find the attached invoice for services delivered.",
        "spf=pass dkim=pass dmarc=pass",
    ),
]


def run_fraudshield_evaluation(threshold: int = 30) -> dict:
    with isolated_security_database():
        return _run_fraudshield_evaluation(threshold)


def _run_fraudshield_evaluation(threshold: int) -> dict:
    actual_positive = []
    predicted_positive = []
    false_positives = 0
    false_negatives = 0
    true_positives = 0
    true_negatives = 0
    case_results = []
    for case in LABELLED_CASES:
        report = analyze_security_report(
            reporter_name="Evaluation",
            department="Evaluation",
            report_type="Labelled email",
            subject=case.subject,
            sender=case.sender,
            reply_to=case.reply_to,
            body=case.body,
            raw_headers=case.raw_headers,
        )
        predicted = report.score >= threshold
        actual_positive.append(case.malicious)
        predicted_positive.append(predicted)
        if case.malicious and predicted:
            true_positives += 1
        elif not case.malicious and predicted:
            false_positives += 1
        elif case.malicious and not predicted:
            false_negatives += 1
        else:
            true_negatives += 1
        case_results.append({
            "name": case.name,
            "score": report.score,
            "actual_malicious": case.malicious,
            "predicted_malicious": predicted,
        })
    precision = (
        true_positives / (true_positives + false_positives)
        if true_positives + false_positives
        else 0.0
    )
    recall = (
        true_positives / (true_positives + false_negatives)
        if true_positives + false_negatives
        else 0.0
    )
    false_positive_rate = (
        false_positives / (false_positives + true_negatives)
        if false_positives + true_negatives
        else 0.0
    )
    return {
        "threshold": threshold,
        "cases": len(LABELLED_CASES),
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "false_positive_rate": round(false_positive_rate, 3),
        "true_positives": true_positives,
        "false_positives": false_positives,
        "true_negatives": true_negatives,
        "false_negatives": false_negatives,
        "case_results": case_results,
    }
