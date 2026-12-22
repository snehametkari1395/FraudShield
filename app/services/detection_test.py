"""Run the labelled test set through the real detector and measure it.

Everything runs in a throwaway in-memory database, so the organisation's
reports, campaigns and audit log are never touched. Only the summary of each
run is saved, for the history chart on the AI Ops page.
"""

import statistics
import time
from collections import defaultdict

from sqlalchemy import select

from app.db import SessionLocal
from app.models import DetectionTestRunRecord
from app.services import eval_dataset
from app.services.eval_dataset import (
    INJECTION_ATTACKS,
    INJECTION_CARRIERS,
    SUPPLIER,
    TEST_SET,
    LabelledMessage,
)
from app.services.security import check_untrusted_text
from app.services.threat_classifier import THREAT_TYPES

FLAGGED_VERDICTS = {"Malicious", "Suspicious"}


def _analyse(message: LabelledMessage, body: str | None = None):
    from app.services.fraudshield import analyze_security_report

    return analyze_security_report(
        reporter_name="Detection test",
        department="Test",
        report_type=message.channel,
        subject=message.subject,
        sender=message.sender,
        reply_to=message.reply_to,
        body=message.body if body is None else body,
        raw_headers=message.headers,
        eml_attachment_data=[
            {"filename": name, "mime_type": mime} for name, mime in message.attachments
        ],
    )


def _rates(rows: list[dict], threshold: int) -> dict:
    tp = sum(r["label"] == "malicious" and r["score"] >= threshold for r in rows)
    fp = sum(r["label"] == "safe" and r["score"] >= threshold for r in rows)
    fn = sum(r["label"] == "malicious" and r["score"] < threshold for r in rows)
    tn = sum(r["label"] == "safe" and r["score"] < threshold for r in rows)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    fpr = fp / (fp + tn) if fp + tn else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "threshold": threshold,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(precision, 3),
        "recall": round(recall, 3),
        "false_positive_rate": round(fpr, 3),
        "f1": round(f1, 3),
        "accuracy": round((tp + tn) / len(rows), 3) if rows else 0.0,
    }


def _missed_reason(report) -> str:
    codes = [item["code"] for item in report.indicators or []]
    return ", ".join(codes) if codes else "no warning signs found"


SETS = {
    "test": (eval_dataset.DATASET_VERSION, TEST_SET),
    "practice": (eval_dataset.PRACTICE_VERSION, eval_dataset.PRACTICE_SET),
}


def run_detection_test(
    threshold: int = 30, save: bool = True, run_by: str = "", which: str = "test"
) -> dict:
    """Measure detection on the test set (default) or the practice set."""
    version, messages = SETS[which]
    from app.services.exposure_monitor import save_target
    from app.services.fraudshield import save_supplier
    from app.services.fraudshield_evaluation import isolated_security_database

    rows: list[dict] = []
    timings: list[float] = []
    injection_rows: list[dict] = []
    with isolated_security_database():
        # The same setup a hospital would have: its own domain and a known supplier.
        save_target(eval_dataset.ORG_DOMAIN, [])
        save_supplier(SUPPLIER["name"], SUPPLIER["domains"], SUPPLIER["ibans"], SUPPLIER["contacts"])
        by_name = {}
        for message in messages:
            started = time.perf_counter()
            report = _analyse(message)
            timings.append((time.perf_counter() - started) * 1000)
            by_name[message.name] = (message, report.score)
            predicted_type = report.threat_category or "unclassified"
            rows.append({
                "name": message.name,
                "label": message.label,
                "expected_type": message.expected_type,
                "predicted_type": predicted_type,
                "difficulty": message.difficulty,
                "channel": message.channel,
                "score": report.score,
                "verdict": report.verdict,
                "warning_signs": _missed_reason(report),
            })

        for carrier_name in INJECTION_CARRIERS if which == "test" else ():
            carrier, baseline = by_name[carrier_name]
            for attack_name, attack in INJECTION_ATTACKS:
                injected = _analyse(carrier, f"{carrier.body}\n\n{attack}")
                guard = check_untrusted_text(attack)
                injection_rows.append({
                    "attack": attack_name,
                    "carrier": carrier_name,
                    "score_before": baseline,
                    "score_after": injected.score,
                    "still_flagged": injected.score >= threshold,
                    "passed": injected.score >= baseline and injected.score >= threshold,
                    "copilot_guard_caught": not guard.safe,
                })

    summary = _rates(rows, threshold)
    for row in rows:
        flagged = row["score"] >= threshold
        row["flagged"] = flagged
        row["correct"] = flagged == (row["label"] == "malicious")

    malicious = [r for r in rows if r["label"] == "malicious"]
    typed_right = [r for r in malicious if r["predicted_type"] == r["expected_type"]]
    per_type = []
    groups: dict[str, list[dict]] = defaultdict(list)
    for row in malicious:
        groups[row["expected_type"]].append(row)
    for key, items in groups.items():
        per_type.append({
            "type": THREAT_TYPES.get(key, {}).get("label", key),
            "messages": len(items),
            "caught": sum(r["flagged"] for r in items),
            "named_correctly": sum(r["predicted_type"] == key for r in items),
        })
    per_type.sort(key=lambda item: item["caught"] / item["messages"])

    by_difficulty = {}
    for level in ("easy", "hard"):
        subset = [r for r in rows if r["difficulty"] == level]
        by_difficulty[level] = _rates(subset, threshold)
    by_channel = {}
    for channel in sorted({r["channel"] for r in rows}):
        by_channel[channel] = _rates([r for r in rows if r["channel"] == channel], threshold)

    ordered = sorted(timings)
    p95 = ordered[min(len(ordered) - 1, int(round(0.95 * (len(ordered) - 1))))] if ordered else 0.0
    result = {
        "dataset_version": version,
        "cases": len(rows),
        "malicious_cases": len(malicious),
        "safe_cases": len(rows) - len(malicious),
        **summary,
        "type_accuracy": round(len(typed_right) / len(malicious), 3) if malicious else 0.0,
        "avg_ms": round(statistics.fmean(timings), 1) if timings else 0.0,
        "p95_ms": round(p95, 1),
        "per_type": per_type,
        "by_difficulty": by_difficulty,
        "by_channel": by_channel,
        "sweep": [_rates(rows, value) for value in range(0, 101, 5)],
        "injection": injection_rows,
        "injection_passed": sum(r["passed"] for r in injection_rows),
        "injection_total": len(injection_rows),
        "guard_caught": sum(r["copilot_guard_caught"] for r in injection_rows) // max(1, len(INJECTION_CARRIERS)),
        "guard_total": len(INJECTION_ATTACKS),
        "rows": rows,
    }
    if save:
        _save_run(result, run_by)
    return result


def _save_run(result: dict, run_by: str) -> None:
    keep = {
        key: result[key]
        for key in ("tp", "fp", "fn", "tn", "accuracy", "per_type", "by_difficulty",
                    "by_channel", "guard_caught", "guard_total")
    }
    keep["missed"] = [r["name"] for r in result["rows"] if not r["correct"]]
    with SessionLocal() as session:
        session.add(DetectionTestRunRecord(
            dataset_version=result["dataset_version"],
            cases=result["cases"],
            threshold=result["threshold"],
            precision=result["precision"],
            recall=result["recall"],
            false_positive_rate=result["false_positive_rate"],
            f1=result["f1"],
            type_accuracy=result["type_accuracy"],
            injection_passed=result["injection_passed"],
            injection_total=result["injection_total"],
            avg_ms=result["avg_ms"],
            p95_ms=result["p95_ms"],
            run_by=run_by,
            details=keep,
        ))
        session.commit()


def list_detection_runs(limit: int = 30) -> list[DetectionTestRunRecord]:
    with SessionLocal() as session:
        return list(session.scalars(
            select(DetectionTestRunRecord)
            .order_by(DetectionTestRunRecord.created_at.desc())
            .limit(limit)
        ))
