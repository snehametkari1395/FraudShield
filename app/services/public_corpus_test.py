"""Detection on real, public emails (not written by us).

- Phishing: Jose Nazario's phishing corpus, CC-BY-4.0
  (https://monkey.org/~jose/phishing/), e.g. the file "phishing-2024".
- Normal mail: Apache SpamAssassin public corpus, "easy ham"
  (https://spamassassin.apache.org/old/publiccorpus/20030228_easy_ham.tar.bz2).

Download both yourself, then:
    python -m app.services.public_corpus_test PHISHING_MBOX EASY_HAM_TAR_BZ2 [--sample 250]

The emails are read as data only: archives are read in memory, nothing is
unpacked to disk, opened or run. Everything runs in a throwaway database. The
report contains only counts and warning-sign names, never email text, because
these are real people's messages.
"""

from __future__ import annotations

import mailbox
import random
import sys
import tarfile
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

THRESHOLD = 30
MAX_BYTES = 2_000_000


def load_mbox(path: str) -> list[bytes]:
    messages = []
    for message in mailbox.mbox(path, create=False):
        raw = message.as_bytes()
        # The first message of each Nazario file is a mail-system placeholder, not phishing.
        if b"MAILER-DAEMON" in raw[:600] and b"FOLDER INTERNAL DATA" in raw[:2000]:
            continue
        if len(raw) <= MAX_BYTES:
            messages.append(raw)
    return messages


def load_tar(path: str) -> list[bytes]:
    messages = []
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            if not member.isfile() or member.name.rsplit("/", 1)[-1] == "cmds" or member.size > MAX_BYTES:
                continue
            handle = archive.extractfile(member)  # read in memory; nothing is written to disk
            if handle is not None:
                messages.append(handle.read())
    return messages


def _analyse(raw: bytes):
    from app.services.fraudshield import analyze_security_report, parse_eml

    parsed = parse_eml(raw)
    headers = "\n".join(filter(None, [
        parsed["authentication_results"] and f"Authentication-Results: {parsed['authentication_results']}",
        parsed["return_path"] and f"Return-Path: {parsed['return_path']}",
    ]))
    # The same fields a mailbox scan or an uploaded .eml passes in.
    return analyze_security_report(
        reporter_name="Public corpus test", department="Test", report_type="Email",
        subject=parsed["subject"], sender=parsed["sender"], reply_to=parsed["reply_to"],
        body=parsed["body"], raw_headers=headers, eml_attachment_data=parsed["attachments"],
    )


def run_public_corpus_test(phishing: list[bytes], normal: list[bytes], sample: int = 250, seed: int = 7) -> dict:
    from app.services.fraudshield_evaluation import isolated_security_database

    rng = random.Random(seed)
    phishing = rng.sample(phishing, min(sample, len(phishing)))
    normal = rng.sample(normal, min(sample, len(normal)))
    rows, timings, errors = [], [], 0
    with isolated_security_database():
        for label, messages in (("malicious", phishing), ("safe", normal)):
            for raw in messages:
                started = time.perf_counter()
                try:
                    report = _analyse(raw)
                except Exception:  # noqa: BLE001 - a malformed real email must not stop the run
                    errors += 1
                    continue
                timings.append((time.perf_counter() - started) * 1000)
                rows.append({"label": label, "score": report.score,
                             "codes": [item["code"] for item in report.indicators or []]})
    from app.services.detection_test import _rates

    missed = [r for r in rows if r["label"] == "malicious" and r["score"] < THRESHOLD]
    alarms = [r for r in rows if r["label"] == "safe" and r["score"] >= THRESHOLD]
    caught = [r for r in rows if r["label"] == "malicious" and r["score"] >= THRESHOLD]
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "phishing": sum(r["label"] == "malicious" for r in rows),
        "normal": sum(r["label"] == "safe" for r in rows),
        "unreadable": errors,
        **_rates(rows, THRESHOLD),
        "avg_ms": round(sum(timings) / len(timings), 1) if timings else 0,
        "signs_in_caught": Counter(code for r in caught for code in set(r["codes"])).most_common(8),
        "signs_in_missed": Counter(code for r in missed for code in set(r["codes"])).most_common(6),
        "missed_with_no_signs": sum(not r["codes"] for r in missed),
        "signs_in_false_alarms": Counter(code for r in alarms for code in set(r["codes"])).most_common(6),
    }


def report_markdown(result: dict, phishing_name: str, normal_name: str) -> str:
    def signs(items):
        return ", ".join(f"{code} ({count})" for code, count in items) or "none"

    return "\n".join([
        "# Detection on real public emails",
        "",
        f"Run {result['generated_at']}, once, with the detector unchanged (threshold {THRESHOLD}).",
        "",
        f"- Phishing: {result['phishing']} random emails from Jose Nazario's phishing corpus, "
        f"file `{phishing_name}` (CC-BY-4.0, https://monkey.org/~jose/phishing/).",
        f"- Normal mail: {result['normal']} random emails from the Apache SpamAssassin public corpus, "
        f"`{normal_name}`.",
        f"- Unreadable emails skipped: {result['unreadable']}.",
        "",
        "| Metric | Result |",
        "|---|---|",
        f"| Phishing caught | {result['tp']} / {result['tp'] + result['fn']} ({result['recall']:.0%}) |",
        f"| False alarms on normal mail | {result['fp']} / {result['fp'] + result['tn']} "
        f"({result['false_positive_rate']:.0%}) |",
        f"| Precision | {result['precision']:.0%} |",
        f"| Average time per email | {result['avg_ms']} ms |",
        "",
        f"Warning signs most often found in caught phishing: {signs(result['signs_in_caught'])}.",
        "",
        f"Missed phishing: {result['missed_with_no_signs']} had no warning signs at all; signs in the "
        f"others: {signs(result['signs_in_missed'])}.",
        "",
        f"Warning signs in false alarms: {signs(result['signs_in_false_alarms'])}.",
        "",
        "Only counts are shown: these are real people's emails, so no text is published.",
        "",
    ])


if __name__ == "__main__":
    if len(sys.argv) < 3:
        print(__doc__)
        sys.exit(0)
    size = int(sys.argv[sys.argv.index("--sample") + 1]) if "--sample" in sys.argv else 250
    result = run_public_corpus_test(load_mbox(sys.argv[1]), load_tar(sys.argv[2]), sample=size)
    out = Path(__file__).resolve().parents[2] / "docs" / "EVALUATION_REAL_MAIL.md"
    out.write_text(report_markdown(result, Path(sys.argv[1]).name, Path(sys.argv[2]).name), encoding="utf-8")
    print({key: value for key, value in result.items() if not key.startswith("signs")})
    print(f"Report written to {out}")
