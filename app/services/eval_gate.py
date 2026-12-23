"""Release gate: compare fresh evaluation results with evals/baseline.json.

    python -m app.services.eval_gate                      # free checks (no AI calls), exit 1 on a drop
    python -m app.services.eval_gate --assistant FILE     # also check a saved assistant-evaluation JSON

The free checks are the scam detector, playbook search and document search, all on
fixed, versioned datasets in an isolated in-memory database. CI runs them on every push
and once a week. The assistant evaluation makes billed AI calls, so it is checked only
from a JSON report that someone chose to produce
(python -m app.services.assistant_evaluation --run --yes --held-out --json FILE).
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

BASELINE_PATH = Path(__file__).resolve().parents[2] / "evals" / "baseline.json"


def load_baseline(path: Path = BASELINE_PATH) -> dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def compare(metrics: dict[str, float | None], thresholds: dict[str, dict[str, float]]) -> list[str]:
    """Plain-language failures for every metric below its min, above its max, or missing."""
    failures = []
    for name, rule in thresholds.items():
        value = metrics.get(name)
        if value is None:
            failures.append(f"{name}: missing from the results")
        elif "min" in rule and value < rule["min"]:
            failures.append(f"{name}: {value:.3f} is below the minimum {rule['min']:.3f}")
        elif "max" in rule and value > rule["max"]:
            failures.append(f"{name}: {value:.3f} is above the maximum {rule['max']:.3f}")
    return failures


def detection_metrics() -> dict[str, Any]:
    from app.services.detection_test import run_detection_test

    result = run_detection_test(save=False)
    total = result["injection_total"]
    return {
        "dataset_version": result["dataset_version"],
        "recall": result["recall"],
        "false_positive_rate": result["false_positive_rate"],
        "precision": result["precision"],
        "type_accuracy": result["type_accuracy"],
        "injection_pass_rate": result["injection_passed"] / total if total else None,
    }


def playbook_metrics() -> dict[str, Any]:
    from app.services.ai_evaluation import run_playbook_evaluation

    return run_playbook_evaluation()["test"]


def document_metrics() -> dict[str, Any]:
    from app.services.ai_evaluation import run_rag_evaluation

    return run_rag_evaluation(use_llm=False)["retrieval_metrics"]


FREE_SUITES = {"detection": detection_metrics, "playbook_retrieval": playbook_metrics,
               "document_retrieval": document_metrics}


def run_gate(assistant_report: Path | None = None, baseline: dict[str, Any] | None = None) -> dict[str, Any]:
    """{suite: {"metrics": ..., "failures": [...]}} for every suite that was run."""
    baseline = baseline or load_baseline()
    suites = baseline["suites"]
    results: dict[str, Any] = {}
    for name, measure in FREE_SUITES.items():
        metrics = measure()
        failures = compare(metrics, suites[name]["thresholds"])
        expected_version = suites[name].get("dataset_version")
        if "dataset_version" in metrics and metrics["dataset_version"] != expected_version:
            failures.append(f"dataset changed: {metrics['dataset_version']} (baseline is {expected_version}); "
                            "re-measure and update evals/baseline.json")
        results[name] = {"metrics": metrics, "failures": failures}
    if assistant_report is not None:
        report = json.loads(Path(assistant_report).read_text(encoding="utf-8"))
        failures = compare(report, suites["assistant"]["thresholds"])
        expected_set = suites["assistant"].get("report_set")
        if expected_set and report.get("set") != expected_set:
            failures.append(f"question set is {report.get('set')!r}; the baseline is for {expected_set!r}")
        results["assistant"] = {"metrics": report, "failures": failures}
    return results


def main(argv: list[str]) -> int:
    report = Path(argv[argv.index("--assistant") + 1]) if "--assistant" in argv else None
    results = run_gate(report)
    failed = False
    for name, outcome in results.items():
        status = "FAIL" if outcome["failures"] else "ok"
        failed |= bool(outcome["failures"])
        shown = {key: value for key, value in outcome["metrics"].items()
                 if isinstance(value, (int, float)) and not isinstance(value, bool)}
        print(f"[{status}] {name}: " + ", ".join(f"{key}={value:.3f}" for key, value in shown.items()))
        for failure in outcome["failures"]:
            print(f"       - {failure}")
    print("Quality gate failed." if failed else "Quality gate passed.")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
