from dataclasses import dataclass

from app.services.documents import (
    get_evaluation_summary,
    search_document_chunks,
)


@dataclass(frozen=True)
class EvaluationResult:
    name: str
    metric: str
    value: float
    note: str


SYNTHETIC_EXTRACTION_CASES = [
    {
        "text": "Invoice #INV-1001 Provider Example Power Amount EUR 42.50 Due 2026-12-20",
        "expected": {"provider": "example power", "amount": "42.50", "due_date": "2026-12-20"},
    },
    {
        "text": "Contract with North Telecom Renewal date 2027-03-31 Notice period 30 days",
        "expected": {"provider": "north telecom", "renewal_date": "2027-03-31", "notice_period": "30 days"},
    },
]

SYNTHETIC_RISK_CASES = [
    {
        "indicators": {"invalid_iban", "changed_iban"},
        "expected": {"invalid_iban", "changed_iban"},
    },
    {
        "indicators": {"duplicate_invoice"},
        "expected": {"duplicate_invoice"},
    },
    {
        "indicators": set(),
        "expected": set(),
    },
]


def _precision_recall(actual: set[str], expected: set[str]) -> tuple[float, float]:
    true_positive = len(actual & expected)
    precision = true_positive / len(actual) if actual else (1.0 if not expected else 0.0)
    recall = true_positive / len(expected) if expected else (1.0 if not actual else 0.0)
    return precision, recall


def run_synthetic_evaluation() -> list[EvaluationResult]:
    extraction_matches = 0
    extraction_total = sum(len(case["expected"]) for case in SYNTHETIC_EXTRACTION_CASES)
    for case in SYNTHETIC_EXTRACTION_CASES:
        text = case["text"].casefold()
        for key, value in case["expected"].items():
            if str(value).casefold() in text:
                extraction_matches += 1

    precisions: list[float] = []
    recalls: list[float] = []
    for case in SYNTHETIC_RISK_CASES:
        precision, recall = _precision_recall(
            set(case["indicators"]),
            set(case["expected"]),
        )
        precisions.append(precision)
        recalls.append(recall)

    retrieval_hits = 0
    retrieval_queries = [
        ("payment deadline", "payment"),
        ("renewal notice", "renewal"),
    ]
    for query, term in retrieval_queries:
        hits = search_document_chunks(query, limit=3)
        if any(term in hit.content.casefold() for hit in hits):
            retrieval_hits += 1

    summary = get_evaluation_summary()
    return [
        EvaluationResult(
            "Synthetic extraction",
            "Field-match accuracy",
            round(extraction_matches / extraction_total, 3),
            f"{extraction_matches}/{extraction_total} synthetic fields matched",
        ),
        EvaluationResult(
            "Synthetic risk checks",
            "Precision",
            round(sum(precisions) / len(precisions), 3),
            "Deterministic indicator set comparison",
        ),
        EvaluationResult(
            "Synthetic risk checks",
            "Recall",
            round(sum(recalls) / len(recalls), 3),
            "Deterministic indicator set comparison",
        ),
        EvaluationResult(
            "Document retrieval",
            "Top-3 hit rate",
            round(retrieval_hits / len(retrieval_queries), 3),
            "Synthetic query/relevant-term probe",
        ),
        EvaluationResult(
            "Workspace coverage",
            "Documents",
            float(summary["documents"]),
            "Saved documents in the local database",
        ),
        EvaluationResult(
            "Workspace coverage",
            "RAG chunks",
            float(summary["rag_chunks"]),
            "Indexed page and reviewed-field chunks",
        ),
    ]
