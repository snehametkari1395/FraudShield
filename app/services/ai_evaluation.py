"""AI evaluation report for the FraudShield RAG agent.

The evaluation runs against an isolated, in-memory copy of the synthetic demo
workspace, so results are reproducible and never touch (or depend on) the
user's real documents.

Three layers are reported:

1. Deterministic retrieval metrics (hit@1, hit@3, MRR, key-fact recall).
2. Ragas non-LLM context metrics (NonLLMContextRecall and
   NonLLMContextPrecisionWithReference). These need no API key.
3. Optional Ragas LLM-judged metrics (Faithfulness, LLMContextRecall,
   FactualCorrectness) over answers produced by the real LangGraph agent.
   Only run when explicitly requested and OPENAI_API_KEY is configured,
   because they make billed API calls.
"""

import json
import uuid
import warnings
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator

from sqlalchemy import create_engine, select
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app.config import CHAT_MODEL, OPENAI_API_KEY
from app.db import Base
from app.models import DocumentChunkRecord, DocumentRecord
from app.services import documents
from app.services.evaluation import run_synthetic_evaluation
from app.services.fraudshield_evaluation import run_fraudshield_evaluation

RAG_EVAL_CASES: list[dict[str, str]] = [
    {
        "question": "How much is the Example Power invoice?",
        "expected_file": "Synthetic-Example-Power-Invoice.pdf",
        "key_fact": "42.50",
        "reference": "The Example Power invoice amount is EUR 42.50.",
    },
    {
        "question": "What is the notice period for the North Telecom contract?",
        "expected_file": "Synthetic-North-Telecom-Contract.pdf",
        "key_fact": "30 days",
        "reference": "The North Telecom contract has a 30 days notice period.",
    },
    {
        "question": "What does the Example Insurance renewal cost?",
        "expected_file": "Synthetic-Insurance-Renewal.pdf",
        "key_fact": "180.00",
        "reference": "The Example Insurance renewal amount is EUR 180.00.",
    },
    {
        "question": "What notice period applies to my insurance policy?",
        "expected_file": "Synthetic-Insurance-Renewal.pdf",
        "key_fact": "21 days",
        "reference": "The Example Insurance policy has a 21 days notice period.",
    },
    {
        "question": "Which telecom contract do I have?",
        "expected_file": "Synthetic-North-Telecom-Contract.pdf",
        "key_fact": "north telecom",
        "reference": "The saved telecom contract is with North Telecom.",
    },
]


@contextmanager
def isolated_demo_workspace() -> Iterator[None]:
    """Temporarily point the document service at a seeded in-memory database."""
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    original = documents.SessionLocal
    documents.SessionLocal = session_factory
    try:
        documents.seed_demo_workspace()
        yield
    finally:
        documents.SessionLocal = original
        engine.dispose()


def _reference_contexts(filename: str) -> list[str]:
    with documents.SessionLocal() as session:
        return list(
            session.scalars(
                select(DocumentChunkRecord.content)
                .join(DocumentRecord, DocumentChunkRecord.document_id == DocumentRecord.id)
                .where(DocumentRecord.filename == filename)
            ).all()
        )


def _retrieval_rows() -> list[dict[str, Any]]:
    rows = []
    for case in RAG_EVAL_CASES:
        hits = documents.search_document_chunks(case["question"], limit=5)
        filenames = [hit.filename for hit in hits]
        rank = next(
            (index + 1 for index, name in enumerate(filenames) if name == case["expected_file"]),
            None,
        )
        top3_text = " ".join(hit.content for hit in hits[:3]).casefold()
        rows.append(
            {
                "question": case["question"],
                "expected_file": case["expected_file"],
                "rank": rank,
                "hit_at_1": rank == 1,
                "hit_at_3": rank is not None and rank <= 3,
                "key_fact_retrieved": case["key_fact"].casefold() in top3_text,
                "retrieved_contexts": [hit.content for hit in hits[:3]],
                "reference_contexts": _reference_contexts(case["expected_file"]),
            }
        )
    return rows


def _retrieval_metrics(rows: list[dict[str, Any]]) -> dict[str, float]:
    total = len(rows)
    return {
        "cases": float(total),
        "hit_at_1": round(sum(row["hit_at_1"] for row in rows) / total, 3),
        "hit_at_3": round(sum(row["hit_at_3"] for row in rows) / total, 3),
        "mrr": round(sum(1 / row["rank"] if row["rank"] else 0 for row in rows) / total, 3),
        "key_fact_recall_at_3": round(sum(row["key_fact_retrieved"] for row in rows) / total, 3),
    }


def _mean_scores(result: Any) -> dict[str, float]:
    frame = result.to_pandas()
    scores = {}
    for column in frame.columns:
        if frame[column].dtype.kind in "fi":
            scores[str(column)] = round(float(frame[column].mean()), 3)
    return scores


def _ragas_context_metrics(rows: list[dict[str, Any]]) -> tuple[str, dict[str, float]]:
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from ragas import EvaluationDataset, SingleTurnSample, evaluate
            from ragas.metrics import (
                NonLLMContextPrecisionWithReference,
                NonLLMContextRecall,
            )
    except ImportError:
        return "not_installed", {}
    try:
        dataset = EvaluationDataset(
            samples=[
                SingleTurnSample(
                    user_input=row["question"],
                    retrieved_contexts=row["retrieved_contexts"] or [""],
                    reference_contexts=row["reference_contexts"] or [""],
                )
                for row in rows
            ]
        )
        result = evaluate(
            dataset,
            metrics=[NonLLMContextRecall(), NonLLMContextPrecisionWithReference()],
            show_progress=False,
        )
        return "executed", _mean_scores(result)
    except Exception as error:  # Ragas raises many library-specific errors.
        return f"failed: {error.__class__.__name__}", {}


def _ragas_llm_metrics(rows: list[dict[str, Any]]) -> tuple[str, dict[str, float], list[dict[str, str]]]:
    if not OPENAI_API_KEY:
        return "skipped: OPENAI_API_KEY is not configured", {}, []
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            from langchain_openai import ChatOpenAI
            from ragas import EvaluationDataset, SingleTurnSample, evaluate
            from ragas.llms import LangchainLLMWrapper
            from ragas.metrics import Faithfulness, FactualCorrectness, LLMContextRecall
    except ImportError:
        return "not_installed", {}, []

    from app.services.chat_agent import ask_agent

    answers = []
    samples = []
    for row, case in zip(rows, RAG_EVAL_CASES):
        answer, _ = ask_agent(
            case["question"],
            thread_id=f"evaluation-{uuid.uuid4()}",
            personality="Concise",
            provider="OpenAI",
        )
        answers.append({"question": case["question"], "answer": answer})
        samples.append(
            SingleTurnSample(
                user_input=case["question"],
                response=answer,
                retrieved_contexts=row["retrieved_contexts"] or [""],
                reference=case["reference"],
            )
        )
    try:
        evaluator = LangchainLLMWrapper(
            ChatOpenAI(model=CHAT_MODEL, api_key=OPENAI_API_KEY, temperature=0)
        )
        result = evaluate(
            EvaluationDataset(samples=samples),
            metrics=[Faithfulness(), LLMContextRecall(), FactualCorrectness()],
            llm=evaluator,
            show_progress=False,
        )
        return "executed", _mean_scores(result), answers
    except Exception as error:  # Ragas raises many library-specific errors.
        return f"failed: {error.__class__.__name__}", {}, answers


def run_rag_evaluation(use_llm: bool = False) -> dict[str, Any]:
    with isolated_demo_workspace():
        rows = _retrieval_rows()
        ragas_status, ragas_metrics = _ragas_context_metrics(rows)
        llm_status, llm_metrics, answers = (
            _ragas_llm_metrics(rows) if use_llm else ("not_requested", {}, [])
        )
    return {
        "dataset": "Synthetic demo workspace (3 documents, isolated in-memory database)",
        "retrieval_metrics": _retrieval_metrics(rows),
        "ragas_context_status": ragas_status,
        "ragas_context_metrics": ragas_metrics,
        "ragas_llm_status": llm_status,
        "ragas_llm_metrics": llm_metrics,
        "agent_answers": answers,
        "cases": [
            {
                "question": row["question"],
                "expected_file": row["expected_file"],
                "rank": row["rank"],
                "key_fact_retrieved": row["key_fact_retrieved"],
            }
            for row in rows
        ],
    }


def run_ai_evaluation_report(use_llm: bool = False) -> dict:
    rag = run_rag_evaluation(use_llm=use_llm)
    ragas_status = rag["ragas_context_status"]
    framework = (
        "Ragas (non-LLM context metrics"
        + (", LLM-judged answer metrics" if rag["ragas_llm_status"] == "executed" else "")
        + ") with deterministic retrieval benchmarks"
        if ragas_status == "executed"
        else "Custom deterministic evaluation"
    )
    synthetic = [
        {
            "name": item.name,
            "metric": item.metric,
            "value": item.value,
            "interpretation": item.note,
        }
        for item in run_synthetic_evaluation()
    ]
    ragas_metrics = {**rag["ragas_context_metrics"], **rag["ragas_llm_metrics"]}
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "framework": framework,
        "ragas_status": ragas_status,
        "ragas_metrics": ragas_metrics,
        "rag_evaluation": rag,
        "synthetic_benchmarks": synthetic,
        "security_evaluation": run_fraudshield_evaluation(),
    }


def serialize_ai_evaluation_report(report: dict) -> bytes:
    return json.dumps(report, indent=2, ensure_ascii=True, default=str).encode("utf-8")
