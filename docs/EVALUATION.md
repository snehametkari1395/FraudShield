# AI evaluation report

Code: `app/services/ai_evaluation.py`. To run it, open System settings →
Evaluation → **Run evaluation**, or run:

```powershell
.venv\Scripts\python.exe -c "from app.services.ai_evaluation import run_ai_evaluation_report as r; import json; print(json.dumps(r(), indent=2, default=str))"
```

## Method

- **Dataset:** the synthetic demo workspace (3 documents: an energy invoice, a
  telecom contract and an insurance renewal), with 5 questions. Each question
  has an expected source document, a key fact and a reference answer.
- **Isolation:** the evaluation seeds a temporary in-memory database, so it
  is repeatable and never reads or changes the user's real documents.
- **Layers:**
  1. Deterministic retrieval metrics: Hit@1, Hit@3, MRR and key-fact recall@3.
  2. Ragas `NonLLMContextRecall` and `NonLLMContextPrecisionWithReference`.
     These compare retrieved chunks with the expected document's chunks,
     with no LLM and no API key.
  3. Optional: the real LangGraph agent answers each question, and Ragas
     `Faithfulness`, `LLMContextRecall` and `FactualCorrectness` judge the
     answers. This makes billed OpenAI calls, so it runs only when opted in
     and `OPENAI_API_KEY` is set.

## Results (21 December 2026, Ragas 0.4.4)

| Metric | Score |
|---|---|
| Hit@1 | 1.00 |
| Hit@3 | 1.00 |
| MRR | 1.00 |
| Key-fact recall@3 | 1.00 |
| Ragas non-LLM context recall | 1.00 |
| Ragas non-LLM context precision (with reference) | 1.00 |
| Ragas LLM-judged metrics | Not run (no API key configured) |

The security classifier evaluation (labelled synthetic reports) is part of
the same report: precision, recall and false-positive rate at the current
threshold.

## Limitations

- With 3 documents and 5 questions, perfect retrieval scores are expected.
  They show the pipeline works end to end, not that it performs well on a
  large, messy workspace. A stronger evaluation needs many real (anonymised)
  documents, including ones that look alike (several invoices from one
  provider), plus questions with no answer in the documents.
- Answer quality (faithfulness, correctness) has not been measured yet. Run
  the evaluation with *Include Ragas LLM-judged metrics* after adding an
  OpenAI key, and record the numbers here.
