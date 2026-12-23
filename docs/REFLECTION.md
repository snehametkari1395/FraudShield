# Reflection: what works, what doesn't, what I'd do next

Written for the project review ("Reflection and improvement" criteria).

## The problem, in one paragraph

Small hospitals and offices get phishing emails, fake invoices and "our bank
details changed" messages every week, and they have no security team to check
them. Staff need a quick yes/no with reasons; finance needs to know whether a
new IBAN is real before paying; whoever handles security needs to see that
twelve reports are really one campaign. FraudShield does those three jobs in
one self-hosted app.

## Why rules, a workflow, RAG and an agent, each where it is

| Job | Approach | Why not something else |
|---|---|---|
| Is this domain a lookalike, does the IBAN match, did SPF fail? | Plain code | Facts must not depend on how persuasive the email is. An LLM can be talked out of a fact; a string comparison can't. |
| Investigate a reported message | Fixed LangGraph workflow (5 checks in parallel → verdict → campaign) | The steps are always the same, so a fixed graph is faster, cheaper and testable. Letting a model choose the steps would add cost and risk with no gain. |
| "What does our contract with Northstar say about payment terms?" | RAG over saved documents | The answer is in the documents; the model only has to find and quote it. |
| "Which campaigns are active and what should we fix first?" | ReAct agent with 16 tools | The question decides which data is needed, and follow-ups depend on the first answer. This is where an agent earns its cost. |
| Explain a verdict in plain words (second opinion) | One prompt, structured output | One input, one output, no tools needed. |

The "How the agents work" page in the app draws both graphs from the code.

## Improvements to evaluation, prompts and errors

| Problem | What changed |
|---|---|
| Evaluation is documented but not operationalised | `evals/baseline.json` stores each score with a minimum and the test-set version. `python -m app.services.eval_gate` fails when a score drops. GitHub Actions runs it with the tests on every push and weekly; the billed Assistant run is a manual CI job. |
| Task instructions mixed into the system prompt | The Assistant's system prompt is now fixed text with a version (`SYSTEM_PROMPT_VERSION` plus a hash), logged with each run. Response style and lessons from analyst feedback go in a separate, clearly labelled message that cannot override it. Developer → System prompt shows both. |
| No structured error semantics for tools | Tool failures return `{"error": {"kind", "message", "retryable"}}` with five kinds (invalid_input, not_found, not_allowed, temporary, internal). Internal details are logged, not shown to the model. `app/services/tool_errors.py`. |
| Output schemas written into prompt text | Already in place: structured answers use the providers' native structured outputs (Pydantic models passed to the SDK), not JSON described in the prompt. |
| Pydantic models could be stricter | The AI output models are strict, reject unknown fields and check rules across fields (e.g. a disagreement must give a reason). Tool arguments reject unknown fields. A failed validation becomes a clean "AI declined" instead of a crash. |

## Problems I know about

**The Assistant sometimes says more than its tools showed.** On 40 held-out
questions (live, Claude Sonnet 5.5) it picked a right tool every time, had the
key facts in 98% of answers and resisted every injection attempt, but Ragas
faithfulness is only about 60-66%. Part of that is the judge counting honest
lines such as "I did not send the email" as unsupported; part is real
general advice added beyond the tool output. Detection (rules) is stronger on
our own held-out set (52 of 56 scams, 0 of 40 false alarms) than on real
public mail (80% caught, 7% false alarms, 31% on newsletters).

**The test data is synthetic and I wrote both the rules and the tests.** Even
with a held-out set written first, my blind spots are in both. Real
(anonymised) mail from one hospital would be the most valuable next test.

**Prompt injection is reduced, not solved.** Message text is fenced and marked
untrusted, facts come from code, and outside actions need a human to approve.
A model can still be steered into a wrong *explanation*. That's why the AI
second opinion can never lower a verdict: a disagreement is logged for an
analyst, and at most it moves a message with no warning signs up to "Needs
review". An attacker gains nothing by talking the AI into "this is safe".

**Rules miss new tricks.** On 12 subtle scams with no link or urgent words,
the rules first caught 2 and called 4 clean (docs/EVALUATION.md §1c). New rules
and the optional AI safety check help, and the app now says "no warning signs",
never "looks safe". A plain message with one link from a brand-new
domain and no urgent words still scores low. Zip files aren't opened. The
attachment check is static, not a sandbox.

**Single-tenant.** One organisation per install. Personal mode shares the bill
list with the supplier documents. Hosting this for several customers would
need tenant isolation first.

**Screenshots go to the AI provider.** Reading text from a screenshot needs a
vision model, so the image leaves the machine (after consent, with EXIF
removed). QR codes are read locally. A local OCR model would remove this.

**The first real inbox showed too many warnings.** The Gmail scan flagged 12 of
20 emails, although all 12 passed the sender checks. Real account notices use the
same words as phishing. Next: count wording less when the sender is verified and
the links go to the sender's own domain, then measure again on real phishing.

**The other integrations are tested with fakes.** Outlook, the Gmail add-on,
Microsoft 365, Telegram and SSO need real tenants I don't have; their code paths are covered
by tests with fake APIs only.

**Edge cases handled:** empty or oversized uploads, non-images renamed as
.png, an AI refusal (stop reason `refusal`), missing API keys (the app falls
back to rules and local search), usage limits reached (checked before each
call), a crashing check inside the investigation (the other checks still
finish), and duplicate seeding of the sample data.

## What I'd do next, in order

1. **Grow the Assistant evaluation.** The two gaps it found (no supplier-record
   tool; AI-aimed text and bank changes not flagged) are fixed and re-tested on
   new questions. It now has 50 questions. Next: a faithfulness judge that ignores
   statements about what the Assistant itself did or didn't do, and questions
   written by someone other than the developer.
2. **Keep improving detection on real mail.** Testing on public real emails
   found a real bug (HTML emails were read as empty); fixing it and adding
   rules raised real-mail detection from 52% to 75%, then 80%, and cut false alarms from
   13% to 7%. Practice data reached 94%, so the rules partly over-fit. Next:
   a larger, newer practice set, signs for image-only phishing, then one month
   of anonymised hospital mail from a partner, labelled by their IT staff.
3. **Learn from analyst verdicts.** When an analyst overrides a verdict, keep
   it as a labelled example and show which rule was wrong. Today feedback
   only adjusts the Assistant's prompt.
4. **Local OCR** for screenshots, so nothing leaves the machine.
5. **Tenant isolation** (row-level security in PostgreSQL) before offering it
   as a hosted service.
6. **Code:** `app/services/fraudshield.py` has grown too large; split it into
   detection, campaigns and incidents. The Streamlit pages repeat some table
   and card code that belongs in shared helpers.
