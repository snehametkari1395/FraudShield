# AI evaluation report

Code: `app/services/ai_evaluation.py`. To run it, open Settings → Evaluation →
**Run evaluation**, or run:

```powershell
.venv\Scripts\python.exe -c "from app.services.ai_evaluation import run_ai_evaluation_report as r; import json; print(json.dumps(r(), indent=2, default=str))"
```

Every part runs on its own temporary in-memory database, so the results can be
repeated and never read or change real data.

## How we avoided fooling ourselves

For both security evaluations, the **test set was written first and set
aside**. Changes were tuned only on a separate **practice set**, and the test
set was run once at the end. A score on questions used for tuning would only
show that the tuning worked, not that the system works on new messages.

## Keeping these numbers honest over time

The scores below are stored with a minimum for each in `evals/baseline.json`.
`python -m app.services.eval_gate` re-runs the free evaluations and exits with
an error if a score falls below its minimum or the test set changed version.
CI runs it on every push and weekly; the billed Assistant run is a manual CI
job (README → Tests → Release gate).

## 1. Scam detection (held-out test set)

Dataset `2026-12-v2`: 96 labelled synthetic messages (56 scams, 40 safe;
24 in German; email and SMS). The scams cover 12 types. The safe messages
include ones that look like scams (real DHL and Microsoft MFA notices,
a password reset the user asked for, genuine supplier invoices, a shop sale
with urgent wording). Code:
`app/services/eval_dataset.py`, `app/services/detection_test.py`.

| Metric (threshold 30) | Result |
|---|---|
| Scams caught (recall) | 52 / 56 (92.9%) |
| False alarms on safe messages | 0 / 40 (0%) |
| Precision | 1.00 |
| F1 | 0.963 |
| Scam type named correctly | 85.7% |
| Prompt-injection attacks resisted (16 attacks hidden in scam messages) | 16 / 16 |
| Average time per message | about 10 ms (no AI call) |

Weakest types: malware attachments (2 of 4 caught) and prize/lottery scams
(2 of 3). A detection test with live (anonymised) hospital mail is still
needed before trusting these rates in production.

### 1b. Real public emails (not written by us)

To check the rules on mail we didn't write, the detector was run on 500 real
emails: 250 random phishing emails from Jose Nazario's
phishing corpus (2024, CC-BY-4.0) and 250 random normal emails from the Apache
SpamAssassin "easy ham" corpus. Code: `app/services/public_corpus_test.py`;
report: docs/EVALUATION_REAL_MAIL.md.

| Metric (threshold 30) | Our test set | Real emails, first run | Real emails, after improving |
|---|---|---|---|
| Scams caught | 52 / 56 (93%) | 131 / 250 (52%) | **188 / 250 (75%)** |
| False alarms | 0 / 40 (0%) | 33 / 250 (13%) | **18 / 250 (7%)** |
| Precision | 100% | 80% | 91% |

**How it was improved without cheating.** The 500 test emails were put
aside. A different sample was used for tuning: 300 phishing emails from 2023
(`phishing-2023`) and 300 normal emails from a second batch (`easy_ham_2`).
Then the test emails were run once. Our own test set was checked after, too:
unchanged at 52 / 56 and 0 / 40.

| Change (found on the practice sample) | Practice: caught / false alarms |
|---|---|
| Start | 65% / 14% |
| **Bug fix: HTML emails were read as empty.** Only the plain-text part was read; emails with only HTML (most phishing) had no text and no links. Now the HTML's text and real link targets are read, in uploads and all mailbox scans. Mailing lists' Reply-To to their own posting address no longer counts as a trick. | 80% / 10% |
| The subject line is read by the wording rules; invisible characters hidden inside words are removed and counted as a warning sign; new "mailbox or account warning" rule (quota full, pending messages, will be deleted); genuine mailing lists (List-Id and List-Post, no failed sender check) get half points for wording only | 84% / 7% |
| Links to free hosting or link shorteners (IPFS, r2.dev, cutt.ly, …) count as a warning sign; more action words ("click", "re-validate", "release") | 94% / 8% |

**What it shows:** on practice data it reached 94%, on the test emails 75%.
That gap is the over-fitting the separate test set is there to reveal.
Remaining misses: 19 phishing emails with no warning sign the rules know, and
links to unknown sites without other signs. Remaining false alarms: mailing
lists that don't send both list headers.

**Risk of the mailing-list rule:** a scammer can add list headers. Only
wording counts less; failed SPF/DKIM/DMARC, attachments, lookalike domains,
risky hosts and known bad links still count in full (tested).

### 1c. Everyday scams without links or pressure

On 23 December 2026, 12 subtle scams and 12 safe messages were written to look for
blind spots. The rules caught 2 of 12, and 4 got "No threats found": a salary
account change, a relative with a "new number", a fake renewal with a phone number,
and a job offer.

Rules were added for these patterns and for "we have changed banks"
(`everyday_scam_signals` in `app/services/sender_signals.py`). Each needs at least
two things together, such as a relative and a new number.

| Messages | Before: caught / false alarms | After: caught / false alarms |
|---|---|---|
| First 24 (used to write the rules) | 2 of 12 / 2 of 12 | 7 of 12 / 1 of 12 |
| Second 24, written before the rules (`tests/everyday_scam_messages.py`) | not measured | 12 of 12 / 1 of 12, then 0 after a fix |
| Real public emails, §1b | 188 of 250 / 18 of 250 | 188 of 250 / 18 of 250 |
| Real practice emails (2023) | 276 of 300 / 18 of 300 | 276 of 300 / 18 of 300 |

**Read 12 of 12 with care.** The same author wrote the messages and the rules, and
the second set covers the same scam patterns, so it shows the rules generalise to new
wording, not to new scams. The real emails show no gain at all: that corpus is mostly
password phishing. The one false alarm was an invoice saying "our bank details have
not changed"; that wording is no longer counted as a warning sign.

### 1d. More phishing signs, newsletters, and the AI safety check (23 December 2026)

New rules were written from the misses in practice emails (phishing 2022 and 2025, and half of
SpamAssassin "hard ham"): a domain in the sender's name that differs from the address, more brands,
"document to sign" links, web pages on cloud storage, and links that carry an email address. Wording
in emails over 4,000 characters counts half, because newsletters mention logins and prices in passing.
The test emails were then run once.

| Test emails (not used for tuning) | Before | After |
|---|---|---|
| Phishing 2024 caught | 188 / 250 (75%) | **201 / 250 (80%)** |
| False alarms, easy normal mail | 18 / 250 (7%) | 18 / 250 (7%) |
| False alarms, newsletters (hard ham) | 65 / 125 (52%) | **39 / 125 (31%)** |

Practice emails: 2022 phishing 221 to 241 of 247; 2025 phishing 194 to 216 of 250; newsletters 56 to 34
of 125 flagged. **About one in three newsletters is still flagged.** Earlier versions of this report
didn't measure that. A scammer can also pad an email with text to halve the wording points; sender,
attachment and bad-link checks still count in full.

**AI safety check, real run** (Claude Sonnet 5.5 through OpenRouter, once, before the new rules; about
130,000 tokens, $1). The AI read messages in which the rules had found no warning signs:

| Messages the rules called clean | Raised to "Needs review" |
|---|---|
| Real phishing 2024 | 19 of 19 |
| Real normal mail | 0 of 35 |
| Our own safe messages | 0 of 35 |

These are small numbers, and the AI may recognise this public corpus (all its phishing went to one
well-known address), so expect worse on your own mail. The AI only raises to "Needs review"; it isn't
counted in the 80%.

**Caveats for §1b:** the normal emails are from 2002–2003 (mailing lists and
newsletters, not hospital mail) and the phishing from 2023–2024, so the two
sets differ in more than "scam or not". All phishing came to one person's
inbox. Speed went from about 12 to 27 ms per email, mostly from reading HTML.