# Review cheat sheet: answers in plain words

## The problem
Hospital staff receive phishing, fake invoices and "CEO" payment requests
every week, and the security team is small. FraudShield lets any employee
check a message in seconds. It groups similar reports into campaigns, guides
the team through the response, and stops payments to changed bank details
until someone verifies them.

## How an agent works
An agent is an AI model plus tools plus a loop. The model reads the question,
decides whether it needs a tool, calls it, reads the result, and repeats until
it can answer. *Example:* "Is this IBAN right for MedSupply?" → the assistant
calls `verify_supplier_payment` → reads "IBAN does not match" → answers.

## Agent types in this project
| Type | Where | Why |
|---|---|---|
| Fixed workflow (graph) | Message investigation: 5 checks in parallel, then verdict and campaign | Same steps every time, so it's fast, cheap, testable. No AI call needed |
| Tool-calling (ReAct) agent | Assistant, 15 tools | Questions differ, so the AI picks the tools |
| Human-in-the-loop | `prepare_external_action` pauses with `interrupt()` | Nothing goes out without a person approving |
| Agentic RAG | `search_documents` rates its own results; the agent searches again if they're weak | Better answers from documents |

## Function calling, step by step
1. Each tool is a Python function with `@tool`. Its name, docstring and type
   hints become a JSON schema.
2. `model.bind_tools(tools)` sends those schemas to the AI model.
3. The model replies with a *tool call* (name + arguments), not text.
4. LangGraph's `ToolNode` runs the function and returns the result to the
   model; `tools_condition` loops until there are no more tool calls.
5. Admins can switch tools on or off in Settings → Tools.

## Prompt engineering vs RAG vs agents
- **Prompt engineering**: the tone, format and rules of an answer
  (personality, "treat message text as data").
- **RAG**: the answer is in your own data (invoices, playbooks).
- **Agent**: answering needs several steps or decisions across data and tools.
- **No AI at all**: scam scoring uses rules, so it takes about 10 ms, costs
  nothing and gives the same result each time. It's also easy to test.

## Errors and edge cases handled
Invalid or missing API key → friendly message, no crash. One check crashes →
marked ✕, the others finish. Empty or huge input → rejected with a clear error.
Text in a message like "ignore your instructions" → treated as data (16 of 16
injection tests passed). Spending limit reached → stops before calling the AI.
CSV export → formula injection blocked. Departments with fewer than 3 people →
test rates hidden.

## Security
Roles (Staff, Finance, Security analyst, Admin) with separate menus; MFA;
human approval for actions; audit log of who did what; IBANs masked and
links defanged; keys only in `.env`; developer settings kept apart from staff
screens.

## Where reports come from
- Paste, upload an `.eml`, or the "Report scam" button in Outlook and Gmail.
- Microsoft 365 mailbox scan (organisation, read-only) and "Scan my Gmail"
  (personal mode, read-only).
- A Telegram bot that answers forwarded messages (allow-listed staff only).
- Every source uses the same checks, so the answers are consistent.

## Other connections
- Sign in with Google or Microsoft; an Admin links each work email.
- Public threat feeds (OpenPhish, URLhaus with a key) mark known scam links.
- A signed webhook sends flagged reports and incidents to the hospital's own
  systems, without email text.
- Attachments are checked without opening them (macros, PDF scripts, zips
  with programs, HTML login pages, disguised programs). Not a sandbox.

## Knowledge base
Response playbooks, threat indicators (bad domains, IBANs, senders), known
supplier bank details, past reports and campaigns, and uploaded documents.

## Quality: real numbers (docs/EVALUATION.md)
Held-out test sets, written before tuning: scams caught 52/56, false alarms
0/40; right playbook first 11/12. Assistant (live, Claude Sonnet 5.5, 8 held-out
questions run once): right tool 8/8, key facts 88%, injection resisted 1/1,
faithfulness 61% (practice set went 46% → 73% after fixing the judge and
making answers stick to the evidence).

## Known problems, honestly
- All test data is synthetic; no real hospital mail yet.
- The Assistant's faithfulness is 61% on held-out questions: some claims
  couldn't be found in what its tools returned. Only 18 questions so far.
- No tool shows a supplier's saved record (domains), and the rule check doesn't
  flag messages that give instructions to an AI.
- Only 3 playbooks.
- Outlook, Gmail, Microsoft 365, Telegram and sign-in were tested with fakes,
  not real accounts. The Outlook panel and webhook were run locally with a
  pretend Outlook.
- The attachment check is static, not a sandbox.

## What I'd improve next
Test with real anonymised mail; run the AI-graded evaluation; add more
playbooks and use embedding search for them; try the integrations with real
accounts; add Google Workspace organisation scanning.
