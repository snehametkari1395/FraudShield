# FraudShield

**FraudShield spots fake invoices and changed bank details before a small
hospital or office pays them.**

A typical case: an email says "we have changed banks, please use the new
account". FraudShield recognises the pattern, compares the IBAN with the one on
file for that supplier, marks the payment as on hold, and asks someone to phone
the supplier on a known number. A person then decides: fraud, or a genuine change.

Everything else supports that: staff check suspicious messages, similar reports
are grouped into campaigns, and an analyst handles the incident. It is
self-hosted and works without an AI key.

It also keeps a local document workspace (invoices, contracts, letters) so
supplier payment details, deadlines and provider history can be checked
against new requests. Files and reviewed fields stay on the machine; an AI
provider is used only after explicit consent.

**Live demo:** https://fraudshield-demo1.streamlit.app/ (sample data only; it
may take a minute to wake up). Create an account, then open *Guided tour* and
click *Load sample workspace*. The demo's data is reset whenever the app restarts.

## FraudShield workflows

- **Staff** report suspicious emails, messages, invoices or links and follow
  their reports under *My reports*.
- **Security analysts** filter the investigation queue, set verdicts, escalate
  a report or a whole campaign into an incident, change incident status, and
  add timeline notes. Each incident has an owner, a response deadline
  (24h high, 72h medium, 7 days low; overdue incidents are flagged) and a
  response checklist whose changes are written to the timeline.
- **Phishing tests:** analysts send harmless fake phishing emails (four
  templates) to a list of staff. Clicking the link opens a short training page
  served by the API at `/simulation/<token>`; reporting the email through
  FraudShield counts as a success and does not create a real campaign.
  Results are shown per department; names are visible to analysts only.
  FraudShield shows the messages but does not send email itself. Set
  `FRAUDSHIELD_PUBLIC_URL` to an address staff can reach.
- **Finance** checks a payment request (supplier, IBAN, sender, amount) against
  supplier records and saved supplier documents before paying.
- **The assistant** can summarise the workspace, list and explain
  reports, incidents and campaigns, search response playbooks, and verify
  supplier payments. Reported message text is treated as untrusted evidence.
- **Admins** manage users and roles. The first account becomes Admin; later
  sign-ups start as Staff. Recovery:
  `.venv\Scripts\python.exe -m app.services.auth set-role <username> Admin`.

## Working features

**Investigation**
- Report suspicious emails, messages, invoices or links by pasting text or
  uploading an `.eml` file
- Deterministic checks first: SPF/DKIM/DMARC results, reply-to mismatches,
  lookalike domains, URL and IP extraction, attachment type and SHA-256 hashes,
  urgency/credential/payment language
- Attachment check without opening anything: Office macros, documents that load
  a template from the internet, PDFs with scripts or launch commands, zips with
  programs or a password, HTML login pages, programs named like documents
  (a static check, not a sandbox); with a free VirusTotal key, each
  attachment's fingerprint (never the file) is checked against known malware
- LangGraph investigation: five checks run in parallel (sender, links,
  attachments, language, scam type), then verdict and campaign. A live stepper
  shows each finding as soon as it is found: one everyday sentence per step,
  a state icon (○ waiting, ⏳ working, ✓ done, ⚠ warning, ✕ problem), and
  "Step 3 of 7". Simple mode (staff) shows only the sentences; Expert mode
  (analysts) adds the tool, raw result and time taken under "Show details".
  The verdict's "Why?" link jumps to the step that mattered most. A check
  that crashes shows as a problem and the others still finish.
  MITRE ATT&CK mapping
- `POST /fraudshield/investigations/stream` sends the same live events to any
  browser as Server-Sent Events (start, step, done), for a future web front end
- Threat log: every checked message in one table, filtered by verdict, scam
  type, department, date and campaign; keyword search over sender, domain,
  subject and IBAN (spaces ignored); CSV export protected against formula injection
- Supplier risk score (0-100) with plain reasons, such as "Bank details changed
  once before", "Lookalike domain seen" or "Invoice amounts stable", shown with
  the bank detail timeline
- Departments dashboard: reports, scams, malicious messages and "I clicked"
  reports per department, with a weekly heatmap. No names are shown, and
  phishing-test rates for groups under 3 people are hidden
- Audit log records who did each action (approvals, status changes, role
  changes, settings), with filters and CSV export
- "Report scam" buttons for Outlook (add-in) and Gmail (Apps Script add-on):
  staff report the open email and get a plain answer in a side panel
- Scan my Gmail (personal mode): checks your recent inbox, read-only; no email
  text is sent to an AI and results stay personal
- Sign in with Google or Microsoft; an Admin links each work email to an
  account, and unknown emails are refused
- Public threat feeds: OpenPhish (free) and URLhaus (free key); links in
  checked messages are compared with them
- Training: 12 "what do you do?" quiz questions with shuffled answers, and
  8 practice phishing emails for phishing tests
- Microsoft 365 and Google Workspace mailbox scans (organisation): check new
  mail in the mailboxes you name, read-only, filed under each person's
  department; every 30 minutes with the background worker, or "Scan mailboxes now"
- Telegram bot: staff forward a suspicious message and get a plain answer;
  only allow-listed Telegram users can use it
- Webhook: flagged reports and new incidents are sent, signed, to your own
  system (SIEM, ticketing, chat); no email text or links are sent
- Setup for all of these: [docs/INTEGRATIONS.md](docs/INTEGRATIONS.md)
- Named scam types: password phishing, invoice fraud, CEO fraud, delivery,
  job, tech-support, prize, extortion, tax/government, bank, QR-code and
  malware scams, each with plain advice for staff
- Lookalike-domain detection against well-known brands, supplier domains and
  your own watched domains (look-alike characters such as micros0ft or
  northstar-rnedical, small typos, brand or own names inside other domains
  such as medsupply-gmbh)
- Sender checks: a brand in the display name on the wrong domain ("DHL" from
  dhl-zoll.example), "IT"/"HR" writing from outside, a doctor or director on a
  free-mail address, links in text messages (also without http://), QR-code
  and remote-access requests from strangers, risky attachments (macro files,
  .iso, .html, archives from unknown senders)
- Verified mail from your own or a known supplier's domain (SPF, DKIM and
  DMARC pass) counts wording like "password" or "bank details" at half weight
- Verdicts are Malicious / Suspicious / Needs review, with an evidence list;
  links are always shown defanged
- Optional external lookups (Google Safe Browsing, URLhaus, VirusTotal,
  AbuseIPDB, OTX) when API keys are configured

**Response**
- Campaign grouping of similar reports, with escalation to an incident
- Incidents with status, owner, response deadline, checklist, timeline notes,
  proposed actions that need analyst approval, and a NIS2 review tag
- Response playbooks with search
- Local threat-indicator store

**Payment fraud**
- Supplier records with known domains and IBANs
- Payment-request check: unknown supplier, invalid or changed IBAN, lookalike
  sender domain, unusual amount
- Invoices & suppliers page: a blocked payment shows what changed (bank details
  on file vs on the invoice), a phone-verification task, and two decisions:
  "Confirm fraud" (blocks the sender, opens an incident) or "Change is genuine"
  (adds the new IBAN to the supplier). Bank detail history per supplier
- "Money protected" on the Overview counts only payments that were stopped
- Supplier documents (invoices, contracts) as evidence: upload, review,
  IBAN/duplicate/amount checks and payment deadlines

**Exposure Monitor**
- Scans your own domains using public information: SPF and DMARC (can your
  domain be faked?), website certificate expiry, registered lookalike domains,
  and actively exploited vulnerabilities (CISA KEV) in the software you list
- Every finding has a severity and a plain fix; live progress while scanning;
  score history
- Daily automatic scan via the Celery scheduler (`scheduler` service in Docker
  Compose). Breached-account checks need `HIBP_API_KEY`

**People**
- Staff see their own reports with a plain-language status, and an
  "I already clicked a link" button with immediate steps
- Awareness: scam of the week from real reports, a 5-question quiz built
  from real reported messages, department risk (threats, phishing-test clicks,
  quiz scores; never per person) and near-miss explanations
- Phishing tests with a training page and per-department results

**AI assistant**
- LangGraph agent (Claude through OpenRouter, OpenAI or Anthropic) with 16 tools over reports,
  incidents, campaigns, playbooks, supplier checks, the security score and
  exposure findings ("what should we fix first?"), and documents
- Human approval before any proposed action; conversation memory in
  PostgreSQL (or a local SQLite file when PostgreSQL is not configured)
- Reported email text is passed as untrusted data, never as instructions
- Local mode without an API key: document search only
- "Explain with AI" (second opinion) on Quick check: the AI explains the
  verdict in plain words and says whether it agrees. Disagreements go to the
  audit log for an analyst. If the checks found nothing but the AI sees a scam,
  the answer goes up to "Needs review"; the AI can never lower a verdict
- AI safety check (off by default; Developer settings → Model): the AI also
  reads messages where the checks found nothing. Their text is then sent to the
  AI provider. Never used for mailbox scans or personal checks
- "How the agents work" page: both LangGraph graphs drawn from the code, the
  tools each one uses, and when FraudShield uses rules, a fixed workflow, RAG
  or an agent

**Screenshots and QR codes**
- Quick check accepts a screenshot of a text, WhatsApp message or email.
  QR codes in the picture are read on your machine (zxing-cpp); with your
  consent, the AI reads the text in the picture and FraudShield checks it like
  a pasted message. Images are checked by content, shrunk, and re-saved
  without EXIF data (location, device) before anything is sent

**MCP server (use FraudShield from Claude Desktop and other AI apps)**
- `integrations/mcp_server/server.py` offers 8 tools over the Model Context
  Protocol: check a message, verify a supplier payment, overview, what to fix
  first, active campaigns, recent reports, playbooks and threat-log search.
  Only *check a message* writes anything (it files a report); drafting
  outside actions is deliberately not offered. Claude Desktop config
  (`claude_desktop_config.json`):

  ```json
  {"mcpServers": {"fraudshield": {
      "command": "E:\\claude-project\\FraudShield\\.venv\\Scripts\\python.exe",
      "args": ["E:\\claude-project\\FraudShield\\integrations\\mcp_server\\server.py"]}}}
  ```

**Guided tour**
- Check → Guided tour walks a reviewer through 8 steps (load sample data,
  check a scam, investigate, campaign, fake invoice, approval, Assistant,
  agent graph) with copyable sample messages. It shows only the steps your
  role can open

**Platform**
- Login with roles (Admin, Security analyst, Finance, Staff), Argon2 password
  hashing and optional TOTP two-step login
- Audit log of every action and approval
- Dark UI with an Overview page: security score (0-100, explains every lost
  point), today's messages, 14-day threat chart, threat types, live threat
  feed, active campaigns, recent checks and things waiting for approval
- "Load demo scenario" fills an empty database with a realistic hospital
  example (St. Marien Klinik, `.example` domains only) and is marked
  "Demo data"
- PDF/JSON management reports, plus a one-page monthly PDF for the director
  (scams reported, payments stopped, incidents, security score, top scam
  types, three asks) with an on-screen preview
- Investigation page: a safe copy of the message with links defanged and
  suspicious parts highlighted, how the score was built point by point, one
  evidence card per check, and a diagram of the investigation steps
- Quick check: a phone-sized page for staff with one "Check a message" button,
  a plain answer and an "I already clicked" button that opens an incident
  when someone typed a password, opened a file or shared bank details
- Threat intel: campaign timeline and a clickable graph linking scam domains,
  bank accounts, senders, campaigns and reports
- Incidents: suggested playbook steps (one click adds them to the checklist),
  a visual timeline, an approval queue across all incidents, and a draft
  NIS2 report (24 h / 72 h / one-month deadlines, defanged indicators, bank
  accounts masked) to download for legal review
- Notification bell: new campaigns (two or more reports), actions waiting for
  approval, overdue incidents assigned to you, and drift alerts (catch rate
  falling between test runs, analysts often overruling verdicts)
- Personal mode: a Work/Personal switch with a simple home page for bills,
  your own scam checks and a Family Guardian contact. Guardian alerts are
  recorded on screen only; nothing is sent
- Light and dark mode (Settings menu, top right)
- Developer settings: model provider (OpenAI, Claude or a local OpenAI-compatible model
  such as Ollama), temperature, max tokens, a switch per assistant tool, the
  system prompt, daily token and monthly cost limits, usage, evaluation,
  audit, users and roles
- Assistant answers show which tools were used and which playbooks were cited
- AI Ops page: runs a labelled test set of 96 hand-written messages (56 scams
  across all 12 types, 40 normal hospital emails and texts, 24 of them in
  German) plus 16 prompt-injection tests, or a separate 80-message practice
  set (32 in German) used while
  improving the rules through the real detector in a throwaway database,
  and shows catch rate, false alarms, precision, results per scam type, every
  mistake, and run history. Also shows real-use signals: analyst agreement,
  staff disagreements, assistant calls and ratings
- Retrieval evaluation (hit rate, MRR, Ragas metrics)
- FastAPI API, encrypted backup and restore, data retention setting,
  Docker Compose with PostgreSQL, Redis and Celery workers
- AI usage page (Admin): models in use, tokens and cost per day, per model,
  per person and per feature, against the daily and monthly limits

## Similar tools and how FraudShield differs

| Tool | Type | Focus |
|---|---|---|
| [Abnormal Security](https://abnormal.ai) | Commercial | AI detection of phishing and business email compromise |
| [IRONSCALES](https://ironscales.com) | Commercial | Phishing detection and staff reporting |
| [KnowBe4 PhishER](https://www.knowbe4.com/products/phisher) | Commercial | Triage of user-reported emails |
| [Cofense Triage](https://cofense.com) | Commercial | Clustering and triage of reported phishing |
| [Microsoft Security Copilot](https://www.microsoft.com/security/business/ai-machine-learning/microsoft-security-copilot) | Commercial | AI assistant for security analysts |
| [Eftsure](https://eftsure.com) | Commercial | Supplier bank-detail verification before payment |
| [TheHive](https://strangebee.com/thehive) / [Cortex](https://github.com/TheHive-Project/Cortex) | Open source | Incident response case management and analysers |
| [ThePhish](https://github.com/emalderson/ThePhish) | Open source | Phishing email analysis on top of TheHive and Cortex |
| [MISP](https://www.misp-project.org) | Open source | Threat intelligence sharing |
| [Sublime Security](https://sublime.security) | Open detection rules | Email security detection rules |
| [Shuffle](https://shuffler.io) | Open source | Security automation (SOAR) |

Each of these covers one part of the problem. FraudShield combines phishing
triage, supplier payment fraud checks, campaign grouping and incident response
(including NIS2 tagging) in one self-hosted tool sized for hospitals and small
organisations. Fact checks (domains, IBANs, authentication results) are plain
code; the LLM only explains and summarises, so email text cannot argue it out
of a fact. Every response action needs analyst approval.

## Online demo and reflection

- Live demo on Streamlit Community Cloud: https://fraudshield-demo1.streamlit.app/
- Deploying to Render or Streamlit Community Cloud: [docs/DEPLOY.md](docs/DEPLOY.md)
- Known problems and what I'd do next: [docs/REFLECTION.md](docs/REFLECTION.md)

## Important current limitations

- **The AI assistant was evaluated on a small sample** (Claude Sonnet 5.5 via
  OpenRouter, 22 Dec 2026): 40 held-out questions in three sets, each run
  once: right tool 40/40, key facts 98%, prompt injection resisted 5/5,
  faithfulness (Ragas) about 64%. See docs/EVALUATION.md §5. Without a key it runs
  in local mode (document search only). After the changes to prompts and
  tools (fixed system prompt, structured tool errors, strict models) held-out set 1 was
  run again on 23 Dec: 8 of 8 right tool, all key facts, injection resisted,
  faithfulness 61% (60% on 22 Dec), so no drop. That run also found two
  scorer bugs (a newer tool not counted, defanged domains not matched),
  now fixed. This billed run is not repeated automatically: CI runs it only
  when started by hand (see Tests).
- **Reading text from screenshots sends the image to the AI provider** (after
  consent, without EXIF data). QR codes are read locally.
- **Document search** combines keyword (BM25-style) ranking with simple local
  vectors, not model embeddings.
- **The attachment check is static.** It reads files without running them; it
  isn't a sandbox, so a well-hidden harmful file can still pass.
- **The Gmail scan was tested once with a real inbox** (23 December 2026,
  read-only): it checked 20 emails and flagged 12. All 12 passed SPF, DKIM and
  DMARC, and most were flagged for wording such as "log in" next to a link, so
  many are probably false alarms. They haven't been reviewed one by one.
- **The other integrations are tested with fakes, not real accounts.** The
  Outlook add-in, Gmail add-on, Microsoft 365 and Google Workspace scans,
  Telegram bot and
  Google/Microsoft sign-in need your own accounts and keys
  (docs/INTEGRATIONS.md). The Outlook panel and the webhook were run locally
  in a browser with a pretend Outlook.
- **Most external threat lookups need API keys.** OpenPhish works without
  one; URLhaus and the others need free or paid keys.
- **Phishing tests don't send email.** FraudShield prepares the messages; they
  are sent from the organisation's own mail system.
- **NIS2:** the report is a draft. Whether an incident must be reported, and
  what is sent to the BSI, needs legal and compliance review.
- **German wording** is now covered (urgency, passwords, payments, threats,
  and each scam type). On the 24 German test messages, which were written
  before the German rules and kept aside, it catches 13 of 14 scams (up from
  9) with no false alarms. The same person wrote the rules and the messages,
  so real-world results will be lower.
- **Personal mode shares the bill list** with the supplier documents pages;
  bills are not yet separated per person.
- **Detection is rule-based and misses things.** On the test set (2026-12-v2,
  96 messages) it catches 52 of 56 scams (93%) with no false alarms (0 of 40).
  It still misses a plain message with just a link from a new domain and a
  "staff survey reward" link. Verified mail from a hacked internal or supplier
  account is scored more leniently. **On 500 real public emails it does worse:
  80% of phishing caught, 7% false alarms, and about 1 in 3 newsletters flagged**
  (docs/EVALUATION.md §1d; it was
  52% and 13% before fixing HTML reading and adding rules tuned on a separate
  sample).
- Risk scores are triage signals for a human analyst, not final verdicts.

## Quick start on Windows

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
py -m pip install --upgrade pip
py -m pip install -r requirements.txt
Copy-Item .env.example .env
```

Add `OPENAI_API_KEY` (an OpenAI or OpenRouter key) or `ANTHROPIC_API_KEY` to `.env` to enable the AI assistant
and document extraction. Everything else works without a key. Start the UI:

```powershell
py -m streamlit run app/ui/streamlit_app.py --server.port 8501
```

Optionally start the API in a second terminal:

```powershell
py -m uvicorn app.api.main:app --reload --port 8000
```

Without `POSTGRES_URL`, data is stored in a local SQLite file,
`fraudshield.db`. It is ignored by Git because it can contain personal data.

### With Docker and PostgreSQL

Docker Compose runs the full stack: the web app, the API, PostgreSQL 17,
Redis and the Celery worker and scheduler. It needs Docker Desktop.

```powershell
Copy-Item .env.example .env      # set POSTGRES_PASSWORD; add API keys if you have them
docker compose up --build
```

- Streamlit: http://localhost:8501
- API docs: http://localhost:8000/docs

All services use PostgreSQL. Its data, the search index and caches live in
Docker volumes, so they survive restarts. `docker compose down` keeps them;
`docker compose down -v` deletes them.

Tested on Windows 11 with Docker Desktop: all six services start, the API and
web app answer their health checks, and the app creates its tables in PostgreSQL.

If it doesn't start:

- **"Virtual Machine Platform is not enabled"** in Docker Desktop: turn on
  *Virtual Machine Platform* and *Windows Subsystem for Linux* under
  *Turn Windows features on or off*, then do a full restart (`shutdown /r /t 0`).
- **"ports are not available … 8501"**: FraudShield is already running outside
  Docker. Stop it first.
- **"The process cannot access the file because it is being used by another
  process"** at the end of the build: the image was built, but Windows (often
  antivirus) locked a temporary file. Build the image on its own, then start:

  ```powershell
  docker build -t fraudshield:latest .
  docker compose up -d
  ```

To use your own PostgreSQL server without Docker, set `POSTGRES_URL` in `.env`,
for example `postgresql+psycopg://fraudshield:password@localhost:5432/fraudshield`.
Tables are created on first start.


The first account you create becomes Admin; later sign-ups start as Staff.
To try everything quickly, open *Guided tour* and click *Load sample workspace*
(or, on an empty Overview, *Load demo scenario*).

## Model configuration

Model IDs are configurable in `.env`:

- An `OPENAI_API_KEY` starting with `sk-or-` is an OpenRouter key: requests go
  to OpenRouter and `OPENROUTER_CHAT_MODEL` (default
  `anthropic/claude-sonnet-5.5`) is used

- `OPENAI_CHAT_MODEL=gpt-6.3-astra` (the picker also offers `gpt-6.2-sol`,
  `gpt-6.1-terra` and `gpt-6-luna`)
- `ANTHROPIC_CHAT_MODEL=claude-opus-5-5` (the picker also offers
  `claude-sonnet-5-5`, `claude-haiku-5-5` and `claude-fable-5-2`)
- `OPENAI_CHAT_MODEL_OPTIONS` / `ANTHROPIC_CHAT_MODEL_OPTIONS`: optional
  comma-separated extra choices for the model picker
- `OPENAI_VISION_MODEL=gpt-6.3-astra` (reading screenshots) and
  `OPENAI_TRANSCRIBE_MODEL=whisper-1` (voice questions; needs a direct OpenAI key,
  OpenRouter has no speech to text)

- `LOCAL_LLM_BASE_URL` (for example `http://localhost:11434/v1` for Ollama)
  and `LOCAL_CHAT_MODEL=llama3.1` add a "Local" provider that needs no key

Only providers with an API key (or a local URL) are offered. Token and cost
limits are set under Settings → Limits; the assistant stops before calling a
model once a limit is reached. Temperature applies to OpenAI only,
because current Claude models do not accept sampling parameters. Claude requests
enable server-side refusal fallbacks. Model availability depends on your API
account.

## Optional tasks (Sprint 3 brief)

| Level | Task | Where |
|---|---|---|
| Easy | LLM critique (usability, security, prompts) | [docs/CRITIQUE.md](docs/CRITIQUE.md) |
| Easy | Agent personality | Assistant → Chat preferences → Response style |
| Easy | Choose from a list of LLMs | Assistant → Chat preferences → AI model; Developer settings → Model |
| Easy | Model settings (temperature, max tokens) | Developer settings → Model |
| Easy | Interactive help | Assistant → Help guide (offline topic matcher, `app/services/help_guide.py`) |
| Medium | Token usage and cost | Admin → AI usage: per day, model, person and feature, with limits (recorded on every chat call) |
| Medium | Short/long-term memory | LangGraph checkpointer per thread (PostgreSQL, or SQLite locally); provider history and feedback lessons persist |
| Medium | External-API tool | Google Safe Browsing URL reputation and RDAP domain-age tools |
| Medium | Authentication and personalisation | Local accounts, roles, TOTP MFA, per-user feedback lessons, response style |
| Medium | Response rating feedback loop | Helpful / Needs improvement (with comment) under each answer |
| Medium | 5+ tools with enable/disable UI | 16 tools, toggled in Assistant → Chat tools or Developer settings → Tools |
| Medium | Multi-model support | OpenAI, OpenRouter (Claude), Anthropic and a local OpenAI-compatible model |
| Medium | Security guards; separate developer settings | Prompt-injection check, upload signature validation, consent gate, human approval for external actions |
| Hard | Agentic RAG | `search_documents` reports retrieval quality; the agent reformulates and searches again when results are weak |
| Hard | Observability | LangSmith tracing when `LANGSMITH_API_KEY` is set; local token/latency/cost metrics |
| Hard | Evaluation report (Ragas) | [docs/EVALUATION.md](docs/EVALUATION.md), Developer settings → Evaluation |
| Hard | Agent that learns from feedback | Poorly rated questions and comments become prompt lessons for that user |
| Hard | External data enrichment | Safe Browsing and RDAP lookups during investigations and chat |
| Extra | Assistant answer evaluation | Right tool, key facts, injection resistance, Ragas faithfulness: [docs/EVALUATION.md](docs/EVALUATION.md) §5 |
| Extra | Multimodal input | Screenshot and QR-code check on Quick check |
| Extra | MCP server | `integrations/mcp_server/server.py` |
| Extra | Agent graph view | Assistant → How the agents work |

## Tests

```powershell
.venv\Scripts\python.exe -m pytest -q
```

Each test uses its own temporary SQLite file. To run the same tests against
PostgreSQL, point them at an empty test database:

```powershell
$env:FRAUDSHIELD_TEST_DATABASE_URL = "postgresql+psycopg://fraudshield:password@localhost:5432/fraudshield_test"
.venv\Scripts\python.exe -m pytest -q
```

### Release gate

The evaluation results are checked, not just written down.
`evals/baseline.json` holds the last measured score and a minimum for each
metric. The gate re-runs the free evaluations (detection, playbook search,
document search) and fails if any score drops below its minimum or the test
set version changed:

```powershell
.venv\Scripts\python.exe -m app.services.eval_gate
# after a billed Assistant run:
.venv\Scripts\python.exe -m app.services.assistant_evaluation --run --yes --held-out --json assistant.json
.venv\Scripts\python.exe -m app.services.eval_gate --assistant assistant.json
```

GitHub Actions (`.github/workflows/ci.yml`) runs the tests and the gate on
every push and pull request, and once a week. The billed Assistant evaluation
runs only when started by hand (Actions → CI → Run workflow, tick the box); it
needs an `OPENAI_API_KEY` repository secret and costs about $1 a run.
