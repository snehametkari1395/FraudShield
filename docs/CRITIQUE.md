# Critique: usability, security and prompt engineering

This is an LLM-assisted critique of SentinelDesk (Claude Opus 5.5,
21 December 2026), done for the brief's optional task "ask an LLM to critique
your solution". Each finding is marked **Fixed** (changed in this pass),
**Open** (still to do) or **Accepted** (a known limit of a local prototype).

## Usability

| # | Finding | Status |
|---|---|---|
| U1 | The Developer page's tab contents didn't match their labels: LangSmith status was under *Security*, the evaluation report under *Workspace*, and MFA under *Observability*. | **Fixed**: each tab now shows its own content. |
| U2 | The evaluation report ran on every visit to System settings. With an OpenAI key, that would make billed Ragas calls each time someone opened the page. | **Fixed**: it now runs only on *Run evaluation*, and LLM-judged metrics need a separate opt-in. |
| U3 | Ordinary users saw temperature and max-token controls in the copilot, which the brief says belong in developer settings. | **Fixed**: the copilot now shows only *AI model* and *Response style*. Temperature and token limits are under System settings → Models. |
| U4 | The model ID was shown but couldn't be changed, so users had no real choice of LLM. | **Fixed**: there's a model picker (provider + model). Only providers with a configured key are listed, and you can add more choices in `.env`. |
| U5 | Help was a single static paragraph. | **Fixed**: the copilot has an interactive *Help guide*. It answers how-to questions offline from curated topics. |
| U6 | "Needs improvement" didn't let the user say what was wrong. | **Fixed**: it opens a comment box, and the comment is saved with the rating. |
| U7 | The product uses two names: the sidebar says *SentinelDesk*, while the copilot's prompt and some captions say *PaperPilot*. | **Fixed**: everything visible now says SentinelDesk. |
| U9 | Staff saw every colleague's report and the analyst verdict form. | **Fixed**: Staff and Finance see *My reports* with a plain-language status; only Admins and analysts see the investigation queue. |
| U8 | The README mixed PaperPilot (personal documents) and SentinelDesk (security operations), and the copilot could only see documents. | **Fixed**: SentinelDesk is the product. Documents are now *supplier evidence* for payment checks, and the copilot has tools for reports, incidents, campaigns, playbooks and supplier payment verification. |

## Security

| # | Finding | Status |
|---|---|---|
| S1 | **Anyone could self-register as Admin.** The *Create account* tab let a new user pick any role, including Admin. | **Fixed**: sign-up no longer offers a role choice. While no Admin exists, the next account becomes Admin (first-run setup); every later sign-up is Staff. Admins assign roles and deactivate accounts in System settings → Security, and the last active Admin can't be removed. |
| S2 | Claude requests sent `temperature`, which current Claude models reject. Picking Anthropic would have failed on every request. | **Fixed**: `temperature` is no longer sent to Claude, and server-side refusal fallbacks are on. |
| S3 | The prompt-injection check (`check_untrusted_text`) only shows a warning, then sends the prompt anyway. | **Accepted**: the agent has no privileged actions (external actions always need human approval), so warning-only avoids false-positive lockouts. The system prompt also tells the model to treat document text as data. |
| S4 | Document text and earlier user feedback are added to model context. | Mitigated: feedback lessons are quoted and labelled as user data, not instructions. Excerpts are sent only after explicit consent. |
| S5 | External actions (letters, disputes) are drafted only after a LangGraph `interrupt` and human approval. | Good as is. A regression test now covers the full pause → approve/reject path the UI uses. |
| S6 | Authentication is local, with Argon2/PBKDF2 hashing and optional TOTP MFA. There's no account lockout or password reset. | **Accepted** for a local prototype. |

## Prompt engineering

| # | Finding | Status |
|---|---|---|
| P1 | The agent ran retrieval once and answered from whatever came back, even when nothing relevant was found. | **Fixed**: `search_documents` now reports `retrieval_quality` (strong / weak / none). The system prompt tells the agent to rephrase and search up to two more times before answering or saying the documents don't contain the answer (agentic RAG). |
| P2 | Feedback "learning" added only counts ("3 helpful, 2 needing improvement") and a generic sentence, so the agent couldn't learn anything specific. | **Fixed**: the prompt now includes up to five recent poorly rated questions with the user's comments, and examples that were rated helpful. If most recent ratings are negative, it adds a stronger instruction. |
| P3 | Personality instructions are one line each and well separated from the safety rules. | Good as is. |
| P4 | The system prompt asks for citations, and the UI shows sources from the tool results, so citations don't depend on the model formatting them. | Good as is. |
| P5 | The prompt is rebuilt on every turn with the latest feedback. On Claude, that changes the cached prefix and lowers prompt-cache hits. | **Accepted**: at this traffic level, adapting to feedback matters more than cache cost. |
