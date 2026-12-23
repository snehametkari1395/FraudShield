"""Offline, interactive help guide for FraudShield.

Matches a user's question against curated help topics with simple keyword
scoring. It never calls an LLM, so it works without API keys and cannot leak
workspace data.
"""

import re
from dataclasses import dataclass


@dataclass(frozen=True)
class HelpTopic:
    title: str
    keywords: tuple[str, ...]
    answer: str


HELP_TOPICS: tuple[HelpTopic, ...] = (
    HelpTopic(
        "Report a suspicious email or link",
        ("report", "phishing", "email", "suspicious", "link", "eml", "threat", "scam"),
        "Open **Report a threat**, paste the message or upload the `.eml` file, and "
        "submit. FraudShield runs deterministic header, sender, URL and attachment "
        "checks first, then shows a risk level with the evidence behind it. Links are "
        "displayed defanged so they cannot be clicked by accident.",
    ),
    HelpTopic(
        "Check an invoice or payment request",
        ("invoice", "payment", "iban", "bank", "supplier", "fraud", "amount"),
        "Use **Report an invoice** (finance view) or upload the document. Payment "
        "details are compared with known supplier IBANs and domains, invoice numbers "
        "are checked for duplicates, and amount changes are flagged once there is "
        "enough history. A risk score is a triage signal, not a fraud verdict.",
    ),
    HelpTopic(
        "Ask the assistant about my documents",
        ("chat", "assistant", "copilot", "ask", "question", "documents", "search", "rag", "sources"),
        "Open **Assistant**. Without consent, chat only runs local search and "
        "shows matching excerpts. Tick *Allow relevant local excerpts to be sent* to "
        "let the AI agent search, reason over results and cite file names and pages.",
    ),
    HelpTopic(
        "Choose the AI model or provider",
        ("model", "provider", "openai", "anthropic", "claude", "gpt", "llm", "temperature", "tokens"),
        "Administrators choose the provider, model, temperature and max output tokens "
        "in **Developer settings → Model**. Only providers with an API key in `.env` are "
        "listed. Claude models ignore temperature because current Claude models do not "
        "accept sampling parameters.",
    ),
    HelpTopic(
        "Change the response style",
        ("personality", "style", "tone", "friendly", "concise", "formal", "professional"),
        "In the assistant, open **Chat preferences** and pick *Professional*, *Friendly* "
        "or *Concise*. The choice applies to the next answer.",
    ),
    HelpTopic(
        "Turn assistant tools on or off",
        ("tool", "tools", "plugin", "plugins", "enable", "disable", "toggle"),
        "Open **Chat tools** in the assistant (or **Developer settings → Tools**) and toggle "
        "individual tools such as document search, URL reputation or domain age. "
        "Disabled tools are removed from the agent for the next answer.",
    ),
    HelpTopic(
        "Rate an answer",
        ("rate", "rating", "feedback", "helpful", "improve", "thumbs", "learn"),
        "Under each assistant answer, choose **Helpful** or **Needs improvement** and "
        "optionally say what was wrong. Recent poorly rated questions and your comments "
        "are added to the agent's instructions so later answers adapt to them.",
    ),
    HelpTopic(
        "Approve or reject an action",
        ("approve", "approval", "action", "draft", "letter", "send", "reject"),
        "The agent can only *propose* letters or responses. A proposal pauses the chat "
        "and shows an approval card; approving creates a draft in the approval queue. "
        "Nothing is ever sent or executed automatically.",
    ),
    HelpTopic(
        "Token usage and cost",
        ("cost", "usage", "token", "price", "spend", "budget"),
        "**Developer settings → Usage** lists every model call with input and output "
        "tokens, latency and an estimated cost.",
    ),
    HelpTopic(
        "Sign-in and MFA",
        ("login", "sign", "password", "mfa", "2fa", "authenticator", "totp", "account"),
        "Accounts are local. To add an authenticator app, open **Developer settings → "
        "Security**, scan the secret and enter a 6-digit code to enable MFA.",
    ),
    HelpTopic(
        "Privacy and what leaves my computer",
        ("privacy", "private", "data", "local", "secure", "security", "send", "share"),
        "Files, fields and history are stored locally in SQLite. Text is sent to an AI "
        "provider only after you tick the consent box, and only the excerpts the agent "
        "retrieves. Untrusted document text is never treated as instructions.",
    ),
    HelpTopic(
        "Evaluation and tracing",
        ("evaluation", "ragas", "quality", "langsmith", "trace", "observability", "metrics"),
        "**Developer settings → Evaluation** runs the retrieval benchmark and, with an "
        "OpenAI key and Ragas installed, the Ragas report. **Observability** shows "
        "LangSmith status; set `LANGSMITH_API_KEY` to export traces.",
    ),
)

_STOPWORDS = {"the", "a", "an", "how", "do", "i", "can", "to", "my", "is", "what", "of", "in", "and", "for", "it", "me"}


def _terms(text: str) -> set[str]:
    return {
        term
        for term in re.findall(r"[a-z0-9]+", text.casefold())
        if term not in _STOPWORDS
    }


def answer_help_question(question: str, limit: int = 2) -> list[HelpTopic]:
    """Return the best-matching help topics, most relevant first."""
    terms = _terms(question)
    if not terms:
        return []
    scored: list[tuple[float, HelpTopic]] = []
    for topic in HELP_TOPICS:
        keywords = set(topic.keywords)
        title_terms = _terms(topic.title)
        score = 2 * len(terms & keywords) + len(terms & title_terms)
        # Allow simple plurals / stems ("invoices" -> "invoice").
        score += sum(
            1
            for term in terms
            for keyword in keywords
            if term != keyword and (term.startswith(keyword) or keyword.startswith(term)) and len(keyword) > 3
        )
        if score:
            scored.append((score, topic))
    scored.sort(key=lambda item: item[0], reverse=True)
    return [topic for _, topic in scored[:limit]]
