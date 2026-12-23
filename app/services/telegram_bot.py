"""Telegram bot: forward a suspicious message to the bot and get a plain answer.

Run it next to the app:  .venv\\Scripts\\python.exe -m app.telegram_bot

- TELEGRAM_BOT_TOKEN: from @BotFather in Telegram.
- TELEGRAM_ALLOWED_USERS: comma-separated Telegram user IDs allowed to use it.
  Everyone else is told their ID and to ask IT, so a public bot can't be used
  by strangers. The bot answers with plain text only (no HTML parsing).
"""

import logging
import time

import httpx

from app.config import _env

API = "https://api.telegram.org/bot{token}/{method}"
HELP = (
    "Hi! Forward me a suspicious message (or paste it) and I'll tell you if it looks like a scam.\n"
    "I never open links. Your security team sees what you report."
)
MAX_TEXT = 20_000


def allowed_users() -> set[int]:
    ids = set()
    for part in _env("TELEGRAM_ALLOWED_USERS").split(","):
        part = part.strip()
        if part.lstrip("-").isdigit():
            ids.add(int(part))
    return ids


def is_configured() -> bool:
    return bool(_env("TELEGRAM_BOT_TOKEN"))


class TelegramClient:
    def __init__(self, token: str, http: httpx.Client | None = None):
        self.token = token
        self.http = http or httpx.Client(timeout=40)

    def call(self, method: str, **params) -> dict:
        response = self.http.post(API.format(token=self.token, method=method), json=params)
        payload = response.json()
        if not payload.get("ok"):
            raise RuntimeError(f"Telegram {method} failed: {payload.get('description', response.status_code)}")
        return payload.get("result")

    def send(self, chat_id: int, text: str) -> None:
        self.call("sendMessage", chat_id=chat_id, text=text[:4000], disable_web_page_preview=True)


VERDICT_MARK = {
    "Malicious": "🔴",
    "Suspicious": "🟠",
    "Needs review": "🟡",
    "No threats found": "⚪",
    "Phishing test": "🟢",
}


def answer_text(answer: dict) -> str:
    mark = VERDICT_MARK.get(answer.get("verdict", ""), "")
    headline = f"{mark} {answer['headline']}".strip()
    lines = [headline, answer["message"]]
    if answer["scam_type"]:
        lines.append(f"Looks like: {answer['scam_type']}.")
    if answer["advice"]:
        lines.append(answer["advice"])
    if answer["warning_signs"]:
        lines.append("Warning signs: " + "; ".join(answer["warning_signs"]) + ".")
    return "\n".join(line for line in lines if line)


def handle_message(message: dict, client: TelegramClient) -> str:
    """Check one incoming message and reply. Returns the reply, for tests."""
    from app.services.fraudshield import analyze_security_report
    from app.services.plain_answer import plain_answer
    from app.services.second_opinion import ai_safety_check

    chat_id = message["chat"]["id"]
    user = message.get("from") or {}
    text = (message.get("text") or message.get("caption") or "").strip()
    if not user.get("id"):  # channel posts and service messages have no person behind them
        return ""
    if user.get("id") not in allowed_users():
        reply = (f"Sorry, this bot is only for staff. Ask IT to add your Telegram ID: {user.get('id')}.")
    elif not text or text.startswith(("/start", "/help")):
        reply = HELP
    else:
        origin = message.get("forward_origin") or {}
        sender = (origin.get("sender_user") or {}).get("username") or origin.get("sender_user_name") or ""
        record = analyze_security_report(
            reporter_name=user.get("first_name") or "Telegram user",
            department="Reported via Telegram",
            report_type="Telegram",
            subject=text.splitlines()[0][:120],
            sender=sender,
            reply_to="",
            body=text[:MAX_TEXT],
            raw_headers="",
        )
        reply = answer_text(plain_answer(ai_safety_check(record, user.get("first_name") or "")))
    client.send(chat_id, reply)
    return reply


def run(client: TelegramClient | None = None, once: bool = False) -> None:
    """Long-poll Telegram for new messages. once=True handles one batch (tests)."""
    token = _env("TELEGRAM_BOT_TOKEN")
    if not token and client is None:
        raise SystemExit("Set TELEGRAM_BOT_TOKEN in .env first (from @BotFather).")
    client = client or TelegramClient(token)
    offset, delay = None, 1
    while True:
        try:
            updates = client.call("getUpdates", timeout=30, offset=offset, allowed_updates=["message"])
            delay = 1
        except (httpx.HTTPError, RuntimeError, ValueError):
            if once:
                return
            time.sleep(delay)
            delay = min(delay * 2, 60)
            continue
        for update in updates or []:
            offset = update["update_id"] + 1
            if "message" in update:
                try:
                    handle_message(update["message"], client)
                except Exception as error:  # one bad message must never stop the bot
                    logging.warning("Telegram message not handled: %s", error.__class__.__name__)
        if once:
            return
