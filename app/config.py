import os
import re

from dotenv import load_dotenv

load_dotenv()


# The project was called PaperPilot, then SentinelDesk, before FraudShield.
# These are the only places the old names remain, so older .env files and data
# folders keep working.
LEGACY_ENV = {
    "FRAUDSHIELD_DB_URL": "PAPERPILOT_DB_URL",
    "FRAUDSHIELD_API_KEY": "SENTINELDESK_API_KEY",
    "FRAUDSHIELD_JWT_SECRET": "SENTINELDESK_JWT_SECRET",
    "FRAUDSHIELD_ORG_NAME": "SENTINEL_ORG_NAME",
    "FRAUDSHIELD_PUBLIC_URL": "SENTINEL_PUBLIC_URL",
}
# Data files and folders are moved to their new name once, on first start; if a
# file is in use, the old one keeps being used until the next start.
LEGACY_PATHS = {
    "fraudshield.db": "paperpilot.db",
    "fraudshield-chroma": "paperpilot-chroma",
    "fraudshield-checkpoints.sqlite": "paperpilot-checkpoints.sqlite",
    "fraudshield-cache": "sentinel-cache",
}


def _env(name: str, default: str = "") -> str:
    """Read a setting, falling back to the name it had before the rename."""
    value = os.getenv(name)
    if value is None and name in LEGACY_ENV:
        value = os.getenv(LEGACY_ENV[name])
    return default if value is None else value


def local_path(name: str) -> str:
    """The working-directory path for one of LEGACY_PATHS, moving the old one if needed."""
    old = LEGACY_PATHS.get(name)
    if old and not os.path.exists(name) and os.path.exists(old):
        try:
            os.replace(old, name)
        except OSError:
            return old
    return name


OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
# An OpenRouter key (sk-or-...) works too: requests then go to OpenRouter, which
# passes them to OpenAI. Any other OpenAI-compatible service: set OPENAI_BASE_URL.
OPENAI_BASE_URL = os.getenv("OPENAI_BASE_URL", "") or (
    "https://openrouter.ai/api/v1" if OPENAI_API_KEY.startswith("sk-or-") else ""
)


def openai_model(name: str) -> str:
    """OpenRouter names OpenAI models "openai/<model>"."""
    return f"openai/{name}" if "openrouter.ai" in OPENAI_BASE_URL and "/" not in name else name


def openai_client_options() -> dict:
    return {"api_key": OPENAI_API_KEY, **({"base_url": OPENAI_BASE_URL} if OPENAI_BASE_URL else {})}


USES_OPENROUTER = "openrouter.ai" in OPENAI_BASE_URL
# Shown instead of "OpenAI" in model pickers when the key is an OpenRouter key.
OPENAI_PROVIDER_LABEL = "OpenRouter" if USES_OPENROUTER else "OpenAI"
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
# OpenRouter can reach many companies' models; Claude is the default there.
CHAT_MODEL = (os.getenv("OPENROUTER_CHAT_MODEL", "anthropic/claude-sonnet-5.5") if USES_OPENROUTER
              else os.getenv("OPENAI_CHAT_MODEL", "gpt-6.3-astra"))
ANTHROPIC_CHAT_MODEL = os.getenv("ANTHROPIC_CHAT_MODEL", "claude-opus-5-5")


def _model_list(env_name: str, default_model: str, extras: list[str]) -> list[str]:
    configured = [item.strip() for item in os.getenv(env_name, "").split(",") if item.strip()]
    models: list[str] = []
    for item in [default_model, *configured, *extras]:
        if item and item not in models:
            models.append(item)
    return models
OPENAI_CHAT_MODEL_OPTIONS = _model_list(
    "OPENROUTER_CHAT_MODEL_OPTIONS" if USES_OPENROUTER else "OPENAI_CHAT_MODEL_OPTIONS", CHAT_MODEL,
    ["anthropic/claude-sonnet-5.5", "anthropic/claude-haiku-5.5"] if USES_OPENROUTER
    else ["gpt-6.3-astra", "gpt-6.2-sol", "gpt-6.1-terra", "gpt-6-luna"],
)
ANTHROPIC_CHAT_MODEL_OPTIONS = _model_list(
    "ANTHROPIC_CHAT_MODEL_OPTIONS",
    ANTHROPIC_CHAT_MODEL,
    ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
)
# A local model server with an OpenAI-compatible API, e.g. Ollama (http://localhost:11434/v1).
LOCAL_LLM_BASE_URL = os.getenv("LOCAL_LLM_BASE_URL", "")
LOCAL_CHAT_MODEL = os.getenv("LOCAL_CHAT_MODEL", "llama3.1")
LOCAL_CHAT_MODEL_OPTIONS = _model_list("LOCAL_CHAT_MODEL_OPTIONS", LOCAL_CHAT_MODEL, [])
VISION_MODEL = (os.getenv("OPENROUTER_VISION_MODEL", CHAT_MODEL) if USES_OPENROUTER
                else os.getenv("OPENAI_VISION_MODEL", "gpt-6.3-astra"))
VOICE_MODEL = os.getenv("OPENAI_VOICE_MODEL", "gpt-live-1.2")
IMAGE_MODEL = os.getenv("OPENAI_IMAGE_MODEL", "gpt-image-2.6-sunburst")
EMBEDDING_MODEL = os.getenv("OPENAI_EMBEDDING_MODEL", "text-embedding-3-small")
SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
DATABASE_URL = _env("FRAUDSHIELD_DB_URL") or f"sqlite:///./{local_path('fraudshield.db')}"
REDIS_URL = os.getenv("REDIS_URL", "")
# Hosts such as Render give postgres://...; SQLAlchemy needs the installed psycopg 3 driver named.
POSTGRES_URL = re.sub(r"^postgres(?:ql)?://", "postgresql+psycopg://", os.getenv("POSTGRES_URL", ""))
LANGFUSE_HOST = os.getenv("LANGFUSE_HOST", "")
LANGFUSE_PUBLIC_KEY = os.getenv("LANGFUSE_PUBLIC_KEY", "")
LANGFUSE_SECRET_KEY = os.getenv("LANGFUSE_SECRET_KEY", "")
LANGSMITH_API_KEY = os.getenv("LANGSMITH_API_KEY", "")
LANGSMITH_PROJECT = os.getenv("LANGSMITH_PROJECT", "fraudshield")
GMAIL_CLIENT_ID = os.getenv("GMAIL_CLIENT_ID", "")
GMAIL_CLIENT_SECRET = os.getenv("GMAIL_CLIENT_SECRET", "")
MICROSOFT_CLIENT_ID = os.getenv("MICROSOFT_CLIENT_ID", "")
MICROSOFT_CLIENT_SECRET = os.getenv("MICROSOFT_CLIENT_SECRET", "")
URLHAUS_API_KEY = os.getenv("URLHAUS_API_KEY", "")
OTX_API_KEY = os.getenv("OTX_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
VIRUSTOTAL_API_KEY = os.getenv("VIRUSTOTAL_API_KEY", "")
SANDBOX_API_URL = os.getenv("SANDBOX_API_URL", "")
SANDBOX_API_KEY = os.getenv("SANDBOX_API_KEY", "")
SIEM_WEBHOOK_URL = os.getenv("SIEM_WEBHOOK_URL", "")
VAPID_PUBLIC_KEY = os.getenv("VAPID_PUBLIC_KEY", "")
VAPID_PRIVATE_KEY = os.getenv("VAPID_PRIVATE_KEY", "")
DATA_RETENTION_DAYS = int(os.getenv("DATA_RETENTION_DAYS", "365"))
FRAUDSHIELD_API_KEY = _env("FRAUDSHIELD_API_KEY", "")
# Address staff can reach the API on; used for phishing-test training links.
ORGANISATION_NAME = _env("FRAUDSHIELD_ORG_NAME", "Your organisation")
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
FRAUDSHIELD_PUBLIC_URL = _env("FRAUDSHIELD_PUBLIC_URL", "http://localhost:8000").rstrip("/")
FRAUDSHIELD_JWT_SECRET = _env("FRAUDSHIELD_JWT_SECRET", "")
