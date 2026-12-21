import os

from dotenv import load_dotenv

load_dotenv()


OPENAI_API_KEY = os.getenv("OPENAI_API_KEY", "")
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
CHAT_MODEL = os.getenv("OPENAI_CHAT_MODEL", "gpt-6.2-sol")
ANTHROPIC_CHAT_MODEL = os.getenv("ANTHROPIC_CHAT_MODEL", "claude-opus-5-5")


def _model_list(env_name: str, default_model: str, extras: list[str]) -> list[str]:
    configured = [item.strip() for item in os.getenv(env_name, "").split(",") if item.strip()]
    models: list[str] = []
    for item in [default_model, *configured, *extras]:
        if item and item not in models:
            models.append(item)
    return models
OPENAI_CHAT_MODEL_OPTIONS = _model_list("OPENAI_CHAT_MODEL_OPTIONS", CHAT_MODEL, [])
ANTHROPIC_CHAT_MODEL_OPTIONS = _model_list(
    "ANTHROPIC_CHAT_MODEL_OPTIONS",
    ANTHROPIC_CHAT_MODEL,
    ["claude-opus-5-5", "claude-sonnet-5-5", "claude-haiku-5-5", "claude-fable-5-2"],
)
# A local model server with an OpenAI-compatible API, e.g. Ollama (http://localhost:11434/v1).
LOCAL_LLM_BASE_URL = os.getenv("LOCAL_LLM_BASE_URL", "")
LOCAL_CHAT_MODEL = os.getenv("LOCAL_CHAT_MODEL", "llama3.1")
LOCAL_CHAT_MODEL_OPTIONS = _model_list("LOCAL_CHAT_MODEL_OPTIONS", LOCAL_CHAT_MODEL, [])
VISION_MODEL = os.getenv("OPENAI_VISION_MODEL", "gpt-6.3-astra")
VOICE_MODEL = os.getenv("OPENAI_VOICE_MODEL", "gpt-live-1.1")
IMAGE_MODEL = os.getenv("OPENAI_IMAGE_MODEL", "gpt-image-2.6-sunburst")
EMBEDDING_MODEL = os.getenv("OPENAI_EMBEDDING_MODEL", "text-embedding-3-small")
SAFE_BROWSING_API_KEY = os.getenv("GOOGLE_SAFE_BROWSING_API_KEY", "")
DATABASE_URL = os.getenv("PAPERPILOT_DB_URL", "sqlite:///./paperpilot.db")
REDIS_URL = os.getenv("REDIS_URL", "")
POSTGRES_URL = os.getenv("POSTGRES_URL", "")
LANGFUSE_HOST = os.getenv("LANGFUSE_HOST", "")
LANGFUSE_PUBLIC_KEY = os.getenv("LANGFUSE_PUBLIC_KEY", "")
LANGFUSE_SECRET_KEY = os.getenv("LANGFUSE_SECRET_KEY", "")
LANGSMITH_API_KEY = os.getenv("LANGSMITH_API_KEY", "")
LANGSMITH_PROJECT = os.getenv("LANGSMITH_PROJECT", "sentineldesk")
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
SENTINELDESK_API_KEY = os.getenv("SENTINELDESK_API_KEY", "")
# Address staff can reach the API on; used for phishing-test training links.
ORGANISATION_NAME = os.getenv("SENTINEL_ORG_NAME", "Your organisation")
HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
SENTINEL_PUBLIC_URL = os.getenv("SENTINEL_PUBLIC_URL", "http://localhost:8000").rstrip("/")
SENTINELDESK_JWT_SECRET = os.getenv("SENTINELDESK_JWT_SECRET", "")
