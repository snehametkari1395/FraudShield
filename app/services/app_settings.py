"""Organisation-wide settings an admin picks on the Settings page.

Stored in the database so they apply to every user and survive restarts.
"""

from typing import Any

from app.db import SessionLocal
from app.models import AppSettingRecord
from app.services.documents import add_audit_entry

DEFAULTS: dict[str, Any] = {
    "chat_provider": "",            # "" = first provider with a key
    "chat_model": "",
    "chat_temperature": 0.2,
    "chat_max_tokens": 4096,
    "chat_personality": "Professional",
    "chat_enabled_tools": None,     # None = all tools
    "daily_token_limit": 200_000,   # 0 = no limit
    "monthly_cost_limit_usd": 50.0,  # 0 = no limit
    "default_price_per_million": [5.0, 25.0],  # input, output; for models without a known price
    "ai_check_clean_messages": False,  # True = the AI also reads messages the checks found clean
    "family_guardians": {},         # username -> trusted contact for personal mode
    "notifications_seen": {},       # username -> notification keys already read
    "saved_searches": {},           # username -> threat log searches they saved
}


def get_setting(key: str) -> Any:
    with SessionLocal() as session:
        record = session.get(AppSettingRecord, key)
        if record is None or record.value is None:
            return DEFAULTS.get(key)
        return record.value.get("value", DEFAULTS.get(key))


def get_settings() -> dict[str, Any]:
    return {key: get_setting(key) for key in DEFAULTS}


def save_settings(values: dict[str, Any], username: str) -> None:
    unknown = set(values) - set(DEFAULTS)
    if unknown:
        raise ValueError(f"Unknown setting(s): {', '.join(sorted(unknown))}")
    with SessionLocal() as session:
        for key, value in values.items():
            record = session.get(AppSettingRecord, key)
            if record is None:
                session.add(AppSettingRecord(key=key, value={"value": value}, updated_by=username))
            else:
                record.value = {"value": value}
                record.updated_by = username
        session.commit()
    add_audit_entry("settings_saved", "app_settings", 0, ", ".join(sorted(values)), actor=username)
