"""Assistant settings shared by the Settings page and the chat page."""

import streamlit as st

from app.services.app_settings import get_settings
from app.services.chat_agent import TOOL_LABELS, available_providers, default_model_name

SESSION_KEYS = (
    "chat_provider", "chat_model", "chat_temperature", "chat_max_tokens",
    "chat_personality", "chat_enabled_tools",
)


def load_chat_defaults() -> None:
    """Start each session from the organisation's saved assistant settings."""
    if st.session_state.get("_chat_defaults_loaded"):
        return
    saved = get_settings()
    providers = available_providers()
    provider = saved["chat_provider"] if saved["chat_provider"] in providers else (providers[0] if providers else "OpenAI")
    st.session_state.setdefault("chat_provider", provider)
    st.session_state.setdefault("chat_model", saved["chat_model"] if saved["chat_provider"] == provider else "")
    st.session_state.setdefault("chat_temperature", float(saved["chat_temperature"]))
    st.session_state.setdefault("chat_max_tokens", int(saved["chat_max_tokens"]))
    st.session_state.setdefault("chat_personality", saved["chat_personality"])
    tools = saved["chat_enabled_tools"]
    st.session_state.setdefault("chat_enabled_tools", list(TOOL_LABELS) if tools is None else list(tools))
    st.session_state._chat_defaults_loaded = True


def current_model_label() -> str:
    provider = st.session_state.get("chat_provider", "OpenAI")
    return st.session_state.get("chat_model") or default_model_name(provider)


def current_owner() -> str:
    """Whose bills and documents to show: the signed-in person in Personal mode, else the organisation ("")."""
    user = st.session_state.get("authenticated_user")
    if st.session_state.get("workspace") == "Personal" and user is not None:
        return user.username
    return ""
