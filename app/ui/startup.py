"""Work done once per server start, so pages open faster."""

import importlib
import logging
import threading

import streamlit as st

from app.db import initialize_database

# The Assistant needs these large AI libraries. Loading them took most of the 10 seconds its first
# visit needed. Only outside libraries: they don't touch the database or Streamlit.
SLOW_LIBRARIES = ("openai", "anthropic", "langchain_openai", "langgraph.prebuilt", "langgraph.checkpoint.sqlite")


@st.cache_resource(show_spinner=False)
def prepare_database() -> bool:
    """Create missing tables and columns once, not on every click. An error isn't cached, so it retries."""
    initialize_database()
    return True


def _load_libraries() -> None:
    for name in SLOW_LIBRARIES:
        try:
            importlib.import_module(name)
        except Exception as error:  # noqa: BLE001 - only a head start; the page loads it again itself
            logging.warning("Could not preload %s: %s", name, error.__class__.__name__)


@st.cache_resource(show_spinner=False)
def preload_assistant() -> threading.Thread:
    """Load the Assistant's libraries in the background while someone signs in."""
    thread = threading.Thread(target=_load_libraries, name="preload-assistant", daemon=True)
    thread.start()
    return thread
